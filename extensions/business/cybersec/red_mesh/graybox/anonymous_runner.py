"""RM-273 Phase 3d1: the anonymous runner table (design graybox-unauthenticated-mode §5.3, piece 1).

A constant table, separate from the assignable manifest and never used for assignment. Under
auth_mode `none` the worker calls only the methods listed here, never a family's `run()`.
Adding a row needs its own code change and tests: a method that sends a POST or a query is not
in the table.
"""

import re
from collections import namedtuple
from dataclasses import replace
from urllib.parse import unquote, urlsplit

from ..constants import GRAYBOX_ANON_CUT_PATH_CHARS, GRAYBOX_ANON_DEFAULT_CAP, GRAYBOX_ANON_LIST_CAP
from .findings import GrayboxFinding
from .safety import GrayboxAbort
from .scenario_catalog import graybox_scenario
from .scenario_runtime import owns_legacy_families, runtime_scenarios

# legacy: a family method run through `run_safe` (legacy-owning worker only); else a manifest scenario.
AnonymousRow = namedtuple("AnonymousRow", "scenario_id probe_key method name cap_bytes allow_query legacy")

ANONYMOUS_RUNNER_TABLE = (
  AnonymousRow("PT-A02-01", "_graybox_misconfig", "_test_debug_exposure", "debug_exposure",
               GRAYBOX_ANON_DEFAULT_CAP, False, True),
  AnonymousRow("PT-A02-02", "_graybox_misconfig", "_test_cors", "cors", 0, False, True),
  AnonymousRow("PT-A02-03", "_graybox_misconfig", "_test_security_headers", "security_headers", 0, False, True),
  AnonymousRow("PT-OAPI5-02", "_graybox_api_access", "_test_bfla_anon_as_user", "bfla_anon_as_user",
               GRAYBOX_ANON_DEFAULT_CAP, False, False),
  AnonymousRow("PT-OAPI9-01", "_graybox_api_config", "_test_openapi_exposed", "openapi_exposed",
               GRAYBOX_ANON_LIST_CAP, False, False),
)

# Outcome map (3d2). Id inventory: the ids each legacy family can emit; the API families come from the
# assignable manifest (PT-API7-01 is in the manifest, so it is listed there once, owned by the assignment).
LEGACY_IDS = {
  "_graybox_access_control": ("PT-A01-01", "PT-A01-02", "PT-A01-03", "PT-A01-05", "PT-A01-06", "PT-A01-09",
                              "PT-A01-10", "PT-A01-12", "PT-A04-01", "PT-A04-02"),
  "_graybox_misconfig": ("PT-A02-01", "PT-A02-02", "PT-A02-03", "PT-A02-04", "PT-A02-05", "PT-A02-06",
                         "PT-A02-07", "PT-A02-12", "PT-A02-17", "PT-A02-18", "PT-A07-02", "PT-A07-03",
                         "PT-A07-04"),
  "_graybox_injection": ("PT-A01-04", "PT-A03-01", "PT-A03-02", "PT-A03-03", "PT-A03-04", "PT-A03-06",
                         "PT-A03-07", "PT-A03-12", "PT-A03-15", "PT-A05-01"),
  "_graybox_business_logic": ("PT-A06-01", "PT-A06-02", "PT-A06-04", "PT-A07-01"),
}
# design §4.6 plus PT-OAPI2-03: not called under the effective `auth_only` (RM-164 rule; always under `none`),
# each with one `login_probe_suppressed_by_roe` row.
ROE_SUPPRESSED = frozenset({"PT-A02-07", "PT-A02-17", "PT-A07-04", "PT-A07-01", "PT-A05-01", "PT-OAPI2-03"})
# design §4.6b: also off under `roe_strict` (password reset, logout, flow abuse, load-shaped, and the form-write
# probes CSRF bypass and authenticated injection); not called, no row.
ROE_STRICT_OFF = frozenset({"PT-A07-02", "PT-A02-18", "PT-OAPI2-03", "PT-OAPI6-01", "PT-OAPI6-02", "PT-OAPI4-02",
                            "PT-OAPI4-03", "PT-A02-05", "PT-A03-01"})
ANONYMOUS_READ_ONLY = frozenset({"PT-A07-02", "PT-A02-18", "PT-A02-12", "PT-A02-05", "PT-API7-01"})
# A `vulnerable` row that rests on what a body does not hold. Not probes.base.ABSENCE_VERDICT_SCENARIOS: that set
# is the required-scan ids whose verdict is withdrawn after a refusal; the table runs none of them, and PT-OAPI5-02
# is judged per endpoint here, only when a record names its own path.
ABSENCE_BASED = frozenset({"PT-OAPI5-02"})


def enabled_ids(assigned, excluded):
  """Ids this worker may run: the legacy families only on the owning worker, manifest ids by assignment."""
  if "graybox" in excluded:
    return set()
  ids = set()
  if owns_legacy_families(assigned):
    ids.update(sid for key, sids in LEGACY_IDS.items() if key not in excluded for sid in sids)
  ids.update(s.scenario_id for s in runtime_scenarios()
             if s.probe_key not in excluded and (assigned is None or s.scenario_id in assigned))
  return ids


def _inconclusive(sid, evidence):
  entry = graybox_scenario(sid) or {}
  return GrayboxFinding(scenario_id=sid, title=entry.get("title", sid), status="inconclusive", severity="INFO",
                        owasp=entry.get("owasp", ""), evidence=evidence)


def masked_path(path):
  """A cut path for stored evidence, fail closed: only the first segment is kept, and only when it cannot be a token
  (under 16 characters, and no digit when 8 or more); every other segment becomes `<masked>`
  (`/reset/<token>/confirm` -> `/reset/<masked>/<masked>`). Cut to GRAYBOX_ANON_CUT_PATH_CHARS. Matching on the
  record keeps the full path; only what is stored is masked."""
  def token(seg):
    return len(seg) >= 16 or (len(seg) >= 8 and re.search(r"\d", seg))
  segments = str(path).split("/")
  kept = [s if i == 1 and not token(s) else "<masked>" if s else s for i, s in enumerate(segments) if i]
  return ("/" + "/".join(kept) if segments[0] == "" else "<masked>")[:GRAYBOX_ANON_CUT_PATH_CHARS]


def _evidence(entry):
  if "cap_bytes" in entry:
    # path: the lab scorer matches a cut row to the target's request log (RM-280); a redirect path is cut short
    path = [f"path={masked_path(entry['path'])}"] if entry.get("path") else []
    return ["reason=response_truncated", f"cap_bytes={entry['cap_bytes']}", f"bytes_read={entry['bytes_read']}", *path]
  return [f"reason={entry.get('reason', 'refused')}"]


def _norm(path):
  return re.sub("/+", "/", unquote(path or ""))  # the client records the encoded request path, a row holds the raw one


def _names(entry, path):
  """True when a record entry concerns this endpoint path; an entry without a path concerns every endpoint."""
  return _norm(entry["path"]) == _norm(path) if "path" in entry else entry.get("reason") != "interrupted"


def map_called_rows(results):
  """{scenario_id: rows} for each called row: a refused, cut or interrupted scenario cannot end clean."""
  out = {}
  for sid, res in results.items():
    if sid == "discovery":
      continue
    rows, record = list(res["findings"]), res["record"]
    entries = list(record.get("refusals") or []) + list(record.get("cuts") or [])
    if res.get("interrupted"):
      entries.append({"reason": "interrupted"})
    if entries:
      kept, used = [], set()
      for row in rows:
        known = graybox_scenario(row.scenario_id) is not None  # ids outside the catalogue are left alone
        if known and row.status == "not_vulnerable":
          continue
        hits = [i for i, e in enumerate(entries) if _names(e, urlsplit(row.url or "").path)]
        if known and row.status == "vulnerable" and sid in ABSENCE_BASED and hits:
          row = replace(row, status="inconclusive", severity="INFO", evidence=_evidence(entries[hits[0]]),
                        evidence_artifacts=[], cvss_score=None, cvss_vector="")
          used.update(hits)
        kept.append(row)
      left = [e for i, e in enumerate(entries) if i not in used]
      rows = kept + ([_inconclusive(sid, _evidence(left[0]))] if left else [])
    elif not rows:
      rows = [_inconclusive(sid, ["reason=no_result"])]
    out[sid] = rows
  return out


def not_run_rows(assigned, excluded, called):
  """One inconclusive row, with its reason, for each enabled id without a called row.

  A table id the run never reached (a stop or an abort) is `interrupted`.
  """
  table = {row.scenario_id for row in ANONYMOUS_RUNNER_TABLE}
  rows = []
  for sid in sorted(enabled_ids(assigned, excluded) - set(called)):
    reason = ("interrupted" if sid in table else "login_probe_suppressed_by_roe" if sid in ROE_SUPPRESSED
              else "anonymous_read_only" if sid in ANONYMOUS_READ_ONLY else "requires_auth")
    rows.append(_inconclusive(sid, [f"reason={reason}"]))
  return rows


def suppressed_rows(assigned, excluded, client_record):
  """RM-164, a `required` job under the effective `auth_only`: one row per enabled suppressed id.

  The client's login-path refusals (a probe that reached the client past the dispatch checks) are counted on
  every row: under `required` the client does not know which scenario sent them.
  """
  refused = sum(1 for entry in client_record.get("refusals") or []
                if entry.get("reason") == "login_probe_suppressed_by_roe")
  evidence = ["reason=login_probe_suppressed_by_roe"] + ([f"client_refusals={refused}"] if refused else [])
  return [_inconclusive(sid, list(evidence)) for sid in sorted(enabled_ids(assigned, excluded) & ROE_SUPPRESSED)]


def run_anonymous_rows(worker, context, excluded):
  """Call each table row's method alone; return {scenario_id | "discovery": {"findings", "record"}} for the outcome map.

  A refusal or error in one row never stops the others; an abort keeps what was found and propagates.
  """
  client, results, probes, errors = worker.http_client, {}, {}, {}
  enabled = enabled_ids(getattr(worker.job_config, "assigned_scenario_ids", None), excluded)
  paths = {d.key: d.cls_path for d in worker._iter_probe_definitions()}
  outcome, last_key = "completed", None
  worker.anonymous_results = results  # published now: an abort in the table must leave the called ids visible
  results["discovery"] = {"findings": [], "record": client.record()}  # the crawl's refusals and cuts, kept apart
  client.reset_record()
  try:
    for row in ANONYMOUS_RUNNER_TABLE:
      if worker._check_stopped():
        outcome = "stopped"
        break
      if "graybox" in excluded or row.probe_key in excluded:
        worker.metrics.record_probe(row.probe_key, "skipped:disabled")
        continue
      if row.scenario_id not in enabled:  # not this worker's (SLICE) or not assigned: nothing is sent
        continue
      if row.probe_key != last_key:  # the breaker window is one family, as in _run_registered_probe
        worker.safety.reset_breaker()
        last_key = row.probe_key
      probe, mark, hit = probes.get(row.probe_key), 0, False
      try:
        if probe is None:
          probe = worker._import_probe(paths[row.probe_key]).from_context(context)
          probe.auth_mode = "none"
          getattr(worker, "_apply_profile", lambda _probe: None)(probe)
          probes[row.probe_key] = probe
        mark = len(probe.findings)
        client.set_row(row.scenario_id, row.cap_bytes, row.allow_query)
        method = getattr(probe, row.method)
        if row.legacy:
          probe.run_safe(row.name, method)
        else:
          probe.run_safe_scenario(row.scenario_id, row.name, method)
      except GrayboxAbort:
        outcome, hit = "stopped", True
        raise
      except Exception as exc:  # the ERR row is kept apart so the family's final store does not drop it
        err = worker._sanitize_error(str(exc))
        errors.setdefault(row.probe_key, []).append(GrayboxFinding(
          scenario_id=f"ERR-{row.probe_key}", title=f"Probe error: {row.probe_key}", status="inconclusive",
          severity="INFO", owasp="", evidence=[f"error={err}"], error=err))
      finally:
        results[row.scenario_id] = {"findings": list(probe.findings[mark:]) if probe else [],
                                    "record": client.record(), "interrupted": hit}
        client.reset_record()
  finally:
    client.set_row("")  # back to the default row
    mapped = map_called_rows(results)
    for key in {**probes, **errors}:
      rows = [f for row in ANONYMOUS_RUNNER_TABLE if row.probe_key == key for f in mapped.get(row.scenario_id, [])]
      worker._store_findings(key, rows + errors.get(key, []))
      worker.metrics.record_probe(key, outcome)
  return results
