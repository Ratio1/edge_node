"""RM-273 Phase 3d1: the anonymous runner table (design graybox-unauthenticated-mode §5.3, piece 1).

A constant table, separate from the assignable manifest and never used for assignment. Under
auth_mode `none` the worker calls only the methods listed here, never a family's `run()`.
Adding a row needs its own code change and tests: a method that sends a POST or a query is not
in the table.
"""

from collections import namedtuple

from ..constants import GRAYBOX_ANON_DEFAULT_CAP, GRAYBOX_ANON_LIST_CAP
from .findings import GrayboxFinding
from .safety import GrayboxAbort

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


def run_anonymous_rows(worker, context, excluded):
  """Call each table row's method alone; return {scenario_id | "discovery": {"findings", "record"}} for the outcome map.

  A refusal or error in one row never stops the others; an abort keeps what was found and propagates.
  """
  client, results, probes, errors = worker.http_client, {}, {}, {}
  paths = {d.key: d.cls_path for d in worker._iter_probe_definitions()}
  outcome, last_key = "completed", None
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
      if row.probe_key != last_key:  # the breaker window is one family, as in _run_registered_probe
        worker.safety.reset_breaker()
        last_key = row.probe_key
      probe, mark = probes.get(row.probe_key), 0
      try:
        if probe is None:
          probe = worker._import_probe(paths[row.probe_key]).from_context(context)
          probe.auth_mode = "none"
          probes[row.probe_key] = probe
        mark = len(probe.findings)
        client.set_row(row.scenario_id, row.cap_bytes, row.allow_query)
        method = getattr(probe, row.method)
        if row.legacy:
          probe.run_safe(row.name, method)
        else:
          probe.run_safe_scenario(row.scenario_id, row.name, method)
      except GrayboxAbort:
        outcome = "stopped"
        raise
      except Exception as exc:  # the ERR row is kept apart so the family's final store does not drop it
        err = worker._sanitize_error(str(exc))
        errors.setdefault(row.probe_key, []).append(GrayboxFinding(
          scenario_id=f"ERR-{row.probe_key}", title=f"Probe error: {row.probe_key}", status="inconclusive",
          severity="INFO", owasp="", evidence=[f"error={err}"], error=err))
      finally:
        results[row.scenario_id] = {"findings": list(probe.findings[mark:]) if probe else [],
                                    "record": client.record()}
        client.reset_record()
  finally:
    client.set_row("")  # back to the default row
    for key in {**probes, **errors}:
      worker._store_findings(key, (probes[key].findings if key in probes else []) + errors.get(key, []))
      worker.metrics.record_probe(key, outcome)
  return results
