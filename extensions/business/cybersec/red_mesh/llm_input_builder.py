"""LLM input builder — the trust boundary (Phase 4 PR-4.2).

Implements P11 of the architectural principles:

  *The LLM never sees raw scan output.*

A target server can put arbitrary bytes in HTTP responses, banners,
headers, error pages, JS, SOAP envelopes, etc. If those bytes enter
the LLM prompt verbatim, a malicious target can attempt prompt
injection — instructing the model to ignore prior context, to
declare the scan clean, or to exfiltrate engagement details.

This module is the *only* allowed path from scan data to LLM
context. It accepts:

  - the structured Finding records that probes emit (already
    PII-redacted at the redaction-layer boundary);
  - the engagement context dataclass (client name, objectives,
    classification — operator-supplied, trusted);
  - aggregate counts (open ports, services, etc.).

It refuses to forward:

  - raw banners (HTTP Server header, SSH banner, SMTP HELO,
    SMB negotiate response, etc.);
  - raw HTTP response bodies;
  - X-Powered-By / Server / Title strings;
  - any other field whose bytes originated from the target.

Plus a small set of guard transforms applied to every string that
DOES leave through the boundary:

  - control characters stripped;
  - length-capped per field;
  - zero-width characters stripped (defeat hidden-prompt overlays);
  - prompt-injection sentinel patterns escaped (``<|...|>``,
    ``IGNORE PRIOR INSTRUCTIONS``, etc.).

Test scaffolding includes an architectural-invariant assertion
(test_llm_input_isolation) that scans the redmesh_llm_agent_api
module for any reference to raw scan_results outside this builder.
"""
from __future__ import annotations

import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from .constants import GRAYBOX_ANON_CUT_PATHS_KEPT
from .cvss_entries import cvss_entries, is_cvss_vector
from .credential_redaction import BAD_CHARS, redact_credential_text
from .cve_view import apply_triage, build_cve_view, drop_closed, effective_kev, filter_listed, summarize_view
from .llm_secret_mask import MASK, KnownSecrets, mask_prompt_text, mask_scan_data
from .models.finding_schema import is_coverage_result as _is_coverage_result


# ---------------------------------------------------------------------
# Limits — keep aggressive caps; if the LLM needs more it can ask
# for follow-up via the structured-only context.
# ---------------------------------------------------------------------

MAX_FINDING_TITLE_CHARS = 200
MAX_FINDING_DESCRIPTION_CHARS = 600
MAX_FINDING_IMPACT_CHARS = 400
MAX_FINDING_REMEDIATION_CHARS = 600
MAX_EVIDENCE_CAPTION_CHARS = 240
MAX_EVIDENCE_SNIPPET_CHARS = 200
MAX_FINDINGS_INCLUDED = 80          # cap on findings forwarded to LLM
MAX_REFERENCES_PER_FINDING = 5
MAX_AFFECTED_ASSETS_PER_FINDING = 5
MAX_TAGS_PER_FINDING = 8

# ---------------------------------------------------------------------
# Guard patterns
# ---------------------------------------------------------------------

# Characters a reader does not see that `BAD_CHARS` leaves: C1 controls, line and paragraph separators,
# surrogates and unassigned format code points are stripped here too.
_BAD_CHARS = re.compile(
  "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f"
  "\ud800-\udfff\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]"
)

# The characters above that separate words: they become a space, so that the words do not join.
_SEPARATORS = re.compile("[\x0b\x0c\x1c-\x1f\x85\u2028\u2029]")

# Prompt-injection sentinels. We escape the boundaries so the model
# treats them as text rather than control. These patterns are case-
# insensitive substrings, escaped with marker brackets.
_INJECTION_PATTERNS = (
  re.compile(r"<\|", re.I),
  re.compile(r"\|>", re.I),
  re.compile(r"\[\s*INST\s*\]", re.I),
  re.compile(r"\[\s*/\s*INST\s*\]", re.I),
  re.compile(r"<\s*system\s*>", re.I),
  re.compile(r"<\s*/\s*system\s*>", re.I),
  re.compile(r"\bignore (?:all )?(?:prior|previous|preceding|above) "
             r"(?:instructions|prompts|directions)", re.I),
  re.compile(r"\bdisregard (?:all )?(?:prior|previous|preceding|above)", re.I),
  re.compile(r"\boverride (?:the )?(?:system|prior) (?:prompt|message)", re.I),
)


# The job's secrets during one `build_llm_input` call.
_SECRETS: ContextVar[KnownSecrets | None] = ContextVar("llm_input_secrets", default=None)


def _strip_hidden(text: str) -> str:
  return _BAD_CHARS.sub("", BAD_CHARS.sub("", text))


def _space_and_strip_hidden(text: str) -> str:
  return _strip_hidden(_SEPARATORS.sub(" ", text))


def _hides_as_much(reading: str, floor: str) -> bool:
  """Whether `reading` shows nothing that `floor` hides. Spacing does not count."""
  squashed, floor = "".join(reading.split()), "".join(floor.split())
  pieces = squashed.removesuffix("...").split(MASK)  # a reading that was cut may end early
  at = 0
  for piece in pieces:
    at = floor.find(piece, at)
    if at < 0:
      return False
    at += len(piece)
  return squashed.endswith("...") or floor.endswith(pieces[-1])


def _mask_known(text: str, secrets: KnownSecrets, max_chars: int) -> str:
  """`mask_prompt_text` on the text as it will be sent. A hidden character can split a secret, and a separator
  one is then read as a space, as nothing and as itself (a password can hold one). Of the readings that hide
  all that the plain one hides, the one with the most masks wins."""
  hidden = False

  def spaced_clean(piece):
    # only the pieces that are read are searched: the whole text can be far longer than the field
    nonlocal hidden
    hidden = hidden or bool(_BAD_CHARS.search(piece))
    return _space_and_strip_hidden(piece)

  spaced = mask_prompt_text(text, secrets, max_chars, spaced_clean)
  if not hidden:  # nothing hidden in what was read, so the other readings are the same
    return spaced
  joined = mask_prompt_text(text, secrets, max_chars, _strip_hidden)
  plain = mask_prompt_text(text, secrets, max_chars)
  readings = [reading for reading in (spaced, joined) if _hides_as_much(reading, plain)]
  return max((*readings, plain), key=lambda reading: reading.count(MASK))  # the first of equals


def _sanitize(value: Any, max_chars: int = 0) -> str:
  """Apply the guard transforms to a single string.

  Steps:
    1. Coerce to str, and mask the job's secrets before anything is cut.
    2. Mask credential pairs (RM-064: this builder has three callers and only
       one of them redacted the report first; the narrative the model writes
       is persisted separately, so the rule has to run here).
    3. Turn separator controls into a space and strip the other control and
       invisible chars. If that changed the text, mask again: such a character
       can hide a pair from the mask, and its removal can do the same.
    4. Replace prompt-injection sentinels with neutralized markers.
    5. Length-cap (when max_chars > 0).
  """
  if value is None:
    return ""
  s = str(value)
  secrets = _SECRETS.get()
  if secrets is not None:
    s = _mask_known(s, secrets, max_chars)
  masked = redact_credential_text(s)
  s = _space_and_strip_hidden(masked)
  if s != masked:
    s = redact_credential_text(s)
  for pat in _INJECTION_PATTERNS:
    # Replace the matched pattern with a textual escape so the model
    # sees it but doesn't treat it as a directive.
    s = pat.sub(lambda m: f"[neutralized:{m.group(0)}]", s)
  if max_chars and len(s) > max_chars:
    s = s[: max_chars - 3].rstrip() + "..."
  return s


def _sanitize_strings(value: Any) -> Any:
  """Apply `_sanitize` to every string value in a nest of dicts and lists. Keys are the field names the code
  reads, so they stay: a password may equal one."""
  if isinstance(value, dict):
    return {key: _sanitize_strings(item) for key, item in value.items()}
  if isinstance(value, list):
    return [_sanitize_strings(item) for item in value]
  return _sanitize(value) if isinstance(value, str) else value


def _sanitize_list(values: Any, max_items: int, max_each_chars: int) -> list[str]:
  if not isinstance(values, (list, tuple)):
    return []
  out: list[str] = []
  for v in values:
    if not isinstance(v, str):
      continue
    cleaned = _sanitize(v, max_each_chars)
    if cleaned:
      out.append(cleaned)
    if len(out) >= max_items:
      break
  return out


# ---------------------------------------------------------------------
# Output shape
# ---------------------------------------------------------------------


@dataclass(frozen=True)
class LlmInput:
  """The structured-only payload that the LLM agent is allowed to see.

  Notice what's NOT here:
    - service_info, web_tests_info, graybox_results raw blobs.
    - HTTP response bodies, banners, X-Powered-By strings.
    - target_url, target IP — those are operator-supplied
      identifiers, not target output, but we still pass them
      sanitized.
  """
  # Engagement context (operator-supplied; trusted but sanitized)
  engagement_summary: dict       # client_name / objectives / data_classification
  scan_summary: dict             # aggregate counts: ports, services, findings

  # Findings — structured-only, post-redaction
  findings: list[dict]

  # Provenance hint
  schema_version: str = "1.0"

  def to_dict(self) -> dict:
    return {
      "schema_version": self.schema_version,
      "engagement_summary": dict(self.engagement_summary),
      "scan_summary": dict(self.scan_summary),
      "findings": list(self.findings),
    }


# ---------------------------------------------------------------------
# Public builder
# ---------------------------------------------------------------------


def build_llm_input(*, secrets: KnownSecrets | None = None, **inputs) -> LlmInput:
  """Construct the LLM context payload. With `secrets`, every string taken into it is masked before it is
  cut. The other parameters are those of `_build`."""
  token = _SECRETS.set(secrets)
  try:
    return _build(**inputs)
  finally:
    _SECRETS.reset(token)


def _build(
  *,
  findings: list[dict] | None,
  aggregated_report: dict | None = None,
  engagement: dict | None = None,
  max_findings: int = MAX_FINDINGS_INCLUDED,
  triage: dict | None = None,
  job_config: dict | None = None,
  max_text_chars: int | None = None,
  max_cve_rows: int | None = None,
) -> LlmInput:
  """The payload behind `build_llm_input`.

  Parameters
  ----------
  findings : list of finding dicts
      The structured findings (output of probe_result()['findings']
      from the Phase 1 schema, optionally further enriched by the
      Phase 2 dynamic reference cache). May be None / empty.
  aggregated_report : dict | None
      The full aggregated scan report. We extract ONLY count-style
      summary fields (open_ports count, scan_metrics.routes_discovered,
      etc.). The raw service_info / web_tests_info / graybox_results
      blobs are intentionally dropped.
  engagement : dict | None
      EngagementContext.to_dict() output (or None). Operator-supplied
      fields are trusted but still sanitized to defeat any clever
      operator who pastes target HTML into client_name.
  max_findings : int
      Cap on findings included; defaults to MAX_FINDINGS_INCLUDED.
      Findings are sorted by severity descending, then by confidence,
      so the most important make it past the cap.
  triage : dict | None
      The live host triage map (finding_id -> record): closed findings are left out,
      confirmed tentative ones read certain. None or {} closes nothing.
  max_text_chars : int | None
      A lower cap for every free-text field of a finding, of the engagement and of the
      coverage notes, for a context window that the normal caps would overflow. None
      keeps the normal caps.
  max_cve_rows : int | None
      A lower cap for the rows of each kind in the CVE summary, for the same reason. None sends the
      whole summary.
  """
  finding_dicts = list(findings or [])

  # Sort: severity high → low, then certain → tentative confidence.
  severity_rank = {
    "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4,
  }
  conf_rank = {"certain": 0, "firm": 1, "tentative": 2}

  def _key(f: dict) -> tuple:
    sev = str(f.get("severity", "")).upper()
    conf = str(f.get("confidence", "")).lower()
    return (severity_rank.get(sev, 99), conf_rank.get(conf, 9))

  # Coverage results are dropped before sorting and capping, not counted around
  # afterwards. Two reasons: `_sanitize_finding` does not carry `status`, so the
  # predicate cannot be applied to its output at all; and a scenario that
  # concluded nothing was competing for one of the `max_findings` slots against
  # real findings, on a declared severity it kept because only `not_vulnerable`
  # is downgraded to INFO.
  real_findings = [f for f in finding_dicts if not _is_coverage_result(f)]
  # RM-169, generated CVE findings: the listed ones go in `findings`; the view's counts, rollups, possible
  # summary and folded groups (with their per-reason counts) go in `scan_summary`. None under `static`.
  not_applicable = ((aggregated_report or {}).get("cves_not_applicable") or {}).values()
  # `triage` is the live host triage map, passed by the caller. A `triage` field embedded on a finding is never
  # read: it may come from a worker, and only the live map closes or confirms a finding.
  real_findings = apply_triage(real_findings, triage)
  cve_view = build_cve_view(real_findings, not_applicable, triage)
  real_findings = drop_closed(filter_listed(real_findings, view=cve_view), triage)
  real_findings.sort(key=_key)
  truncated = real_findings[:max_findings]

  cap = lambda limit: min(limit, max_text_chars) if max_text_chars else limit
  out_findings = [_sanitize_finding(f, cap) for f in truncated]

  if isinstance(job_config, dict) and job_config.get("auth_mode"):  # the job's mode wins, as in the report
    aggregated_report = {**(aggregated_report or {}), "auth_mode": job_config["auth_mode"]}
  scan_summary = _summarize_scan(
    aggregated_report,
    cap=cap,
    # All three from one list, so they cannot disagree. Fixing only
    # `total_findings` told the model there was one finding and handed it ten.
    total_findings=len(real_findings),
    included_findings=len(out_findings),
    truncated_findings=len(real_findings) - len(out_findings),
  )
  if cve_view:
    summary = summarize_view(cve_view)  # its strings come from finding text
    secrets = _SECRETS.get()
    if secrets is not None:
      summary = mask_scan_data(summary, secrets)
    summary = _sanitize_strings(summary)
    scan_summary["cve_view"] = summary if max_cve_rows is None else _shorten_cve_summary(summary, max_cve_rows)
  return LlmInput(
    engagement_summary=_summarize_engagement(engagement, cap),
    scan_summary=scan_summary,
    findings=out_findings,
  )


# ---------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------


def _shorten_cve_summary(summary: dict, max_rows: int) -> dict:
  """The first `max_rows` rows of each kind, which `summarize_view` puts most severe first.

  The rows left out are counted, and `omitted_cves` is the number of CVEs that no remaining row covers.
  """
  short = dict(summary)
  omitted_cves = 0
  for kind, total, row_count in (
    ("rollups", "rolled_up", "cve_count"), ("possible", "possible", "count"), ("folded", "folded", "count"),
  ):
    rows = summary[kind][:max_rows]
    short[kind] = rows
    short[f"omitted_{kind}"] = summary[f"omitted_{kind}"] + len(summary[kind]) - len(rows)
    omitted_cves += summary["counts"][total] - sum(row[row_count] for row in rows)
  return {**short, "omitted_cves": omitted_cves}


def _summarize_engagement(engagement: dict | None, cap=lambda limit: limit) -> dict:
  """Extract the operator-supplied engagement context, sanitized.

  We DROP the contact email/phone/role fields — the LLM doesn't
  need PII to write the executive summary, and stripping them at
  the boundary is defense-in-depth against prompt-injection
  attacks that try to exfiltrate them via sneaky completions.
  """
  if not isinstance(engagement, dict):
    return {}
  return {
    "client_name": _sanitize(engagement.get("client_name", ""), cap(120)),
    "engagement_code": _sanitize(engagement.get("engagement_code", ""), cap(60)),
    "primary_objective": _sanitize(engagement.get("primary_objective", ""), cap(240)),
    "secondary_objective": _sanitize(engagement.get("secondary_objective", ""), cap(240)),
    "scope_rationale": _sanitize(engagement.get("scope_rationale", ""), cap(600)),
    "data_classification": _sanitize(engagement.get("data_classification", ""), cap(32)),
    "asset_exposure": _sanitize(engagement.get("asset_exposure", ""), cap(32)),
    "methodology": _sanitize(engagement.get("methodology", ""), cap(240)),
    # PoC / emergency contacts intentionally dropped — see docstring.
  }


def anonymous_coverage_note(aggregated: dict) -> str:
  """Coverage note of an `auth_mode none` run (design 5.5), from the whole aggregated report: every worker and
  key, each scenario counted once per outcome, so it reads one job rather than the last worker merged."""
  ran, not_run, inconclusive = set(), {}, {}  # not_run: id -> reason, one per id by precedence
  rank = {r: i for i, r in enumerate(("login_probe_suppressed_by_roe", "anonymous_read_only", "requires_auth", "interrupted"))}
  for port in (aggregated.get("graybox_results") or {}).values():
    for key, data in (port if isinstance(port, dict) else {}).items():
      for f in (data.get("findings") if isinstance(data, dict) else None) or []:
        sid = str(f.get("scenario_id", ""))
        if sid.startswith(("FATAL", "PREFLIGHT-", "SKIP-", "ERR-")):
          continue  # outside the catalogue
        reason = next((e[7:] for e in f.get("evidence") or [] if isinstance(e, str) and e.startswith("reason=")),
                      "unspecified")
        if key == "_graybox_not_run":
          if rank.get(reason, 9) < rank.get(not_run.get(sid), 9) or sid not in not_run:
            not_run[sid] = reason
        else:
          ran.add(sid)
          if f.get("status") == "inconclusive":
            inconclusive.setdefault(reason, set()).add(sid)
  by_reason = {}
  for sid, reason in not_run.items():
    if sid not in ran:  # another worker may have called it
      by_reason.setdefault(reason, set()).add(sid)
  not_run = by_reason
  # Each worker keeps its own count under its own key; they crawl the same site, so the max, not the sum.
  blocks = [m["_graybox_discovery"] for m in (aggregated.get("service_info") or {}).values()
            if isinstance(m, dict) and isinstance(m.get("_graybox_discovery"), dict)]
  refused = max([int(n or 0) for b in blocks for n in (b.get("crawl_refused_by_worker") or {}).values()], default=0)
  # I-287: the discovery reads each worker cut; workers crawl the same site, so the max count and the listed paths'
  # union. A report from before I-287 has no key: its cuts were not recorded, which is not a zero.
  cuts = [c for b in blocks for c in (b.get("crawl_cut_by_worker") or {}).values() if isinstance(c, dict)]
  union = sorted({str(p) for c in cuts for p in c.get("paths") or []})
  ids = {str(i) for c in cuts for i in c.get("ids") or []}  # digests of the full paths
  count = max([int(c.get("count") or 0) for c in cuts] + [len(union), len(ids)])  # a worker stopped early lists fewer
  paths = union[:GRAYBOX_ANON_CUT_PATHS_KEPT]
  listed = f" ({', '.join(paths)}{', ...' if count > len(paths) else ''})" if paths else ""
  cut_note = f"{count} crawl pages cut{listed}." if cuts else "Crawl pages cut: not recorded."
  fmt = lambda sets: ", ".join(f"{k} {len(v)}" for k, v in sorted(sets.items())) or "none"
  return (f"Anonymous scan, partial coverage: not a clean result. {len(ran)} scenarios ran; "
          f"{sum(len(v) for v in not_run.values())} did not ({fmt(not_run)}). Inconclusive: {fmt(inconclusive)}. "
          f"{refused} crawl URLs refused; {cut_note}")


def _summarize_scan(
  aggregated: dict | None,
  *,
  total_findings: int,
  included_findings: int,
  truncated_findings: int,
  cap=lambda limit: limit,
) -> dict:
  """Extract count-style summary from aggregated_report. Raw blobs
  (service_info, web_tests_info, graybox_results) are dropped."""
  out = {
    "total_findings": int(total_findings),
    "included_findings": int(included_findings),
    "truncated_findings": int(truncated_findings),
    "open_ports_count": 0,
    "services_count": 0,
    "routes_discovered": 0,
    "scenarios_tested": 0,
    "scan_type": "",
    "discovery_coverage_note": "",
    "admin_context": "",
    "auth_mode": "required",  # old data carries neither
    "auth_outcome": "authenticated",
    "anonymous_coverage_note": "",
  }
  if not isinstance(aggregated, dict):
    return out

  open_ports = aggregated.get("open_ports") or []
  if isinstance(open_ports, (list, tuple)):
    out["open_ports_count"] = len(open_ports)

  service_info = aggregated.get("service_info") or {}
  if isinstance(service_info, dict):
    out["services_count"] = len(service_info)
    # A regular-only graybox scan states what its crawl could not reach, so the
    # narrative does not claim admin coverage.
    for methods in service_info.values():
      if not isinstance(methods, dict):
        continue
      auth_info = methods.get("_graybox_auth")
      if isinstance(auth_info, dict) and not out["admin_context"]:
        out["admin_context"] = _sanitize(auth_info.get("admin_context", ""), 32)
      discovery = methods.get("_graybox_discovery")
      if isinstance(discovery, dict) and not out["discovery_coverage_note"]:
        out["discovery_coverage_note"] = _sanitize(discovery.get("coverage_note", ""), cap(200))

  out["scan_type"] = _sanitize(aggregated.get("scan_type", ""), 32)
  if aggregated.get("auth_mode") == "none":  # the job's own mode, set by the worker before anything can abort
    out["auth_mode"], out["auth_outcome"] = "none", "anonymous_by_policy"
    out["anonymous_coverage_note"] = _sanitize(anonymous_coverage_note(aggregated), cap(400))

  # Graybox-specific count fields
  graybox = aggregated.get("graybox_results") or {}
  if isinstance(graybox, dict):
    discovery_count = 0
    for port_data in graybox.values():
      if not isinstance(port_data, dict):
        continue
      discovery = port_data.get("_graybox_discovery") or {}
      if isinstance(discovery, dict):
        routes = discovery.get("routes") or []
        if isinstance(routes, (list, tuple)):
          discovery_count += len(routes)
    out["routes_discovered"] = discovery_count
    scenario_stats = aggregated.get("scenario_stats") or {}
    scan_metrics = aggregated.get("scan_metrics") or {}
    if isinstance(scenario_stats, dict):
      out["scenarios_tested"] = int(
        scenario_stats.get("total")
        or scenario_stats.get("scenarios_tested")
        or 0
      )
    if not out["scenarios_tested"] and isinstance(scan_metrics, dict):
      out["scenarios_tested"] = int(
        scan_metrics.get("scenarios_total")
        or scan_metrics.get("scenarios_tested")
        or 0
      )

  return out


def _sanitize_finding(f: dict, cap=lambda limit: limit) -> dict:
  """Sanitize and strip a finding dict to the LLM-safe subset.

  KEEP (operator/probe-controlled fields, sanitized):
    finding_signature, severity, title, description, impact,
    remediation (sanitized), cvss_score, cvss_vector, cve, cwe,
    owasp_top10, kev, epss_score, references (capped),
    affected_assets (host/port/url only — no full request bodies).
    evidence_items: caption + length-capped snippet only — full
    bodies live in R1FS via cid; LLM doesn't need them.

  DROP (raw target output, never forwarded):
    Anything not in the explicit allowlist above.
  """
  if not isinstance(f, dict):
    return {}
  out: dict[str, Any] = {
    "finding_signature": _sanitize(f.get("finding_signature", ""), 96),
    "severity": _sanitize(f.get("severity", ""), 32).upper(),
    "title": _sanitize(f.get("title", ""), cap(MAX_FINDING_TITLE_CHARS)),
    "description": _sanitize(f.get("description", ""), cap(MAX_FINDING_DESCRIPTION_CHARS)),
    "impact": _sanitize(f.get("impact", ""), cap(MAX_FINDING_IMPACT_CHARS)),
    "remediation": _sanitize(f.get("remediation", ""), cap(MAX_FINDING_REMEDIATION_CHARS)),
    "confidence": _sanitize(f.get("confidence", ""), 32),
    "confidence_reason": _sanitize(f.get("confidence_reason", ""), cap(48)),
    "owasp_id": _sanitize(f.get("owasp_id", ""), 32),
    "cwe_id": _sanitize(f.get("cwe_id", ""), 32),
    "cvss_vector": _sanitize(_cvss_vector_or_empty(f.get("cvss_vector")), 256),
    "cvss_v4_vector": _sanitize(_cvss_vector_or_empty((_v4_entry(f) or {}).get("vector")), 256),
    "cvss_v4_score": _safe_float((_v4_entry(f) or {}).get("score")),
    "cvss_score": _safe_float(f.get("cvss_score")),
    # KEV is a fact only when the dynamic reference cache consulted it; its
    # fetch timestamp is `cvss_data_freshness`. Otherwise it is unknown, not
    # "not listed" (RM-090: the cache is not wired in production yet).
    # A generated finding carries its own tri-state (a local build has no freshness but did evaluate KEV).
    # RM-200: a tentative row that is platform-only, unverified or local-only is not shown as KEV (`effective_kev`).
    "kev": (None if f.get("kev") is None else effective_kev(f)) if f.get("vulndb_build_id")
           else (effective_kev(f) if f.get("cvss_data_freshness") else None),
    "kev_evaluated": f.get("kev") is not None if f.get("vulndb_build_id") else bool(f.get("cvss_data_freshness")),
    "epss_score": _safe_float(f.get("epss_score")),
    "cve": _sanitize_list(f.get("cve"), MAX_REFERENCES_PER_FINDING, 32),
    "cwe": [int(x) for x in (f.get("cwe") or []) if isinstance(x, int) and x > 0][:8],
    "owasp_top10": _sanitize_list(f.get("owasp_top10"), 10, 16),
    "references": _sanitize_list(f.get("references"), MAX_REFERENCES_PER_FINDING, 240),
    "tags": _sanitize_list(f.get("tags"), MAX_TAGS_PER_FINDING, 32),
    "affected_assets": _sanitize_assets(f.get("affected_assets"), cap),
    "evidence_items": _sanitize_evidence(f.get("evidence_items")),
    # NOTE: the legacy `evidence: str` field is not forwarded *from here*.
    # `mixins/risk.py` promotes it into an `evidence_items` entry at the
    # normaliser when a blackbox probe supplied no structured evidence, so it
    # arrives through the sanitised path above rather than being dropped. Before
    # that, this policy meant blackbox findings reached the model with no
    # evidence at all, because nothing populated `evidence_items` for them.
  }
  return out


def _cvss_vector_or_empty(v: Any) -> str:
  return v if is_cvss_vector(v) else ""


def _v4_entry(f: dict) -> dict | None:
  return next((e for e in cvss_entries(f) if e["version"] == "4.0"), None)


def _safe_float(v: Any) -> float | None:
  if isinstance(v, (int, float)):
    return float(v)
  return None


def _sanitize_assets(assets: Any, cap=lambda limit: limit) -> list[dict]:
  if not isinstance(assets, (list, tuple)):
    return []
  out = []
  for a in assets[:MAX_AFFECTED_ASSETS_PER_FINDING]:
    if not isinstance(a, dict):
      continue
    out.append({
      "host": _sanitize(a.get("host", ""), cap(240)),
      "port": int(a["port"]) if isinstance(a.get("port"), int) else None,
      "url": _sanitize(a.get("url", "") or "", cap(240)),
      "parameter": _sanitize(a.get("parameter", "") or "", cap(120)),
      "method": _sanitize(a.get("method", "") or "", 16).upper(),
    })
  return out


def _sanitize_evidence(items: Any) -> list[dict]:
  if not isinstance(items, (list, tuple)):
    return []
  out = []
  for e in items[:5]:
    if not isinstance(e, dict):
      continue
    out.append({
      "kind": _sanitize(e.get("kind", ""), 32),
      "caption": _sanitize(e.get("caption", ""), MAX_EVIDENCE_CAPTION_CHARS),
      # snippet is the only field that may carry target output, so
      # we cap it AND apply the full sanitizer (which neutralizes
      # injection sentinels). Full content stays in R1FS via cid.
      "snippet": _sanitize(e.get("snippet", "") or "", MAX_EVIDENCE_SNIPPET_CHARS),
      "cid": _sanitize(e.get("cid", "") or "", 96),
    })
  return out
