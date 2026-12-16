"""
Risk scoring mixin for RedMesh pentester API.

Pure computation — takes aggregated scan reports and produces risk scores
(0-100) with breakdowns and flat findings lists. No CStore or R1FS access.
"""

import json
import re
import time
from decimal import ROUND_HALF_UP, Context, Decimal, localcontext

from ..models.finding_schema import (
  COVERAGE_STATUSES,
  REDMESH_FINDING_SCHEMA,
  REDMESH_FINDING_SCHEMA_VERSION,
  is_coverage_result as _is_coverage_result,
  normalize_confidence as _normalize_confidence,
  validate_flat_finding as _validate_flat_finding,
)
from ..models.finding_identity import (
  canonical_asset_string as _canonical_asset_string,
  content_hash as _content_hash,
  dedup_key as _dedup_key,
  parse_cwe_list as _parse_cwe_list,
)
from ..findings import epss_band
from ..cve_view import apply_triage, build_cve_view, drop_closed, is_view_finding, view_members
from ..constants import (
  RISK_SEVERITY_WEIGHTS,
  RISK_CONFIDENCE_MULTIPLIERS,
  RISK_SCORING_VERSION,
  RISK_DECAY,
  RISK_FILL_HALF_POINT,
  RISK_BANDS,
)


def _probe_display_name(probe_id):
  """The registered `display_name` for a probe id, or "" when it has none.

  Importing `worker` is what registers the probes (`@register_probe` runs at
  import), so a host that never imported a worker still resolves names.
  Graybox probes are not in this registry and keep their id in the report.
  """
  try:
    from .. import worker as _worker  # noqa: F401  (registers the probes)
    from ..worker.probe_registry import get_probe_metadata
    metadata = get_probe_metadata(probe_id)
  except Exception:
    return ""
  return getattr(metadata, "display_name", "") or ""


_CONFIRMED = ("certain", "firm")
_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_CONFIDENCE_RANK = {"firm": 1, "certain": 2}
_CVE_IN_TITLE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def _round2(value):
  """Two decimals, half up: the stored breakdown prints `S = 50.555` as 50.56, not float's 50.55.

  Nine decimals first absorb float error: 148.395 sums to 148.39499999999998.
  """
  # Fully explicit: `Context()` copies `DefaultContext`, which a host may have set to trap Inexact.
  with localcontext(Context(prec=28, rounding=ROUND_HALF_UP, Emin=-999999, Emax=999999, capitals=1, clamp=0, traps=[], flags=[])):
    return float(Decimal(repr(round(float(value), 9))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _closable_id(finding_id):
  """The id check `services/triage.py` applies: a row failing it can score but never be closed."""
  return isinstance(finding_id, str) and bool(finding_id.strip()) and "\x1f" not in finding_id


def _issue_key(finding, index=0, view=""):
  """The dedup key of the list (D-11): the CVE id in the title, else the row's `cve` when it holds exactly one id
  (same port, endpoint and view), else the content signature (same port and view). The score groups by `_score_key` of it, never by anything else.
  A finding without a signature, which only a caller outside the walk produces, is its own issue by
  `finding_id`, else by `index`.

  Signatures key on content, not `finding_id`: a probe looping one title over N distinct findings must not
  collapse (RM-061 will give blackbox findings a location). Coverage results never share a key with a finding.
  """
  coverage, port = _is_coverage_result(finding), finding.get("port", 0)
  match = None if coverage else _CVE_IN_TITLE.search(str(finding.get("title") or ""))
  cves = finding.get("cve")
  cve = match.group(0).upper() if match else None
  if not cve and not coverage and isinstance(cves, list):
    # Distinct valid ids only: a repeat ([X, X], [X, "x"]) is one id, and a placeholder ("N/A", "") is none (it falls to the signature).
    ids = {str(c).strip().upper() for c in cves if _CVE_IN_TITLE.fullmatch(str(c).strip())}
    cve = ids.pop() if len(ids) == 1 else None
  if cve:
    return ("cve", cve, port, _canonical_asset_string(finding.get("affected_assets")), view)
  if finding.get("finding_signature"):
    return ("sig", finding["finding_signature"], coverage, port, view)
  return ("id", finding["finding_id"]) if finding.get("finding_id") else ("index", index)


def _score_key(issue_key):
  """The score's issue key: a pure function of the dedup key (`_issue_key`) that drops the endpoint and the view,
  so every dedup group nests in one issue and removing or closing a kept copy never splits an issue (D-11)."""
  if issue_key[0] == "cve":
    return issue_key[:3]
  if issue_key[0] == "sig":
    return (issue_key[0], issue_key[1], issue_key[3])
  return issue_key


def _severity_confidence(finding):
  # `str(... or ...)` rather than `.get(key, default)`: an explicit None
  # passes straight through a .get default, and `None.upper()` killed the
  # whole risk computation over one malformed finding.
  severity = str(finding.get("severity") or "INFO").upper()
  # An absent confidence is firm; an explicit None or "" is tentative (an unstated confidence never scores).
  confidence = finding.get("confidence", "firm")
  return severity, (str(confidence).strip().lower() if confidence else "tentative")


def score_risk(scored_findings, confirmed_findings=None, keys=None):
  """Risk score version 2 over the findings the walk scores; returns `(score, breakdown)`.

  Pure: no report, no host state. Coverage results are counted, not scored.
  Tentative findings are dropped before grouping, so they never set, fill or
  lower an issue. Confirmed findings (firm or certain, LOW or above) collapse
  into issues (`_score_key` of `_issue_key`, or of `keys`: the walk's dedup key per `id(finding)`), each taking its highest severity, then its
  highest confidence. The worst confirmed severity sets the band; the other
  issue weights, sorted high to low, fill it by top-decay:
  `S = sum(w_i * RISK_DECAY^i)`, `score = round(base + (top - base) * S / (S + half))`.
  The breakdown carries the version 2 scoring fields plus `finding_counts`
  and `coverage_counts`; the walk adds its diagnostics. `confirmed_findings`,
  when given, supplies the issues instead of `scored_findings` (the walk's
  CVE view over its confirmed survivors only); counts stay on `scored_findings`.
  Every open confirmed issue scores, rollup members included (D-09); the
  rollup cap affects display only.
  """
  finding_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
  coverage_counts = {status: 0 for status in COVERAGE_STATUSES}
  tentative_findings = 0
  issues = {}  # issue key -> (severity rank, confidence rank, severity, confidence)
  for f in scored_findings:
    if _is_coverage_result(f):
      status = str(f.get("status") or "").lower()
      coverage_counts[status] = coverage_counts.get(status, 0) + 1
      continue
    severity, confidence = _severity_confidence(f)
    if severity in finding_counts:
      finding_counts[severity] += 1
    tentative_findings += confidence == "tentative"
  for index, f in enumerate(scored_findings if confirmed_findings is None else confirmed_findings):
    severity, confidence = _severity_confidence(f)
    if _is_coverage_result(f) or confidence not in _CONFIRMED or severity not in _SEVERITY_RANK:
      continue
    key = _score_key((keys or {}).get(id(f)) or _issue_key(f, index))
    candidate = (_SEVERITY_RANK[severity], _CONFIDENCE_RANK[confidence], severity, confidence)
    if key not in issues or candidate > issues[key]:
      issues[key] = candidate

  issue_counts = {severity: 0 for severity in _SEVERITY_RANK}
  for _rank, _conf_rank, severity, _confidence in issues.values():
    issue_counts[severity] += 1
  weights = sorted(
    (RISK_SEVERITY_WEIGHTS[sev] * RISK_CONFIDENCE_MULTIPLIERS[conf]
     for _rank, _conf_rank, sev, conf in issues.values()),
    reverse=True,
  )
  worst = max(issues.values())[2] if issues else None
  base, top = RISK_BANDS[worst] if worst else (0, 0)
  band_fill = sum(w * RISK_DECAY ** i for i, w in enumerate(weights[1:]))
  fill_score = (top - base) * band_fill / (band_fill + RISK_FILL_HALF_POINT)
  score = int(round(base + fill_score)) if worst else 0

  breakdown = {
    "scoring_version": RISK_SCORING_VERSION,
    "issue_counts": issue_counts,
    "tentative_findings": tentative_findings,
    "worst_severity": worst,
    "band_base": base,
    "band_top": top,
    "band_fill": _round2(band_fill),
    "fill_score": _round2(fill_score),
    # The constants this score was computed with, so the report prints the
    # method with numbers rather than prose that can drift from the code.
    "constants": {
      "severity_weights": dict(RISK_SEVERITY_WEIGHTS),
      "confidence_multipliers": dict(RISK_CONFIDENCE_MULTIPLIERS),
      "decay": RISK_DECAY,
      "fill_half_point": RISK_FILL_HALF_POINT,
      "bands": {severity: list(band) for severity, band in RISK_BANDS.items()},
    },
    "finding_counts": finding_counts,
    # Coverage stated alongside the findings rather than folded into them:
    # "we ran 40 scenarios and 1 was vulnerable" and "we found 40 findings"
    # are different claims, and only the first is true.
    "coverage_counts": coverage_counts,
  }
  return score, breakdown


class _RiskScoringMixin:
  """Risk scoring and findings extraction methods for PentesterApi01Plugin."""

  def _compute_risk_and_findings(self, aggregated_report, triage=None):
    """
    Compute risk score AND extract flat findings in a single walk.

    The single scoring implementation. A second copy, `_compute_risk_score`,
    existed with no non-test caller and had already drifted: it received the
    confidence normalisation but not the coverage exclusion, so the two answered
    differently for the same report. That is exactly how the four signature
    implementations drifted, so it was deleted rather than kept in step.

    Parameters
    ----------
    aggregated_report : dict
      Aggregated report with service_info, web_tests_info, etc.

    Returns
    -------
    tuple[dict, list]
      (risk_result, flat_findings) where risk_result is {"score": int, "breakdown": dict}
      and flat_findings is a list of enriched finding dicts.
    """
    flat_findings = []
    flat_views = {}  # RM-165: index -> the vhost or CIDR host of the service_info or web_tests_info key ("443/www.x")
    schema_violations = []

    port_protocols = aggregated_report.get("port_protocols") or {}
    target = (
      aggregated_report.get("target")
      or aggregated_report.get("target_url")
      or aggregated_report.get("host")
      or ""
    )

    def process_findings(findings_list, port, probe_name, category, view=""):
      # Production only. This walk used to score as it produced, in parallel
      # with a post-dedup recount — three copies of one loop, and their drift
      # caused real defects twice (coverage rescored after dedup; a padded
      # confidence scoring 0.5 here and 1.0 there). Scoring now happens exactly
      # once, after dedup, over `flat_findings`.
      for finding in findings_list:
        if not isinstance(finding, dict):
          continue
        protocol = port_protocols.get(str(port), "unknown")
        if view:
          flat_views[len(flat_findings)] = view
        flat_findings.append(
          normalize_flat_finding(finding, port, protocol, probe_name, category)
        )

    def normalize_flat_finding(finding, port, protocol, probe_name, category):
      # A worker's finding never carries host triage: only the live host map (read on the launcher) does.
      item = {k: v for k, v in finding.items() if k != "triage"}
      normalized_confidence, recognised = _normalize_confidence(
        item.get("confidence", "firm"),
      )
      if not recognised and item.get("confidence"):
        # Keep the raw value rather than overwriting it silently: a probe's typo
        # should be visible to whoever has to fix the probe.
        item["declared_confidence"] = item["confidence"]
      item["confidence"] = normalized_confidence
      item.setdefault("declared_severity", str(item.get("severity") or "INFO").upper())
      # The same stamp the graybox producer applies. A consumer reads
      # `PassReport.findings` without knowing which half of the scanner wrote
      # each entry, so the contract has to be declared by both or by neither.
      item.setdefault("schema", REDMESH_FINDING_SCHEMA)
      item.setdefault("schema_version", REDMESH_FINDING_SCHEMA_VERSION)
      cwe_values = tuple(
        _parse_cwe_list(item.get("cwe"))
        if isinstance(item.get("cwe"), (list, tuple)) else ()
      )
      if not cwe_values:
        # The joined form, not just its first entry. The parser this replaced
        # stripped one `CWE-` prefix and called `int()` on `"639, CWE-862"`,
        # which fails — so a multi-CWE finding normalised to nothing at all.
        cwe_values = tuple(_parse_cwe_list(item.get("cwe_id")))
      if cwe_values and not item.get("cwe"):
        item["cwe"] = list(cwe_values)
      if cwe_values and not item.get("cwe_id"):
        # Every value, matching the graybox producer's joined form. Printing
        # only `cwe_values[0]` meant a finding classified under three weaknesses
        # displayed one, with no sign the others existed.
        item["cwe_id"] = ", ".join(f"CWE-{value}" for value in cwe_values)

      owasp_values = normalize_string_list(item.get("owasp_top10"))
      if not owasp_values and item.get("owasp_id"):
        owasp_values = (str(item["owasp_id"]),)
      if owasp_values and not item.get("owasp_top10"):
        item["owasp_top10"] = list(owasp_values)
      if owasp_values and not item.get("owasp_id"):
        item["owasp_id"] = owasp_values[0]

      # The LLM input builder reads `evidence_items` and deliberately drops the
      # legacy `evidence` string as raw probe output. No blackbox probe fills
      # `evidence_items`, so every blackbox finding reached the model with no
      # evidence at all while its evidence sat one key over. Forwarding it here
      # covers every blackbox probe at once; a probe that builds a real item
      # keeps it.
      if not item.get("evidence_items"):
        evidence_text = item.get("evidence")
        if isinstance(evidence_text, str) and evidence_text.strip():
          item["evidence_items"] = [{
            "kind": "log",
            "caption": f"{probe_name} evidence",
            "snippet": evidence_text,
          }]
        else:
          item["evidence_items"] = []

      # A scenario that concluded nothing has nothing to remediate; the default
      # text made coverage records read like findings in the PDF.
      if not item.get("remediation_structured") and not _is_coverage_result(item):
        item["remediation_structured"] = {
          "primary": item.get("remediation")
                     or "Review the finding evidence and apply vendor or platform hardening guidance.",
          "mitigation": "",
          "compensating": "",
        }

      # Graybox `affected_assets: []` is a deliberate statement — "no location
      # recorded" (the graybox producer documents the distinction) — and must
      # not be replaced with an invented asset. Blackbox `[]` is not: every
      # `Finding` serialises its empty tuple as `[]`, so a key-absence guard
      # left every blackbox finding with no location at all. The `{host, port}`
      # asset is not an identity dimension (`canonical_asset_string` skips it),
      # so the synthesis does not move `finding_id`.
      if not item.get("affected_assets") and category != "graybox":
        asset = {"host": target, "port": port if port else None}
        url = item.get("url")
        if url:
          asset["url"] = url
        item["affected_assets"] = [asset]

      # `probe` has to be set before identity is computed: the dedup key
      # includes it, and it was previously threaded in as a separate argument to
      # a second signature implementation that could drift from the first — and
      # had, reading a raw severity string where `Finding.compute_signature`
      # read `Severity.value`.
      item["probe"] = probe_name
      # What the report prints for the probe (RM-118). Not identity and not
      # content: `finding_identity` reads neither.
      display_name = _probe_display_name(probe_name)
      if display_name:
        item["probe_display_name"] = display_name
      # The probe-time signature wins over anything computed here.
      #
      # This walk runs on opposite sides of `_redact_report` depending on the
      # entry point — `services/finalization.py` before it, the manual-analysis
      # path in `pentester_api_01.py` after it — so anything derived from the
      # item in hand is not stable across them. That bites hardest for a
      # locationless blackbox finding, whose dedup key falls back to the title,
      # which is precisely what redaction rewrites: the same finding came out
      # with two different ids depending on which caller asked.
      #
      # `enrich_finding_for_probe` stamps both keys at probe time and nothing
      # downstream recomputes them. Since RM-103 both keys are also computed
      # over credential-masked text (`finding_identity._without_secrets`), so
      # the fallback below gives the same value on either side of redaction,
      # and no published id encodes a password.
      #
      # Two fields, not four. `finding_id` used to be *derived* here as
      # `finding_signature[:16]` — content-addressed identity, the defect B2
      # exists to remove — and later carried a `dedup_key` twin beside it, which
      # let the pair disagree. The probe stamps `finding_id` itself now; the
      # local computation is the fallback for a finding that arrives unstamped,
      # and never the truncated content hash. `dedup_key`/`content_hash` are the
      # pre-collapse names still present in older archives, honoured as
      # fallbacks and dropped from the output rather than re-persisted.
      # Before the fallback below: the port is an identity dimension, and the
      # probe-time stamp read it from `probe_port_scope`.
      item["port"] = port
      item["finding_id"] = (
        item.get("finding_id") or item.get("dedup_key") or _dedup_key(item)
      )
      item["finding_signature"] = (
        item.get("finding_signature") or item.get("content_hash")
        or _content_hash({**item, "epss_score": epss_band(item.get("epss_score"))})
      )
      item.pop("dedup_key", None)
      item.pop("content_hash", None)
      item["protocol"] = protocol
      item["category"] = category
      # The contract's one production enforcement point. B1 defined
      # `validate_flat_finding`, tested it thoroughly, and never called it from
      # anywhere that runs — so a probe emitting an unknown severity or omitting
      # a required field produced exactly the silent pass-through the contract
      # exists to end.
      #
      # Reported, not raised, and never a reason to drop the finding for a
      # schema fault: a probe bug is evidence about the probe, and losing the
      # finding to surface it would be a worse trade than the one being fixed.
      # The one drop is an id triage rejects (RM-317), counted and logged below.
      for error in _validate_flat_finding(item):
        schema_violations.append(f"{probe_name}: {error}")
      # Validation runs on the normalised item, so a field this walk repairs can
      # never be reported by it. `confidence` is the case that matters: an
      # unrecognised value is mapped to `tentative` above, twenty lines before
      # the check, so a probe emitting `confidence: "probably"` produced zero
      # schema violations — the one defect `validate_flat_finding` names
      # explicitly in its own docstring. The repair is still right; it just has
      # to be reported rather than absorbed.
      # Key presence, not truthiness: an explicit `None` or `""` is a value the
      # probe chose and got wrong, and the truthiness guard let both normalise
      # to `tentative` with zero violations while `"probably"` reported one. An
      # *absent* key defaulting to `firm` silently stays the documented contract.
      if not recognised and "confidence" in finding:
        schema_violations.append(
          f"{probe_name}: confidence is invalid: {finding['confidence']!r}"
        )
      return item

    def normalize_string_list(values):
      if isinstance(values, str):
        values = [values]
      if not isinstance(values, (list, tuple)):
        return ()
      out = []
      for value in values:
        text = str(value or "").strip()
        if text and text not in out:
          out.append(text)
      return tuple(out)

    def port_view(port_key):
      """RM-165: the vhost or CIDR host part of a port key ("443/www.x", "80/10.0.0.1"); "" for "80" and "80/tcp"."""
      view = str(port_key).partition("/")[2]
      return "" if view in ("tcp", "udp") else view

    def parse_port(port_key):
      """Extract integer port from keys like '80/tcp' or '80'."""
      try:
        return int(str(port_key).split("/")[0])
      except (ValueError, IndexError):
        return 0

    # Walk service_info
    service_info = aggregated_report.get("service_info", {})
    for port_key, probes in service_info.items():
      if not isinstance(probes, dict):
        continue
      port = parse_port(port_key)
      view = port_view(port_key)
      for probe_name, probe_data in probes.items():
        if not isinstance(probe_data, dict):
          continue
        process_findings(probe_data.get("findings", []), port, probe_name, "service", view)

    # Walk web_tests_info
    web_tests_info = aggregated_report.get("web_tests_info", {})
    for port_key, tests in web_tests_info.items():
      if not isinstance(tests, dict):
        continue
      port = parse_port(port_key)
      for test_name, test_data in tests.items():
        if not isinstance(test_data, dict):
          continue
        process_findings(test_data.get("findings", []), port, test_name, "web", port_view(port_key))

    # Walk correlation_findings
    correlation_findings = aggregated_report.get("correlation_findings", [])
    if isinstance(correlation_findings, list):
      process_findings(correlation_findings, 0, "_correlation", "correlation")

    # Walk graybox_results — delegates to GrayboxFinding.to_flat_finding()
    from ..graybox.findings import (
      FindingRedactionContext,
      GrayboxFinding as _GF,
    )
    from .report import _configured_graybox_secret_names_from_report
    graybox_secret_names = _configured_graybox_secret_names_from_report(
      aggregated_report,
    )
    graybox_results = aggregated_report.get("graybox_results", {})
    with FindingRedactionContext(secret_field_names=graybox_secret_names):
      for port_key, probes in graybox_results.items():
        if not isinstance(probes, dict):
          continue
        port = parse_port(port_key)
        protocol = port_protocols.get(str(port), "unknown")
        for probe_name, probe_data in probes.items():
          if not isinstance(probe_data, dict):
            continue
          for finding_dict in probe_data.get("findings", []):
            if not isinstance(finding_dict, dict):
              continue
            try:
              flat = _GF.flat_from_dict(finding_dict, port, protocol, probe_name)
            except (TypeError, KeyError, ValueError):
              continue

            # Coverage results included: they were appended raw here, which
            # meant graybox coverage was the one shape that skipped
            # normalisation — never schema-validated, unlike blackbox coverage.
            # One producer path for everything; the single scoring walk below
            # makes the coverage/finding distinction.
            flat_findings.append(
              normalize_flat_finding(flat, port, protocol, probe_name, "graybox")
            )

    # RM-317: a row whose id triage would reject (str, non-blank, no "\x1f") could score but never be closed.
    # Drop it here, log the count once, and keep `flat_views` aligned.
    valid = [i for i, f in enumerate(flat_findings) if _closable_id(f.get("finding_id"))]
    if len(valid) < len(flat_findings) and callable(getattr(self, "P", None)):
      self.P(f"dropped {len(flat_findings) - len(valid)} finding(s) with an id triage rejects", color="y")
    flat_views = {n: flat_views[i] for n, i in enumerate(valid) if i in flat_views}
    flat_findings = [flat_findings[i] for i in valid]
    # RM-317: `cve_view` and the dedup read rows copied from other nodes' reports and older archives by index,
    # iteration, `len`, dict key and sort. One normalization here gives every row the one shape they expect, so no
    # survivor choice can hand them a malformed row: `cve` and `tags` lists of str, `cvss` a list of dicts,
    # `confidence_reason` and `finding_signature` str. The triage record's fields are compared, never indexed.
    for f in flat_findings:
      for key in ("cve", "tags"):
        if key in f:
          f[key] = [str(v) for v in f[key]] if isinstance(f[key], (list, tuple)) else [str(f[key])] if f[key] else []
      if "cvss" in f:
        f["cvss"] = [e for e in f["cvss"] if isinstance(e, dict)] if isinstance(f["cvss"], (list, tuple)) else []
      for key in ("confidence_reason", "finding_signature"):
        if key in f and not isinstance(f[key], str):
          f[key] = str(f[key]) if f[key] else ""

    CONFIDENCE_RANK = {"certain": 3, "firm": 2, "tentative": 1}
    SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    # RM-317: the rank reads the triaged copy (a triage-confirmed tentative is certain), so a firm copy never evicts
    # one the analyst confirmed, and an open copy outranks a closed one, so a closed copy never evicts the open copy
    # that scores. Only the kept copies score and persist: every copy that scores is one the analyst can close.
    # A stored record whose status is unhashable (`{"status": []}`) can never close a finding and crashed the
    # `in CLOSED_STATUSES` test: drop it before the walk reads it.
    triage = {k: v for k, v in triage.items()
              if isinstance(v.get("status") if isinstance(v, dict) else v, (str, type(None)))} if isinstance(triage, dict) else triage
    triaged = apply_triage(flat_findings, triage)
    now = time.time()  # one clock for the rank, the score and the view: a review_at between two reads must not split them
    open_ids = {id(f) for f in drop_closed(triaged, triage, now=now)}

    def finding_rank(f):
      severity = SEVERITY_RANK.get(str(f.get("severity", "INFO")).upper(), 0)
      confidence = CONFIDENCE_RANK.get(str(f.get("confidence", "tentative")).lower(), 0)
      # Ties were broken by arrival order — "first wins" — so the report's
      # content depended on which worker answered first. Two deterministic
      # tiebreaks: newer NVD enrichment wins (`cvss_data_freshness` is ISO-8601,
      # so lexicographic compare is chronological), then the content signature,
      # which is order-independent by construction.
      # Demote anything that does not open with a four-digit year: letters sort
      # after digits, so "not-a-date" would beat every real ISO-8601 timestamp
      # and invert "newer enrichment wins". Nothing in the current code writes a
      # malformed non-empty value — but this ranks dicts copied verbatim from
      # other nodes' worker reports and rehydrated from the persisted
      # `cvss_cache`, so it guards a deserialization boundary, not a producer we
      # control. A value that is malformed *and* starts with digits still wins;
      # closing that needs real validation, not a wider prefix check.
      freshness = str(f.get("cvss_data_freshness") or "")
      year = freshness[:4]
      # `isdigit()` alone is not a four-digit test — it is true for "9" — and it
      # accepts non-ASCII digits, which sort above every ASCII date.
      if not (len(year) == 4 and year.isascii() and year.isdigit()):
        freshness = ""
      signature = str(f.get("finding_signature") or "")
      return id(f) in open_ids, _severity_confidence(f)[1] in _CONFIRMED, severity, confidence, freshness, signature

    # One `_issue_key` per finding, so no finding bridges two groups and the result never depends on input order
    # (owner, D-11). One copy per key stays: the best `finding_rank`, ties by smallest `(finding_id, signature)`.
    issue_keys = [_issue_key(f, idx, flat_views.get(idx, "")) for idx, f in enumerate(flat_findings)]
    groups = {}
    for idx, key in enumerate(issue_keys):
      groups.setdefault(key, []).append(idx)
    # Dict keys are stringified before `sort_keys`: a finding copied from a worker report may nest `{200: .., "x": ..}`,
    # and sorting mixed-type keys raises. One-member groups skip the ordering, so they never pay for it.
    stable = lambda v: ({str(k): stable(x) for k, x in v.items()} if isinstance(v, dict)
                        else [stable(x) for x in v] if isinstance(v, (list, tuple)) else v)
    member_key = lambda i: (flat_findings[i]["finding_id"], str(flat_findings[i].get("finding_signature") or ""),
                            str(flat_findings[i].get("title")), str(flat_findings[i].get("url")),
                            json.dumps(stable(flat_findings[i]), sort_keys=True, default=str))
    ordered = lambda members: sorted(members, key=member_key) if len(members) > 1 else members
    kept = {max(ordered(members), key=lambda i: finding_rank(triaged[i])) for members in groups.values()}
    drop_indices = set(range(len(flat_findings))) - kept

    # RM-317: score inputs are the persisted copies: cut the evicted ones, then closed findings out, then `score_risk`
    # takes one issue per `_issue_key` at its highest open confirmed severity (D-09: the rollup cap is display-only).
    # The stamped copies only score; the returned list stays unstamped, because it is persisted in R1FS and a
    # triage record there would outlive its removal (readers stamp the live map on read).
    all_stamped = [f for i, f in enumerate(triaged) if i not in drop_indices]
    flat_findings = [f for i, f in enumerate(flat_findings) if i not in drop_indices]
    open_findings = [f for f in all_stamped if id(f) in open_ids]

    # RM-169, generated CVE findings only (`static` has no view): findings folded into a rollup or a possible row
    # leave the counts, and so do closed ones. Possible findings add 0.
    stamped = all_stamped
    cve_view = build_cve_view(stamped, (aggregated_report.get("cves_not_applicable") or {}).values(), triage, now=now)
    scored = stamped
    if cve_view:
      listed_ids = view_members(cve_view)[0]
      by_id = {f["finding_id"]: f for f in stamped if is_view_finding(f) and f.get("finding_id")}
      rollup_tops = [
        max((by_id[i] for i in service["rollup"]["member_finding_ids"]),
            key=lambda m: (SEVERITY_RANK.get(str(m.get("severity")).upper(), 0),
                           CONFIDENCE_RANK.get(str(m.get("confidence")).lower(), 0)))
        for service in cve_view["services"] if service["rollup"]
      ]
      scored = [f for f in stamped
                if not is_view_finding(f) or f["finding_id"] in listed_ids] + rollup_tops
    score, breakdown = score_risk([f for f in scored if id(f) in open_ids], confirmed_findings=open_findings,
                                  keys={id(t): key for t, key in zip(triaged, issue_keys)})

    # `finding_id = dedup_key`, unconditionally — collisions are reported, not
    # hidden (plan decision 3). The two-port collision (E2) is closed: the port
    # is an identity dimension since RM-090.
    #
    # The collision-detection pass this replaces suffixed every member of a
    # colliding group, which made the id depend on what else the scan found:
    # pass 2 finding one SRI script where pass 1 found three re-keyed the
    # survivor and `finding_timeline` reported a brand-new finding. It also
    # produced ~29-character ids against the documented 16-hex contract.
    # Findings sharing a `dedup_key` on one port are a probe defect (a probe
    # that emits two findings identity cannot tell apart), and the count below
    # is how it is seen.
    id_counts = {}
    for f in flat_findings:
      id_counts[f.get("finding_id")] = id_counts.get(f.get("finding_id"), 0) + 1
    colliding = [f for f in flat_findings if id_counts.get(f.get("finding_id"), 0) > 1]
    identity_collisions = {
      "count": len(colliding),
      "probes": sorted({str(f.get("probe") or "") for f in colliding} - {""}),
    }
    if colliding and callable(getattr(self, "P", None)):
      # The log line is the load-bearing surface — no Navigator consumer reads
      # the breakdown field yet. Probe names and a count only; never finding
      # text, which can carry target data.
      self.P(
        f"identity collision: {identity_collisions['count']} findings share "
        f"a finding_id (probes: {', '.join(identity_collisions['probes'])}) — "
        "the probe emits findings identity cannot distinguish on one port",
        color="y",
      )

    risk_result = {
      "score": score,
      "breakdown": {
        **breakdown,
        # Findings sharing an id — a probe emitting findings identity cannot
        # distinguish. Reported rather than hidden behind a synthetic suffix.
        "identity_collisions": identity_collisions,
        # Whether NVD/KEV/EPSS were consulted for this pass. The report says
        # "not evaluated" rather than implying a clean KEV check when false.
        "reference_data_enabled": bool(aggregated_report.get("reference_data")),
        # A probe emitting a finding the contract does not accept is a defect in
        # the probe. Stated here so it is visible in the pass report rather
        # than absorbed silently by the layer that reads the finding.
        "schema_violations": {
          "count": len(schema_violations),
          "errors": schema_violations[:20],
        },
      },
    }
    if cve_view:
      risk_result["breakdown"]["possible_cves"] = cve_view["counts"]["possible"]
      risk_result["breakdown"]["cve_view_counts"] = dict(cve_view["counts"])
    return risk_result, flat_findings

  def _count_services(self, service_info):
    """Count ports that have at least one identified service.

    Parameters
    ----------
    service_info : dict
      Port-keyed service info dict from aggregated scan data.

    Returns
    -------
    int
      Number of ports with detected services.
    """
    if not isinstance(service_info, dict):
      return 0
    count = 0
    for port_key, probes in service_info.items():
      if isinstance(probes, dict) and len(probes) > 0:
        count += 1
    return count
