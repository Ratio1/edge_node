"""
Risk scoring mixin for RedMesh pentester API.

Pure computation — takes aggregated scan reports and produces risk scores
(0-100) with breakdowns and flat findings lists. No CStore or R1FS access.
"""

import re
from decimal import ROUND_HALF_UP, Decimal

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
  return float(Decimal(repr(round(float(value), 9))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _issue_key(finding, index):
  """One weakness: a CVE id in the title on one port, else the finding's `finding_id`.

  The RM-316 workbook (`candidates.issue_key`) keys the same way. RM-244 will widen it.
  """
  match = _CVE_IN_TITLE.search(str(finding.get("title") or ""))
  if match:
    return ("cve", match.group(0).upper(), finding.get("port"))
  finding_id = finding.get("finding_id")
  # The walk stamps every finding with an id; one without is its own issue
  # rather than merged with every other id-less finding.
  return ("id", finding_id) if finding_id else ("index", index)


def _severity_confidence(finding):
  # `str(... or ...)` rather than `.get(key, default)`: an explicit None
  # passes straight through a .get default, and `None.upper()` killed the
  # whole risk computation over one malformed finding.
  severity = str(finding.get("severity") or "INFO").upper()
  # An absent confidence is firm; an explicit None or "" is tentative (an unstated confidence never scores).
  confidence = finding.get("confidence", "firm")
  return severity, (str(confidence).strip().lower() if confidence else "tentative")


def score_risk(scored_findings, confirmed_findings=None):
  """Risk score version 2 over the findings the walk scores; returns `(score, breakdown)`.

  Pure: no report, no host state. Coverage results are counted, not scored.
  Tentative findings are dropped before grouping, so they never set, fill or
  lower an issue. Confirmed findings (firm or certain, LOW or above) collapse
  into issues (`_issue_key`), each taking its highest severity, then its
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
    key = _issue_key(f, index)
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
      # Reported, not raised, and never a reason to drop the finding: a probe
      # bug is evidence about the probe, and losing the finding to surface it
      # would be a worse trade than the one being fixed.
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

    # Two dedup passes. First, content signatures: identical records collapse.
    # Second, the CVE-title pass: records naming one CVE whose *content*
    # differs — reworded across scans, or observed at different confidence —
    # which content-keying cannot merge. It is NOT subsumed by identity: for a
    # locationless finding the identity key folds in the title, so two records
    # of one CVE under different titles still carry different identities.
    CONFIDENCE_RANK = {"certain": 3, "firm": 2, "tentative": 1}
    SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    # RM-317: one dedup feeds both the persisted list and the score. It ranks a
    # confirmed finding first, so a tentative duplicate never evicts one, and it
    # ignores triage: the kept representative is fixed for the scan.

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
      return _severity_confidence(f)[1] in _CONFIRMED, severity, confidence, freshness, signature

    drop_indices = set()
    signature_best = {}
    for idx, f in enumerate(flat_findings):
      # Deduplicate on **content**, not on identity — deliberately, and not yet
      # the other way round.
      #
      # Keying this on identity (`finding_id`) reads as the obvious
      # improvement, and it silently deleted findings. No blackbox probe sets a
      # location, so every blackbox finding lands on the identity model's
      # last-resort branch, whose only discriminator is the lowercased title —
      # and a probe that emits N findings in a loop under one constant title
      # collapses to a single record. Measured on the real SRI loop in
      # `worker/web/hardening.py`: five unsafe CDN scripts, five distinct
      # content signatures, one survivor.
      #
      # RM-061 owns giving blackbox findings a url and parameter. Once identity
      # can actually distinguish them, this should move to `finding_id` and the
      # CVE-title pass below retires with it — but not before, because losing a
      # finding is worse than keeping a reworded duplicate.
      signature = f.get("finding_signature")
      if not signature:
        continue
      key = (signature, f.get("port", 0), flat_views.get(idx, ""))
      if key in signature_best:
        prev_idx = signature_best[key]
        if finding_rank(f) > finding_rank(flat_findings[prev_idx]):
          drop_indices.add(prev_idx)
          signature_best[key] = idx
        else:
          drop_indices.add(idx)
      else:
        signature_best[key] = idx

    cve_best = {}  # (cve_id, port, canonical asset) -> index of best finding
    for idx, f in enumerate(flat_findings):
      if idx in drop_indices:
        continue
      # Coverage results are not findings and must not be deduplicated against
      # them. This loop was the one place in the function that ignored that
      # distinction, and it ranks on confidence alone — unlike `finding_rank`
      # above, which ranks severity first. So a `not_vulnerable` INFO record
      # naming a CVE and a CRITICAL vulnerability naming the same CVE collapsed
      # into a single survivor, deleting one of them from the archive, the
      # counts and every export. Measured: one survivor and `coverage_counts` of
      # zero, contradicting this module's own "the entry is still archived".
      if _is_coverage_result(f):
        continue
      title = f.get("title", "")
      m = _CVE_IN_TITLE.search(title)
      if not m:
        continue
      cve_id = m.group(0).upper()  # one matcher and case with `_issue_key`
      port = f.get("port", 0)
      # The endpoint is part of the key. `(cve_id, port)` alone collapsed two
      # findings for one CVE at two *endpoints* into one survivor chosen by
      # arrival order. A locationless asset canonicalises to "", so the
      # fallback's purpose — merging reworded records of one locationless CVE —
      # is unchanged.
      # RM-165: one CVE seen on two vhosts of one port (BEAST per SNI name, lab step 9) is two findings.
      key = (cve_id, port, _canonical_asset_string(f.get("affected_assets")), flat_views.get(idx, ""))
      # `finding_rank` — confirmed first (RM-317), then severity, then confidence —
      # the same ordering the signature loop above uses. A confirmed LOW banner
      # observation now evicts a tentative CRITICAL naming the same CVE: the
      # report keeps what the score counts.
      if key in cve_best:
        prev_idx = cve_best[key]
        if finding_rank(f) > finding_rank(flat_findings[prev_idx]):
          drop_indices.add(prev_idx)
          cve_best[key] = idx
        else:
          drop_indices.add(idx)
      else:
        cve_best[key] = idx

    if drop_indices:
      flat_findings = [f for i, f in enumerate(flat_findings) if i not in drop_indices]
    # One scoring representative per issue (`_issue_key`: CVE id + port), picked by `finding_rank` on the
    # triage-stamped copies (a confirmed tentative counts as certain), so closing it closes the issue.
    # The others stay in the persisted list; generated ones stay in `stamped` for the CVE view and leave the score only.
    triaged = apply_triage(flat_findings, triage)
    issue_best = {}
    candidates = []
    for idx, f in enumerate(triaged):
      key = _issue_key(f, idx)
      if key[0] != "cve" or _is_coverage_result(f):
        continue
      candidates.append((idx, key))
      if key not in issue_best or finding_rank(f) > finding_rank(triaged[issue_best[key]]):
        issue_best[key] = idx
    not_representative = {idx for idx, key in candidates if issue_best[key] != idx}
    stamped = [s for i, s in enumerate(triaged) if i not in not_representative or is_view_finding(s)]
    view_extra = {id(s) for i, s in enumerate(triaged) if i in not_representative and is_view_finding(s)}

    # The one scoring walk, over what actually survives.
    #
    # Three copies of this loop used to coexist — two producing walks scoring as
    # they went, plus this recount gated on `if drop_indices:` — and their drift
    # caused real defects twice: coverage was rescored after dedup, and a
    # whitespace-padded confidence scored 0.5 in the producing walks (raw
    # string) and 1.0 here (normalised). Scoring once, after dedup, removes the
    # drift class rather than keeping the copies in step. `score_risk` is that walk.
    # RM-169, generated CVE findings only (`static` has no view): findings folded into a rollup or a possible row
    # leave the walk, and so do closed ones (the triage map). Every open confirmed issue scores (D-09), rollup members
    # included; the rollup cap is display-only. Possible findings add 0. `score_risk` drops every tentative finding (RM-317).
    # The host triage map: a closed finding leaves the walk; a confirmed possible one is certain from here on.
    # The stamped copies only score; the returned list stays unstamped, because it is persisted in R1FS and a
    # triage record there would outlive its removal (readers stamp the live map on read).
    not_applicable = (aggregated_report.get("cves_not_applicable") or {}).values()

    def view_scored(stamped):
      """`stamped` through the CVE view: listed view findings, one top member per rollup, then closed ones out."""
      cve_view = build_cve_view(stamped, not_applicable, triage)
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
        # A view finding scores only when listed; a closed one leaves with the folded ones.
        scored = [f for f in stamped
                  if not is_view_finding(f) or f["finding_id"] in listed_ids] + rollup_tops
      return drop_closed(scored, triage), cve_view  # every closed finding, CVE or not, leaves the walk

    # Counts follow the report's survivors. Issues are every open confirmed survivor (LOW or above), not the
    # CVE view's listed-plus-rollup-top subset: the listing cap must not decide the score (RM-317 F5).
    scored, cve_view = view_scored(stamped)
    scored = [f for f in scored if id(f) not in view_extra]
    confirmed = drop_closed([f for f in stamped if id(f) not in view_extra and not _is_coverage_result(f)
                             and _severity_confidence(f)[1] in _CONFIRMED
                             and _severity_confidence(f)[0] in _SEVERITY_RANK], triage)
    score, breakdown = score_risk(scored, confirmed_findings=confirmed)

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
