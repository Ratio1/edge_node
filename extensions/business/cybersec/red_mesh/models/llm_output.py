"""Structured LLM output schema for the PTES-aligned reporting pipeline.

Phase 4 PR-4.1 of the PTES rebuild. Implements P3 + P11 + P12 of the
architectural principles:

  P3  — AI as a transformer, not an oracle. The LLM produces
        STRUCTURED JSON with named sections; the PDF generator
        decides how to render each section. AI never decides which
        sections exist.

  P11 — LLM never sees raw scan output. Builder constructs prompt
        context from structured Finding records + engagement
        context only. Implemented in PR-4.2.

  P12 — AI never writes finding data or remediation steps. LLM
        may write engagement-level narrative
        (overall_posture, recommendation_summary,
        attack_chain_narratives, conclusion) but NOT
        per-finding remediation, evidence, or CVSS scores.
        Enforced by the PDF generator's data-source rules
        (Phase 6) plus assertion tests in PR-4.4.

What this module ships
----------------------

  LlmReportSections      — frozen dataclass of the seven sections
                            the report consumes from the LLM.
  ValidationIssue        — single validation error (severity, code,
                            message, field path).
  ValidationResult       — bundle of issues with .ok property.
  validate_llm_output()  — pure function: takes LlmReportSections
                            + the structured findings list and
                            returns a ValidationResult flagging
                            schema violations and narrative/data
                            mismatch.

What's NOT here
---------------

  build_llm_input()     — PR-4.2 (LLM input contract; structured
                          findings + engagement context only).
  Prompt templates     — PR-4.3 (system prompts that demand JSON
                          conforming to this schema).
  Fixture cache        — PR-4.4 (offline LLM dev workflow).
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field, replace
from typing import Any

from ..credential_redaction import _UNMASKED_PAIR, masked_pair, redact_report_text


# ---------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------

# Per-section length caps. The LLM is instructed in the prompt to stay
# within these; the validator flags over-cap output as a warning rather
# than a hard rejection (overage is truncated at render time).
MAX_EXECUTIVE_HEADLINE_CHARS = 280
MAX_BACKGROUND_DRAFT_CHARS = 1500
MAX_OVERALL_POSTURE_CHARS = 4000
MAX_RECOMMENDATION_BULLETS = 12
MAX_RECOMMENDATION_BULLET_CHARS = 400
MAX_ROADMAP_BULLETS_PER_BUCKET = 8
MAX_ROADMAP_BULLET_CHARS = 300
MAX_ATTACK_CHAINS = 6
MAX_ATTACK_CHAIN_CHARS = 800
MAX_COVERAGE_GAPS = 12
MAX_COVERAGE_GAP_CHARS = 300
MAX_CONCLUSION_CHARS = 1500

# "Posture sounds clean despite findings" detection — phrases that, if
# present in overall_posture while >= 1 finding has severity HIGH or
# CRITICAL, get flagged as a narrative/data contradiction.
_CLEAN_POSTURE_PATTERNS = (
  re.compile(r"\bno (significant|notable|major|critical) (vulnerabilit|issue|finding|risk)", re.I),
  re.compile(r"\boverall\s+(posture\s+is\s+)?(secure|clean|excellent|strong)", re.I),
  re.compile(r"\bsystem\s+(is\s+)?(secure|clean|hardened)", re.I),
  re.compile(r"\bnothing of concern", re.I),
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{3,7}\b", re.I)

# RM-269 B: "compromised" / "bypass" claims need a certain finding on the same port or service.
_COMPROMISE_RE = re.compile(r"\b(compromis\w*|bypass\w*)", re.I)
_NEGATED_COMPROMISE_RE = re.compile(
  r"\b(?:not|no|never|without|cannot|can't|nor|neither|\w+n't)\b(?:\W+\w+){0,3}?\W+(?:compromis|bypass)", re.I)
# A closing quote or bracket after the stop stays with the sentence it closes.
_SENTENCE_SPLIT_RE = re.compile(
  r"(?<=[.!?…])\s+|(?<=[.!?…][\"'”’»)\]*_`])\s+|(?<=[.!?…][\"'”’»)\]*_`]{2})\s+|(?<=[.!?…][”»])(?=[A-Z])|\n+")
# Emphasis that reads as a negation and affirms the claim.
_AFFIRMING_RE = re.compile(
  r"\b(?:(?:no|without|beyond)\s+(?:(?:a|any|the\s+slightest)\s+)?doubt|(?:without|beyond)\s+(?:a\s+|any\s+)?question|"
  r"no\s+question\s+(?:that|but)|not\s+(?:only|just|merely|simply)|no\s+denying)\b", re.I)
# A contrast conjunction starts a new claim: "SSH is not compromised, but FTP is compromised".
_CLAUSE_SPLIT_RE = re.compile(r";|\b(?:but|while|whereas|however)\b", re.I)
_PORT_RE = re.compile(r"\bport\s*(\d{1,5})\b|\b(\d{1,5})/(?:tcp|udp)\b", re.I)
_SERVICE_NAMES = ("ftp", "ssh", "telnet", "http", "https", "smtp", "smb", "rdp", "mysql", "postgres", "redis", "mongodb",
                  "vnc", "snmp", "ldap", "imap", "pop3", "dns")
# What a finding must say to back an access or compromise claim; "FTP without TLS" does not.
_ACCESS_CLAIM_SUPPORT_RE = re.compile(
  r"default credential|arbitrary credential|anonymous|unauthenticated|authentication bypass|auth bypass|"
  r"remote code execution|command execution|\brce\b|\bshell\b|compromis|takeover|full control|backdoor", re.I)
# The sections the claim check reads, and so the only ones a claim is removed from.
_CLAIM_CHECKED_FIELDS = (
  "executive_headline", "overall_posture", "conclusion", "recommendation_summary", "attack_chain_narratives",
)

# What a required section says when removal empties it: true of any report, with no finding facts.
_EMPTY_SECTION_TEXT = {
  "overall_posture": "The results of this assessment are set out in this report.",
  "recommendation_summary": "Review the results in this report and act on them according to their severity.",
  "conclusion": "Refer to the results in this report when planning the next steps.",
}

UNSUPPORTED_COMPROMISE_CLAIM = "unsupported_compromise_claim"
UNSUPPORTED_CLAIM_REMOVED = "unsupported_claim_removed"
SECTION_EMPTIED_BY_REMOVAL = "section_emptied_by_removal"


# ---------------------------------------------------------------------
# Roadmap buckets
# ---------------------------------------------------------------------

ROADMAP_NEAR_TERM = "near_term"
ROADMAP_MID_TERM = "mid_term"
ROADMAP_LONG_TERM = "long_term"
ROADMAP_BUCKETS = (ROADMAP_NEAR_TERM, ROADMAP_MID_TERM, ROADMAP_LONG_TERM)


# ---------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------


@dataclass(frozen=True)
class LlmReportSections:
  """Structured LLM output consumed by the Phase 6 / Phase 7 PDF.

  Every field is required-with-empty-default so a partially-populated
  output (e.g., when an early prompt iteration emitted only some
  sections) still validates structurally and renders with placeholders
  for the missing parts. The validator separately flags an empty
  *required* section as a warning so the upstream LLM call can be
  retried.
  """

  # Executive summary (PTES §3.1, §3.2)
  executive_headline: str = ""   # 1-3 sentences for dashboard tile
  background_draft: str = ""
  overall_posture: str = ""

  # Recommendations + roadmap (PTES §3.5, §3.6)
  recommendation_summary: tuple[str, ...] = ()
  strategic_roadmap: dict[str, tuple[str, ...]] = field(
    default_factory=lambda: {b: () for b in ROADMAP_BUCKETS}
  )

  # Technical narrative (PTES §4.4, §4.7)
  attack_chain_narratives: tuple[str, ...] = ()
  coverage_gaps: tuple[str, ...] = ()
  # Matters an external scan of one target cannot assess at all (other hosts,
  # secret storage, governance), kept apart from the scan's own limitations
  # (RM-086 item 6). Additive: outputs written before the key render one list.
  out_of_scope: tuple[str, ...] = ()
  conclusion: str = ""

  # Provenance — must round-trip through dump_for_scan_record so the
  # report's AI-disclosure appendix can show which model + prompt
  # version produced this section.
  model: str = ""
  generated_at: str = ""        # ISO 8601 UTC
  prompt_version: str = ""

  def to_dict(self) -> dict:
    return {
      "executive_headline": self.executive_headline,
      "background_draft": self.background_draft,
      "overall_posture": self.overall_posture,
      "recommendation_summary": list(self.recommendation_summary),
      "strategic_roadmap": {
        bucket: list(self.strategic_roadmap.get(bucket, ()))
        for bucket in ROADMAP_BUCKETS
      },
      "attack_chain_narratives": list(self.attack_chain_narratives),
      "coverage_gaps": list(self.coverage_gaps),
      "out_of_scope": list(self.out_of_scope),
      "conclusion": self.conclusion,
      "model": self.model,
      "generated_at": self.generated_at,
      "prompt_version": self.prompt_version,
    }

  @classmethod
  def from_dict(cls, d: dict | None) -> "LlmReportSections":
    if not isinstance(d, dict):
      return cls()
    raw_roadmap = d.get("strategic_roadmap") or {}
    if not isinstance(raw_roadmap, dict):
      raw_roadmap = {}
    roadmap = {
      bucket: tuple(_str_list(raw_roadmap.get(bucket)))
      for bucket in ROADMAP_BUCKETS
    }
    return _mask_credentials(cls(
      executive_headline=str(d.get("executive_headline", "")),
      background_draft=str(d.get("background_draft", "")),
      overall_posture=str(d.get("overall_posture", "")),
      recommendation_summary=tuple(_str_list(d.get("recommendation_summary"))),
      strategic_roadmap=roadmap,
      attack_chain_narratives=tuple(_str_list(d.get("attack_chain_narratives"))),
      coverage_gaps=tuple(_str_list(d.get("coverage_gaps"))),
      out_of_scope=tuple(_str_list(d.get("out_of_scope"))),
      conclusion=str(d.get("conclusion", "")),
      model=str(d.get("model", "")),
      generated_at=str(d.get("generated_at", "")),
      prompt_version=str(d.get("prompt_version", "")),
    ))


def render_legacy_llm_fields(sections: dict | LlmReportSections | None) -> tuple[str | None, str | None]:
  """Render structured LLM sections into the legacy analysis contract.

  `get_analysis` still returns a markdown analysis string plus a short
  summary. Structured report sections are the canonical source for PTES PDF
  rendering, but this adapter keeps the older API usable without calling the
  legacy raw-report LLM path again.
  """
  if isinstance(sections, LlmReportSections):
    raw = sections.to_dict()
  elif isinstance(sections, dict):
    raw = sections
  else:
    return None, None

  if raw.get("error"):
    return None, None

  parsed = LlmReportSections.from_dict(raw)
  quick_summary = (
    _clean_legacy_text(parsed.executive_headline)
    or _first_legacy_line(parsed.overall_posture)
    or _first_legacy_line(parsed.conclusion)
  )
  if quick_summary and len(quick_summary) > 500:
    quick_summary = quick_summary[:497].rstrip() + "..."

  blocks: list[str] = []
  _append_legacy_section(blocks, "Executive Headline", parsed.executive_headline)
  _append_legacy_section(blocks, "Background", parsed.background_draft)
  _append_legacy_section(blocks, "Overall Posture", parsed.overall_posture)
  _append_legacy_list_section(blocks, "Recommendations", parsed.recommendation_summary)
  _append_legacy_roadmap(blocks, parsed.strategic_roadmap)
  _append_legacy_list_section(blocks, "Attack Chain Narratives", parsed.attack_chain_narratives)
  _append_legacy_list_section(blocks, "Coverage Gaps", parsed.coverage_gaps)
  _append_legacy_list_section(blocks, "Outside Engagement Scope", parsed.out_of_scope)
  _append_legacy_section(blocks, "Conclusion", parsed.conclusion)

  markdown = "\n\n".join(blocks).strip()
  return (markdown or None), (quick_summary or None)


def _clean_legacy_text(value: str | None) -> str:
  if not isinstance(value, str):
    return ""
  return " ".join(value.split()).strip()


def _first_legacy_line(value: str | None) -> str:
  if not isinstance(value, str):
    return ""
  for line in value.splitlines():
    cleaned = _clean_legacy_text(line)
    if cleaned:
      return cleaned
  return ""


def _append_legacy_section(blocks: list[str], title: str, value: str | None):
  text = _clean_legacy_text(value)
  if text:
    blocks.append(f"## {title}\n{text}")


def _append_legacy_list_section(blocks: list[str], title: str, values: tuple[str, ...] | list[str]):
  items = [_clean_legacy_text(v) for v in values or ()]
  items = [v for v in items if v]
  if items:
    blocks.append("## {}\n{}".format(title, "\n".join(f"- {item}" for item in items)))


def _append_legacy_roadmap(blocks: list[str], roadmap: dict[str, tuple[str, ...]]):
  lines = []
  labels = {
    ROADMAP_NEAR_TERM: "Near term",
    ROADMAP_MID_TERM: "Mid term",
    ROADMAP_LONG_TERM: "Long term",
  }
  for bucket in ROADMAP_BUCKETS:
    items = [_clean_legacy_text(v) for v in roadmap.get(bucket, ()) or ()]
    items = [v for v in items if v]
    if not items:
      continue
    lines.append(f"### {labels[bucket]}")
    lines.extend(f"- {item}" for item in items)
  if lines:
    blocks.append("## Strategic Roadmap\n" + "\n".join(lines))


def _str_list(value: Any) -> list[str]:
  if not isinstance(value, (list, tuple)):
    return []
  return [str(x) for x in value if isinstance(x, str)]


# ---------------------------------------------------------------------
# Validation result types
# ---------------------------------------------------------------------


SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"


@dataclass(frozen=True)
class ValidationIssue:
  """A single validation finding on an LlmReportSections instance.

  severity:
    "error"   — schema violation / narrative-data contradiction.
                Caller MUST retry the LLM call (retry once) and on
                second failure emit the section with an explicit
                "[AI generation failed validation]" placeholder.
    "warning" — soft over-limit (length cap exceeded). Renderer
                truncates at display time; LLM is not retried.
  """
  severity: str          # "error" | "warning"
  code: str              # short machine-readable
  message: str           # human-readable
  field: str = ""        # dotted path, e.g. "overall_posture" or "strategic_roadmap.near_term"


@dataclass(frozen=True)
class ValidationResult:
  issues: tuple[ValidationIssue, ...] = ()

  @property
  def errors(self) -> tuple[ValidationIssue, ...]:
    return tuple(i for i in self.issues if i.severity == SEVERITY_ERROR)

  @property
  def warnings(self) -> tuple[ValidationIssue, ...]:
    return tuple(i for i in self.issues if i.severity == SEVERITY_WARNING)

  @property
  def ok(self) -> bool:
    """True when there are no error-severity issues. Warnings allowed."""
    return not self.errors

  def to_dict(self) -> dict:
    return {
      "ok": self.ok,
      "errors": [
        {"code": i.code, "message": i.message, "field": i.field}
        for i in self.errors
      ],
      "warnings": [
        {"code": i.code, "message": i.message, "field": i.field}
        for i in self.warnings
      ],
    }


# ---------------------------------------------------------------------
# Public validator
# ---------------------------------------------------------------------


def validate_llm_output(
  output: LlmReportSections,
  *,
  findings: list[dict] | None = None,
  required_sections: tuple[str, ...] = (
    "overall_posture", "recommendation_summary", "conclusion",
  ),
) -> ValidationResult:
  """Validate an LlmReportSections instance against schema + content rules.

  Parameters
  ----------
  output : LlmReportSections
      The deserialized LLM response.
  findings : list[dict] | None
      The structured findings list the LLM was given as input.
      When provided, enables narrative/data contradiction checks
      (clean-posture-with-findings, hallucinated-CVE, etc.).
  required_sections : tuple[str, ...]
      Section names that, if empty, produce an error-severity
      issue (forcing an LLM retry). Defaults to the three sections
      that the PDF cannot render placeholders for cleanly.

  Returns
  -------
  ValidationResult
  """
  issues: list[ValidationIssue] = []

  # 1. Required-but-empty checks (errors)
  for section in required_sections:
    if section == "recommendation_summary":
      if not output.recommendation_summary:
        issues.append(ValidationIssue(
          SEVERITY_ERROR, "empty_required_section",
          f"required section {section!r} is empty",
          field=section,
        ))
    else:
      val = getattr(output, section, "")
      if not isinstance(val, str) or not val.strip():
        issues.append(ValidationIssue(
          SEVERITY_ERROR, "empty_required_section",
          f"required section {section!r} is empty",
          field=section,
        ))

  # 2. Length cap warnings
  if len(output.executive_headline) > MAX_EXECUTIVE_HEADLINE_CHARS:
    issues.append(ValidationIssue(
      SEVERITY_WARNING, "over_length",
      f"executive_headline exceeds {MAX_EXECUTIVE_HEADLINE_CHARS} chars "
      f"(got {len(output.executive_headline)})",
      field="executive_headline",
    ))
  if len(output.background_draft) > MAX_BACKGROUND_DRAFT_CHARS:
    issues.append(ValidationIssue(
      SEVERITY_WARNING, "over_length",
      f"background_draft exceeds {MAX_BACKGROUND_DRAFT_CHARS} chars "
      f"(got {len(output.background_draft)})",
      field="background_draft",
    ))
  if len(output.overall_posture) > MAX_OVERALL_POSTURE_CHARS:
    issues.append(ValidationIssue(
      SEVERITY_WARNING, "over_length",
      f"overall_posture exceeds {MAX_OVERALL_POSTURE_CHARS} chars "
      f"(got {len(output.overall_posture)})",
      field="overall_posture",
    ))
  if len(output.conclusion) > MAX_CONCLUSION_CHARS:
    issues.append(ValidationIssue(
      SEVERITY_WARNING, "over_length",
      f"conclusion exceeds {MAX_CONCLUSION_CHARS} chars "
      f"(got {len(output.conclusion)})",
      field="conclusion",
    ))
  if len(output.recommendation_summary) > MAX_RECOMMENDATION_BULLETS:
    issues.append(ValidationIssue(
      SEVERITY_WARNING, "over_length",
      f"recommendation_summary has {len(output.recommendation_summary)} "
      f"bullets (cap is {MAX_RECOMMENDATION_BULLETS})",
      field="recommendation_summary",
    ))
  for idx, bullet in enumerate(output.recommendation_summary):
    if len(bullet) > MAX_RECOMMENDATION_BULLET_CHARS:
      issues.append(ValidationIssue(
        SEVERITY_WARNING, "over_length",
        f"recommendation_summary[{idx}] exceeds "
        f"{MAX_RECOMMENDATION_BULLET_CHARS} chars (got {len(bullet)})",
        field=f"recommendation_summary[{idx}]",
      ))
  if len(output.attack_chain_narratives) > MAX_ATTACK_CHAINS:
    issues.append(ValidationIssue(
      SEVERITY_WARNING, "over_length",
      f"attack_chain_narratives has {len(output.attack_chain_narratives)} "
      f"entries (cap is {MAX_ATTACK_CHAINS})",
      field="attack_chain_narratives",
    ))
  for bucket in ROADMAP_BUCKETS:
    bullets = output.strategic_roadmap.get(bucket, ())
    if len(bullets) > MAX_ROADMAP_BULLETS_PER_BUCKET:
      issues.append(ValidationIssue(
        SEVERITY_WARNING, "over_length",
        f"strategic_roadmap.{bucket} has {len(bullets)} entries "
        f"(cap is {MAX_ROADMAP_BULLETS_PER_BUCKET})",
        field=f"strategic_roadmap.{bucket}",
      ))

  # 3. Roadmap shape errors
  if not isinstance(output.strategic_roadmap, dict):
    issues.append(ValidationIssue(
      SEVERITY_ERROR, "bad_shape",
      "strategic_roadmap must be a dict with near_term / mid_term / long_term keys",
      field="strategic_roadmap",
    ))
  else:
    extra_keys = set(output.strategic_roadmap.keys()) - set(ROADMAP_BUCKETS)
    if extra_keys:
      issues.append(ValidationIssue(
        SEVERITY_WARNING, "unknown_roadmap_bucket",
        f"strategic_roadmap has unexpected keys: {sorted(extra_keys)}",
        field="strategic_roadmap",
      ))

  # 4. Narrative / data contradiction checks (only when findings provided)
  if findings is not None:
    issues.extend(_validate_narrative_against_findings(output, findings))

  return ValidationResult(issues=tuple(issues))


# ---------------------------------------------------------------------
# Narrative/data contradiction checks
# ---------------------------------------------------------------------


def _validate_narrative_against_findings(
  output: LlmReportSections,
  findings: list[dict],
) -> list[ValidationIssue]:
  """Detect cases where the narrative output contradicts the structured
  findings the LLM was given as input."""
  out: list[ValidationIssue] = []

  # Count findings per severity. A "clean posture" claim is invalid
  # when CRITICAL or HIGH findings exist.
  severities = []
  for f in findings or []:
    if isinstance(f, dict):
      sev = str(f.get("severity", "")).upper()
      if sev:
        severities.append(sev)
  has_critical_or_high = any(s in {"CRITICAL", "HIGH"} for s in severities)

  if has_critical_or_high and output.overall_posture:
    for pat in _CLEAN_POSTURE_PATTERNS:
      m = pat.search(output.overall_posture)
      if m:
        out.append(ValidationIssue(
          SEVERITY_ERROR, "posture_data_mismatch",
          f"overall_posture claims {m.group(0)!r} but the findings "
          f"include {sum(1 for s in severities if s in {'CRITICAL','HIGH'})} "
          f"critical/high-severity issue(s)",
          field="overall_posture",
        ))
        break  # one finding is enough

  # Hallucinated-CVE check: every CVE id mentioned in the LLM
  # output (excluding background) must exist in the findings list.
  finding_cves: set[str] = set()
  for f in findings or []:
    if not isinstance(f, dict):
      continue
    # Findings may carry the CVE either as a list (Phase 1 schema)
    # or in the title (legacy).
    for cve in f.get("cve", []) or []:
      if isinstance(cve, str):
        finding_cves.add(cve.upper())
    title = f.get("title", "")
    if isinstance(title, str):
      for m in _CVE_RE.finditer(title):
        finding_cves.add(m.group(0).upper())

  llm_text_blocks = (
    output.overall_posture,
    " ".join(output.recommendation_summary),
    " ".join(output.attack_chain_narratives),
    " ".join(output.coverage_gaps),
    " ".join(output.out_of_scope),
    output.conclusion,
  )
  llm_cves: set[str] = set()
  for block in llm_text_blocks:
    if not isinstance(block, str):
      continue
    for m in _CVE_RE.finditer(block):
      llm_cves.add(m.group(0).upper())

  hallucinated = llm_cves - finding_cves
  for cve in sorted(hallucinated):
    out.append(ValidationIssue(
      SEVERITY_ERROR, "hallucinated_cve",
      f"LLM output references {cve} but no such CVE is in the findings input",
      field="overall_posture/recommendation_summary/attack_chain_narratives/conclusion",
    ))

  out.extend(_unsupported_compromise_claims(output, findings))
  return out


def _unsupported_compromise_claims(output: LlmReportSections, findings: list[dict]) -> list[ValidationIssue]:
  """Errors for a "compromised"/"bypass" sentence no certain finding on the same port or service backs.

  A sentence naming neither a port nor a service cannot be backed. Negated wording ("not compromised") passes.
  """
  certain = _certain_findings(findings)
  return [
    ValidationIssue(
      SEVERITY_ERROR, UNSUPPORTED_COMPROMISE_CLAIM,
      f"{field_name} claims compromise or bypass ({_quotable(clause.strip(), text)[:120]!r}) but no certain "
      "finding on the same port or service supports it",
      field=field_name,
    )
    for field_name in _CLAIM_CHECKED_FIELDS
    for text in [" ".join(_section_items(output, field_name))]
    for _, clause in _unsupported_claims(text, certain)
  ]


def _certain_findings(findings: list[dict] | None) -> list[dict]:
  return [f for f in findings or [] if isinstance(f, dict) and str(f.get("confidence", "")).lower() == "certain"]


def _section_items(output: LlmReportSections, field_name: str) -> tuple[str, ...]:
  value = getattr(output, field_name)
  if isinstance(value, str):
    return (value,)
  return tuple(value or ())


def _sentence_spans(text: str):
  """Yield `(start, end, next_start)` per sentence; `next_start` is past the separator that follows it."""
  start = 0
  for separator in _SENTENCE_SPLIT_RE.finditer(text):
    yield start, separator.start(), separator.end()
    start = separator.end()
  yield start, len(text), len(text)


def _unsupported_claims(text: str, certain: list[dict]):
  """Yield `(sentence_span, clause)` for each clause the claim check rejects."""
  for span in _sentence_spans(text):
    for clause in _CLAUSE_SPLIT_RE.split(text[span[0]:span[1]]):
      if not _COMPROMISE_RE.search(clause) or _NEGATED_COMPROMISE_RE.search(_AFFIRMING_RE.sub(",", clause)):
        continue
      if not _claim_is_backed(clause, certain):
        yield span, clause


def _claim_is_backed(clause: str, certain: list[dict]) -> bool:
  ports = {m.group(1) or m.group(2) for m in _PORT_RE.finditer(clause)}
  lowered = clause.lower()
  services = {n for n in _SERVICE_NAMES if re.search(rf"\b{n}\b", lowered)}

  def backs(f):
    title = str(f.get("title", "")).lower()
    if not _ACCESS_CLAIM_SUPPORT_RE.search(f"{title} {f.get('description', '')}"):
      return False
    asset_ports = {str(a.get("port")) for a in f.get("affected_assets") or [] if isinstance(a, dict)}
    if ports:  # a named port must match; the service name alone cannot back another port
      return bool(ports & asset_ports)
    return any(re.search(rf"\b{n}\b", title) for n in services)

  return any(backs(f) for f in certain)


# ---------------------------------------------------------------------
# Removal of unsupported claims
# ---------------------------------------------------------------------

# Removal drops whole units: a line, a list item, a table row. A plain paragraph is also cut into sentences, but
# at the stops that are unambiguous (`_sentences`). A doubtful stop is not cut, so more is removed with a claim.
_CLOSERS = "[\"'”’»)\\]*_`]*"
# A full stop after a word of two characters or more (or a number), then a space and a capital letter or a number.
_SENTENCE_CUT_RE = re.compile(rf"(?<![.!?…])(?<!(?<![\w-])[A-Za-z])\.{_CLOSERS}[ \t]+(?=[\"'“‘(\[*_`]*[A-Z0-9])")
# simplicity: a fixed list; an unlisted short form before a capital letter is cut as a sentence end. Revisit when a
# report shows one.
_NOT_A_SENTENCE_END_RE = re.compile(
  r"(?:\b(?:nr|nos?|vs|vers?|approx|appr|ca|cf|incl|excl|esp|resp|figs?|sec|art|ch|vol|ed|al|etc|mgmt|srv|env|pp|ref|min|"
  r"max|auth|admin|config|mrs?|ms|dr|prof|st|jr|sr|inc|ltd|corp|co|dept|est|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)"
  r"|(?:^|\.\s)\W*\d+|:\s\W*1)$", re.I)  # or a list number
_PAIRED_MARKS = (("\\(", "\\)"), ("\\[", "\\]"), ("“", "”"), ("«", "»"), (r"(?<!\w)['‘](?=[\w\"“(\[*_`])", r"(?<=[^\s(\[])['’](?!\w)"))
# A list item, table row or heading: always removed whole, and never continues the line before it.
_STRUCTURED_LINE_RE = re.compile(r"\s*(?:[-*+•–—]\s|\||#|\(?(?:\d{1,3}|[a-z])[.)]\s)")
# A line that ends like this goes on in the next one.
_UNFINISHED_RE = re.compile(
  r"(?:,|\b(?:e\.g|i\.e)\.|\b(?:a|an|the|of|to|and|or|via|with|by|on|in|for|from|is|are|was|were|be|been|has|have|had|"
  r"its|their|as|at|into|fully))$", re.I)
# Across items only a joining word shows that a sentence goes on.
_NEXT_ITEM_RE = re.compile(r"\s*(?:and|or|but|to|by|which|that|with|via|of)\b")
_STOPPED_RE = re.compile(rf"[.!?…:;]{_CLOSERS}$")
_PAIR_SHAPE_RE = re.compile(_UNMASKED_PAIR)
_PASSWORD_WORD_RE = re.compile(r"\b(?:passw(?:or)?d|pwd|passphrase)\b", re.I)
_ITEM_JOINT = "\x1f"  # whitespace to the masker, and not part of a report text
_TEXT_FIELDS = ("executive_headline", "background_draft", "overall_posture", "conclusion")
_LIST_FIELDS = ("recommendation_summary", "attack_chain_narratives", "coverage_gaps", "out_of_scope")


def _mask_credentials(output: LlmReportSections) -> LlmReportSections:
  """Mask every credential the masker recognises, in every section.

  The strings are masked joined, because the wording that marks a pair as a credential can sit in another item, and
  then line by line, because a blank password shows only at the end of a text. A marked pair is masked wherever
  else it occurs.
  """
  strings = [getattr(output, name) for name in _TEXT_FIELDS]
  for name in _LIST_FIELDS:
    strings.extend(getattr(output, name))
  for bucket in ROADMAP_BUCKETS:
    strings.extend(output.strategic_roadmap.get(bucket, ()))
  pairs: set[str] = set()
  joined = redact_report_text(_ITEM_JOINT.join(s.replace(_ITEM_JOINT, " ") for s in strings), pairs)
  masked = ["\n".join(redact_report_text(line, pairs) for line in s.split("\n"))
            for s in joined.split(_ITEM_JOINT)]
  for pair in sorted(pairs, key=len, reverse=True):
    found = re.compile(rf"(?<!\w){re.escape(pair)}(?!\w)")
    masked = [found.sub(lambda m: masked_pair(*pair.split(":", 1)), s) for s in masked]

  values = iter(masked)
  changes: dict[str, Any] = {name: next(values) for name in _TEXT_FIELDS}
  for name in _LIST_FIELDS:
    changes[name] = tuple(next(values) for _ in getattr(output, name))
  changes["strategic_roadmap"] = {
    **output.strategic_roadmap,
    **{b: tuple(next(values) for _ in output.strategic_roadmap.get(b, ())) for b in ROADMAP_BUCKETS},
  }
  return replace(output, **changes)


def _quotable(sentence: str, context: str | None = None) -> str:
  """The text a warning or an error stores: none when `context` may hold a credential."""
  context = sentence if context is None else context
  if ("***" in context or redact_report_text(context) != context
      or _PAIR_SHAPE_RE.search(context) or _PASSWORD_WORD_RE.search(context)):
    return "Not quoted: the sentence may hold a credential."
  return sentence


def _has_content(text: str) -> bool:
  """False for blank text, punctuation, bullets and bare list numbers."""
  return bool(re.search(r"[^\W_]", re.sub(r"(?<!\S)\(?\d+[.)](?!\S)", " ", re.sub(r"[*_`]", "", text))))


def _sentences(line: str) -> list[str]:
  """`line` cut at its unambiguous sentence ends, never inside an open bracket or quote."""
  pieces, start = [], 0
  for cut in () if '""' in line else _SENTENCE_CUT_RE.finditer(line):
    piece = line[start:cut.end()].rstrip()
    if (_NOT_A_SENTENCE_END_RE.search(line[start:cut.start()])
        # a quote after a digit may be an inch mark, so the count must be even both with and without it
        or piece.count('"') % 2 or len(re.findall(r'(?<!\d)"', piece)) % 2
        or any(len(re.findall(a, piece)) != len(re.findall(b, piece)) for a, b in _PAIRED_MARKS)):
      continue
    pieces.append(piece)
    start = cut.end()
  pieces.append(line[start:])
  return pieces


def _units(item: str, cut_sentences: bool):
  """Yield `(separator_before, text)` for each removable unit of one item. A wrapped sentence stays one line."""
  lines: list[list[str]] = []
  separator = ""
  for line in item.split("\n"):
    if not line.strip():
      separator += "\n"
      continue
    before = lines[-1][1] if lines else ""
    if lines and "\n\n" not in separator and (
        _lowercase_rest(before, line) or _UNFINISHED_RE.search(before.rstrip()) and not _STRUCTURED_LINE_RE.match(line)):
      lines[-1][1] += "\n" + line
    else:
      lines.append([separator, line])
    separator = "\n"
  for separator, line in lines:
    plain = cut_sentences and not _STRUCTURED_LINE_RE.match(line)
    for text in _sentences(line) if plain else [line]:
      yield separator, text
      separator = " "


def _lowercase_rest(before: str, after: str) -> bool:
  """True when `after` reads as the rest of an unfinished `before`: it starts in lower case, also as a list item
  under a plain line."""
  if _STOPPED_RE.search(before.rstrip().replace(":***", "")) or before.lstrip().startswith("|"):
    return False
  marker = _STRUCTURED_LINE_RE.match(after)
  if marker and _STRUCTURED_LINE_RE.match(before):
    return False
  return after[marker.end() if marker else 0:].lstrip()[:1].islower()


def _spread_cuts(units: list[tuple[int, str, str]], cut: list[bool]) -> None:
  """Extend the cuts to the items that share a sentence with a cut one, and to the list under a cut lead-in."""
  for i in (*range(1, len(units)), *range(len(units) - 1, 0, -1)):
    (item, _, text), (previous_item, _, previous) = units[i], units[i - 1]
    if item != previous_item and _NEXT_ITEM_RE.match(text) and _lowercase_rest(previous, text):
      cut[i] = cut[i - 1] = cut[i] or cut[i - 1]
  lead = False
  for i, (_, _, text) in enumerate(units):
    lead = lead and bool(_STRUCTURED_LINE_RE.match(text))
    cut[i] = cut[i] or lead
    lead = lead or cut[i] and text.rstrip(" *_`").endswith(":")


def _claim_word_positions(text: str, certain: list[dict]) -> set[int]:
  """The positions, counted in words, of the claim wording the check rejects in `text`."""
  word_starts = [word.start() for word in re.finditer(r"\S+", text)]
  positions, done = set(), 0
  for span, clause in _unsupported_claims(text, certain):
    at = text.index(clause, max(span[0], done))
    done = at + len(clause)
    positions.update(bisect_right(word_starts, at + m.start()) - 1 for m in _COMPROMISE_RE.finditer(clause))
  return positions


def remove_unsupported_compromise_claims(
  output: LlmReportSections, findings: list[dict],
) -> tuple[LlmReportSections, tuple[ValidationIssue, ...]]:
  """Drop every unit holding a rejected claim, and return the warnings that record the cuts.

  A unit is dropped when it holds the wording of a rejected clause. Recommendations are bullets and go whole. One
  pass: dropping text can form a new rejected sentence, so the caller validates again and repeats.
  """
  certain = _certain_findings(findings)
  changes: dict[str, Any] = {}
  warnings: list[ValidationIssue] = []
  for field_name in _CLAIM_CHECKED_FIELDS:
    items = _section_items(output, field_name)
    claimed = _claim_word_positions(" ".join(items), certain)
    if not claimed:
      continue
    units = [(index, separator, text)
             for index, item in enumerate(items)
             for separator, text in _units(item, field_name != "recommendation_summary")]
    cut, seen = [], 0  # `seen` counts the words before the unit
    for _, _, text in units:
      words = text.split()
      cut.append(any(seen + i in claimed and _COMPROMISE_RE.search(word) for i, word in enumerate(words)))
      seen += len(words)
    _spread_cuts(units, cut)

    kept = []
    for index, item in enumerate(items):
      mine = [(separator, text, dropped) for (at, separator, text), dropped in zip(units, cut) if at == index]
      warnings.extend(
        ValidationIssue(SEVERITY_WARNING, UNSUPPORTED_CLAIM_REMOVED, _quotable(" ".join(text.split())), field=field_name)
        for _, text, dropped in mine if dropped)
      if any(dropped for _, _, dropped in mine):
        item = "".join(sep + text for sep, text, dropped in mine if not dropped and _has_content(text)).strip()
      if _has_content(item):
        kept.append(item)
    if not kept:
      warnings.append(ValidationIssue(
        SEVERITY_WARNING, SECTION_EMPTIED_BY_REMOVAL,
        "Every sentence in the section was removed.",
        field=field_name,
      ))
      if field_name in _EMPTY_SECTION_TEXT:  # a required section: a report is not lost to the claim rule
        kept = [_EMPTY_SECTION_TEXT[field_name]]
    changes[field_name] = " ".join(kept) if isinstance(getattr(output, field_name), str) else tuple(kept)
  return replace(output, **changes), tuple(warnings)


def removal_validation(validation: ValidationResult) -> dict | None:
  """The `validation` object stored with a kept report: its removal warnings only, None when nothing was removed."""
  removals = tuple(i for i in validation.warnings if i.code in (UNSUPPORTED_CLAIM_REMOVED, SECTION_EMPTIED_BY_REMOVAL))
  return ValidationResult(issues=removals).to_dict() if removals else None
