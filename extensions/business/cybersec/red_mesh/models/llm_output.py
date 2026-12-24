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
import unicodedata
from dataclasses import dataclass, field, replace
from typing import Any

from ..credential_redaction import _UNMASKED_PAIR, redact_credential_text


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
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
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
    return cls(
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
    )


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
  cve_summary: dict | None = None,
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
  cve_summary : dict | None
      The CVE summary as the LLM was given it. The CVEs its rows name are known to
      the hallucinated-CVE check; the claim check does not read them.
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
    issues.extend(_validate_narrative_against_findings(output, findings, cve_summary))

  return ValidationResult(issues=tuple(issues))


# ---------------------------------------------------------------------
# Narrative/data contradiction checks
# ---------------------------------------------------------------------


def _validate_narrative_against_findings(
  output: LlmReportSections,
  findings: list[dict],
  cve_summary: dict | None = None,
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
  # output (excluding background) must exist in the findings list
  # or in a row of the CVE summary.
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
  for row in (cve_summary or {}).get("possible") or []:
    finding_cves.update(str(top["cve_id"]).upper() for top in row["top"])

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
      f"{field_name} claims compromise or bypass ({clause.strip()[:120]!r}) but no certain finding on the "
      "same port or service supports it",
      field=field_name,
    )
    for field_name in _CLAIM_CHECKED_FIELDS
    for _, clause in _unsupported_claims(" ".join(_section_items(output, field_name)), certain)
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
      if not _COMPROMISE_RE.search(clause) or _NEGATED_COMPROMISE_RE.search(clause):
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

# Where a cut may start or end (`_removable_spans`). The claim check does not use these patterns.
_CLOSERS = "[\"'”’»)\\]*_`]*"
_POSSIBLE_END_RE = re.compile(r"(?<=[.!?…\"'”’»)\]*_`])\s+|\n\s*")
_STOP_RE = re.compile(rf"[.!?…]{_CLOSERS}$")
# simplicity: a fixed list; an unlisted short form before a capital letter, a digit or a lower-case word still ends
# the sentence. Revisit when a report shows one. Forms that can also end a sentence are in the two patterns below.
_SHORT_FORM_END_RE = re.compile(
  r"\b(?:(?:[a-z]\.)*[a-z]|nr|vs|vers?|approx|appr|ca|cf|incl|excl|esp|resp|figs?|sec|art|ch|vol|ed|al|mrs?|ms|dr|"
  r"prof|st|jr|sr|inc|ltd|corp|co|dept|est|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)"
  rf"\.{_CLOSERS}$", re.I)
_NUMBER_SIGN_END_RE = re.compile(rf"\bnos?\.{_CLOSERS}$", re.I)  # "host no. 4"; else the word "no"
# Ends a sentence only before a capital letter.
_MID_SENTENCE_END_RE = re.compile(rf"\b(?:etc|mgmt|srv|env|pp|ref|min|max)\.{_CLOSERS}$", re.I)
_LIST_NUMBER_RE = re.compile(r"(?<!\S)\(?\d+[.)](?!\S)")
# Markdown and wrapper marks, skipped by every look at a number or at what follows a stop.
_MARKS = r"\"'“”‘’«»()\[\]*_`~#"
# A number that opens a line or follows a stop. After "label:" a list starts at a wrapped number or at 1; any other
# bare number there is a count.
_LIST_NUMBER_END_RE = re.compile(
  rf"(?:(?:^[\s\-+•–—{_MARKS}]*|[.!?…]{_CLOSERS}\s+[{_MARKS}]*|[:;,]\s+[{_MARKS}]+)\d+|[:;,]\s+1)[.)][{_MARKS}]*$", re.M)
_NUMBER_START_RE = re.compile(rf"[\s{_MARKS}]*\d")
_TOKEN_RE = re.compile(r"\S*")
_MINUTES_END_RE = re.compile(rf"\d[{_MARKS}]*\s+[{_MARKS}]*min\.[{_MARKS}]*$", re.I)  # "5 min.", a unit
_LIST_MARKER_RE = re.compile(r"(?:[-*+•–—]|#+|\(?(?:\d{1,3}|[a-z])[.)])\s+", re.I)
_SENTENCE_START_RE = re.compile(rf"(?:{_LIST_MARKER_RE.pattern})?[{_MARKS}]*([^\W_])", re.I)
_OPENERS = "\"'“‘«([*_`"
# A sentence that opens with a mark, after a list marker or a short "Note:" lead.
_SENTENCE_WRAPPED_RE = re.compile(
  rf"(?:{_LIST_MARKER_RE.pattern})?(?:[^:.!?\n]{{0,80}}:\s+)?[{re.escape(_OPENERS)}]", re.I)
_PARTNER = {"“": "”", "‘": "’", "«": "»", "(": ")", "[": "]"}  # any other mark closes itself
# Brackets and double quotes are tracked by depth. A straight or curly apostrophe does not close one.
_PAIR_MARK_RE = re.compile(r"[()\[\]“”‘«»\"]|’(?!\w)")
_PAIR_OPENER = {")": "(", "]": "[", "”": "“", "’": "‘", "»": "«", '"': '"'}
_UNMASKED_PAIR_RE = re.compile(_UNMASKED_PAIR)
# A clock time, a ratio, IP:port or a dotted or local host:port. None of them is a user name and its password.
_NO_PASSWORD_RE = re.compile(
  r"\W*(?:[\d.-]+(?:T\d\d)?:[\d:.-]+Z?[.!?…]*|(?:(?:[\w-]+\.)+[a-z]{2,}|localhost):\d{1,5})(?:/\S*)?\W*", re.I)
_GLUED_MASK_RE = re.compile(r":\*\*\*(?![.,;:!?…*_`\"'”’)\]}]*(?:\s|$))")  # "***Spring2026" is not all mask
_ITEM_JOINT = "\x1f"  # whitespace to the masker, and not part of a report text


def _mask_credentials(output: LlmReportSections) -> LlmReportSections:
  """Mask every credential the masker recognises in the checked sections, before any text is split or cut.

  Items are masked joined, because the wording that marks a pair as a credential can sit in another item, and
  each line also alone, because a blank password shows only at the end of a text. A marked pair is masked
  wherever else it occurs. A stop before whitespace is not part of the password; one inside it is.
  """
  texts = {
    name: _ITEM_JOINT.join(item.replace(_ITEM_JOINT, " ") for item in _section_items(output, name))
    for name in _CLAIM_CHECKED_FIELDS
  }
  pairs = set()
  for text in texts.values():
    for word, mask in zip(text.split(), redact_credential_text(text).split()):  # a mask changes no whitespace
      pair = word.removesuffix(mask.rpartition("***")[2]).lstrip("\"'“‘([")
      if word == mask:
        continue
      # As masked, and without closing punctuation, which may belong to the sentence or to the password.
      for form in (pair, pair.rstrip(".,;:!?\"'”’")):
        secret = form.partition(":")[2]
        if secret and secret != "***":
          pairs.add(form)

  for pair in sorted(pairs, key=len, reverse=True):
    masked = pair.split(":", 1)[0] + ":***"
    found = re.compile(rf"(?<!\w){re.escape(pair)}(?!\w)")
    for name, text in texts.items():
      texts[name] = found.sub(lambda m: masked, text)

  def mask_line(line):  # the masker reads the heading "Default credentials:" as a user with a blank password
    return line[0] if re.search(r"credentials?:\s*$", line[0], re.I) else redact_credential_text(line[0])

  changes = {}
  for name, text in texts.items():
    text = re.sub(rf"[^\n{_ITEM_JOINT}]+", mask_line, redact_credential_text(text))
    if isinstance(getattr(output, name), str):
      changes[name] = text
    elif getattr(output, name):
      changes[name] = tuple(text.split(_ITEM_JOINT))
  return replace(output, **changes)


def _has_content(text: str) -> bool:
  """False for blank text, punctuation, bullets and bare list numbers."""
  return bool(re.search(r"[^\W_]", _LIST_NUMBER_RE.sub(" ", text)))


def _enclosed_spans(text: str) -> list[tuple[int, int]]:
  """The outermost bracketed or quoted stretches of `text`, in order. A mark that never closes opens none."""
  opened, spans = {}, []
  for mark in _PAIR_MARK_RE.finditer(text):
    char, end = mark[0], mark.start()
    positions = opened.get(_PAIR_OPENER.get(char))
    if positions:
      start = positions.pop()
      while spans and spans[-1][1] > start:
        start = min(start, spans.pop()[0])
      spans.append((start, end))
    elif char not in _PAIR_OPENER or char == '"' and not text[end - 1:end].isdigit():  # 3.5" is an inch mark
      opened.setdefault(char, []).append(end)
  return spans


def _closes_the_opening_mark(item: str, start: int, before_gap: str, end: int) -> bool:
  """True when the marks closing at `end` include the first partner of the mark the sentence opened with."""
  opening = _SENTENCE_WRAPPED_RE.match(item, start)
  if not opening:
    return False
  mark, after = opening[0][-1], opening.end()
  while item.startswith(mark, after):  # "**"
    after += 1
  at = item.find(_PARTNER.get(mark, mark), after, end)
  return at >= end - (len(before_gap) - len(before_gap.rstrip("\"'”’»)]*_`")))


def _removable_spans(item: str):
  """Yield `(start, end, next_start)` per sentence of one item.

  The check splits after every stop, which is harmless for finding a claim but would leave a piece of it when
  cutting. Here a stop followed by whitespace ends the sentence whatever comes next, except after a short form or
  a list number, inside brackets or quotes, or before bare punctuation. A Markdown table row is one unit. A closing mark between the stop and the
  whitespace ends it only before a capital letter or when it closes the mark the sentence opened with. A line break
  without a stop ends it before a capital letter, a list marker or after ":" or ";".
  """
  enclosed, group = _enclosed_spans(item), 0
  start, line_start = 0, len(item) - len(item.lstrip())
  for gap in _POSSIBLE_END_RE.finditer(item):
    before, after = item[max(start, gap.start() - 40):gap.start()], gap.end()  # the end is all the patterns need
    line_break, stop = "\n" in gap[0], _STOP_RE.search(before)
    row = item.startswith("|", line_start)
    if line_break:
      line_start, row = after, row or item.startswith("|", after)
    if not (line_break or stop) or row and not line_break:
      continue
    if not row and gap[0].count("\n") < 2:  # a table row's line break and a blank line always end the sentence
      while group < len(enclosed) and enclosed[group][1] < gap.start():
        group += 1
      if group < len(enclosed) and enclosed[group][0] < gap.start():
        continue
      if _SHORT_FORM_END_RE.search(before) or _LIST_NUMBER_END_RE.search(item, max(0, gap.start() - 40), gap.start()):
        continue
      next_start = _SENTENCE_START_RE.match(item, after)
      marker = _LIST_MARKER_RE.match(item, after)
      if not (next_start and next_start[1].isupper() or line_break and (marker or before.rstrip().endswith((":", ";")))):
        if not stop or not (  # not `the "Retry." message`
          before.endswith((".", "!", "?", "…")) or _closes_the_opening_mark(item, start, before, gap.start())
        ):
          continue
        number = _NUMBER_START_RE.match(item, after)
        if _MID_SENTENCE_END_RE.search(before) and (number or not _MINUTES_END_RE.search(before)):
          continue
        if number and _NUMBER_SIGN_END_RE.search(before):
          continue
        if not marker and all(unicodedata.category(c).startswith("P") for c in _TOKEN_RE.match(item, after)[0]):
          continue
    yield start, gap.start(), after
    start = after
  yield start, len(item), len(item)


def _claim_word_positions(text: str, certain: list[dict]) -> set[int]:
  """The positions, counted in words, of the claim wording the check rejects in `text`."""
  word_starts = [word.start() for word in re.finditer(r"\S+", text)]
  positions, done = set(), 0
  for span, clause in _unsupported_claims(text, certain):
    at = text.index(clause, max(span[0], done))
    done = at + len(clause)
    positions.update(bisect_right(word_starts, at + m.start()) - 1 for m in _COMPROMISE_RE.finditer(clause))
  return positions


def _quotable(sentence: str) -> str:
  """The text a warning stores for a removed sentence: none when a pair in it is not proven masked."""
  if _UNMASKED_PAIR_RE.search(sentence) or _GLUED_MASK_RE.search(sentence):
    return "Not quoted: the sentence may hold a credential."
  return sentence


def _cut_open_pairs(pieces: list[str], cut: list[bool]) -> None:
  """Mark for removal the pieces next to a cut that hold a pair nothing masked.

  Its password may end in the stop that split it from the claim, so the piece before a cut goes too unless it ends
  in a full stop, and the piece after a cut that ends in ":" goes too. A table row is a unit of its own.
  """
  def holds_pair(piece):
    if piece.lstrip().startswith("|"):
      return False
    return any(  # "credentials:" alone is not one
      pair["secret"] and not _NO_PASSWORD_RE.fullmatch(f"{pair['user']}:{pair['secret']}")
      for pair in _UNMASKED_PAIR_RE.finditer(piece))

  for i in reversed(range(len(pieces) - 1)):
    if cut[i + 1] and holds_pair(pieces[i]) and not pieces[i].rstrip().endswith("."):
      cut[i] = True
  for i in range(1, len(pieces)):
    if cut[i - 1] and pieces[i - 1].rstrip().endswith(":") and holds_pair(pieces[i]):
      cut[i] = True


def remove_unsupported_compromise_claims(
  output: LlmReportSections, findings: list[dict],
) -> tuple[LlmReportSections, tuple[ValidationIssue, ...]]:
  """Mask credentials, cut every sentence holding a rejected claim, and return the warnings that record the cuts.

  One pass over the text the check reads. A piece is cut when it holds the wording of a rejected clause; a
  clause the check accepts stays, also in the same check sentence. The check joins list items, so a rejected
  clause can span several. Joining the remaining
  items can form a new rejected sentence, so the caller validates again and repeats.
  """
  raw, output = output, _mask_credentials(output)
  certain = _certain_findings(findings)
  changes: dict[str, Any] = {}
  warnings: list[ValidationIssue] = []
  for field_name in _CLAIM_CHECKED_FIELDS:
    items = _section_items(output, field_name)
    text = " ".join(items)
    # The masker can take the stop after a password, which joins a claim to a sentence that backs it. So what the
    # check rejects before masking stays rejected. Masking changes no whitespace, so word positions still match.
    claimed = _claim_word_positions(text, certain)
    claimed |= _claim_word_positions(" ".join(_section_items(raw, field_name)), certain)
    if not claimed:
      continue
    kept, seen = [], 0  # `seen` counts the words before the piece
    for item in items:
      spans = list(_removable_spans(item))
      texts, cut = [item[start:next_start] for start, _, next_start in spans], []
      for start, end, _ in spans:
        words = item[start:end].split()
        first, seen = seen, seen + len(words)
        cut.append(any(first + i in claimed and _COMPROMISE_RE.search(word) for i, word in enumerate(words)))
      _cut_open_pairs(texts, cut)
      for (start, end, _), dropped in zip(spans, cut):
        if dropped:
          warnings.append(ValidationIssue(
            SEVERITY_WARNING, UNSUPPORTED_CLAIM_REMOVED, _quotable(" ".join(item[start:end].split())), field=field_name,
          ))
      pieces = [text for text, dropped in zip(texts, cut) if not dropped]
      if len(pieces) < len(spans):
        item = "".join(piece for piece in pieces if _has_content(piece)).strip()
      if _has_content(item):
        kept.append(item)
    if not kept:
      warnings.append(ValidationIssue(
        SEVERITY_WARNING, SECTION_EMPTIED_BY_REMOVAL,
        "The section is empty because every sentence in it was removed.",
        field=field_name,
      ))
    changes[field_name] = " ".join(kept) if isinstance(getattr(output, field_name), str) else tuple(kept)
  return replace(output, **changes), tuple(warnings)


def removal_validation(validation: ValidationResult) -> dict | None:
  """The `validation` object stored with a kept report: its removal warnings only, None when nothing was removed."""
  removals = tuple(i for i in validation.warnings if i.code in (UNSUPPORTED_CLAIM_REMOVED, SECTION_EMPTIED_BY_REMOVAL))
  return ValidationResult(issues=removals).to_dict() if removals else None
