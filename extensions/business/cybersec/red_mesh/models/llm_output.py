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
from dataclasses import dataclass, field, replace
from typing import Any

from ..credential_redaction import BAD_CHARS, _UNMASKED_PAIR, mask_report_object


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

# Only a letter or digit beside an ID makes it part of a longer word: "_" is emphasis or a file name.
_CVE_RE = re.compile(r"(?<![^\W_])CVE-\d{4}-\d{3,7}(?![^\W_])", re.I)
# In the input, an ID followed by "..." may be the start of a longer one that a length limit cut off.
_GIVEN_CVE_RE = re.compile(_CVE_RE.pattern + r"(?!\.\.\.|…)", re.I)
# A URL is matched whole, so that a CVE ID inside it is passed over: with a scheme, a markdown link target, a host
# name with a path, or a path alone.
_URL_OR_CVE_RE = re.compile(
  r"(?P<url>(?:(?<![\w+.-])[a-z][a-z0-9+.-]*://|(?<=\]\()|(?<![\w.-])(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?/|(?<![^\s(\[<])/(?=\w))"
  r"[^\s<>\"]+)|" + _CVE_RE.pattern, re.I)
# The text already says that a CVE is not established, just before it or just after it. "unverified CVE-..." after it
# speaks of the next CVE.
_CVE_NOUN = r"(?:(?:vulnerability|issue|flaw|weakness)\s+)?"
_HEDGED_BEFORE_RE = re.compile(rf"\b(?:unverified|unconfirmed|potential|possible)\s+{_CVE_NOUN}$", re.I)
_HEDGED_AFTER_RE = re.compile(
  r"\s*[\[(,:–—-]?\s*(?:(?:is|was|has|remains)\s+)?"
  rf"(?:(?:unverified|unconfirmed|not\s+(?:been\s+)?(?:verified|confirmed))\b(?!\s+{_CVE_NOUN}CVE-)"
  r"|(?:potential|possible)[\])])", re.I)

# RM-269 B: "compromised" / "bypass" claims need a certain finding on the same port or service.
_COMPROMISE_RE = re.compile(r"\b(compromis\w*|bypass\w*)", re.I)
# The words between a negation and the claim do not cross a comma or "and": "not patched and was compromised".
_GAP = r"(?:[^\w,;]+(?!and\b)\w+)"
_NEGATED_COMPROMISE_RE = re.compile(
  rf"\b(?:no\s+(?:evidence|indications?|signs?|proof)\s+(?:that|of){_GAP}{{0,6}}?"
  rf"|(?:not|no|never|without|cannot|can't|nor|neither|\w+n't){_GAP}{{0,3}}?)[^\w,;]+(?:compromis|bypass)"
  # Negated after the claim. "Was not detected" is left out: a compromise can go unnoticed.
  r"|\b(?:compromise|bypass)\s+(?:was|were|has been|is)\s+(?:not|never)\s+(?:observed|confirmed|achieved|demonstrated)\b",
  re.I)
# A closing quote or bracket after the stop stays with the sentence it closes.
_SENTENCE_SPLIT_RE = re.compile(
  r"(?<=[.!?…])\s+|(?<=[.!?…][\"'”’»)\]*_`])\s+|(?<=[.!?…][\"'”’»)\]*_`]{2})\s+|(?<=[.!?…][”»])(?=[A-Z])|\n+")
# Emphasis that reads as a negation and affirms the claim.
_AFFIRMING_RE = re.compile(
  r"\b(?:(?:no|without|beyond)\s+(?:(?:a|any|the\s+slightest)\s+)?doubt|(?:without|beyond)\s+(?:a\s+|any\s+)?question|"
  r"no\s+question\s+(?:that|but)|not\s+(?:only|just|merely|simply)|no\s+denying)\b", re.I)
# A contrast conjunction starts a new claim: "SSH is not compromised, but FTP is compromised".
_CLAUSE_SPLIT_RE = re.compile(r";|\b(?:but|while|whereas|however)\b|,\s*(?:yet|although|though)\b", re.I)
# Beside a negation, "and" or a comma before a subject of its own starts one too: "SSH was not compromised and FTP was
# compromised".
# Only there, or "it accepts default credentials and the host was compromised" would lose what backs it.
_NEW_SUBJECT_RE = re.compile(r"(?:\band\b|,)\s*(?=(?:(?!and\b)[\w-]+\s+){1,4}?(?:was|were|is|are|has|have)\b)", re.I)
_COORDINATE_RE = re.compile(r",|\band\b", re.I)
_PORT_RE = re.compile(r"\bport\s*(\d{1,5})\b|\b(\d{1,5})/(?:tcp|udp)\b", re.I)
_SERVICE_NAMES = ("ftp", "ssh", "telnet", "http", "https", "smtp", "smb", "rdp", "mysql", "postgres", "redis", "mongodb",
                  "vnc", "snmp", "ldap", "imap", "pop3", "dns", "couchdb", "elasticsearch", "memcached", "influxdb", "rsync")
# Services joined as one subject or object of the claim, "FTP and SSH were compromised": each needs its own finding.
_SERVICE = rf"\b(?:postgresql|{'|'.join(_SERVICE_NAMES)})\b(?:\s+(?:service|server)s?)?"
_JOINED = rf"{_SERVICE}(?:\s*(?:,\s*(?:and\s+)?|\band\s+|&\s*)(?:the\s+)?{_SERVICE})+"
# After a list that is the object: no verb of its own, or the last name is the subject of the next statement.
_NOT_A_SUBJECT = rf"(?!(?:\s*(?:,|and\b|&)\s*(?:the\s+)?{_SERVICE})*\s+(?:is|are|was|were|has|have|remains?)\b)"
_JOINED_CLAIM_RE = re.compile(
  rf"({_JOINED})(?:\s+(?:authentication|auth|logins?))?\s+(?:was|were|is|are|has been|have been)\s+(?:(?:\w+ly|also|both)\s+){{0,2}}(?:compromised|bypassed)\b"
  rf"|\b(?:compromised|bypassed)\s+(?:both\s+)?(?:the\s+)?({_JOINED}){_NOT_A_SUBJECT}", re.I)
# What a finding must say to back an access or compromise claim; "FTP without TLS" does not.
_ACCESS_CLAIM_SUPPORT_RE = re.compile(
  r"default credential|arbitrary credential|anonymous|unauthenticated|authentication bypass|auth bypass|"
  r"remote code execution|command execution|\brce\b|\bshell\b|compromis|takeover|full control|backdoor", re.I)
# Findings that say a service asks for no authentication. They back a statement that authentication is bypassed, and
# no statement that something was compromised.
_MISSING_AUTH_RE = re.compile(
  r"open relay|without auth|no authentication|null session|security type none|no password|trust authentication|"
  r"default community", re.I)
_AUTH_BYPASS_RE = re.compile(
  r"\bbypass\w*\s+(?:(?:the|any|its|all)\s+)?(?:\w+\s+)?(?:auth(?:entication)?|login)\b"
  r"|\b(?:auth(?:entication)?|login)\s+(?:(?:can|could)\s+be\s+|(?:is|was|were|has\s+been)\s+)?bypass", re.I)
# The sections the claim check reads, and so the only ones a claim is removed from.
_CLAIM_CHECKED_FIELDS = (
  "executive_headline", "overall_posture", "conclusion", "recommendation_summary", "attack_chain_narratives",
  "background_draft", "strategic_roadmap", "coverage_gaps", "out_of_scope",
)
# A risk is no claim that anything happened.
_RISK_RE = re.compile(
  r"\brisks?\s+of\s+(?:(?:a|an|the|being|further|full|system|host|account)\s+){0,2}(?:compromis|bypass)\w*", re.I)
# In advice, neither is preventing one. "Further" presupposes one, and "failed to prevent" states one.
_PREVENTION_RE = re.compile(
  r"(?<!\bfail to )(?<!\bfails to )(?<!\bfailed to )\b(?:prevent|avoid)(?:ing)?\s+"
  rf"(?:(?:(?:a|an|the|full|system|host|account|authentication|auth|{'|'.join(_SERVICE_NAMES)})\s+){{0,3}}"
  r"|(?:[\w-]+\s+){1,3}from\s+)(?:compromis|bypass)\w*", re.I)
# In a recommendation, what could happen is the reason for the advice. Only a possible compromise or bypass counts: in
# "could retry, and they bypassed it" the second part states one.
_POSSIBLE_CLAIM = (r"(?:(?:be|been|get|have)\s+(?:\w+ly\s+)?(?:compromised|bypassed)|compromis(?:e|es|ing)"
                   r"|bypass(?:es|ing)?)\b")
_POSSIBLE_RE = re.compile(
  rf"\b(?:could|might|may)\b(?:(?:\s+(?!(?:was|were|is|are|has|had|did|not)\b)[\w'-]+){{0,8}}?"
  rf"\s+(?:\w+-)?{_POSSIBLE_CLAIM})+", re.I)
# These speak of what to do, test or leave untested, so only a plain statement that it happened counts there: "was
# compromised" (not after "that" or "which", which describe the hosts to act on), "attackers bypassed",
# "bypass confirmed", "confirmed a bypass", or "Confirmed compromise" opening the text.
# simplicity: fixed wordings, so an unlisted statement stays in these sections. Revisit when a report shows one.
_STATEMENT_RE = re.compile(
  r"(?<!\bthat )(?<!\bwhich )(?<!\bwho )\b(?:was|were|is|are|has been|have been|had been|got|remains?)\s+"
  r"(?:(?:\w+ly|fully|already)\s+){0,2}(?:compromised|bypassed)\b"
  r"|\b(?:attackers?|we|scanner|tester|team)\s+(?:\w+ly\s+)?(?:compromised|bypassed)\b"
  r"|\b(?:compromise|bypass)(?:\s+(?:of|on)(?:\s+(?!(?:should|must|can|could|may|might|will|would|to|be)\b)[\w-]+){1,4})?"
  r"\s+(?:(?:was|has been|is)\s+)?(?:confirmed|achieved|observed|demonstrated|succeeded)\b"
  r"|(?:^\W*confirmed|\bconfirmed\s+(?:a|an|the)|\b(?:scan|scanner|testing|tester|assessment|team|we)\s+confirmed)"
  r"\s+(?:\w+\s+){0,2}(?:compromise|bypass)\b", re.I)
# What makes the statement after it a question, a condition or a possibility.
_SUPPOSED_RE = re.compile(r"\b(?:if|whether|how|when|once|unless|in case|assuming|may|might|could|would|should|must)\b", re.I)
_STATED_ONLY_FIELDS = ("strategic_roadmap", "coverage_gaps", "out_of_scope")
_BULLET_FIELDS = ("recommendation_summary", "strategic_roadmap")

# What a required section says when removal empties it: true of any report, with no finding facts.
_EMPTY_SECTION_TEXT = {
  "overall_posture": "The results of this assessment are set out in this report.",
  "recommendation_summary": "Review the results in this report and act on them according to their severity.",
  "conclusion": "Refer to the results in this report when planning the next steps.",
}

UNSUPPORTED_COMPROMISE_CLAIM = "unsupported_compromise_claim"
UNKNOWN_CVE = "hallucinated_cve"
UNSUPPORTED_CLAIM_REMOVED = "unsupported_claim_removed"
SECTION_EMPTIED_BY_REMOVAL = "section_emptied_by_removal"
SECTION_VALUE_DROPPED = "section_value_dropped"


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

  # Sections the model sent in a shape that could not be read; not part of the report.
  dropped_values: tuple[str, ...] = field(default=(), compare=False)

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
    dropped = []
    if not isinstance(raw_roadmap, dict):
      raw_roadmap, dropped = {}, ["strategic_roadmap"]
    def text(value):  # an invisible character must not split a claim or a password word
      return BAD_CHARS.sub("", str(value))

    def texts(value, field_name):
      if isinstance(value, str):  # a local model often writes a list section as one string
        return _string_items(mask_report_object(text(value)))  # masked whole: a split could part a password word
      items = _str_list(value)
      if value is not None and (not isinstance(value, (list, tuple)) or len(items) != len(value)):
        dropped.append(field_name)
      return tuple(text(item) for item in items)

    roadmap = {bucket: texts(raw_roadmap.get(bucket), "strategic_roadmap") for bucket in ROADMAP_BUCKETS}
    # Masked before anything reads it, so that no check, quote or cut ever holds a password.
    sections = cls(**mask_report_object(dict(
      executive_headline=text(d.get("executive_headline", "")),
      background_draft=text(d.get("background_draft", "")),
      overall_posture=text(d.get("overall_posture", "")),
      recommendation_summary=texts(d.get("recommendation_summary"), "recommendation_summary"),
      strategic_roadmap=roadmap,
      attack_chain_narratives=texts(d.get("attack_chain_narratives"), "attack_chain_narratives"),
      coverage_gaps=texts(d.get("coverage_gaps"), "coverage_gaps"),
      out_of_scope=texts(d.get("out_of_scope"), "out_of_scope"),
      conclusion=text(d.get("conclusion", "")),
      model=str(d.get("model", "")),
      generated_at=str(d.get("generated_at", "")),
      prompt_version=str(d.get("prompt_version", "")),
    )))
    return replace(sections, dropped_values=tuple(dict.fromkeys(dropped)))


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


_LIST_MARKER_RE = re.compile(r"\s*(?:[-*•‣◦]|\(?\d{1,2}[.)])\s+")
# A marker after a stop or a colon starts an item inside a line.
_INLINE_ITEM_RE = re.compile(r"(?<=[.;:!?])[ \t]+(?=(?:[-•‣◦]|\d{1,2}[.)])[ \t])")


def _string_items(value: str) -> tuple[str, ...]:
  """A string as list items: split on line breaks and list markers. A wrapped line stays with its item."""
  lines = [line for line in _INLINE_ITEM_RE.sub("\n", value).split("\n") if line.strip()]
  marked = any(_LIST_MARKER_RE.match(line) for line in lines)
  items: list[str] = []
  for line in lines:
    marker = _LIST_MARKER_RE.match(line)
    body = line[marker.end() if marker else 0:].strip()
    if items and not marker and (marked or body[:1].islower()):
      items[-1] = f"{items[-1]} {body}"
    else:
      items.append(body)
  return tuple(items)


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
  other_input: Any = None,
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
  other_input : Any
      What else the LLM was given, such as the scope text. A CVE written there is known too.
  required_sections : tuple[str, ...]
      Section names that, if empty, produce an error-severity
      issue (forcing an LLM retry). Defaults to the three sections
      that the PDF cannot render placeholders for cleanly.

  Returns
  -------
  ValidationResult
  """
  issues: list[ValidationIssue] = [
    ValidationIssue(SEVERITY_WARNING, SECTION_VALUE_DROPPED,
                    "The model sent a value that is not text; it was left out.", field=name)
    for name in output.dropped_values
  ]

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
    issues.extend(_validate_narrative_against_findings(output, findings, cve_summary, other_input))

  return ValidationResult(issues=tuple(issues))


# ---------------------------------------------------------------------
# Narrative/data contradiction checks
# ---------------------------------------------------------------------


def _validate_narrative_against_findings(
  output: LlmReportSections,
  findings: list[dict],
  cve_summary: dict | None = None,
  other_input: Any = None,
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

  # Hallucinated-CVE check: every CVE id mentioned in any section of
  # the LLM output must stand somewhere in what the LLM was given.
  llm_cves = {
    cve.upper()
    for field_name in _CLAIM_CHECKED_FIELDS
    for item in _section_items(output, field_name)
    for cve in _CVE_RE.findall(item)
  }

  for cve in sorted(llm_cves - _known_cves(findings, cve_summary, other_input)):
    out.append(ValidationIssue(
      SEVERITY_ERROR, UNKNOWN_CVE,
      f"LLM output references {cve} but no such CVE is in the findings input",
      field="/".join(_CLAIM_CHECKED_FIELDS),
    ))

  out.extend(_unsupported_compromise_claims(output, findings))
  return out


def _finding_cves(finding) -> set[str]:
  """The CVE ids of one finding, from its list (Phase 1 schema) and its title (legacy)."""
  if not isinstance(finding, dict):
    return set()
  cves = {cve.upper() for cve in finding.get("cve", []) or [] if isinstance(cve, str)}
  title = finding.get("title", "")
  if isinstance(title, str):
    cves.update(cve.upper() for cve in _GIVEN_CVE_RE.findall(title))
  return cves


def _cves_in(value: Any, pattern: re.Pattern = _CVE_RE) -> set[str]:
  """The CVE ids written anywhere in a text, a list or a dict."""
  if isinstance(value, str):
    return {cve.upper() for cve in pattern.findall(value)}
  if isinstance(value, dict):
    value = value.values()
  elif not isinstance(value, (list, tuple)):
    return set()
  return set().union(*(_cves_in(item, pattern) for item in value))


def _known_cves(findings: list[dict] | None, cve_summary: dict | None, other_input: Any) -> set[str]:
  return _summary_cves(cve_summary) | _cves_in([findings or [], other_input], _GIVEN_CVE_RE)


def _summary_cves(cve_summary: dict | None) -> set[str]:
  """The CVE ids the summary names, all of them of status `possible`."""
  return {str(top["cve_id"]).upper() for row in (cve_summary or {}).get("possible") or [] for top in row["top"]}


def label_unverified_cves(
  output: LlmReportSections, findings: list[dict], cve_summary: dict | None,
) -> LlmReportSections:
  """Mark each possible CVE the text names as unverified, unless the text beside it already says so.

  Possible: named by the summary or a tentative finding, and by no finding of a firmer confidence.
  """
  possible, confirmed = _summary_cves(cve_summary), set()
  for f in findings:
    tentative = str(f.get("confidence", "")).lower() == "tentative"
    # anything a tentative finding names is possible; a firmer one confirms only its own CVEs
    if tentative:
      possible.update(_cves_in(f, _GIVEN_CVE_RE))
    else:
      confirmed.update(_finding_cves(f))
  possible -= confirmed

  def mark(m):
    if m["url"]:
      return m[0]
    before = m.string[max(0, m.start() - 200):m.start()]
    if (m[0].upper() not in possible or _HEDGED_BEFORE_RE.search(before)
        or _HEDGED_AFTER_RE.match(m.string, m.end())):
      return m[0]
    # inside parentheses the word goes first, so that no parentheses nest and each CVE of a list keeps its own
    return f"unverified {m[0]}" if re.search(r"\([^()]*$", before) else f"{m[0]} (unverified)"

  def label(text):
    return _URL_OR_CVE_RE.sub(mark, text)

  changes: dict[str, Any] = {}
  for field_name in _CLAIM_CHECKED_FIELDS:
    value = getattr(output, field_name)
    if isinstance(value, str):
      changes[field_name] = label(value)
    elif isinstance(value, dict):
      changes[field_name] = {bucket: tuple(map(label, items)) for bucket, items in value.items()}
    else:
      changes[field_name] = tuple(map(label, value))
  return replace(output, **changes)


def _unsupported_compromise_claims(output: LlmReportSections, findings: list[dict]) -> list[ValidationIssue]:
  """Errors for a "compromised"/"bypass" sentence no certain finding on the same port or service backs.

  A sentence naming neither a port nor a service cannot be backed. Negated wording ("not compromised") passes.
  Each unit of `_field_units` is read alone, so text in one of them does not back a claim in another.
  """
  certain = _certain_findings(findings)
  return [
    ValidationIssue(
      SEVERITY_ERROR, UNSUPPORTED_COMPROMISE_CLAIM,
      f"{field_name} claims compromise or bypass ({_quotable(clause.strip(), withheld)[:120]!r}) but no certain "
      "finding on the same port or service supports it",
      field=field_name,
    )
    for field_name in _CLAIM_CHECKED_FIELDS
    # read once per section: once per claim would be quadratic
    for withheld in [_may_hold_credential(" ".join(_section_items(output, field_name)))]
    for _, _, unit in _field_units(output, field_name)
    for clause in [_rejected_clause(unit, certain, field_name)] if clause is not None
  ]


def _certain_findings(findings: list[dict] | None) -> list[dict]:
  return [f for f in findings or [] if isinstance(f, dict) and str(f.get("confidence", "")).lower() == "certain"]


def _section_items(output: LlmReportSections, field_name: str) -> tuple[str, ...]:
  value = getattr(output, field_name)
  if isinstance(value, dict):
    return tuple(item for bucket in ROADMAP_BUCKETS for item in value.get(bucket, ()))
  if isinstance(value, str):
    return (value,)
  return tuple(value or ())


def _rejected_clause(unit: str, certain: list[dict], field_name: str) -> str | None:
  """The first clause of `unit` the check rejects, or None.

  Each sentence and unwrapped line is read alone, so a neighbour cannot back or negate a claim. The whole unit is
  read as well, so a wrong split cannot hide a port the unit names.
  """
  sentences = _SENTENCE_SPLIT_RE.split(_WRAP_RE.sub(lambda m: (m.group(1) or "") + " ", unit))
  for piece in (*sentences, " ".join(unit.split())):
    for clause in (part for whole in _CLAUSE_SPLIT_RE.split(piece)
                   for part in (_NEW_SUBJECT_RE.split(whole) if _is_negated(whole) else (whole,))):
      claimed = _RISK_RE.sub("risk", clause)
      if field_name in _BULLET_FIELDS:
        claimed = _PREVENTION_RE.sub("prevention", claimed)
      if field_name == "recommendation_summary":
        claimed = _POSSIBLE_RE.sub("possibility", claimed)
      if not _COMPROMISE_RE.search(claimed) or _is_negated(clause):
        continue
      if field_name in _STATED_ONLY_FIELDS and not _plainly_stated(clause):
        continue
      if not all(_claim_is_backed(part, certain) for part in (clause, *_claim_parts(clause, claimed))):
        return clause
  return None


def _is_negated(clause: str) -> bool:
  return bool(_NEGATED_COMPROMISE_RE.search(_AFFIRMING_RE.sub(",", clause)))


def _plainly_stated(clause: str) -> bool:
  statement = _STATEMENT_RE.search(clause.strip())
  return bool(statement) and not _SUPPOSED_RE.search(clause.strip()[:statement.start()])


def _named_services(text: str) -> set[str]:
  lowered = text.lower()
  services = {n for n in _SERVICE_NAMES if re.search(rf"\b{n}\b", lowered)}
  if "postgresql" in lowered:
    services.add("postgres")
  return services


def _claim_parts(clause: str, claimed: str) -> list[str]:
  """The parts of `clause` between commas and "and" that claim something and name their own port or service. Each
  needs its own backing besides the clause's, so a finding on one service does not back a claim about another."""
  kind = " authentication bypass" if _AUTH_BYPASS_RE.search(clause) else ""
  joined = [name + kind for m in _JOINED_CLAIM_RE.finditer(re.sub(r"[*_`]+", "", claimed)) for name in _named_services(m[1] or m[2])]
  return joined + [part for part in _COORDINATE_RE.split(claimed)
                   if _COMPROMISE_RE.search(part) and (_PORT_RE.search(part) or _named_services(part))]


def _claim_is_backed(clause: str, certain: list[dict]) -> bool:
  ports = {m.group(1) or m.group(2) for m in _PORT_RE.finditer(clause)}
  lowered = clause.lower()
  services = _named_services(clause)
  auth_only = bool(_AUTH_BYPASS_RE.search(clause)) and "compromis" not in lowered

  def backs(f):
    title = str(f.get("title", "")).lower()
    said = f"{title} {f.get('description', '')}"
    if not (_ACCESS_CLAIM_SUPPORT_RE.search(said) or auth_only and _MISSING_AUTH_RE.search(said)):
      return False
    asset_ports = {str(a.get("port")) for a in f.get("affected_assets") or [] if isinstance(a, dict)}
    if ports:  # a named port must match; the service name alone cannot back another port
      return bool(ports & asset_ports)
    return any(re.search(rf"\b{n}{'(?:ql)?' if n == 'postgres' else ''}\b", title) for n in services)

  return any(backs(f) for f in certain)


# ---------------------------------------------------------------------
# Removal of unsupported claims and unknown CVEs
# ---------------------------------------------------------------------

# Removal drops whole units: a list item (with its indented lines), an entry of an inline numbered list, a table row,
# a heading, or a sentence of a plain paragraph. A paragraph is cut only at a certain sentence end (`_sentences`), so
# at any other stop or line break more is removed with a claim. The check reads the same units, each on its own.
_STRUCTURED_LINE_RE = re.compile(r"\s*(?:[-*+–—]\s|[•‣◦]|\||#{1,6}\s|[*_]{0,2}\(?(?:\d{1,3}|[a-z])[.)][*_]{0,2}\s)")
_ONE_LINE_RE = re.compile(r"\s*(?:\||#{1,6}\s)")  # a table row and a heading do not go on in the next line
_WRAPPABLE_RE = re.compile(r"\s*(?:[-–—]|\d{1,3}[.)])\s")  # a wrapped line may open with a dash or a number
_TITLE_RE = re.compile(r"\s*(?:#{1,6}\s.*|\*\*(?![^*\n]*[.!?][\"'”’»)]*\*\*)[^*\n]+\*\*:?\s*)$")  # a heading, or a line in bold only
# An entry number of an inline list, "1." or "(1)".
_ENTRY_RE = re.compile(r"(?<!\S)[*_]{0,2}\(?(\d{1,2})[.)][*_]{0,2}(?=\s)")
_CLOSERS = "[\"'”’»)\\]*_`]*"
_OPENERS = "\"'“‘«(\\[*_`"
# A stop, then a space and what can open a sentence: a capital or a digit, with or without opening marks.
_STOP_RE = re.compile(rf"[.!?]{_CLOSERS}\s+(?=[{_OPENERS}]*(\w))")
# The word before a stop that certainly ends its sentence: a number, a version, an address, a code or a dotted name.
_SURE_TOKEN_RE = re.compile(
  r"\d+(?:[.:/-]\d+)*%?|\d+/(?:tcp|udp)|\d+(?:\.\d+)+[a-z]\d*"
  r"|[\w./-]*[A-Za-z_/-]\d+(?:\.\d+)+[a-z]?\d*|[A-Z]{2,}(?:[-/v]\d+(?:\.\d+)*)+"
  r"|(?:https?://)?[\w./-]*\.[A-Za-z][\w-]+(?::\d+)?")
_LAST_WORD_RE = re.compile(r"(?:^|[-/])([^\W\d_]{2,})$")
# Short forms of four letters or more, English and Romanian, so their stop may not end a sentence.
# simplicity: a fixed list; an unlisted one before a capital letter is cut there. Revisit when a report shows one.
_SHORT_FORMS = frozenset((
  "appr", "approx", "aprox", "auth", "corp", "dept", "excl", "figs", "incl", "mgmt", "misc", "prof", "resp", "sect",
  "sept", "univ", "vers", "alin"))
# Also words that paths and account names use: before a capital letter their stop may not end a sentence.
_BEFORE_CAPITAL_SHORT_FORM_RE = re.compile(rf"(?<![\w./-])(?:admin|config|assoc){_CLOSERS}$", re.I)
# The short ones, which also keep a sentence open across a blank line. Other short words may end a paragraph.
_TINY_SHORT_FORMS = frozenset(("al", "ca", "cf", "no", "nr", "str", "vs"))
# Three-letter short forms that may stand before what they cite, read only beside a CVE ID.
# simplicity: a fixed list; after an unlisted one the words before a removed CVE sentence stay. Revisit when a report
# shows one.
_CITING_SHORT_FORMS = frozenset(("fig", "max", "min", "ref", "sec", "ver"))
_PAIRED_MARKS = (("\\(", "\\)"), ("\\[", "\\]"), ("“", "”"), ("«", "»"), (r"(?<!\w)['‘](?=[\w\"“(\[*_`])", r"(?<=[^\s(\[])['’](?!\w)"))
# A sentence that opens like this speaks of the one before it, so it goes when that one goes.
_POINTS_BACK_RE = re.compile(
  # "It is worth noting that SMB ..." opens a remark of its own.
  r"\W*(?!it is (?:also )?(?:worth (?:noting|mentioning)|important to note|clear|evident) that (?!(?:this|these|those|it|they)\b))(?!it is possible to\b)"
  r"(?:as a result|as such|consequently|therefore|thus|hence|"
  r"(?:this|these|that|those|it)\s+(?:also\b|(?:\w+\s+)?(?:is|are|was|were|means|indicates|suggests|allows|makes|"
  r"increases|compounds|poses|represents|highlights|exposes|leaves|enables|creates|could|can|may|might|would|will|"
  r"remains?)\b))", re.I)
_JOINING = (r"(?:,|\b(?i:a|an|the|of|to|and|or|via|with|by|on|in|for|from|through|is|are|was|were|be|been|has|have|had|"
            r"its|their|as|at|into|de|la|în|cu|și|sau|prin|pe|din)\b)")
# A line break is a wrap when the next line starts in lower case, or this one ends in a comma or a joining word.
# Any other break ends a sentence, so one line does not back a claim on the next.
# A run of spaces is read once, from its start: a try at each of its positions is quadratic.
_WRAP_RE = re.compile(rf"({_JOINING})[ \t]*\n\s*|(?<![.!?…:; \t])[ \t]*\n[ \t]*(?=[a-z])")
_OPEN_END_RE = re.compile(rf"{_JOINING}\s*$")
# Across items only a joining word shows that a sentence goes on.
_NEXT_ITEM_RE = re.compile(r"\s*(?:and|or|but|to|by|which|that|with|via|of)\b")
_STOPPED_RE = re.compile(rf"[.!?…:;]{_CLOSERS}$")
_PAIR_SHAPE_RE = re.compile(_UNMASKED_PAIR)
_STOP_CONTEXT_CHARS = 256
# "... root:***. Then bypass it": the second half is no sentence of its own, so no hidden password ends one here.
_GOES_ON_RE = re.compile(r"then\b[^.!?\n]{0,40}?\b(?:it|them)\b", re.I)
_ENDS_IN_MASK_RE = re.compile(r"\*\*\*[\"'”’»)\]*_`]{0,4}$")
_PASSWORD_WORD_RE = re.compile(r"\b(?:passw(?:or)?d|pwd|passphrase)\b", re.I)


def _quotable(sentence: str, withheld: bool = False) -> str:
  """The text a warning or an error stores: none when it, or what `withheld` was read from, may hold a credential."""
  if withheld or _may_hold_credential(sentence):
    return "Not quoted: the sentence may hold a credential."
  return sentence


def _may_hold_credential(text: str) -> bool:
  return bool("***" in text or _PAIR_SHAPE_RE.search(text) or _PASSWORD_WORD_RE.search(text))


def _has_content(text: str) -> bool:
  """False for blank text, punctuation, bullets and bare list numbers."""
  return bool(re.search(r"[^\W_]", re.sub(r"(?<!\S)\(?\d+[.)](?!\S)", " ", re.sub(r"[*_`]", "", text))))


def _continues(unit: str, line: str) -> bool:
  """True when `line` is a wrapped part of `unit`: any plain line of a paragraph, only an indented one of a list
  item, and none of a table row or heading. A line opening with a dash or a number is wrapped only when the line
  before it is unfinished, and is neither an item nor a title. A title in bold is a heading: it starts after a
  finished line, and only a lower-case line goes on from it."""
  before = unit.rsplit("\n", 1)[-1].rstrip()
  if _ONE_LINE_RE.match(unit) or _TITLE_RE.match(unit) and not line.lstrip()[:1].islower():
    return False
  if _TITLE_RE.match(line) and _STOPPED_RE.search(before):
    return False
  if _STRUCTURED_LINE_RE.match(line):
    return bool(_WRAPPABLE_RE.match(line)) and not (
      _STRUCTURED_LINE_RE.match(before) or _TITLE_RE.match(before) or _STOPPED_RE.search(before))
  return line[:1].isspace() or not _STRUCTURED_LINE_RE.match(unit)


def _blocks(item: str) -> list[list[str]]:
  """`[separator_before, text]` for each paragraph, list item, table row and heading of one item."""
  blocks: list[list[str]] = []
  gap = ""
  for line in item.split("\n"):
    if not line.strip():
      gap += "\n"
    elif blocks and not gap and _continues(blocks[-1][1], line):
      blocks[-1][1] += "\n" + line
    else:
      blocks.append([gap + "\n" if blocks else "", line])
      gap = ""
  return blocks


def _split_at(text: str, cuts):
  """Yield `(separator_before, piece)` for `text` cut at `(end_of_piece, start_of_next)` positions."""
  start, gap = 0, ""
  for end, following in cuts:
    yield gap, text[start:end]
    gap, start = text[end:following], following
  yield gap, text[start:]


def _entry_cuts(block: str) -> list[tuple[int, int]]:
  """Where the entries of an inline numbered list begin. They count up from 1, and each follows punctuation, so a
  number that ends a sentence is not one."""
  cuts, number = [], 1
  for entry in _ENTRY_RE.finditer(block):
    before = block[:entry.start()].rstrip()
    if int(entry.group(1)) != number or before and not re.search(
        rf"[{':.!?' if number == 1 else '.!?;,:'}]{_CLOSERS}$", before):
      continue
    cuts.append((len(before), entry.start()))
    number += 1
  return [cut for cut in cuts if cut[1]] if number > 2 else []


def _sure_end(before: str) -> bool:
  """True when the word that ends `before` shows that the stop after it ends a sentence.

  A hidden password does: the masker keeps the stop that ended its sentence.

  A short capitalised word, single letters with dots and a listed short form may be an abbreviation. A number that
  opens a line or follows punctuation is a list marker.
  """
  if _ENDS_IN_MASK_RE.search(before):
    return True
  last = re.search(r"\S*$", before)
  token = last.group().rstrip("\"'”’»)]*_`").lstrip(_OPENERS)
  if _SURE_TOKEN_RE.fullmatch(token):
    lead = before[:last.start()].rstrip(" \t\"'”’»)]*_`")
    return not (token.isdigit() and (not lead or lead[-1] in ":;,.!?\n"))
  word = _LAST_WORD_RE.search(token)
  if not word or any(mark in token for mark in ":@*."):
    return False
  word = word.group(1)
  return word.isupper() or (len(word) >= 4 and word.lower() not in _SHORT_FORMS
                            and not (word.istitle() and len(word) <= 5))


def _ends_before_cve(before: str) -> bool:
  """True for a plain word of three characters or more that does not cite what follows it."""
  word = re.search(r"(?<!\S)[^\w\s]*(\w{3,})[^\w\s]*$", before)  # whatever punctuation is around it
  return bool(word) and word[1].strip("_").lower() not in _SHORT_FORMS | _CITING_SHORT_FORMS


def _sentences(paragraph: str):
  """Yield `(separator_before, text)` per sentence, cut only at certain ends, outside quotes, brackets, code and
  bold."""
  cuts, counted, counts = [], 0, [0] * (4 + 2 * len(_PAIRED_MARKS))
  # With a CVE to judge and no compromise claim to keep whole, a short word such as "lab." may end a sentence too.
  names_cve = bool(_CVE_RE.search(paragraph)) and not _COMPROMISE_RE.search(paragraph)
  for stop in () if '""' in paragraph else _STOP_RE.finditer(paragraph):
    if not (stop.group(1).isupper() or stop.group(1).isdigit()):
      continue
    # The words before the stop: reading the whole paragraph at every stop is quadratic.
    before = paragraph[max(0, stop.start() - _STOP_CONTEXT_CHARS):stop.start()]
    if _ENDS_IN_MASK_RE.search(before) and _GOES_ON_RE.match(paragraph, stop.end()):
      continue
    if not (_sure_end(before) or names_cve and _ends_before_cve(before)) or stop.group(1).isupper() and _BEFORE_CAPITAL_SHORT_FORM_RE.search(before):
      continue
    end = len(paragraph[:stop.end()].rstrip())
    # The marks of the sentence so far, counted over what is new since the last stop, for the same reason.
    counts = [total + new for total, new in zip(counts, _mark_counts(paragraph[counted:end]))]
    counted = end
    quotes, plain_quotes, ticks, bold, *paired = counts
    # a quote after a digit may be an inch mark, so the count must be even both with and without it
    if quotes % 2 or plain_quotes % 2 or ticks % 2 or bold % 2 or paired[::2] != paired[1::2]:
      continue
    cuts.append((end, stop.end()))
    counted, counts = stop.end(), [0] * len(counts)
  return _split_at(paragraph, cuts)


def _mark_counts(text: str) -> list[int]:
  """Quotes, code and bold marks, then each opening and closing mark of `_PAIRED_MARKS`."""
  return [
    text.count('"'), len(re.findall(r'(?<!\d)"', text)), text.count("`"),
    text.replace("***", "").count("**"),  # inside code or bold, `***` is a mask
    *(len(re.findall(mark, text)) for pair in _PAIRED_MARKS for mark in pair),
  ]


def _units(item: str, cut_sentences: bool):
  """Yield `(separator_before, text)` for each removable unit of one item."""
  for separator, block in _blocks(item):
    for entry_gap, entry in _split_at(block, [] if _ONE_LINE_RE.match(block) else _entry_cuts(block)):
      if cut_sentences and not _STRUCTURED_LINE_RE.match(entry):
        for gap, text in _sentences(entry):
          yield gap or entry_gap or separator, text
      else:
        yield entry_gap or separator, entry


def _field_units(output: LlmReportSections, field_name: str) -> list[tuple[int, str, str]]:
  """`(item_index, separator_before, text)` for each unit of one section. Recommendations are bullets and are not
  cut into sentences."""
  return [(index, separator, text)
          for index, item in enumerate(_section_items(output, field_name))
          for separator, text in _units(item, field_name not in _BULLET_FIELDS)]


def _introduces(text: str) -> bool:
  """True for a title and for a lead-in that ends with a colon or names what follows."""
  return bool(_TITLE_RE.match(text) or re.search(r"(?::|\b(?:following|below)\.)[ *_`]*$", text))


def _open_before_blank_line(text: str) -> bool:
  """True when a blank line after `text` may fall inside its sentence: no stop, or the stop of an abbreviation."""
  text = text.rstrip()
  if not _STOPPED_RE.search(text):
    return True
  last = re.search(rf"([^\W\d_]+(?:\.[^\W\d_]+)*)\.{_CLOSERS}$", text)
  word = last.group(1) if last else ""
  return bool(word) and (word.lower() in _SHORT_FORMS | _TINY_SHORT_FORMS
                         or word.istitle() and len(word) <= 5 or re.fullmatch(r"(?:\w\.)+\w", word) is not None)


def _under(lead: str, text: str) -> bool:
  """True when the list line `text` belongs to `lead`. A list item takes deeper items, and one that introduces a
  list also items of another kind, not its siblings; a heading ends every list."""
  marker, lead_marker = _STRUCTURED_LINE_RE.match(text), _STRUCTURED_LINE_RE.match(lead)
  if not marker or _TITLE_RE.match(text):
    return False
  if not lead_marker or _TITLE_RE.match(lead):
    return True
  if len(text) - len(text.lstrip()) > len(lead) - len(lead.lstrip()):
    return True
  kind, lead_kind = (re.sub(r"\d+|\b[a-z]\b", "1", m.group()).strip() for m in (marker, lead_marker))
  return kind != lead_kind and _introduces(lead)


def _spread_cuts(units: list[tuple[int, str, str]], cut: list[bool]) -> None:
  """Extend the cuts to the units that share a sentence with a cut one, to what a cut lead-in or heading introduces,
  to the items nested under a cut one, to a sentence that points back at a cut one, and to a lead-in left with
  nothing to introduce."""
  for i in (*range(1, len(units)), *range(len(units) - 1, 0, -1)):
    (item, separator, text), (previous_item, _, previous) = units[i], units[i - 1]
    if item != previous_item:
      runs_on = _NEXT_ITEM_RE.match(text)
    elif "\n\n" in separator:  # a blank line can fall inside a sentence
      if not (_ONE_LINE_RE.match(previous) or _STRUCTURED_LINE_RE.match(text)) and (
          text.lstrip()[:1].islower() or _OPEN_END_RE.search(previous)
          or not _STRUCTURED_LINE_RE.match(previous) and _STOPPED_RE.search(previous.rstrip())
          and _open_before_blank_line(previous)):
        cut[i] = cut[i - 1] = cut[i] or cut[i - 1]
      continue
    else:  # a lower-case line may be the rest of the one above it, also when it opens like a list item
      marker = _STRUCTURED_LINE_RE.match(text)
      runs_on = (separator == "\n" and not (marker and _STRUCTURED_LINE_RE.match(previous))
                 and not _ONE_LINE_RE.match(previous) and text[marker.end() if marker else 0:].lstrip()[:1].islower())
    if runs_on and not _STOPPED_RE.search(previous.rstrip().replace(":***", "")):
      cut[i] = cut[i - 1] = cut[i] or cut[i - 1]
  lead = None
  for i, (item, separator, text) in enumerate(units):
    if lead and _under(lead, text):
      cut[i] = True
    else:
      lead = None
    if i and cut[i - 1] and not cut[i]:
      previous_item, _, previous = units[i - 1]
      same = item == previous_item
      structured = _STRUCTURED_LINE_RE.match(text)
      unfinished = same and not structured and not _ONE_LINE_RE.match(previous) and not _STOPPED_RE.search(previous.rstrip())
      cut[i] = bool(
        # an unmarked line under an unfinished list item, or after a blank line, may be the rest of it
        unfinished and ("\n\n" in separator or separator == "\n" and _STRUCTURED_LINE_RE.match(previous))
        or same and not structured and _introduces(previous)  # the line a title or lead-in introduces
        or _POINTS_BACK_RE.match(re.sub(r"[*_`]", "", text)))
    if cut[i] and (_introduces(text) or _STRUCTURED_LINE_RE.match(text)):
      lead = lead or text
  for i in range(len(units) - 1, -1, -1):
    item, _, text = units[i]
    if cut[i] or not _introduces(text):
      continue
    below = []
    for j in range(i + 1, len(units)):
      other, _, line = units[j]
      if other != item or line.lstrip().startswith("#") or _TITLE_RE.match(line) and not text.lstrip().startswith("#"):
        break
      if not (_TITLE_RE.match(text) or j == i + 1 or _under(text, line)):
        break
      below.append(cut[j])
    cut[i] = bool(below) and all(below)


def _severity_headline(findings: list[dict]) -> str:
  """The headline when removal empties it. The highest severity stays true when the input was cut to fit."""
  given = {str(f.get("severity", "")).upper() for f in findings if isinstance(f, dict)}
  for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
    if severity in given:
      return f"The highest severity among the findings in this report is {severity}."
  return _EMPTY_SECTION_TEXT["overall_posture"]


def remove_unsupported_compromise_claims(
  output: LlmReportSections, findings: list[dict], cve_summary: dict | None = None, other_input: Any = None,
) -> tuple[LlmReportSections, tuple[ValidationIssue, ...]]:
  """Drop every unit holding a rejected claim or a CVE the model was not given, and return the warnings that record
  the cuts.

  One pass: units that become neighbours can form one unit the check rejects, so the caller validates again and
  repeats.
  """
  certain = _certain_findings(findings)
  known = _known_cves(findings, cve_summary, other_input)
  changes: dict[str, Any] = {}
  warnings: list[ValidationIssue] = []
  for field_name in _CLAIM_CHECKED_FIELDS:
    items = _section_items(output, field_name)
    units = _field_units(output, field_name)
    cut = [_rejected_clause(text, certain, field_name) is not None or not _cves_in(text) <= known
           for _, _, text in units]
    if not any(cut):
      continue
    _spread_cuts(units, cut)

    kept, kept_at = [], set()
    for index, item in enumerate(items):
      mine = [(separator, text, dropped) for (at, separator, text), dropped in zip(units, cut) if at == index]
      warnings.extend(
        ValidationIssue(SEVERITY_WARNING, UNSUPPORTED_CLAIM_REMOVED, _quotable(" ".join(text.split())), field=field_name)
        for _, text, dropped in mine if dropped)
      if any(dropped for _, _, dropped in mine):
        item, gap = "", ""
        for separator, text, dropped in mine:
          gap = max(separator, gap, key=lambda s: s.count("\n"))  # a paragraph break outlives a removed sentence
          if not dropped and _has_content(text):
            item, gap = item + gap + text, ""
        item = item.strip()
      if _has_content(item):
        kept.append(item)
        kept_at.add(index)
    if not kept:
      warnings.append(ValidationIssue(
        SEVERITY_WARNING, SECTION_EMPTIED_BY_REMOVAL,
        "Every sentence in the section was removed.",
        field=field_name,
      ))
      if field_name in _EMPTY_SECTION_TEXT:  # a required section: a report is not lost to the claim rule
        kept = [_EMPTY_SECTION_TEXT[field_name]]
      elif field_name == "executive_headline":
        kept = [_severity_headline(findings)]
    value = getattr(output, field_name)
    if isinstance(value, dict):  # each bucket keeps what is left of its own entries
      remaining, at = iter(kept), 0
      changes[field_name] = {}
      for bucket in ROADMAP_BUCKETS:
        end = at + len(value.get(bucket, ()))
        changes[field_name][bucket] = tuple(next(remaining) for index in range(at, end) if index in kept_at)
        at = end
    else:
      changes[field_name] = " ".join(kept) if isinstance(value, str) else tuple(kept)
  return replace(output, **changes), tuple(warnings)


def removal_validation(validation: ValidationResult) -> dict | None:
  """The `validation` object stored with a kept report: its removal warnings only, None when nothing was removed."""
  removals = tuple(i for i in validation.warnings if i.code in (UNSUPPORTED_CLAIM_REMOVED, SECTION_EMPTIED_BY_REMOVAL,
                                                               SECTION_VALUE_DROPPED))
  return ValidationResult(issues=removals).to_dict() if removals else None
