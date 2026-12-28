"""Phase 4 PR-4.1 — LlmReportSections schema + validator tests.

Coverage:
  - Default construction yields empty sections; round-trip clean.
  - from_dict tolerates partial / malformed input shapes.
  - Required-section emptiness produces error-severity issues.
  - Length caps produce warning-severity issues (truncation
    happens at render time; LLM not retried for warnings).
  - Roadmap shape validation.
  - Narrative/data contradiction:
      "clean posture" claim with HIGH/CRITICAL findings → error
      LLM output naming a CVE not in findings → error
  - ValidationResult.ok / .errors / .warnings bookkeeping.
"""
from __future__ import annotations

import time
import unittest

from extensions.business.cybersec.red_mesh.models import llm_output
from extensions.business.cybersec.red_mesh.models.llm_output import (
  MAX_BACKGROUND_DRAFT_CHARS,
  MAX_OVERALL_POSTURE_CHARS,
  MAX_RECOMMENDATION_BULLETS,
  ROADMAP_BUCKETS,
  ROADMAP_LONG_TERM,
  ROADMAP_MID_TERM,
  ROADMAP_NEAR_TERM,
  SEVERITY_ERROR,
  SEVERITY_WARNING,
  LlmReportSections,
  ValidationIssue,
  ValidationResult,
  remove_unsupported_compromise_claims,
  validate_llm_output,
)


def _full_output(**overrides) -> LlmReportSections:
  base = LlmReportSections(
    background_draft="Engagement context summary.",
    overall_posture="Several critical issues require attention.",
    recommendation_summary=("Patch Apache.", "Rotate PostgreSQL credentials."),
    strategic_roadmap={
      ROADMAP_NEAR_TERM: ("Patch CVE-2021-41773 by Friday.",),
      ROADMAP_MID_TERM: ("Implement WAF rules.",),
      ROADMAP_LONG_TERM: ("Adopt continuous patch management.",),
    },
    attack_chain_narratives=(
      "Open redirect + SSRF chain on the public web service.",
    ),
    coverage_gaps=("Phishing not in scope.",),
    conclusion="Continue with quarterly retesting.",
    model="remote-model",
    generated_at="2026-05-05T10:00:00Z",
    prompt_version="exec-summary-v1",
  )
  for k, v in overrides.items():
    base = LlmReportSections(**{**base.to_dict(), k: v})
  return LlmReportSections.from_dict(_round_trip_dict(base, **overrides))


def _round_trip_dict(base: LlmReportSections, **overrides) -> dict:
  d = base.to_dict()
  for k, v in overrides.items():
    d[k] = v
  return d


# ---------------------------------------------------------------------
# Schema construction + round-trip
# ---------------------------------------------------------------------


class TestCredentialChecksOnHostileReplies(unittest.TestCase):

  def test_a_long_run_of_dots_is_judged_in_linear_time(self):
    started = time.monotonic()
    for filler in (".", "!", "1.", ":", "a.", "a:"):
      text = "with 1:" + filler * 1500 + "x"
      llm_output.LlmReportSections.from_dict({"overall_posture": text})
      llm_output._quotable(text)
    self.assertLess(time.monotonic() - started, 1)


class TestSchemaConstruction(unittest.TestCase):

  def test_default_construction_yields_empty_sections(self):
    o = LlmReportSections()
    self.assertEqual(o.background_draft, "")
    self.assertEqual(o.overall_posture, "")
    self.assertEqual(o.recommendation_summary, ())
    self.assertEqual(o.attack_chain_narratives, ())
    self.assertEqual(o.coverage_gaps, ())
    self.assertEqual(o.conclusion, "")
    self.assertEqual(o.model, "")
    self.assertEqual(set(o.strategic_roadmap.keys()), set(ROADMAP_BUCKETS))
    for bucket in ROADMAP_BUCKETS:
      self.assertEqual(o.strategic_roadmap[bucket], ())

  def test_round_trip_through_to_dict_from_dict(self):
    src = LlmReportSections(
      background_draft="bg", overall_posture="op",
      recommendation_summary=("a", "b"),
      strategic_roadmap={
        ROADMAP_NEAR_TERM: ("near1", "near2"),
        ROADMAP_MID_TERM: (), ROADMAP_LONG_TERM: ("lt1",),
      },
      attack_chain_narratives=("chain1",),
      coverage_gaps=(),
      conclusion="conclude",
      model="remote-model",
      generated_at="2026-05-05T10:00:00Z",
      prompt_version="v1",
    )
    d = src.to_dict()
    restored = LlmReportSections.from_dict(d)
    self.assertEqual(restored.background_draft, src.background_draft)
    self.assertEqual(restored.recommendation_summary, src.recommendation_summary)
    self.assertEqual(
      restored.strategic_roadmap[ROADMAP_NEAR_TERM],
      src.strategic_roadmap[ROADMAP_NEAR_TERM],
    )
    self.assertEqual(restored.model, "remote-model")

  def test_from_dict_tolerates_none(self):
    o = LlmReportSections.from_dict(None)
    self.assertIsInstance(o, LlmReportSections)
    self.assertEqual(o.background_draft, "")

  def test_from_dict_tolerates_garbage_lists(self):
    """Non-string entries in list-style fields are silently dropped."""
    o = LlmReportSections.from_dict({
      "recommendation_summary": ["valid", 12345, None, "also-valid"],
    })
    self.assertEqual(o.recommendation_summary, ("valid", "also-valid"))

  def test_from_dict_tolerates_missing_roadmap_buckets(self):
    o = LlmReportSections.from_dict({
      "strategic_roadmap": {ROADMAP_NEAR_TERM: ["a", "b"]},
    })
    self.assertEqual(o.strategic_roadmap[ROADMAP_NEAR_TERM], ("a", "b"))
    self.assertEqual(o.strategic_roadmap[ROADMAP_MID_TERM], ())
    self.assertEqual(o.strategic_roadmap[ROADMAP_LONG_TERM], ())

  def test_from_dict_tolerates_malformed_roadmap(self):
    o = LlmReportSections.from_dict({"strategic_roadmap": "not-a-dict"})
    for bucket in ROADMAP_BUCKETS:
      self.assertEqual(o.strategic_roadmap[bucket], ())


# ---------------------------------------------------------------------
# Required-section emptiness
# ---------------------------------------------------------------------


class TestRequiredSections(unittest.TestCase):

  def test_empty_overall_posture_is_error(self):
    o = LlmReportSections(
      overall_posture="",
      recommendation_summary=("x",),
      conclusion="x",
    )
    result = validate_llm_output(o)
    self.assertFalse(result.ok)
    codes = {i.code for i in result.errors}
    self.assertIn("empty_required_section", codes)

  def test_empty_recommendation_summary_is_error(self):
    o = LlmReportSections(
      overall_posture="x", recommendation_summary=(), conclusion="x",
    )
    result = validate_llm_output(o)
    self.assertFalse(result.ok)
    fields = {i.field for i in result.errors}
    self.assertIn("recommendation_summary", fields)

  def test_empty_conclusion_is_error(self):
    o = LlmReportSections(
      overall_posture="x", recommendation_summary=("x",), conclusion="",
    )
    self.assertFalse(validate_llm_output(o).ok)

  def test_whitespace_only_required_is_error(self):
    o = LlmReportSections(
      overall_posture="   \n\n  ",
      recommendation_summary=("x",), conclusion="x",
    )
    self.assertFalse(validate_llm_output(o).ok)

  def test_full_output_passes(self):
    o = LlmReportSections(
      background_draft="bg",
      overall_posture="2-paragraph posture here",
      recommendation_summary=("Patch X", "Rotate Y"),
      conclusion="Stay vigilant",
    )
    result = validate_llm_output(o)
    self.assertTrue(result.ok)
    self.assertEqual(result.errors, ())

  def test_custom_required_set(self):
    """Pass in an empty required-set to skip required-emptiness checks."""
    o = LlmReportSections()
    result = validate_llm_output(o, required_sections=())
    self.assertTrue(result.ok)


# ---------------------------------------------------------------------
# Length caps
# ---------------------------------------------------------------------


class TestLengthCaps(unittest.TestCase):

  def test_overlong_overall_posture_is_warning_not_error(self):
    o = LlmReportSections(
      overall_posture="x" * (MAX_OVERALL_POSTURE_CHARS + 1),
      recommendation_summary=("x",), conclusion="x",
    )
    result = validate_llm_output(o)
    self.assertTrue(result.ok)  # warnings don't block
    codes = {i.code for i in result.warnings}
    self.assertIn("over_length", codes)

  def test_overlong_background_draft_warning(self):
    o = LlmReportSections(
      background_draft="x" * (MAX_BACKGROUND_DRAFT_CHARS + 1),
      overall_posture="x", recommendation_summary=("x",), conclusion="x",
    )
    result = validate_llm_output(o)
    self.assertTrue(result.ok)
    self.assertGreater(len(result.warnings), 0)

  def test_too_many_recommendation_bullets_warning(self):
    o = LlmReportSections(
      overall_posture="x", conclusion="x",
      recommendation_summary=tuple(f"bullet-{i}" for i in range(MAX_RECOMMENDATION_BULLETS + 1)),
    )
    result = validate_llm_output(o)
    self.assertTrue(result.ok)
    fields = {i.field for i in result.warnings}
    self.assertIn("recommendation_summary", fields)

  def test_overlong_individual_bullet_warning(self):
    o = LlmReportSections(
      overall_posture="x", conclusion="x",
      recommendation_summary=("normal", "x" * 500),  # 500 > 400 cap
    )
    result = validate_llm_output(o)
    self.assertTrue(result.ok)
    fields = {i.field for i in result.warnings}
    self.assertIn("recommendation_summary[1]", fields)


# ---------------------------------------------------------------------
# Narrative/data contradiction
# ---------------------------------------------------------------------


class TestPostureDataMismatch(unittest.TestCase):

  def test_clean_posture_with_critical_findings_is_error(self):
    o = LlmReportSections(
      overall_posture="The system is secure with no significant vulnerabilities.",
      recommendation_summary=("Continue monitoring.",),
      conclusion="Healthy posture.",
    )
    findings = [
      {"severity": "CRITICAL", "title": "RCE in something", "cve": ["CVE-2021-41773"]},
    ]
    result = validate_llm_output(o, findings=findings)
    self.assertFalse(result.ok)
    codes = {i.code for i in result.errors}
    self.assertIn("posture_data_mismatch", codes)

  def test_clean_posture_with_only_low_findings_is_ok(self):
    o = LlmReportSections(
      overall_posture="Overall posture is secure with minor hardening recommendations.",
      recommendation_summary=("Tighten cookie flags.",),
      conclusion="Continue monitoring.",
    )
    findings = [
      {"severity": "LOW", "title": "Missing Secure flag"},
    ]
    result = validate_llm_output(o, findings=findings)
    self.assertTrue(result.ok)

  def test_normal_posture_with_critical_findings_is_ok(self):
    o = LlmReportSections(
      overall_posture="Multiple critical issues identified, including pre-auth RCE.",
      recommendation_summary=("Patch Apache.",),
      conclusion="Re-test once patched.",
    )
    findings = [{"severity": "CRITICAL", "title": "RCE"}]
    result = validate_llm_output(o, findings=findings)
    self.assertTrue(result.ok)

  def test_no_significant_pattern_caught(self):
    o = LlmReportSections(
      overall_posture="No significant findings observed during this engagement.",
      recommendation_summary=("Continue.",), conclusion="ok",
    )
    findings = [{"severity": "HIGH", "title": "x"}]
    self.assertFalse(validate_llm_output(o, findings=findings).ok)


class TestHallucinatedCves(unittest.TestCase):

  def test_cve_not_in_findings_is_error(self):
    o = LlmReportSections(
      overall_posture="The scan identified CVE-2099-99999 as the most severe issue.",
      recommendation_summary=("Patch CVE-2099-99999.",),
      conclusion="ok",
    )
    findings = [
      {"severity": "HIGH", "title": "Apache outdated", "cve": ["CVE-2021-41773"]},
    ]
    result = validate_llm_output(o, findings=findings)
    codes = {i.code for i in result.errors}
    self.assertIn("hallucinated_cve", codes)

  def test_an_unknown_cve_is_an_error_in_headline_background_and_roadmap(self):
    text = "See CVE-2099-99999."
    for sections in ({"executive_headline": text}, {"background_draft": text},
                     {"strategic_roadmap": {"mid_term": (text,)}}):
      with self.subTest(sections=sections):
        o = LlmReportSections(overall_posture="ok", recommendation_summary=("x",), conclusion="ok", **sections)
        self.assertEqual([i.code for i in validate_llm_output(o, findings=[]).errors], ["hallucinated_cve"])

  def test_cve_in_findings_is_ok(self):
    o = LlmReportSections(
      overall_posture="CVE-2021-41773 is the most severe issue identified.",
      recommendation_summary=("Patch CVE-2021-41773.",),
      conclusion="ok",
    )
    findings = [
      {"severity": "HIGH", "title": "Apache outdated", "cve": ["CVE-2021-41773"]},
    ]
    result = validate_llm_output(o, findings=findings)
    self.assertTrue(result.ok)

  def test_cve_in_finding_title_is_ok(self):
    """Legacy findings carry the CVE in the title string only."""
    o = LlmReportSections(
      overall_posture="CVE-2021-41773 needs immediate patching.",
      recommendation_summary=("Patch immediately.",),
      conclusion="ok",
    )
    findings = [
      {"severity": "HIGH", "title": "CVE-2021-41773: Apache path traversal"},
    ]
    self.assertTrue(validate_llm_output(o, findings=findings).ok)

  def test_multiple_hallucinated_cves_all_flagged(self):
    o = LlmReportSections(
      overall_posture="See CVE-2099-11111 and CVE-2099-22222.",
      recommendation_summary=("x",), conclusion="x",
    )
    findings = [{"severity": "HIGH", "title": "x", "cve": ["CVE-2021-41773"]}]
    result = validate_llm_output(o, findings=findings)
    hallucinated = [i for i in result.errors if i.code == "hallucinated_cve"]
    self.assertEqual(len(hallucinated), 2)

  def test_no_findings_skips_narrative_checks(self):
    """When findings=None, narrative checks are skipped (e.g., for
    quick-summary outputs that don't need full validation)."""
    o = LlmReportSections(
      overall_posture="The system is secure.",
      recommendation_summary=("x",), conclusion="x",
    )
    # No findings argument
    result = validate_llm_output(o)
    self.assertTrue(result.ok)


# ---------------------------------------------------------------------
# Roadmap shape
# ---------------------------------------------------------------------


class TestRoadmapShape(unittest.TestCase):

  def test_unknown_roadmap_bucket_is_warning(self):
    o = LlmReportSections(
      overall_posture="x", recommendation_summary=("x",), conclusion="x",
      strategic_roadmap={
        ROADMAP_NEAR_TERM: ("x",),
        "yesterday": ("x",),  # unknown bucket
      },
    )
    result = validate_llm_output(o)
    self.assertTrue(result.ok)  # warning, not error
    codes = {i.code for i in result.warnings}
    self.assertIn("unknown_roadmap_bucket", codes)


# ---------------------------------------------------------------------
# ValidationResult bookkeeping
# ---------------------------------------------------------------------


class TestValidationResult(unittest.TestCase):

  def test_ok_true_when_only_warnings(self):
    issues = (
      ValidationIssue(SEVERITY_WARNING, "over_length", "x", field="x"),
    )
    self.assertTrue(ValidationResult(issues=issues).ok)

  def test_ok_false_when_any_error(self):
    issues = (
      ValidationIssue(SEVERITY_WARNING, "over_length", "x"),
      ValidationIssue(SEVERITY_ERROR, "empty_required_section", "x"),
    )
    self.assertFalse(ValidationResult(issues=issues).ok)

  def test_to_dict_separates_errors_and_warnings(self):
    issues = (
      ValidationIssue(SEVERITY_WARNING, "over_length", "warn-msg", field="x"),
      ValidationIssue(SEVERITY_ERROR, "empty_required_section", "err-msg", field="y"),
    )
    d = ValidationResult(issues=issues).to_dict()
    self.assertFalse(d["ok"])
    self.assertEqual(len(d["errors"]), 1)
    self.assertEqual(len(d["warnings"]), 1)
    self.assertEqual(d["errors"][0]["code"], "empty_required_section")


class TestUnsupportedCompromiseClaim(unittest.TestCase):
  """RM-269 B: "compromised"/"bypass" needs a certain finding on the same port or service.

  Findings go through the structured writer's own compaction, the input the validator sees in production.
  """

  @staticmethod
  def _compact(*findings):
    from extensions.business.cybersec.red_mesh.services.llm_structured import _compact_findings_for_structured_prompt
    return _compact_findings_for_structured_prompt(list(findings))

  FTP_NO_TLS = {"severity": "MEDIUM", "confidence": "certain", "title": "FTP service without TLS",
                "description": "FTP sends credentials in clear text.", "affected_assets": [{"host": "h", "port": 21}]}
  FTP_ARBITRARY = {"severity": "MEDIUM", "confidence": "tentative",
                   "title": "FTP accepts arbitrary credentials (possible deceptive responder)",
                   "confidence_reason": "banner_only", "affected_assets": [{"host": "h", "port": 21}]}
  SSH_DEFAULT = {"severity": "CRITICAL", "confidence": "certain", "title": "SSH default credential accepted: root:root",
                 "affected_assets": [{"host": "h", "port": 22}]}

  def _codes(self, text, *findings):
    o = _full_output(conclusion=text)
    return {i.code for i in validate_llm_output(o, findings=self._compact(*findings)).errors}

  def test_unrelated_certain_finding_on_the_same_port_does_not_support_it(self):
    self.assertIn("unsupported_compromise_claim",
                  self._codes("The FTP service on port 21 is compromised.", self.FTP_NO_TLS, self.FTP_ARBITRARY))

  def test_certain_access_finding_on_the_same_service_supports_it(self):
    self.assertNotIn("unsupported_compromise_claim",
                     self._codes("SSH on port 22 is compromised through a default credential.", self.SSH_DEFAULT))

  def test_negated_wording_passes(self):
    self.assertNotIn("unsupported_compromise_claim",
                     self._codes("FTP is not compromised; the finding is unconfirmed.", self.FTP_ARBITRARY))

  def test_certain_finding_on_another_port_does_not_support_it(self):
    self.assertIn("unsupported_compromise_claim",
                  self._codes("FTP on port 21 is compromised.", self.SSH_DEFAULT))

  def test_a_negated_clause_does_not_cover_a_later_claim_in_the_same_sentence(self):
    self.assertIn("unsupported_compromise_claim", self._codes(
      "SSH is not compromised, but FTP on port 21 is compromised.", self.SSH_DEFAULT))

  def test_each_clause_beside_a_negated_one_is_judged_alone(self):
    for text in ("SSH was not compromised, and FTP was compromised.",
                 "SSH was not compromised and FTP was compromised.",
                 "SSH was not compromised, and the FTP server was compromised.",
                 "SSH was not compromised, yet FTP was compromised.",
                 "SSH was not compromised, although FTP was compromised.",
                 "SSH was not compromised, FTP was compromised."):
      with self.subTest(text=text):
        self.assertIn("unsupported_compromise_claim", self._codes(text, self.SSH_DEFAULT))
    for text in ("SSH is not yet compromised.", "SSH was not compromised or bypassed.",
                 "SSH accepts default credentials, and it was compromised."):
      with self.subTest(text=text):
        self.assertNotIn("unsupported_compromise_claim", self._codes(text, self.SSH_DEFAULT))

  def test_a_service_name_does_not_back_a_claim_about_another_port(self):
    self.assertIn("unsupported_compromise_claim", self._codes("SSH on port 2222 was compromised.", self.SSH_DEFAULT))

  def test_a_finding_on_one_service_does_not_back_a_claim_about_another_in_the_same_clause(self):
    ftp = {"severity": "HIGH", "confidence": "certain", "title": "FTP allows anonymous access",
           "affected_assets": [{"host": "h", "port": 21}]}
    for text in ("FTP allows anonymous access, and HTTPS authentication was bypassed.",
                 "FTP allows anonymous access and attackers compromised the HTTPS service.",
                 "FTP was compromised and port 443 was compromised.",
                 "HTTPS and FTP were compromised.", "The FTP and HTTPS services were compromised.",
                 "Attackers compromised both FTP and HTTPS.",
                 "FTP and HTTPS authentication was bypassed.", "**FTP** and **HTTPS** were compromised."):
      with self.subTest(text=text):
        self.assertIn("unsupported_compromise_claim", self._codes(text, ftp))
    for text in ("FTP allows anonymous access, and HTTPS is exposed, so the host was compromised.",
                 "FTP allows anonymous access and was compromised.",
                 "The server was compromised through anonymous FTP, and HTTPS is also exposed.",
                 "Anonymous access on port 21 and HTTPS exposure mean FTP was compromised.",
                 "Attackers compromised FTP and HTTPS is exposed."):
      with self.subTest(text=text):
        self.assertNotIn("unsupported_compromise_claim", self._codes(text, ftp))

  def test_a_missing_authentication_finding_backs_a_bypass_stated_in_the_past(self):
    relay = {"severity": "HIGH", "confidence": "certain", "title": "SMTP open relay detected",
             "affected_assets": [{"host": "h", "port": 25}]}
    self.assertNotIn("unsupported_compromise_claim", self._codes("SMTP authentication was bypassed.", relay))

  def test_portless_compromise_claim_is_rejected(self):
    self.assertIn("unsupported_compromise_claim", self._codes("The host is compromised.", self.SSH_DEFAULT))

  def test_confidence_reason_survives_the_writer_compaction(self):
    (compact,) = self._compact(self.FTP_ARBITRARY)
    self.assertEqual(compact["confidence_reason"], "banner_only")


class TestClaimWording(unittest.TestCase):

  def _claims(self, **sections):
    output = LlmReportSections.from_dict(sections)
    return [i for i in validate_llm_output(output, findings=[]).issues if i.code == "unsupported_compromise_claim"]

  def test_a_negation_does_not_cross_a_comma_or_and(self):
    for text in ("Without authentication, attackers compromised the host.",
                 "The host was not patched and was compromised.", "The host was fully com\u00adpromised."):
      with self.subTest(text=text):
        self.assertTrue(self._claims(overall_posture=text))
    for text in ("The host was not compromised.", "No evidence that the host was compromised.",
                 "The host was not accessed or compromised."):
      with self.subTest(text=text):
        self.assertFalse(self._claims(overall_posture=text))

  def test_the_other_report_sections_lose_stated_claims_only(self):
    claim = "The host was fully compromised."
    output = LlmReportSections.from_dict({
      "background_draft": f"An external scan. {claim}",
      "strategic_roadmap": {"near_term": [claim, "Test for authentication bypass."], "mid_term": ["Add MFA."]},
      "coverage_gaps": [claim, "Bypass of the login filter was not tested."],
      "out_of_scope": [claim],
    })
    self.assertEqual({i.field for i in validate_llm_output(output, findings=[]).issues
                      if i.code == "unsupported_compromise_claim"},
                     {"background_draft", "strategic_roadmap", "coverage_gaps", "out_of_scope"})
    kept, _ = remove_unsupported_compromise_claims(output, [])
    self.assertEqual(kept.background_draft, "An external scan.")
    self.assertEqual(kept.strategic_roadmap,
                     {"near_term": ("Test for authentication bypass.",), "mid_term": ("Add MFA.",), "long_term": ()})
    self.assertEqual(kept.coverage_gaps, ("Bypass of the login filter was not tested.",))
    self.assertEqual(kept.out_of_scope, ())

  STATED_ONLY = ("strategic_roadmap", "coverage_gaps", "out_of_scope")

  def _sections(self, text):
    return {"strategic_roadmap": {"near_term": [text]}, "coverage_gaps": [text], "out_of_scope": [text]}

  def test_a_plain_statement_of_compromise_or_bypass_is_a_claim_in_every_section(self):
    for text in ("The host was fully compromised.", "Authentication bypass confirmed on port 443.",
                 "Attackers bypassed the VPN gateway.", "The login filter has been bypassed.",
                 "Confirmed compromise of the mail server.",
                 "The scan confirmed an authentication bypass on port 443.",
                 "The scan confirmed authentication bypass on port 443.",
                 "The scan confirmed an SSH authentication bypass.", "SSH was not compromised, and FTP was compromised."):
      with self.subTest(text=text):
        self.assertEqual({i.field for i in self._claims(**self._sections(text))}, set(self.STATED_ONLY))

  def test_advice_conditions_and_possibilities_are_not_claims_about_what_happened(self):
    for text in ("Rebuild any host that is found to be compromised.",
                 "Testing whether the VPN gateway can be bypassed was out of scope.",
                 "Rebuild hosts that have been compromised.", "Check whether the host was compromised.",
                 "If the host is compromised, rebuild it.", "Monitor for successful bypass attempts.",
                 "Authentication bypass should be confirmed by a manual test.",
                 "Rotate keys on compromised hosts.", "The host may have been compromised."):
      with self.subTest(text=text):
        self.assertFalse(self._claims(**self._sections(text)))

  def test_a_risk_of_compromise_is_not_a_claim_in_any_section(self):
    text = "The assessment evaluated the risk of compromise."
    self.assertFalse(self._claims(background_draft=text, overall_posture=text, conclusion=text,
                                  recommendation_summary=[text], **self._sections(text)))
    self.assertTrue(self._claims(conclusion="The host was compromised, which raises the risk of compromise."))

  def test_advice_to_prevent_a_compromise_is_kept_in_the_recommendations(self):
    for text in ("Enable MFA to prevent account compromise.", "Segment the network to avoid a full system compromise."):
      with self.subTest(text=text):
        self.assertFalse(self._claims(recommendation_summary=[text]))
    for text in ("Rotate keys to prevent further compromise.", "The filter failed to prevent the bypass."):
      with self.subTest(text=text):
        self.assertTrue(self._claims(recommendation_summary=[text]))

  def test_the_background_keeps_no_claim_that_another_section_loses(self):
    claim = "Attackers can bypass authentication."
    output = LlmReportSections.from_dict(
      {"background_draft": f"An external scan. {claim}", "overall_posture": f"Risk is high. {claim}"})
    kept, _ = remove_unsupported_compromise_claims(output, [])
    self.assertEqual((kept.background_draft, kept.overall_posture), ("An external scan.", "Risk is high."))

  def test_a_hidden_password_does_not_keep_the_lead_of_a_removed_claim(self):
    output = LlmReportSections.from_dict(
      {"conclusion": "Review the logs. Attackers using root:Zq7fern! Then bypass it."})
    kept, _ = remove_unsupported_compromise_claims(output, [])
    self.assertEqual(kept.conclusion, "Review the logs.")


if __name__ == "__main__":
  unittest.main()
