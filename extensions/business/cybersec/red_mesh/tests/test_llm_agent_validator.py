"""A malformed probe result reaches the model as no finding, and does not cost the valid ones."""

import unittest

from extensions.business.cybersec.red_mesh.llm_input_builder import build_llm_input
from .test_cve_view import _Host, fnd


class TestInvisibleCharacters(unittest.TestCase):

  SEPARATORS = "\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2028\u2029"
  HIDDEN = "\x00\x1b\x9f\u061c\u200b\u200c\u200d\u200e\u200f\u202a\u202e\u2060\u2066\u2069\ud800\ufeff\U000e0041"

  def test_control_and_direction_characters_never_reach_the_prompt(self):
    marked = "ti" + self.HIDDEN + "tle"
    rows = [{"severity": "HIGH", "title": marked},
            {**fnd(7, cvss=[], score=5.0, confidence="tentative"), "product": marked}]
    out = repr(build_llm_input(findings=rows, engagement={"client_name": marked},
                               aggregated_report={"service_info": {
                                 "443": {"_graybox_discovery": {"coverage_note": marked}}}}).to_dict())
    # The finding, the engagement, the coverage note and the CVE summary.
    self.assertEqual(out.count("'title'") - out.count("'title':"), 4, out)
    for char in self.HIDDEN:
      self.assertNotIn(repr(char)[1:-1], out)

  def _prompt_texts(self, text):
    """Every kind of prompt text that can carry a credential."""
    out = build_llm_input(
      findings=[{"severity": "HIGH", "title": text, "description": text, "references": [text],
                 "affected_assets": [{"host": text}], "evidence_items": [{"caption": text, "snippet": text}]},
                {**fnd(7, cvss=[], score=5.0, confidence="tentative"), "product": text}],
      engagement={"scope_rationale": text},
      aggregated_report={"service_info": {"443": {"_graybox_discovery": {"coverage_note": text}}}})
    finding = next(f for f in out.findings if f["title"])
    return [out.engagement_summary["scope_rationale"], out.scan_summary["discovery_coverage_note"],
            out.scan_summary["cve_view"]["possible"][0]["product"], finding["title"], finding["description"],
            finding["references"][0], finding["affected_assets"][0]["host"],
            finding["evidence_items"][0]["caption"], finding["evidence_items"][0]["snippet"]]

  def test_no_separator_or_hidden_character_unmasks_a_credential(self):
    secret = "Zq7Kx9Wv3Rt5"
    texts = [f"accepted{char}credential admin:{secret}" for char in " \n\t\r\xa0" + self.SEPARATORS]
    for char in " \n\t\r\xa0" + self.SEPARATORS + self.HIDDEN:
      texts += [f"accepted credential{char}admin:{secret}", f"accepted credential admin:{secret}{char}"]
    for char in self.HIDDEN:
      # Removing the character first would leave wording that the mask does not recognize.
      texts += [f"accepted cre{char}dential admin:{secret}", f"accepted credential admin:{char}/{secret}"]
    texts += [f"port\u200bwith admin:{secret}"]
    for text in texts:
      with self.subTest(text=ascii(text)):
        for sent in self._prompt_texts(text):
          self.assertNotIn(secret, sent)
          self.assertIn("***", sent)

  def test_a_separator_becomes_a_space_and_tabs_and_newlines_stay(self):
    for char in self.SEPARATORS:
      self.assertEqual(set(self._prompt_texts(f"one{char}two")), {"one two"})
    self.assertEqual(set(self._prompt_texts("one\ttwo\n three")), {"one\ttwo\n three"})

  def test_a_hidden_character_in_the_wording_does_not_unmask_a_credential(self):
    text = "accepted cre\u200bdential admin:Zq7Kx9Wv3Rt5 on the login form"
    out = build_llm_input(findings=[{"severity": "HIGH", "title": text}]).findings[0]["title"]
    self.assertNotIn("Zq7Kx9Wv3Rt5", out)
    self.assertIn("***", out)


class TestMalformedProbeResults(unittest.TestCase):

  def test_only_the_valid_findings_of_a_malformed_report_reach_the_model(self):
    report = {"target": "t", "service_info": {"9999": {
      "_service_info_generic": {"findings": "oops_not_a_list"},
      "_service_info_x": "not a dict",
      "_service_info_y": {"findings": ["not a dict", {"title": "good", "severity": "HIGH"}, 42]},
    }}}
    _, findings = _Host()._compute_risk_and_findings(report)
    self.assertEqual([f["title"] for f in build_llm_input(findings=findings).findings], ["good"])


if __name__ == '__main__':
  unittest.main()
