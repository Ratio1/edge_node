"""Passwords of a scan job never reach the model, and a model reply cannot repeat a known one."""

import copy
import json
import unittest
from unittest import mock
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.llm_secret_mask import (
  collect_secrets,
  mask_llm_request,
  mask_secrets,
)
from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as mixin_mod

from .conftest import mock_plugin_modules

mock_plugin_modules()
from extensions.business.cybersec.red_mesh import pentester_api_01 as api_mod  # noqa: E402


def _masked(text, *sources):
  return mask_secrets(text, collect_secrets(*sources))


class TestRecognisedSecrets(unittest.TestCase):

  def test_pair_named_as_credentials_is_masked_and_keeps_the_user(self):
    text = "The service accepted the credentials `svc:Invented9pw` against the service."
    self.assertEqual(
      _masked(text, text),
      "The service accepted the credentials `svc:***` against the service.")

  def test_assignments_urls_keys_and_headers_are_masked(self):
    for text, secret in (
      ("login with password=hunter2x now", "hunter2x"),
      ("GET ftp://bob:S3cret.pw@host:21/a", "S3cret.pw"),
      ("key AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP"),
      ("Authorization: Bearer abc123.def456-ghi", "abc123.def456-ghi"),
    ):
      self.assertNotIn(secret, _masked(text, text), text)

  def test_structured_fields_name_secrets_that_prose_repeats(self):
    report = {"service_info": {"22": {"_probe": {"accepted_credentials": ["deploy:Zq7!vault9"]}}}}
    config = {"official_username": "qa", "official_password": "Wint3r-Sale"}
    text = "Operators reuse Zq7!vault9 and Wint3r-Sale elsewhere."
    self.assertEqual(_masked(text, report, config), "Operators reuse *** and *** elsewhere.")

  def test_short_or_common_value_is_masked_only_in_pair_or_field_position(self):
    source = {"accepted_credentials": ["admin:1234", "root:root"]}
    text = "Port 1234 runs nginx 1.1234 for root. Login admin:1234 and root / root; password 'root'."
    self.assertEqual(
      _masked(text, source),
      "Port 1234 runs nginx 1.1234 for root. Login admin:*** and root / ***; password '***'.")

  def test_secret_cut_short_by_a_length_limit_is_masked(self):
    source = {"password": "Zq7!vault9-long"}
    self.assertEqual(_masked("seen Zq7!vau...", source), "seen ***...")

  def test_secret_is_found_inside_serialised_json(self):
    source = {"password": 'Zq7!"vault'}
    prompt = json.dumps({"d": 'line\nZq7!"vault end'})
    self.assertNotIn("vault", _masked(prompt, source))

  def test_ordinary_text_and_the_source_are_unchanged(self):
    finding = {"title": "SSH default credential accepted: admin:admin",
               "description": "Password policy: weak. Admin panel on host:8443, CVE-2021-44228."}
    before = copy.deepcopy(finding)
    out = _masked(finding, finding)
    self.assertEqual(out["title"], "SSH default credential accepted: admin:***")
    self.assertEqual(out["description"], finding["description"])
    self.assertEqual(finding, before)


class TestRequestsAndReplies(unittest.TestCase):

  def test_request_masks_prompt_and_scan_data_without_job_secrets(self):
    payload = {"messages": [{"role": "user", "content": "password=hunter2x"}],
               "scan_results": {"password": "pw1"}, "max_tokens": 5}
    out = mask_llm_request(payload, None)
    self.assertEqual(out["messages"][0]["content"], "password=***")
    self.assertEqual(out["scan_results"], {"password": "***"})
    self.assertEqual(payload["scan_results"], {"password": "pw1"})

  def test_a_pair_in_a_compact_json_prompt_does_not_swallow_the_next_fields(self):
    prompt = 'context:\n{"title":"accepted credential: ops:Zq7!vault9","severity":"HIGH","tags":["a:b, c:d"]}'
    out = mask_llm_request({"messages": [{"content": prompt}]}, None)["messages"][0]["content"]
    self.assertEqual(out, prompt.replace("Zq7!vault9", "***"))

  def test_every_password_of_a_listed_pair_is_learnt(self):
    text = "Accepted credential: a:Invented1x, b:Invented2x and c:Invented3x"
    self.assertEqual(_masked("Invented1x Invented2x Invented3x", text), "*** *** ***")

  def test_automatic_report_masks_every_prompt_and_the_reply(self):
    sent = []

    class _Response:
      status_code = 200

      def json(self):
        reply = {"executive_headline": "HIGH: Zq7!vault9 works.", "background_draft": "Scan.",
                 "overall_posture": "Exposed with Zq7!vault9.", "recommendation_summary": ["Rotate."],
                 "strategic_roadmap": {"near_term": ["a"], "mid_term": ["b"], "long_term": ["c"]},
                 "attack_chain_narratives": ["n"], "coverage_gaps": [], "conclusion": "Fix now."}
        return {"choices": [{"message": {"content": json.dumps(reply)}}]}

    def _post(url, json=None, **kwargs):
      sent.append(json)
      return _Response()

    class _Host(mixin_mod._RedMeshLlmAgentMixin):
      cfg_llm_agent_api_host = "h"
      cfg_llm_agent_api_port = 1
      CONFIG = {"LLM_AGENT": {"ENABLED": True}}

      def P(self, *args, **kwargs):
        pass

      Pd = P

    finding = {"severity": "HIGH", "title": "Weak login", "description": "Operators type Zq7!vault9.",
               "confidence": "certain"}
    with patch.object(mixin_mod.requests, "post", _post):
      sections = _Host()._run_structured_report_sections(
        "j", [finding], {"accepted_credentials": ["ops:Zq7!vault9"]})
    self.assertTrue(sent)
    self.assertNotIn("vault9", json.dumps(sent))
    self.assertNotIn("vault9", json.dumps(sections))
    self.assertIn("***", sections["executive_headline"])
    self.assertIn("vault9", finding["description"])

  def test_manual_analysis_masks_the_prompt_and_the_reply(self):
    sent = []

    def _post(url, payload, *args):
      sent.append(payload)
      return json.dumps({"choices": [{"message": {"content": "uses Zq7!vault9"}}]}).encode()

    work = api_mod._ManualAnalysisWork(
      llm_input=None, llm_config={}, api_host="h", api_port=1,
      deadline_monotonic=api_mod.time.monotonic() + 30,
      secrets=collect_secrets({"password": "Zq7!vault9"}))
    with patch.object(api_mod, "_bounded_provider_post", _post):
      api_mod._ManualAnalysisWorker(work)._chat([{"role": "user", "content": "try Zq7!vault9"}], 5, 0.1)
    self.assertNotIn("vault9", json.dumps(sent))
    self.assertNotIn("vault9", repr(work))

    sections = mock.Mock(to_dict=lambda: {"executive_headline": "uses Zq7!vault9"})
    result = mock.Mock(sections=sections, error=False, prompt_profile="p", provider_path="local",
                       validation=mock.Mock(warnings=(), errors=(), issues=()))
    with patch.object(api_mod, "generate_exec_summary", return_value=result):
      outcome = api_mod._ManualAnalysisWorker(work).run()
    self.assertEqual(outcome.sections["executive_headline"], "uses ***")


if __name__ == "__main__":
  unittest.main()
