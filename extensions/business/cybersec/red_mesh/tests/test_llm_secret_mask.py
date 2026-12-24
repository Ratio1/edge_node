"""Passwords of a scan job never reach the model, and a model reply cannot repeat a known one."""

import base64
import copy
import dataclasses
import inspect
import json
import re
import threading
import time
import unittest
from unittest import mock
from unittest.mock import patch
from urllib.parse import quote

from extensions.business.cybersec.red_mesh.graybox.models import target_config as target_config_mod
from extensions.business.cybersec.red_mesh.llm_secret_mask import (
  config_secrets,
  mask_llm_request,
  mask_scan_data,
  mask_secrets,
  probe_secrets,
)
from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as mixin_mod
from extensions.business.cybersec.red_mesh.services import secrets as secrets_mod

from .conftest import mock_plugin_modules

mock_plugin_modules()
from extensions.business.cybersec.red_mesh import pentester_api_01 as api_mod  # noqa: E402


def _config(**fields):
  return config_secrets(fields)


class TestKnownSecrets(unittest.TestCase):

  def test_configured_and_probe_recorded_secrets_are_masked_where_prose_repeats_them(self):
    report = {"service_info": {"22": {"_probe": {"accepted_credentials": ["deploy:Zq7!vault9"]}}}}
    secrets = probe_secrets(report) | _config(official_username="qa", official_password="Wint3r-Sale")
    self.assertEqual(mask_secrets("Operators reuse Zq7!vault9 and Wint3r-Sale elsewhere.", secrets),
                     "Operators reuse *** and *** elsewhere.")

  def test_short_or_common_value_is_masked_only_in_pair_or_field_position(self):
    secrets = probe_secrets({"accepted_credentials": ["admin:1234", "root:root"]})
    self.assertEqual(
      mask_secrets("Port 1234 runs nginx 1.1234 for root. Login admin:1234 and root / root; password 'root'.",
                   secrets),
      "Port 1234 runs nginx 1.1234 for root. Login admin:*** and root / ***; password '***'.")

  def test_punctuation_and_typographic_quotes_around_a_secret_do_not_hide_it(self):
    secrets = _config(official_password="Zq7!vault9", regular_password="toor")
    for text in ("\u201cZq7!vault9\u201d", "x_Zq7!vault9_y", "(Zq7!vault9).", "password: \u201ctoor\u201d",
                 "password (toor)", "password \u00abtoor\u00bb"):
      self.assertNotRegex(mask_secrets(text, secrets), "vault9|toor", text)

  def test_encoded_forms_of_a_secret_are_masked(self):
    secret = 'P@ss w&rd"<9>'
    secrets = _config(official_username="qa", official_password=secret)
    forms = [json.dumps(secret)[1:-1], quote(secret, safe=""), re.sub("%..", lambda m: m[0].lower(), quote(secret, safe="")),
             secret.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"),
             base64.b64encode(secret.encode()).decode(), base64.b64encode(f"qa:{secret}".encode()).decode()]
    for form in forms:
      self.assertEqual(mask_secrets(f"seen {form} here", secrets), "seen *** here", form)
    # Inside a longer base64 value, at each of the three alignments.
    for lead in ("a", "ab", "abc"):
      encoded = base64.b64encode(f"{lead}{secret}:tail".encode()).decode()
      self.assertIn("***", mask_secrets(encoded, secrets), lead)

  def test_secret_cut_short_by_a_length_limit_is_masked(self):
    secrets = _config(password="Zq7!vault9-long")
    self.assertEqual(mask_secrets("seen Zq7!vau...", secrets), "seen ***...")

  def test_hostile_scan_text_cannot_blank_a_finding_reference_or_a_version(self):
    data = ["password=CVE-2021-44228", "See CVE-2021-44228", "Server token=8.2.12 and php 8.2.12",
            "password=executive_headline", "Fill executive_headline."]
    before = copy.deepcopy(data)
    self.assertEqual(mask_scan_data(data, probe_secrets(data) | config_secrets()), [
      "password=CVE-2021-44228", "See CVE-2021-44228", "Server token=8.2.12 and php 8.2.12",
      "password=***", "Fill executive_headline.",
    ])
    self.assertEqual(data, before)

  def test_a_secret_field_in_scan_data_names_nothing_to_mask_elsewhere(self):
    data = {"response_json": {"password": "Zq7!vault9"}, "title": "Zq7!vault9"}
    self.assertFalse(probe_secrets(data))

  def test_passwords_shown_by_scan_text_are_blanked_in_place(self):
    for text, secret in (
      ("The service accepted the credentials `svc:Invented9pw` today.", "Invented9pw"),
      ("SSH default credential accepted: svc:Invented9pw", "Invented9pw"),
      ("login with password=hunter2x now", "hunter2x"),
      ("GET ftp://bob:S3cret.pw@host:21/a", "S3cret.pw"),
      ("key AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP"),
      ("Authorization: Bearer abc123.def456-ghi", "abc123.def456-ghi"),
    ):
      self.assertNotIn(secret, mask_scan_data(text, config_secrets()), text)

  def test_long_hostile_text_is_masked_in_linear_time(self):
    secrets = _config(official_username="qa", official_password="toor")
    spaces = " " * 200_000
    started = time.monotonic()
    for lead in ("login", "credentials of", "password", "password is", "token =", "authorization:", "qa:"):
      mask_scan_data(f"{lead}{spaces}x toor", secrets)
    self.assertLess(time.monotonic() - started, 5)

  def test_a_version_like_value_is_checked_without_backtracking(self):
    started = time.monotonic()
    out = mask_scan_data("password=1.1" + "a" * 26 + "_", config_secrets())
    self.assertLess(time.monotonic() - started, 1)
    self.assertEqual(out, "password=***")
    for version in ("1.2.3", "v2.4.1-rc1", "7.4p1", "1.0~beta+deb11u2"):
      self.assertEqual(mask_scan_data(f"password={version}", config_secrets()), f"password={version}")


# Field names of the target configuration that sound like a secret, by whether their value is one.
_SECRET_FIELDS = {"password", "weak_secret_candidates"}
# Paths, field names, header names and flags.
_NOT_SECRET_FIELDS = {
  "password_field", "password_reset_path", "password_reset_confirm_path", "token_path",
  "token_request_method", "token_response_field", "token_endpoints", "jwt_endpoints", "bearer_token_header_name",
  "api_key_header_name", "api_key_query_param", "api_key_location", "auth", "auth_type", "gateway_auth",
  "auth_required_marker", "authenticated_probe_path", "api_auth", "username", "username_field",
  "authenticated_probe_success_marker", "authenticated_probe_method", "authenticated_probe_identity_json_path",
  "authenticated_probe_success_statuses", "bearer_scheme", "bearer_refresh_url", "allow_unverified_auth",
  "allow_non_readonly_auth_validation_method",
  # Holds references only; the values are the payload's `target_config_secrets`.
  "token_request_body",
}


class TestConfiguredSecrets(unittest.TestCase):

  def test_every_secret_looking_target_config_field_is_classified_and_learnt(self):
    names = set()
    for _name, cls in inspect.getmembers(target_config_mod, inspect.isclass):
      if cls.__module__ == target_config_mod.__name__ and dataclasses.is_dataclass(cls):
        names |= {f.name for f in dataclasses.fields(cls)}
    looks_secret = {n for n in names if re.search("pass|secret|token|key|cred|auth|cookie|bearer|user", n)}
    self.assertEqual(looks_secret - _NOT_SECRET_FIELDS, _SECRET_FIELDS,
                     "classify the new field, and teach config_secrets a secret one")
    for name in _SECRET_FIELDS:
      value = ["Zq7!vault9"] if name.endswith("candidates") else "Zq7!vault9"
      secrets = config_secrets({"target_config": {"section": [{name: value}]}})
      self.assertEqual(mask_secrets("Zq7!vault9", secrets), "***", name)

  def test_every_field_of_the_stored_secret_payload_is_learnt(self):
    params = inspect.signature(secrets_mod.build_graybox_secret_payload).parameters
    values = {name: f"Zq7!{index:02d}-{name[:3]}" for index, name in enumerate(params)}
    payload = secrets_mod.build_graybox_secret_payload(**{
      **values, "weak_candidates": [f"ops:{values['weak_candidates']}"],
      "target_config_secrets": {"ref": values["target_config_secrets"]},
    })
    secrets = config_secrets(payload)
    for name, value in values.items():
      if not name.endswith("_username"):
        self.assertEqual(mask_secrets(value, secrets), "***", name)


class TestSecretRead(unittest.TestCase):

  def setUp(self):
    self.owner = mock.Mock()
    self.config = {"secret_ref": "QmSecretPath", "official_username": ""}

  def _read(self, *results):
    with patch.object(secrets_mod.R1fsSecretStore, "load_graybox_credentials", side_effect=results) as load:
      return secrets_mod.job_llm_secrets(self.owner, "j", {"job_config_cid": "c"}, self.config), load

  def test_a_failed_read_is_retried_once_with_a_time_limit(self):
    secrets, load = self._read(TimeoutError("QmSecretPath"), {"official_password": "Zq7!vault9"})
    self.assertEqual(mask_secrets("Zq7!vault9", secrets), "***")
    self.assertEqual(load.call_count, 2)
    self.assertTrue(load.call_args.kwargs["timeout"])

  def test_unreadable_configured_secrets_are_reported_without_the_reference(self):
    secrets, load = self._read(TimeoutError("QmSecretPath"), None)
    self.assertIsNone(secrets)
    self.assertEqual(load.call_count, 2)
    self.assertNotIn("QmSecretPath", str(self.owner.P.call_args_list))

  def test_a_hanging_secret_store_ends_at_the_time_limit_twice_and_sends_nothing(self):
    waits = []

    class _HangingR1fs:
      def get_json(self, cid, secret=None, timeout=None, show_logs=True):
        waits.append(timeout)
        threading.Event().wait(timeout or 30)  # nothing ever arrives
        return None

    plugin = mock.MagicMock(cfg_llm_agent_api_port=1, cfg_request_timeout=120, r1fs=_HangingR1fs(),
                            cfg_redmesh_secret_store_key="")
    plugin._get_artifact_repository = None
    plugin._collect_bounded_manual_analysis_reports.return_value = ({"w": {}}, None)
    plugin._get_job_config.return_value = self.config
    job = {"job_config_cid": "c", "workers": {"w": {"finished": True}}, "pass_reports": [{"report_cid": "c"}]}
    started = time.monotonic()
    with patch.object(secrets_mod, "_LLM_SECRET_READ_SECONDS", 0.05), \
         patch.object(api_mod, "get_llm_agent_config", return_value={"ENABLED": True}), \
         patch.object(api_mod, "get_host_aggregated_report", return_value={"open_ports": [1]}), \
         patch.object(api_mod, "build_llm_input") as build:
      state, error = api_mod.PentesterApi01Plugin._prepare_manual_analysis(plugin, "j", checked_job=job)
    self.assertLess(time.monotonic() - started, 5)
    self.assertEqual(waits, [0.05, 0.05])
    self.assertIsNone(state)
    self.assertEqual(error["error"], "job_secrets_unavailable")
    build.assert_not_called()

  def test_a_job_without_stored_secrets_reads_nothing(self):
    self.config = {"target": "example.com"}
    secrets, load = self._read()
    self.assertFalse(secrets)
    self.assertIsNotNone(secrets)
    load.assert_not_called()

  def test_a_configuration_that_could_not_be_fetched_counts_as_unreadable(self):
    self.config = {}
    self.assertIsNone(self._read()[0])

  def test_manual_analysis_sends_nothing_when_the_secrets_are_unreadable(self):
    plugin = mock.MagicMock(cfg_llm_agent_api_port=1, cfg_request_timeout=120)
    plugin._collect_bounded_manual_analysis_reports.return_value = ({"w": {}}, None)
    job = {"workers": {"w": {"finished": True}}, "pass_reports": [{"report_cid": "c"}]}
    with patch.object(api_mod, "get_llm_agent_config", return_value={"ENABLED": True}), \
         patch.object(api_mod, "get_host_aggregated_report", return_value={"open_ports": [1]}), \
         patch.object(api_mod, "job_llm_secrets", return_value=None), \
         patch.object(api_mod, "build_llm_input") as build:
      state, error = api_mod.PentesterApi01Plugin._prepare_manual_analysis(plugin, "j", checked_job=job)
    self.assertIsNone(state)
    self.assertEqual(error["error"], "job_secrets_unavailable")
    build.assert_not_called()


class TestRequestsAndReplies(unittest.TestCase):

  def test_request_masks_scan_data_and_only_unmistakable_secrets_in_messages(self):
    secrets = _config(official_password="Zq7!vault9", regular_password="reuse")
    instructions = "Do not mention password reuse."
    payload = {"messages": [{"role": "user", "content": instructions + " Zq7!vault9"}],
               "scan_results": {"password": "pw1", "note": "password reuse"}, "max_tokens": 5}
    out = mask_llm_request(payload, secrets)
    self.assertEqual(out["messages"][0]["content"], instructions + " ***")
    self.assertEqual(out["scan_results"], {"password": "***", "note": "password ***"})
    self.assertEqual(payload["scan_results"]["password"], "pw1")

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

    finding = {"severity": "HIGH", "title": 'Login "password=hunter2x" seen',
               "description": "Operators type \u201cZq7!vault9\u201d.", "confidence": "certain"}
    with patch.object(mixin_mod.requests, "post", _post):
      sections = _Host()._run_structured_report_sections(
        "j", [finding], {"accepted_credentials": ["ops:Zq7!vault9"]})
    self.assertTrue(sent)
    self.assertNotRegex(json.dumps(sent), "vault9|hunter2x")
    # What the prompt carries as data is still JSON.
    content = sent[0]["messages"][-1]["content"]
    start = content.index('[{"')
    self.assertTrue(json.JSONDecoder().raw_decode(content[start:])[0])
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
      secrets=config_secrets({"password": "Zq7!vault9"}))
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
