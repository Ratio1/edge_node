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

from extensions.business.cybersec.red_mesh import llm_secret_mask as mask_mod
from extensions.business.cybersec.red_mesh.graybox.models import target_config as target_config_mod
from extensions.business.cybersec.red_mesh.graybox.models.target_config import ApiTokenEndpoint
from extensions.business.cybersec.red_mesh.llm_secret_mask import (
  config_secrets,
  mask_llm_request,
  mask_scan_data,
  mask_secrets,
  probe_secrets,
)
from extensions.business.cybersec.red_mesh.llm_input_builder import build_llm_input
from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as mixin_mod
from extensions.business.cybersec.red_mesh.services import finalization as finalization_mod
from extensions.business.cybersec.red_mesh.services import secrets as secrets_mod
from extensions.business.cybersec.red_mesh.tenancy import engagements as engagements_mod
from extensions.business.cybersec.red_mesh.worker.service import common as common_mod
from extensions.business.cybersec.red_mesh.worker.service import database as database_mod

from .conftest import mock_plugin_modules
from .cost_growth import assert_cost_grows_slowly

mock_plugin_modules()
from extensions.business.cybersec.red_mesh import pentester_api_01 as api_mod  # noqa: E402


def _config(**fields):
  return config_secrets(fields)


def _report(*creds, probe="_service_info_ssh", field="accepted_credentials", **extra):
  """A report as the worker stores it: service_info[port][probe method][field]."""
  return {"service_info": {"22": {probe: {field: list(creds), **extra}}}}


class TestKnownSecrets(unittest.TestCase):

  def test_configured_and_probe_recorded_secrets_are_masked_where_prose_repeats_them(self):
    secrets = probe_secrets(_report("deploy:Zq7!vault9")) | _config(official_username="qa", official_password="Wint3r-Sale")
    self.assertEqual(mask_secrets("Operators reuse Zq7!vault9 and Wint3r-Sale elsewhere.", secrets),
                     "Operators reuse *** and *** elsewhere.")

  def test_short_or_common_value_is_masked_only_in_pair_or_field_position(self):
    secrets = probe_secrets(_report("admin:1234", "root:root"))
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

  def test_a_plain_password_after_a_label_or_in_a_password_column_is_blanked(self):
    for text in ("Login page shows Password: changeme", "passwd : changeme",
                 "| User | Password |\n| --- | --- |\n| alice | Cedar5521x |"):
      self.assertNotRegex(mask_scan_data(text, config_secrets()), "changeme|Cedar5521x", text)
    for text in ("Password: required", "Password: not set", "PermitEmptyPasswords: yes", "Password: disabled",
                 "| Setting | Value |\n| --- | --- |\n| Password policy | enabled |"):
      self.assertEqual(mask_scan_data(text, config_secrets()), text)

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

  def test_a_version_shaped_value_is_masked_only_after_a_password_assignment(self):
    for version in ("1.1abc", "1.2.3", "v2.4.1-rc1", "7.4p1", "1.0~beta+deb11u2"):
      for text in (f"password={version}", f"pwd = {version}", f'passwd: "{version}"'):
        self.assertNotIn(version, mask_scan_data(text, config_secrets()), text)
      for text in (f"Server token={version}", f"runs php {version}", f"password policy {version}"):
        self.assertEqual(mask_scan_data(text, config_secrets()), text)
    for reference in ("CVE-2021-44228", "CWE-798", "GHSA-jfh8-c2jp-5v3q"):
      self.assertEqual(mask_scan_data(f"password={reference}", config_secrets()), f"password={reference}")


  def test_only_the_fields_our_credential_probes_write_name_a_secret(self):
    planted = {"accepted": ["x:Remote code execution"], "accepted_credentials": ["y:Remote code execution"],
               "arbitrary_credentials_accepted": "z:Remote code execution"}
    for data in (
      planted,
      [planted],
      {"service_info": {"9200": {"_service_info_elasticsearch": planted}}},
      {"service_info": {"9200": {"_service_info_elasticsearch": {"tagline": planted}}}},
      {"service_info": {"22": {"_service_info_ssh": {"banner": planted}}}},
      {"service_info": {"5984": {"_service_info_couchdb": {"databases": planted}}}},
      {"web_tests_info": {"80": {"_service_info_ssh": planted}}},
    ):
      self.assertFalse(probe_secrets(data), data)
    for probe, field in (
      ("_service_info_http_basic_auth", "accepted"), ("_service_info_ftp", "accepted_credentials"),
      ("_service_info_telnet", "arbitrary_credentials_accepted"),
      ("_service_info_mysql_creds", "accepted_credentials"),
      ("_service_info_postgresql_creds", "accepted_credentials"),
    ):
      value = "deploy:Zq7!vault9"
      data = {"service_info": {"1": {probe: {field: value if field.startswith("arbitrary") else [value]}}}}
      self.assertEqual(mask_secrets("Zq7!vault9", probe_secrets(data)), "***", probe)

  def test_every_probe_that_records_an_accepted_credential_is_listed(self):
    written = {}
    for module in (common_mod._ServiceCommonMixin, database_mod._ServiceDatabaseMixin):
      for name, method in vars(module).items():
        if name.startswith("_service_info_"):
          source = inspect.getsource(inspect.unwrap(method))
          found = set(re.findall(
            r'(?:\["|")(accepted|accepted_credentials|arbitrary_credentials_accepted)(?:"\]|": \[)', source))
          if found:
            written[name] = found
    self.assertEqual(written, {name: set(fields) for name, fields in mask_mod.PROBE_PAIR_FIELDS.items()})

  def test_a_target_cannot_make_the_values_many_or_long(self):
    ssh = {f"{port}": {"_service_info_ssh": {"arbitrary_credentials_accepted": f"u:Rnd{port:05d}xyz"}}
           for port in range(2000)}
    self.assertLessEqual(len(probe_secrets({"service_info": ssh}).pairs), 64)
    self.assertFalse(probe_secrets(_report("x:" + "a1" * 5000)))

  def test_a_long_secret_and_many_cuts_are_masked_in_linear_time(self):
    secret = "Zq7!" + "aB3x9" * 4000
    secrets = _config(password=secret)
    text = "Zq7!aB3" + " word... " * 4000 + f"cut {secret[:9000]}... end {secret}"
    started = time.monotonic()
    out = mask_secrets(text, secrets)
    self.assertLess(time.monotonic() - started, 5)
    self.assertIn("cut ***... end ***", out)

  def test_an_invisible_character_does_not_hide_a_secret(self):
    secrets = _config(official_username="user", official_password="toor")
    for hidden in ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\x00"):
      self.assertEqual(mask_scan_data(f"seen user:to{hidden}or here", secrets), "seen user:*** here", repr(hidden))
      self.assertEqual(mask_scan_data(f"password=hun{hidden}ter2x", config_secrets()), "password=***")
    untouched = "zero\u200bwidth text"
    self.assertEqual(mask_scan_data(untouched, secrets), untouched)

  def test_an_invisible_character_inside_a_configured_secret_does_not_stop_the_match(self):
    secrets = _config(official_password="Zq7!vau\u200blt9")
    for text in ("seen Zq7!vault9 here", "seen Zq7!vau\u200blt9 here"):
      self.assertEqual(mask_secrets(text, secrets), "seen *** here", repr(text))
    # JSON text spells the invisible character out, and HTTP Basic encodes it.
    for form in (json.dumps("Zq7!vau\u200blt9")[1:-1], base64.b64encode("Zq7!vau\u200blt9".encode()).decode()):
      self.assertEqual(mask_secrets(f"seen {form} here", secrets), "seen *** here", form)

  def test_every_format_character_is_seen_through(self):
    secrets = _config(official_password="Zq7!vault9")
    for hidden in ("\u00ad", "\u200e", "\u200f", "\u202a", "\u202e", "\u2061", "\u2069", "\U000e0041"):
      self.assertEqual(mask_secrets(f"seen Zq7!va{hidden}ult9 here", secrets), "seen *** here", repr(hidden))

  def test_a_character_the_prompt_strips_does_not_put_a_split_secret_back_together(self):
    secrets = _config(official_password="Zq7!vault9")
    for hidden in ("\x80", "\x9f", "\ud800", "\x0c", "\x85", "\u2028"):
      llm_input = build_llm_input(
        findings=[{"severity": "HIGH", "title": f"seen Zq7!va{hidden}ult9 here"}], secrets=secrets)
      self.assertEqual(llm_input.findings[0]["title"], "seen *** here", repr(hidden))

  def test_overlapping_secrets_are_both_masked_whole(self):
    secrets = config_secrets({"password": "Head-1-shared9"}, {"password": "shared9-Tail-2"})
    self.assertEqual(mask_secrets("seen Head-1-shared9-Tail-2 here", secrets), "seen *** here")

  def test_the_worst_text_a_job_can_produce_is_masked_quickly(self):
    def job(pairs, chars):
      ports = {str(port): {"_service_info_ftp": {
        "arbitrary_credentials_accepted": f"usr{port:05d}:Rnd{port:05d}xYz9"}} for port in range(pairs)}
      ports["9200"] = {"_service_info_elasticsearch": {"cluster_name": "." * chars}}
      report = {"service_info": ports}
      finding = {"severity": "HIGH", "title": "Cluster " + "." * chars, "description": "Rnd00000" + "." * chars}
      return report, [finding] * 6, probe_secrets(report)

    def mask(built):
      report, _, secrets = built
      mask_scan_data(report, secrets)

    def build(built):
      report, findings, secrets = built
      build_llm_input(findings=findings, aggregated_report=report, secrets=secrets)

    large = job(64, 2_000_000)
    with self.subTest("the cost of a mask follows the text"):
      assert_cost_grows_slowly(self, mask, job(64, 125_000), large, small_runs=16)
    with self.subTest("the number of secrets hardly adds to it"):
      assert_cost_grows_slowly(self, lambda secrets: secrets.mask("." * 250_000), job(4, 1)[2], large[2], small_runs=1)
    with self.subTest("the cost of a prompt follows its limit and not the text"):
      assert_cost_grows_slowly(self, build, job(64, 25_000), job(64, 400_000), small_runs=1)

  def test_cutting_a_long_field_never_lets_a_part_of_a_secret_through(self):
    secret = "Zq7!vault9-Kp4-Wm8-long"
    secrets = _config(official_username="qa", official_password=secret, regular_password="toor")
    # The secret stands at every offset around the field limit and around the masking window behind it.
    for lead in (*range(560, 610), *range(1800, 1960)):
      for text in ("." * lead + secret + "x" * 4000,
                   f"{secret} " * 20 + "y" * lead + secret + "z" * 4000):
        sent = json.dumps(build_llm_input(findings=[{"description": text}], secrets=secrets).to_dict())
        self.assertNotIn("Zq7", sent, lead)
    for lead in range(500, 1900, 1):
      text = "y " * (lead // 2) + "ftp://bob:S3cretpw99@host/ " + "z" * 4000
      sent = json.dumps(build_llm_input(findings=[{"description": text}], secrets=secrets).to_dict())
      self.assertNotIn("S3cr", sent, lead)

  def test_the_builder_masks_what_it_takes_before_it_cuts_it(self):
    secrets = _config(official_password="Zq7!vault9")
    built = build_llm_input(
      findings=[{"title": "Uses Zq7!vault9", "tags": ["Zq7!vault9"],
                 "affected_assets": [{"url": "http://h/?password=hunter2x"}]}],
      aggregated_report={"service_info": {"80": {"_graybox_auth": {"admin_context": "Zq7!vault9"}}}},
      engagement={"client_name": "Zq7!vault9"}, secrets=secrets).to_dict()
    self.assertNotRegex(json.dumps(built), "vault9|hunter2x")

  def test_a_word_of_our_own_lists_is_masked_only_in_a_login_context(self):
    words = ApiTokenEndpoint().weak_secret_candidates
    secrets = config_secrets({"target_config": {"weak_secret_candidates": words}}) \
      | probe_secrets(_report("admin:password", "root:toor"))
    prose = "A secret key or default password changeme topic; rotate the jwt key, secret password."
    self.assertEqual(mask_secrets(prose, secrets), prose)
    self.assertEqual(
      mask_secrets('secret: changeme, token="jwt", password is default, password \'key\', admin:password, root / toor',
                   secrets),
      'secret: ***, token="***", password is ***, password \'***\', admin:***, root / ***')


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


  def test_every_field_of_a_host_credential_secret_is_learnt(self):
    for name in engagements_mod.HOST_SECRET_FIELDS:
      secrets = config_secrets({"username": "root", name: "Zq7!vault9"})
      self.assertEqual(mask_secrets("Zq7!vault9", secrets), "***", name)

  def test_the_body_of_a_private_key_is_masked_as_one_piece_and_line_by_line(self):
    body = ["b3BlbnNzaC1rZXktdjEAAAAAB" + "Q" * 45, "AAAAMwAAAAtzc2gtZWQyNTUxOQ" + "r" * 44, "Zm9vYmFyYmF6cXV4MTIz"]
    key = "\n".join(["-----BEGIN OPENSSH PRIVATE KEY-----", *body, "-----END OPENSSH PRIVATE KEY-----"])
    secrets = config_secrets({"username": "root", "private_key": key})
    for text in (key, key.replace("\n", "\r\n"), "".join(body), *body, json.dumps(key)):
      masked = mask_secrets(f"seen {text} here", secrets)
      for line in body:
        self.assertNotIn(line, masked)
    self.assertEqual(mask_secrets("an OPENSSH PRIVATE KEY was found", secrets), "an OPENSSH PRIVATE KEY was found")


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
    self.assertLessEqual(2 * load.call_args.kwargs["timeout"], 10)

  def test_a_failed_read_is_not_repeated_on_later_loop_passes_of_the_same_scan_pass(self):
    owner = mock.Mock(spec=["P"])
    with patch.object(finalization_mod, "job_llm_secrets", return_value=None) as read:
      for _loop in range(3):
        self.assertIsNone(finalization_mod._pass_llm_secrets(owner, "j", 1, {}, self.config))
      self.assertEqual(read.call_count, 1)
      finalization_mod._pass_llm_secrets(owner, "j", 2, {}, self.config)
      finalization_mod._pass_llm_secrets(owner, "other", 1, {}, self.config)
      self.assertEqual(read.call_count, 3)

  def test_a_failed_read_is_tried_again_after_a_short_time(self):
    owner = mock.Mock(spec=["P"])
    clock = [1000.0]
    with patch.object(finalization_mod, "job_llm_secrets", return_value=None) as read, \
         patch.object(finalization_mod.time, "monotonic", lambda: clock[0]):
      finalization_mod._pass_llm_secrets(owner, "j", 1, {}, self.config)
      clock[0] += 5
      finalization_mod._pass_llm_secrets(owner, "j", 1, {}, self.config)
      self.assertEqual(read.call_count, 1)
      clock[0] += 120
      read.return_value = config_secrets({"password": "Zq7!vault9"})
      self.assertTrue(finalization_mod._pass_llm_secrets(owner, "j", 1, {}, self.config))
      self.assertEqual(read.call_count, 2)

  def _host_job(self, row):
    self.config = {"scan_type": "network", "execution_binding": {
      "tenant_id": "t", "engagement_id": "e", "engagement_asset_id": "a"}}
    self.owner._execution_service.return_value.store.get.return_value = row

  def test_the_host_audit_password_of_the_engagement_is_learnt(self):
    self._host_job({"host_credentials": {"a": {"kind": "ssh", "username": "root", "secret_ref": "QmHost"}}})
    with patch.object(secrets_mod.R1fsSecretStore, "load_host_credentials",
                      side_effect=[None, {"password": "Zq7!vault9"}]) as load:
      secrets = secrets_mod.job_llm_secrets(self.owner, "j", {}, self.config)
    self.assertEqual(mask_secrets("Zq7!vault9", secrets), "***")
    self.assertEqual(load.call_args.args, ("QmHost",))
    self.assertLessEqual(2 * load.call_args.kwargs.pop("timeout"), 10)
    self.assertEqual(load.call_args.kwargs, {"tenant_id": "t", "engagement_id": "e", "asset_id": "a"})

  def test_an_unreadable_host_credential_or_engagement_counts_as_unreadable(self):
    for row in ({"host_credentials": {"a": {"kind": "ssh", "username": "root", "secret_ref": "QmHost"}}}, None):
      self._host_job(row)
      with patch.object(secrets_mod.R1fsSecretStore, "load_host_credentials", return_value=None):
        self.assertIsNone(secrets_mod.job_llm_secrets(self.owner, "j", {}, self.config), row)
    self.assertNotIn("QmHost", str(self.owner.P.call_args_list))

  def test_an_asset_without_a_host_credential_needs_no_read(self):
    self._host_job({})
    secrets = secrets_mod.job_llm_secrets(self.owner, "j", {}, self.config)
    self.assertIsNotNone(secrets)
    self.assertFalse(secrets)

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

      def __init__(self, url):
        self.url = url

      def json(self):
        if self.url.endswith("/status"):
          return {"config": {"provider": "local", "model_n_ctx": 8192}}
        reply = {"executive_headline": "HIGH: Zq7!vault9 works.", "background_draft": "Scan.",
                 "overall_posture": "Exposed with Zq7!vault9.", "recommendation_summary": ["Rotate."],
                 "strategic_roadmap": {"near_term": ["a"], "mid_term": ["b"], "long_term": ["c"]},
                 "attack_chain_narratives": ["n"], "coverage_gaps": [], "conclusion": "Fix now."}
        return {"choices": [{"message": {"content": json.dumps(reply)}}]}

    def _request(session, method, url, json=None, **kwargs):
      if json is not None:
        sent.append(json)
      return _Response(url)

    class _Host(mixin_mod._RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def get_upstream_config(self):
        return {"LLM_AGENT": self.cfg_llm_agent}

      def _materialize_per_node_config(self, config):
        return config

      def semaphore_get_env(self):
        return {"API_IP": "h", "API_PORT": "1"}

      def _semaphore_get_keys(self):
        return ["llm_agent"]

      def P(self, *args, **kwargs):
        pass

      Pd = P

    finding = {"severity": "HIGH", "title": 'Login "password=hunter2x" seen',
               "description": "Operators type \u201cZq7!vault9\u201d.", "confidence": "certain"}
    with patch.object(mixin_mod.requests.Session, "request", _request):
      sections = _Host()._run_structured_report_sections(
        "j", [finding], _report("ops:Zq7!vault9"))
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
      llm_input=None, api_host="h", api_port=1,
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


class TestPasswordWordingsInScanText(unittest.TestCase):

  def test_a_password_named_in_words_is_masked_before_the_model_reads_it(self):
    for text in ("The password is Velvet99x.", "Sign in using password Velvet99x today.",
                 "The default password (Velvet99x) was accepted.", "Parola este Velvet99x.",
                 "The password is 'Velvet99x'."):
      with self.subTest(text=text):
        self.assertNotIn("Velvet99x", mask_scan_data({"description": text}, config_secrets({}))["description"])
        self.assertNotIn("Velvet99x", mask_mod.mask_prompt_text(text, config_secrets({}), 240))

  def test_ordinary_text_about_passwords_stays(self):
    for text in ("The password is required.", "The password is weak.", "Password reuse was not tested.",
                 "SSH password authentication is enabled.", "The password field is sent over HTTP.",
                 "Set PasswordAuthentication no in sshd_config.",
                 "SSH server accepts empty passwords (PermitEmptyPasswords yes)",
                 "MySQL uses the mysql_native_password plugin.", "Files may hold database passwords, API keys."):
      with self.subTest(text=text):
        self.assertEqual(mask_scan_data(text, config_secrets({})), text)

  def test_a_password_glued_or_spaced_after_a_tool_option_is_masked(self):
    for text, expected in (("Ran mysql -u root -pWalnut9833x against the host.",
                            "Ran mysql -u root -p*** against the host."),
                           ("mysql -u root -pwonderland", "mysql -u root -p***"),
                           ("mysql -u app -p9Harbor42", "mysql -u app -p***"),
                           ("mysql -u app -p827361!", "mysql -u app -p***."),  # the mark goes with the password
                           ("sshpass -p wonderland ssh root@10.0.0.5", "sshpass -p *** ssh root@10.0.0.5")):
      with self.subTest(text=text):
        self.assertEqual(mask_scan_data(text, config_secrets({})), expected)
        self.assertEqual(mask_mod.mask_prompt_text(text, config_secrets({}), 240), expected)

  def test_ordinary_tool_flags_in_scanned_text_stay(self):
    for text in ("mysql -u root -p 3306", "mysql -u root -p3306.", "mysql -h db -port 3306", "nmap -p 22,80,3306 db (mysql)",
                 "nmap -sV -p 1-1024 mysql.example.com", "psql -h db -U app -p 6543", "docker run -u 1000 -p 8080:80 web",
                 "mysql client found; start it with -protocol tcp"):
      with self.subTest(text=text):
        self.assertEqual(mask_scan_data(text, config_secrets({})), text)


class TestLongAndShortSecrets(unittest.TestCase):

  def test_a_quoted_password_holding_spaces_is_masked_whole(self):
    for text, expected in (('password="Spring2026 blue-harbor" end', 'password="***" end'),
                           ("pwd='correct horse 9' end", "pwd='***' end")):
      self.assertEqual(mask_scan_data(text, config_secrets({})), expected)

  def test_a_long_token_in_scanned_text_is_masked_whole(self):
    token = "a1B2" * 50
    out = mask_scan_data(f"token={token} end", config_secrets({}))
    self.assertEqual(out, "token=*** end")

  def test_a_short_configured_password_with_signs_is_masked_anywhere(self):
    self.assertEqual(mask_scan_data("Welcome Ab3!xy", _config(official_password="Ab3!xy")), "Welcome ***")

  def test_a_password_holding_a_separator_control_is_masked_in_a_finding_title(self):
    password = "Blue\x85harbor9"
    out = build_llm_input(findings=[{"severity": "HIGH", "title": f"Login with {password} works"}],
                          secrets=_config(official_password=password))
    self.assertEqual(out.findings[0]["title"], "Login with *** works")

  def test_a_password_the_text_shows_is_masked_whole_across_a_separator_control(self):
    for control in ("\x0b", "\x0c", "\x1c", "\x1f"):
      for text, expected in (
        (f"password=Blue{control}harbor9", "password=***"),
        # the second pair is found only when the control is read as a space
        (f"password=Blue{control}harbor9 and password is{control}Qx7!pa",
         "password=*** andpassword is ***"),
      ):
        with self.subTest(text=text):
          out = build_llm_input(findings=[{"severity": "HIGH", "title": text}], secrets=config_secrets({}))
          title = out.findings[0]["title"]
          self.assertNotIn("harbor9", title)
          self.assertNotIn("Qx7", title)
          if "Qx7" not in text:
            self.assertEqual(title, expected)

if __name__ == "__main__":
  unittest.main()
