"""RM-273 Phase 3e: the evidence rule. A secret-bearing path stores key names only,
every other body is masked then cut, a masking error stores no body."""
import gzip
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.graybox import evidence_mask
from extensions.business.cybersec.red_mesh.graybox.probes.base import _artifact_from_response
from extensions.business.cybersec.red_mesh.graybox.findings import scrub_graybox_secrets
from extensions.business.cybersec.red_mesh.graybox.worker import GrayboxLocalWorker
from extensions.business.cybersec.red_mesh.tests.test_probes_misconfig import (
  _make_probe, _mock_response,
)

DEBUG = ("/debug/config/", "/.env", "/actuator/env")
PEM = ("-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n"
       "abcdEFGH1234ijkl==\n-----END RSA PRIVATE KEY-----")


def _resp(url, body, ctype="text/plain", status=200):
  r = MagicMock()
  r.status_code = status
  r.url = url
  r.request.method = "GET"
  r.request.url = url
  r.request.headers = {}
  r.request.body = None
  r.headers = {"content-type": ctype}
  r.text = body
  r.elapsed = None
  return r


def _body(url, body, ctype="text/plain", secret_paths=DEBUG):
  art = _artifact_from_response(_resp(url, body, ctype), scrub_graybox_secrets, secret_paths)
  return art.response_snapshot


class TestSecretPathKeysOnly(unittest.TestCase):
  def test_env_as_octet_stream(self):
    out = _body("http://t/.env", "DB_PASSWORD=hunter2hunter2\nAWS_KEY=AKIAXYZ123\nNAME: bob\n",
                "application/octet-stream")
    self.assertNotIn("hunter2", out)
    self.assertNotIn("AKIAXYZ123", out)
    self.assertNotIn("bob", out)
    self.assertIn("DB_PASSWORD", out)
    self.assertIn("AWS_KEY", out)

  def test_actuator_env_secret_under_value_key(self):
    body = '{"propertySources":[{"properties":{"db.pass":{"value":"s3cr3tvalue"}}}]}'
    out = _body("http://t/actuator/env", body, "application/json")
    self.assertNotIn("s3cr3tvalue", out)
    self.assertIn("db.pass", out)
    self.assertIn("value", out)

  def test_html_debug_table(self):
    body = "<table><tr><th>SECRET_KEY</th><td>topsecretvalue99</td></tr></table>"
    out = _body("http://t/debug/config/", body, "text/html")
    self.assertNotIn("topsecretvalue99", out)
    self.assertIn("SECRET_KEY", out)

  def test_pem_in_secret_path(self):
    out = _body("http://t/.env", PEM)
    self.assertNotIn("MIIEvQ", out)
    self.assertNotIn("abcdEFGH", out)


class TestOrdinaryBodyMasked(unittest.TestCase):
  def test_pem_block_masked(self):
    out = _body("http://t/page", "intro\n" + PEM + "\noutro")
    self.assertNotIn("MIIEvQ", out)
    self.assertNotIn("abcdEFGH", out)
    self.assertIn("intro", out)
    self.assertIn("outro", out)

  def test_secret_key_value_masked_and_text_kept(self):
    out = _body("http://t/page", 'hello {"password": "hunter2hunter2"} bye')
    self.assertNotIn("hunter2", out)
    self.assertIn("hello", out)

  def test_cut_to_window(self):
    out = _body("http://t/page", "a" * 10000)
    self.assertLessEqual(len(out), 2048)

  def test_binary_body_stores_no_content(self):
    out = _body("http://t/blob", "\x00\x01\x02��" * 50, "application/octet-stream")
    self.assertNotIn("\x00", out)
    self.assertIn("binary", out)

  def test_compressed_body_stores_no_content(self):
    raw = gzip.compress(b"password=hunter2hunter2 " * 20).decode("latin-1")
    out = _body("http://t/page", raw, "text/html")
    self.assertNotIn("hunter2", out)
    self.assertIn("binary", out)

  def test_masking_error_fails_closed(self):
    def boom(text):
      if "hunter2" in text:
        raise RuntimeError("boom")
      return text
    out = _artifact_from_response(
      _resp("http://t/page", "password=hunter2hunter2"), boom, DEBUG).response_snapshot
    self.assertIn("evidence_masking_failed", out)
    self.assertNotIn("hunter2", out)

  def test_non_str_url_is_masked_as_ordinary(self):
    r = _resp(MagicMock(), "password=hunter2hunter2")
    out = _artifact_from_response(r, scrub_graybox_secrets, DEBUG).response_snapshot
    self.assertNotIn("hunter2", out)


class TestProbeWiring(unittest.TestCase):
  def test_a02_01_snapshot_has_keys_only(self):
    sess = MagicMock()
    resp = _mock_response(200, "DB_PASSWORD=hunter2hunter2\n" + "x=1\n" * 20)
    resp.request.method = "GET"
    resp.request.url = "http://testapp.local:8000/.env"
    resp.request.headers = {}
    resp.request.body = None
    sess.get = MagicMock(return_value=resp)
    probe = _make_probe(debug_paths=["/.env"], anon_session=sess)
    probe._test_debug_exposure()
    f = probe.findings[0]
    self.assertEqual(f.status, "vulnerable")
    snap = f.evidence_artifacts[0].response_snapshot
    self.assertNotIn("hunter2", snap)
    self.assertIn("DB_PASSWORD", snap)

  def test_a02_01_decides_on_the_kept_body(self):
    sess = MagicMock()
    sess.get = MagicMock(return_value=_mock_response(200, "x" * 10))
    probe = _make_probe(debug_paths=["/.env"], anon_session=sess)
    probe._test_debug_exposure()
    self.assertEqual(probe.findings[0].status, "not_vulnerable")


class _Worker(GrayboxLocalWorker):
  def __init__(self, redactor):
    self.job_config = MagicMock(redact_credentials=True)
    self.owner = MagicMock()
    self.owner._redact_report = redactor
    self._port_key = "8000"
    self.stored = []
    self.logs = []

  def P(self, msg, **kw):
    self.logs.append(msg)

  def _sanitize_error(self, value):
    return str(value)

  def _store_evidence_blob(self, request, response, digest):
    self.stored.append(response)
    return "cid-1"


class TestAttachEvidenceFailsClosed(unittest.TestCase):
  def _flat(self):
    return {"status": "vulnerable", "evidence_artifacts": [{
      "summary": "GET http://t/?token=abc -> HTTP 200",
      "request_snapshot": "GET http://t/?token=abc",
      "response_snapshot": "password=hunter2hunter2",
      "content_sha256": "old", "raw_evidence_cid": "",
    }]}

  def test_redaction_failure_drops_snapshots_and_stores_nothing(self):
    def boom(_):
      raise RuntimeError("redact broke")
    w = _Worker(boom)
    flats = w._attach_evidence_cids([self._flat()], "k")
    art = flats[0]["evidence_artifacts"][0]
    self.assertNotIn("hunter2", art["response_snapshot"])
    self.assertEqual(art["request_snapshot"], "")
    self.assertEqual(art["raw_evidence_cid"], "")
    self.assertIn("evidence_masking_failed", art["response_snapshot"])
    self.assertEqual(w.stored, [])

  def test_redaction_success_still_stores(self):
    w = _Worker(lambda report: report)
    flats = w._attach_evidence_cids([self._flat()], "k")
    self.assertEqual(flats[0]["evidence_artifacts"][0]["raw_evidence_cid"], "cid-1")


class TestEvidenceStrings(unittest.TestCase):
  def test_bounded_masks_and_cuts(self):
    out = evidence_mask.bounded("x password=hunter2hunter2 " + "y" * 500, 100)
    self.assertNotIn("hunter2", out)
    self.assertLessEqual(len(out), 100)


if __name__ == "__main__":
  unittest.main()


class TestRound1(unittest.TestCase):
  """Fix round 1: marker, prefixed and query debug paths, redactor shape, value-like keys, C1, wiring."""

  def _probe(self, paths, url, text, target="http://testapp.local:8000"):
    resp = _mock_response(200, text)
    resp.request.method = "GET"
    resp.request.url = url
    resp.request.headers = {}
    resp.request.body = None
    sess = MagicMock()
    sess.get = MagicMock(return_value=resp)
    probe = _make_probe(debug_paths=paths, anon_session=sess)
    probe.target_url = target
    probe._test_debug_exposure()
    return probe.findings[0]

  def test_soft_404_page_is_not_vulnerable(self):
    f = self._probe(["/.env"], "http://testapp.local:8000/.env",
                    "<html><body>Welcome to the single page app, nothing here at all</body></html>")
    self.assertEqual(f.status, "not_vulnerable")

  def test_prefixed_target_env_is_keys_only(self):
    f = self._probe(["/.env"], "http://t/app/.env",
                    "MAIL_PASS=pw12345678\nSTRIPE=sk_live_abcdefgh12345\n", target="http://t/app")
    snap = f.evidence_artifacts[0].response_snapshot
    self.assertEqual(f.status, "vulnerable")
    self.assertNotIn("pw12345678", snap)
    self.assertNotIn("sk_live_abcdefgh", snap)
    self.assertIn("MAIL_PASS", snap)

  def test_debug_path_with_query_is_keys_only(self):
    f = self._probe(["/debug/config?format=json"], "http://testapp.local:8000/debug/config",
                    '{"config":{"value":"s3cr3tvalue"}}')
    self.assertNotIn("s3cr3tvalue", f.evidence_artifacts[0].response_snapshot)

  def test_continuation_and_value_like_keys_dropped(self):
    names = evidence_mask.key_names("SECRET_KEY=\nZXlKaGJHY2lPaUpJVXpJMU5pSjk=\nOK_NAME=1\n")
    self.assertEqual(names, ["SECRET_KEY", "OK_NAME"])

  def test_c1_controls_count_as_binary(self):
    raw = bytes(range(0x80, 0xa0)) * 10 + b"abcdefghij" * 10
    out = _body("http://t/page", raw.decode("latin-1"))
    self.assertIn("binary", out)

  def test_ordinary_env_body_credential_patterns(self):
    out = _body("http://t/page",
                "MAIL_PASS=pw12345678\nKEY=sk_live_abcdefgh12345\nDSN=postgres://u:dbpw123456@h/db\n")
    for leak in ("pw12345678", "sk_live_abcdefgh", "dbpw123456"):
      self.assertNotIn(leak, out)

  def test_attach_fails_closed_when_redactor_drops_findings(self):
    flat = TestAttachEvidenceFailsClosed()._flat()
    w = _Worker(lambda report: {"graybox_results": {"8000": {"k": {"findings": []}}}})
    art = w._attach_evidence_cids([flat], "k")[0]["evidence_artifacts"][0]
    self.assertEqual(art["response_snapshot"], evidence_mask.MASKING_FAILED)
    self.assertEqual(w.stored, [])

  def test_attach_fails_closed_when_redactor_drops_artifacts(self):
    flat = TestAttachEvidenceFailsClosed()._flat()
    w = _Worker(lambda report: {"graybox_results": {"8000": {"k": {"findings": [{"evidence_artifacts": []}]}}}})
    art = w._attach_evidence_cids([flat], "k")[0]["evidence_artifacts"][0]
    self.assertEqual(art["response_snapshot"], evidence_mask.MASKING_FAILED)

  def test_api_access_owner_value_wiring(self):
    from extensions.business.cybersec.red_mesh.tests import test_probes_api_access as m
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import ApiObjectEndpoint
    ep = ApiObjectEndpoint(path="/api/records/{id}/", test_ids=[42], owner_field="owner")
    p = m._make_probe(object_endpoints=[ep])
    p.auth.regular_session.get.return_value = m._mock_response(
      json_body={"owner": "-----BEGIN PRIVATE KEY-----AAAAZZZZ-----END PRIVATE KEY-----"})
    p.run()
    f = next(x for x in p.findings if x.status == "vulnerable")
    self.assertNotIn("AAAAZZZZ", " ".join(f.evidence) + " ".join(f.replay_steps))

  def test_misconfig_server_returned_wiring(self):
    from extensions.business.cybersec.red_mesh.tests.test_probes_misconfig import TestJwtWeakAlgPTA0212 as T
    me = _mock_response(status=200, content_type="application/json")
    me.json = MagicMock(return_value={"is_admin": True, "alg": "none",
                                      "note": "-----BEGIN PRIVATE KEY-----AAAAZZZZ-----END PRIVATE KEY-----"})
    probe = T()._setup(me)
    probe._test_jwt_weak_alg()
    f = next(x for x in probe.findings if x.scenario_id == "PT-A02-12" and x.status == "vulnerable")
    self.assertNotIn("AAAAZZZZ", " ".join(f.evidence))

  def test_mass_assignment_owner_is_cut(self):
    from extensions.business.cybersec.red_mesh.tests.test_probes_access import TestMassAssignmentOwnershipPTA0402 as T
    t = T()
    probe = t._setup(before_owner="alice", after_owner="Z" * 400)
    probe._test_mass_assignment_ownership()
    f = next(x for x in probe.findings if x.scenario_id == "PT-A04-02")
    self.assertTrue(all(len(e) < 300 for e in f.evidence), f.evidence)

  def test_weak_hmac_stores_no_token_characters(self):
    from extensions.business.cybersec.red_mesh.tests.test_probes_api_auth import (
      _make_probe as mk, _resp as rs, _hs256_jwt, ApiTokenEndpoint)
    tok = ApiTokenEndpoint(token_path="/api/token/", protected_path="/api/me/",
                           weak_secret_candidates=["changeme"])
    p = mk(token_endpoints=tok)
    real = _hs256_jwt({"sub": "alice"}, "changeme")
    p.auth.official_session.post.return_value = rs(json_body={"token": real})
    p.run_safe("api_jwt_weak_hmac", p._test_jwt_weak_hmac)
    ev = " ".join(p.findings[0].evidence)
    self.assertNotIn(real[:8], ev)


class TestRound2(unittest.TestCase):
  """Fix round 2: exact marker, redirect from a secret path, continuation lines, DSN userinfo, wiring."""
  _probe = TestRound1._probe

  def test_spa_with_inline_style_is_not_vulnerable(self):
    html = ('<!doctype html><html><head><style>body { margin: 0; }\nhtml {\n  color: red;\n}</style>'
            '</head><body><div id="root"></div><script>var a = {apiUrl: "/api"};</script></body></html>')
    self.assertEqual(self._probe(["/.env"], "http://testapp.local:8000/.env", html).status, "not_vulnerable")

  def test_json_soft_404_is_not_vulnerable(self):
    f = self._probe(["/.env"], "http://testapp.local:8000/.env", '{"error":"not found","status":404}')
    self.assertEqual(f.status, "not_vulnerable")

  def test_env_with_secret_key_is_vulnerable(self):
    f = self._probe(["/.env"], "http://testapp.local:8000/.env", "DB_PASSWORD=hunter2hunter2\n")
    self.assertEqual(f.status, "vulnerable")

  def test_debug_table_row_is_a_marker(self):
    f = self._probe(["/debug/config/"], "http://testapp.local:8000/debug/config/",
                    "<table><tr><th>DEBUG</th><td>True</td></tr></table>")
    self.assertEqual(f.status, "vulnerable")

  def test_redirect_from_secret_path_is_keys_only(self):
    hop = MagicMock()
    hop.url = "http://t/.env"
    r = _resp("http://t/page", '{"value":"hunter2"}', "application/json")
    r.history = [hop]
    out = _artifact_from_response(r, scrub_graybox_secrets, DEBUG).response_snapshot
    self.assertNotIn("hunter2", out)
    self.assertIn("value", out)

  def test_continuation_lines_after_empty_value_dropped(self):
    for text in ("SECRET_KEY=\nmysupersecretpassword123=\n", "TOKEN=\nZXlKaGJHY2lPaUpJ=\n"):
      self.assertEqual(len(evidence_mask.key_names(text)), 1, text)
    self.assertEqual(evidence_mask.key_names("EMPTY=\nNEXT_KEY=1\n"), ["EMPTY", "NEXT_KEY"])

  def test_no_multi_line_value_is_read_as_a_name(self):
    # Reviewer repros (3e re-review 2): upper-case and padded wraps, quoted, backslash and indented forms.
    cases = {
      "SECRET_KEY=\nPASSWORD1234567890=\n": ["SECRET_KEY"],
      "TOTP_SEED=\nJBSWY3DPEHPK3PXP=\n": ["TOTP_SEED"],
      "OTP_SECRET=\nJBSWY3DPEHPK3PXPJBSWY3DP====\n": ["OTP_SECRET"],
      "X=\nAKIAIOSFODNN7EXAMPLE=\n": ["X"],
      'SECRET_KEY="\nmysupersecretpassword123=\n"\nNEXT=1\n': ["SECRET_KEY", "NEXT"],
      'KEY="line1\nAbC12xyz="\n': ["KEY"],
      "SECRET_KEY=\\\nmysupersecretpassword123=\nNEXT=1\n": ["SECRET_KEY", "NEXT"],
      "SECRET_KEY=\n  mysupersecretpassword123=\n": ["SECRET_KEY"],
      "parent:\n  child: value\n": ["parent", "child"],
      'SECRET_KEY="line1\nescaped \\" quote\nPASSWORD1234567890=abc\n"\n': ["SECRET_KEY"],
      "APP_NAME=\nDB_PASSWORD=\n": ["APP_NAME", "DB_PASSWORD"],
      "APP=\nDEBUG=\n": ["APP", "DEBUG"],
    }
    for text, expected in cases.items():
      self.assertEqual(evidence_mask.key_names(text), expected, text)

  def test_dsn_userinfo_with_at_in_password(self):
    out = _body("http://t/page", "u=postgres://u:p@ssword99@h/db")
    self.assertNotIn("ssword99", out)
    self.assertIn("@h/db", out)

  def _a0105(self, owner):
    from extensions.business.cybersec.red_mesh.tests.test_probes_access import TestOwnershipUpdatePTA0105 as T
    probe = T()._setup(before_owner=owner, after_title="redmesh-pt-a01-05-probe-marker")
    probe._test_ownership_update()
    return next(x for x in probe.findings if x.scenario_id == "PT-A01-05")

  def test_pta0105_owner_is_cut(self):
    self.assertTrue(all(len(e) < 300 for e in self._a0105("Q" * 400).evidence))

  def test_pta0106_owner_is_cut(self):
    from extensions.business.cybersec.red_mesh.tests.test_probes_access import TestOwnershipDeletePTA0106 as T
    probe = T()._setup(before_owner="Q" * 400, followup_status=404)
    probe._test_ownership_delete()
    f = next(x for x in probe.findings if x.scenario_id == "PT-A01-06")
    self.assertTrue(all(len(e) < 300 for e in f.evidence))
