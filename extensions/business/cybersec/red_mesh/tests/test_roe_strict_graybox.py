"""RM-164 Phase 2: the `auth_only` rule and `roe_strict` in the graybox worker (design §5.3, §5.4, §5.7).

Only the HTTP transport is fake (a recording adapter); requests pass the real `GrayboxHttpClient`.
"""
import unittest
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh.graybox.anonymous_runner import ROE_STRICT_OFF, ROE_SUPPRESSED
from extensions.business.cybersec.red_mesh.graybox.auth import AuthManager
from extensions.business.cybersec.red_mesh.graybox.budget import RequestRefused
from extensions.business.cybersec.red_mesh.graybox.models import DiscoveryResult, GrayboxTargetConfig
from extensions.business.cybersec.red_mesh.graybox.probes.api_auth import ApiAuthProbes
from extensions.business.cybersec.red_mesh.graybox.probes.injection import InjectionProbes
from extensions.business.cybersec.red_mesh.graybox.probes.misconfig import MisconfigProbes
from .conftest import private_ok_client
from .test_http_client import RecordingAdapter
from .test_worker import _make_worker

TARGET = "http://app.test"
LOGIN = "/auth/login/"


def _client(credential_attempts="auth_only", **config):
  target_config = GrayboxTargetConfig.from_dict({"login_path": LOGIN, **config})
  return private_ok_client(TARGET, target_config=target_config, credential_attempts=credential_attempts), target_config


def _session(client):
  raw = requests.Session()
  raw.trust_env = False
  adapter = RecordingAdapter()
  raw.mount("http://", adapter)
  return client.wrap_session(raw), adapter


def _to_login(adapter):
  return [r for r in adapter.sent if r.path_url.rstrip("/").startswith(LOGIN.rstrip("/"))]


class TestClientLoginPathRule(unittest.TestCase):
  def test_a_body_to_login_path_is_refused_and_recorded_unless_the_principal_marker_is_set(self):
    client, _ = _client()
    session, adapter = _session(client)
    for send in (lambda: session.post(LOGIN, data={"username": "u", "password": "guess"}),
                 lambda: session.post("/auth/login", json={"u": "x"})):
      with self.assertRaises(RequestRefused):
        send()
    self.assertEqual(_to_login(adapter), [])
    self.assertEqual([e["reason"] for e in client.record()["refusals"]], ["login_probe_suppressed_by_roe"] * 2)
    session.get(LOGIN)  # the login page itself is not a credential submission
    with client.principal_login():
      session.post(LOGIN, data={"username": "u", "password": "p"})
    self.assertEqual([r.method for r in _to_login(adapter)], ["GET", "POST"])

  def test_the_rule_follows_the_login_page_the_form_search_found(self):
    client, _ = _client(login_path="/account/login")
    session, adapter = _session(client)
    client.use_login_path("/auth/login/")  # RM-274: the search found another page
    with self.assertRaises(RequestRefused):
      session.post(LOGIN, data={"username": "u", "password": "guess"})
    self.assertEqual(_to_login(adapter), [])

  def test_a_redirect_that_keeps_the_body_to_login_path_is_refused_too(self):
    client, _ = _client()
    session, adapter = _session(client)
    adapter.replies = [(307, {"Location": LOGIN})]
    with self.assertRaises(RequestRefused):
      session.post("/profile", data={"password": "x"}, allow_redirects=True)
    self.assertEqual(_to_login(adapter), [])

  def test_the_login_path_match_is_base_path_aware_case_blind_and_strips_params(self):
    client = private_ok_client(TARGET + "/app", credential_attempts="auth_only",
                               target_config=GrayboxTargetConfig.from_dict({"login_path": "/auth/login"}))
    session, adapter = _session(client)
    for send in (lambda: session.post("/app/auth/login", data={"p": "x"}),
                 lambda: session.post("/app/Auth/Login", data={"p": "x"}),
                 lambda: session.post("/app/auth/login;x=1", data={"p": "x"}),
                 lambda: session.get("/app/auth/login", params={"user": "", "password": ""}),
                 lambda: session.get("/app/auth/login?user=&password=")):
      with self.assertRaises(RequestRefused):
        send()
    self.assertEqual(adapter.sent, [])
    session.get("/app/auth/login")  # the bare login page still loads
    self.assertEqual(len(adapter.sent), 1)

  def test_a_server_redirect_to_the_login_page_with_a_query_is_followed(self):
    client, _ = _client()
    session, adapter = _session(client)
    adapter.replies = [(302, {"Location": LOGIN + "?next=/"})]
    self.assertEqual(session.head("/", allow_redirects=True).status_code, 200)  # the preflight HEAD
    self.assertEqual([r.method for r in _to_login(adapter)], ["HEAD"])
    with self.assertRaises(RequestRefused):  # the caller's own query is still a credential submission
      session.get(LOGIN + "?user=a&password=b")

  def test_a_gateway_query_key_does_not_turn_a_server_redirect_into_a_refusal(self):
    target_config = GrayboxTargetConfig.from_dict({"login_path": LOGIN, "api_security": {
      "gateway_auth": {"auth_type": "api_key", "api_key_location": "query"}}})
    client = private_ok_client(TARGET, target_config=target_config, credential_attempts="auth_only",
                               gateway_api_key="k")
    session, adapter = _session(client)
    adapter.replies = [(302, {"Location": LOGIN + "?next=/"})]
    self.assertEqual(session.head("/", allow_redirects=True).status_code, 200, client.record()["refusals"])

  def test_allowed_sends_as_today(self):
    client, _ = _client("allowed")
    session, adapter = _session(client)
    session.post(LOGIN, data={"password": "x"})
    self.assertEqual(len(_to_login(adapter)), 1)


class TestPrincipalMarker(unittest.TestCase):
  def _auth(self):
    client, target_config = _client()
    auth = AuthManager(TARGET, target_config, http_client=client)
    session, adapter = _session(client)

    def attempt(creds):
      try:
        session.post(LOGIN, data={"username": creds.username, "password": creds.password})
      except RequestRefused:
        return None, False
      return MagicMock(), False
    return auth, adapter, attempt

  def test_the_principal_login_passes_and_try_credentials_sends_nothing(self):
    auth, adapter, attempt = self._auth()
    with patch.object(AuthManager, "_try_login_attempt", side_effect=attempt):
      self.assertIsNotNone(auth._try_login_with_retry("official", MagicMock(username="admin", password="pw")))
      self.assertIsNone(auth.try_credentials("admin", "guess"))
    self.assertEqual(len(_to_login(adapter)), 1)


def _probe(cls, client, target_config, suppressed=frozenset(ROE_SUPPRESSED), **attrs):
  shared, adapter = _session(client)
  auth = MagicMock(http_client=client, primary_session=shared, official_session=shared, regular_session=shared,
                   detected_csrf_field=None)
  auth.make_anonymous_session.side_effect = lambda: shared
  auth.try_credentials.side_effect = lambda u, p: shared.post(LOGIN, data={"u": u, "p": p})
  probe = cls(TARGET, auth, target_config, MagicMock(), regular_username="alice")
  probe.suppressed_ids, probe.credential_attempts = suppressed, "auth_only"
  for key, value in attrs.items():
    setattr(probe, key, value)
  return probe, adapter


class TestEachLoginPostPathSendsNothing(unittest.TestCase):
  """design §5.7: one test per §4.6 path, zero requests to `login_path` under `auth_only`."""

  def test_pt_a02_07_login_rate_limiting(self):
    client, config = _client()
    probe, adapter = _probe(MisconfigProbes, client, config)
    with patch.object(MisconfigProbes, "_test_login_rate_limiting") as method:
      probe.run()  # the whole family: the other scenarios still run
    method.assert_not_called()
    self.assertEqual([r for r in _to_login(adapter) if r.method != "GET"], [])  # session fixation GETs the page

  def test_pt_a02_17_and_pt_a07_04_lockout_checks(self):
    client, config = _client()
    probe, adapter = _probe(MisconfigProbes, client, config)
    probe.run_lockout_checks()
    self.assertEqual(_to_login(adapter), [])
    self.assertEqual(probe.findings, [])

  def test_pt_a05_01_login_injection(self):
    client, config = _client()
    probe, adapter = _probe(InjectionProbes, client, config)
    probe.run_safe("login_injection", probe._test_login_injection)
    self.assertEqual(_to_login(adapter), [])

  def test_pt_a07_01_weak_auth_with_a_supplied_candidate_list(self):
    worker = _make_worker(engagement_credential_attempts="auth_only", weak_candidates=["admin:admin", "bob:bob"])
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.BusinessLogicProbes") as probes:
      worker._run_weak_auth_phase(DiscoveryResult())
    probes.assert_not_called()
    worker.auth.try_credentials.assert_not_called()
    self.assertIn("graybox_weak_auth", worker.state["completed_tests"])

  def test_pt_oapi2_03_is_not_called(self):
    client, config = _client(api_security={"token_endpoints": {"token_path": "/api/token", "logout_path": "/out"}})
    probe, adapter = _probe(ApiAuthProbes, client, config)
    called = MagicMock()
    probe.run_safe_scenario("PT-OAPI2-03", "logout", called)
    called.assert_not_called()


class TestRoeStrictWriteProbesOff(unittest.TestCase):
  def test_csrf_bypass_and_authenticated_injection_send_no_post(self):
    worker = _make_worker(safety_profile="roe_strict", engagement_credential_attempts="auth_only")
    client, config = _client("allowed", business_logic={"workflow_endpoints": [{"path": "/order/{id}/approve"}]})
    for cls, name in ((MisconfigProbes, "csrf_bypass"), (InjectionProbes, "authenticated_injection")):
      probe, adapter = _probe(cls, client, config, suppressed=worker.suppressed_ids, roe_strict=True,
                              discovered_forms=["/comment"], _allow_stateful=True)
      probe.run_safe(name, getattr(probe, "_test_" + name))
      self.assertEqual([r.method for r in adapter.sent if r.method != "GET"], [], name)


class TestTokenSites(unittest.TestCase):
  def test_obtain_token_issues_once_by_post_only(self):
    client, config = _client(api_security={"token_endpoints": {"token_path": "/api/token"}})
    probe, adapter = _probe(ApiAuthProbes, client, config)
    adapter.replies = [(200, {})]
    with patch.object(requests.Response, "json", return_value={"token": "a.b.c"}):
      first, second = probe._obtain_token(), probe._obtain_token()
    self.assertEqual((first, second), (second, first))
    self.assertEqual([r.method for r in adapter.sent], ["POST"])
    client, config = _client(api_security={"token_endpoints": {"token_path": "/api/token", "token_request_method": "GET"}})
    probe, adapter = _probe(ApiAuthProbes, client, config)
    self.assertEqual(probe._obtain_token(), (None, None))
    self.assertEqual(adapter.sent, [])

  def test_a_token_call_to_login_path_runs_inside_the_principal_marker(self):
    client, config = _client(misconfig={"jwt_endpoints": {"token_path": LOGIN, "protected_path": "/me",
                                                          "username": "issuer", "password": "pw"}})
    probe, adapter = _probe(MisconfigProbes, client, config)
    probe._test_jwt_weak_alg()
    self.assertEqual([r.method for r in _to_login(adapter)], ["POST"])
    self.assertEqual(client.record()["refusals"], [])

  def test_issuer_login_matches_login_path_like_the_client(self):
    client, config = _client(misconfig={"jwt_endpoints": {"token_path": "/Auth/Login;v=1", "protected_path": "/me",
                                                          "username": "issuer", "password": "pw"}})
    probe, adapter = _probe(MisconfigProbes, client, config)
    probe._test_jwt_weak_alg()
    self.assertEqual(client.record()["refusals"], [])
    self.assertEqual([r.method for r in adapter.sent if r.method != "GET"], ["POST"])


class TestWorkerOutcome(unittest.TestCase):
  def test_lockout_checks_are_not_run_and_each_suppressed_id_gets_one_row(self):
    worker = _make_worker(engagement_credential_attempts="auth_only")
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.MisconfigProbes") as misconfig:
      worker._run_lockout_checks(DiscoveryResult())
    misconfig.assert_not_called()
    worker._store_not_run()
    rows = worker.state["graybox_results"]["8000"]["_graybox_not_run"]["findings"]
    self.assertEqual(sorted(row["scenario_id"] for row in rows), sorted(ROE_SUPPRESSED))
    self.assertEqual({tuple(row["evidence"]) for row in rows}, {("reason=login_probe_suppressed_by_roe",)})
    self.assertEqual({row["status"] for row in rows}, {"inconclusive"})

  def test_the_client_refusal_record_is_read_into_the_rows(self):
    worker = _make_worker(engagement_credential_attempts="auth_only")
    worker.http_client._record["refusals"].append({"scenario_id": "", "reason": "login_probe_suppressed_by_roe",
                                                   "method": "POST", "path": LOGIN})
    worker._store_not_run()
    rows = worker.state["graybox_results"]["8000"]["_graybox_not_run"]["findings"]
    self.assertTrue(all("client_refusals=1" in row["evidence"] for row in rows))

  def test_an_allowed_job_runs_as_today_with_no_rows(self):
    worker = _make_worker(engagement_credential_attempts="allowed")
    worker._store_not_run()
    self.assertNotIn("_graybox_not_run", worker.state["graybox_results"].get("8000", {}))
    self.assertEqual(worker.suppressed_ids, frozenset())


class TestRoeStrictProfile(unittest.TestCase):
  def test_stateful_off_held_ids_suppressed_and_time_based_sqli_off(self):
    worker = _make_worker(safety_profile="roe_strict", engagement_credential_attempts="auth_only",
                          allow_stateful_probes=True)
    self.assertFalse(worker._build_probe_kwargs(DiscoveryResult()).allow_stateful)
    self.assertEqual(worker.suppressed_ids, ROE_SUPPRESSED | ROE_STRICT_OFF)
    self.assertIsNotNone(worker.transport_policy)
    client, config = _client()
    probe, adapter = _probe(MisconfigProbes, client, config, suppressed=worker.suppressed_ids)
    for name in ("password_reset_token", "password_reset_token_reuse"):
      called = MagicMock()
      probe.run_safe(name, called)
      called.assert_not_called()
    for sid in ("PT-OAPI6-01", "PT-OAPI6-02", "PT-OAPI4-02", "PT-OAPI4-03"):
      called = MagicMock()
      probe.run_safe_scenario(sid, sid, called)
      called.assert_not_called()
    injection, _ = _probe(InjectionProbes, client, config, roe_strict=True)
    with patch.object(InjectionProbes, "_reflective_endpoints", return_value=[MagicMock(path="/q", param="id")]), \
         patch.object(InjectionProbes, "_sqli_run", return_value=None) as run:
      injection._test_sqli_get()
    self.assertIs(run.call_args.kwargs["allow_time"], False)

  def test_findings_are_minimised_and_no_evidence_blob_is_stored(self):
    from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxFinding
    worker = _make_worker(safety_profile="roe_strict", engagement_credential_attempts="auth_only",
                          redact_credentials=False)
    worker._store_evidence_blob = MagicMock(return_value="cid")
    body = "-" * 80 + "\nSUBJECT: quarterly payroll\n" * 10
    worker._store_findings("_graybox_misconfig", [GrayboxFinding(
      scenario_id="PT-A02-01", title="t", status="vulnerable", severity="HIGH", owasp="A02:2021",
      evidence=[body, "Zq7-unique-seed", "PW=ab1"], replay_steps=["GET /.env returned Zq7-unique-seed"],
      evidence_artifacts=[{"request_snapshot": "GET /", "response_snapshot": body}])])
    (flat,) = worker.state["graybox_results"]["8000"]["_graybox_misconfig"]["findings"]
    for fragment in ("payroll", "Zq7-unique-seed", "PW=ab1"):
      self.assertNotIn(fragment, str(flat))
    self.assertTrue(flat["evidence_artifacts"][0]["content_sha256"])
    worker._store_evidence_blob.assert_not_called()


if __name__ == "__main__":
  unittest.main()
