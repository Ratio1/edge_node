"""RM-273 Phase 3b: the worker and AuthManager under auth_mode none."""

import io
import unittest
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh.graybox.auth import AuthManager
from extensions.business.cybersec.red_mesh.graybox.models import DiscoveryResult
from extensions.business.cybersec.red_mesh.graybox.models.target_config import GrayboxTargetConfig
from .conftest import private_ok_client
from .test_worker import _make_worker

WORKER = "extensions.business.cybersec.red_mesh.graybox.worker"


def _none_worker(**overrides):
  worker = _make_worker(auth_mode="none", **overrides)
  worker.safety.validate_target.return_value = None
  worker.auth.official_session = None
  worker.auth.regular_session = None
  worker.auth.anon_session = MagicMock()
  worker.auth._auth_errors = []
  worker.auth.failure_reason.return_value = ""
  worker.discovery.discover_result.return_value = DiscoveryResult()
  return worker


def _head_session(status=302, error=None):
  session = MagicMock()
  if error:
    session.head.side_effect = error
  else:
    session.head.return_value = MagicMock(status_code=status, headers={"Location": "/auth/login/"})
  return session


class TestClientBinding(unittest.TestCase):

  def test_client_mode_follows_the_job(self):
    self.assertEqual(_make_worker().http_client.auth_mode, "required")
    self.assertEqual(_make_worker(auth_mode="required").http_client.auth_mode, "required")
    self.assertEqual(_make_worker(auth_mode="none").http_client.auth_mode, "none")

  def test_mismatch_aborts_before_anything_runs(self):
    worker = _none_worker()
    worker.http_client.auth_mode = "required"
    worker.execute_job()
    self.assertTrue(worker.state["aborted"])
    self.assertEqual(worker.state["abort_reason_class"], "auth_mode_mismatch")
    worker.owner._require_worker_execution.assert_not_called()
    worker.auth.make_anonymous_session.assert_not_called()


class TestAnonymousPreflight(unittest.TestCase):

  def test_redirect_to_login_is_reachable_and_not_followed(self):
    worker = _none_worker()
    session = _head_session(302)
    worker.auth.make_anonymous_session.return_value = session
    worker._run_preflight_phase()
    self.assertFalse(worker.state["aborted"])
    worker.auth.preflight_check.assert_not_called()
    session.head.assert_called_once()
    self.assertIs(session.head.call_args.kwargs["allow_redirects"], False)
    session.get.assert_not_called()
    session.close.assert_called_once()

  def test_base_path_target_is_requested_with_its_slash(self):
    # RM-274 lab: HEAD /team (308) fell outside the /team/ scope the app is mounted on.
    worker = _none_worker(target_url="http://testapp.local:8000/team/")
    session = _head_session(200)
    worker.auth.make_anonymous_session.return_value = session
    worker._run_preflight_phase()
    self.assertEqual(session.head.call_args.args[0], "http://testapp.local:8000/team/")

  def test_unreachable_target_aborts(self):
    worker = _none_worker()
    session = _head_session(error=requests.ConnectionError("down"))
    worker.auth.make_anonymous_session.return_value = session
    with self.assertRaises(Exception) as ctx:
      worker._run_preflight_phase()
    self.assertEqual(ctx.exception.reason_class, "preflight_error")
    session.close.assert_called_once()

  def test_required_job_still_uses_the_strategy_preflight(self):
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker._run_preflight_phase()
    worker.auth.preflight_check.assert_called_once()
    worker.auth.make_anonymous_session.assert_not_called()


class _Adapter(requests.adapters.BaseAdapter):
  def __init__(self, status):
    self.status, self.sent = status, []

  def send(self, request, **kwargs):
    self.sent.append(request)
    resp = requests.Response()
    resp.status_code, resp.url, resp.request = self.status, request.url, request
    resp.raw, resp.headers = io.BytesIO(b""), {}
    return resp

  def close(self):
    pass


def _real_client_worker(status=503, url="http://testapp.local:8000"):
  worker = _none_worker(target_url=url)
  adapter = _Adapter(status)
  raw = requests.Session()
  raw.trust_env = False
  raw.mount("http://", adapter)
  worker.http_client = private_ok_client(worker.target_url, auth_mode="none")
  worker.auth.make_anonymous_session.return_value = worker.http_client.wrap_session(raw)
  return worker, adapter


class TestPreflightFixRound1(unittest.TestCase):

  def test_throttled_preflight_sends_one_head_and_counts_as_reachable(self):
    for status in (429, 503):
      worker, adapter = _real_client_worker(status)
      with patch("time.sleep"):
        worker._run_preflight_phase()
      self.assertEqual(len(adapter.sent), 1, status)
      self.assertFalse(worker.state["aborted"])

  def test_refused_preflight_names_the_real_cause(self):
    worker, adapter = _real_client_worker(200, "http://testapp.local:8000/app/signout")
    with self.assertRaises(Exception) as ctx:
      worker._run_preflight_phase()
    self.assertEqual(ctx.exception.reason_class, "action_pattern")
    self.assertNotIn("throttl", ctx.exception.reason.lower())
    self.assertIn("action_pattern", ctx.exception.reason)
    self.assertEqual(adapter.sent, [])


class TestNoCredentialsUnderNone(unittest.TestCase):

  def test_none_worker_keeps_no_credential_field(self):
    worker = _make_worker(
      auth_mode="none", official_username="admin", official_password="pw",
      regular_username="alice", regular_password="pw2", weak_candidates=["a:b"],
      bearer_token="tok", api_key="key")
    creds = worker._credentials
    self.assertFalse(creds.official.is_configured)
    self.assertIsNone(creds.regular)
    self.assertEqual(creds.weak_candidates, [])
    self.assertEqual(worker._build_probe_kwargs(DiscoveryResult()).regular_username, "")

  def test_unknown_auth_mode_fails_at_worker_start(self):
    with self.assertRaises(ValueError):
      _make_worker(auth_mode="optional")


class TestAnonymousJob(unittest.TestCase):
  def test_no_login_no_refresh_no_probe_family_nothing_sent(self):
    worker = _none_worker()
    worker.auth.make_anonymous_session.return_value = _head_session(200)
    worker._run_registered_probe = MagicMock()
    with patch(f"{WORKER}.BusinessLogicProbes") as weak, patch(f"{WORKER}.MisconfigProbes") as lockout:
      worker.execute_job()
    self.assertFalse(worker.state["aborted"], worker.state["abort_reason"])
    worker.auth.start_anonymous.assert_called_once()
    worker.auth.authenticate.assert_not_called()
    worker.auth.ensure_sessions.assert_not_called()
    worker.auth.preflight_check.assert_not_called()
    worker.auth.cleanup.assert_called_once_with(final=True)  # the end-of-job cleanup only
    worker._run_registered_probe.assert_not_called()
    weak.assert_not_called()
    lockout.assert_not_called()
    for name in ("graybox_auth", "graybox_discovery", "graybox_probes", "graybox_weak_auth"):
      self.assertIn(name, worker.state["completed_tests"])

  def test_records_anonymous_session_and_operator_login_fields(self):
    worker = _none_worker(target_config={"login_path": "/signin", "username_field": "email"})
    worker.auth.make_anonymous_session.return_value = _head_session(200)
    worker.execute_job()
    port = worker.state["service_info"]["8000"]
    self.assertEqual(port["_graybox_auth"]["auth_mode"], "none")
    self.assertEqual(port["_graybox_auth"]["auth_outcome"], "anonymous_by_policy")
    self.assertEqual(port["_graybox_auth"]["login_path"], "/signin")
    self.assertEqual(port["_graybox_auth"]["username_field"], "email")
    self.assertEqual(port["_graybox_discovery"]["crawled_as"], "anonymous")
    self.assertNotIn("regular user", port["_graybox_discovery"]["coverage_note"])

  def test_required_job_records_no_anonymous_fields(self):
    worker = _make_worker()
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = None
    worker.auth._auth_errors = []
    worker._store_auth_results()
    block = worker.state["service_info"]["8000"]["_graybox_auth"]
    self.assertNotIn("auth_mode", block)


class TestStartAnonymous(unittest.TestCase):

  def test_creates_only_the_anonymous_session(self):
    auth = AuthManager("http://t.local", GrayboxTargetConfig.from_dict({}))
    self.assertTrue(auth.start_anonymous())
    self.assertIsNotNone(auth.anon_session)
    self.assertIsNone(auth.official_session)
    self.assertIsNone(auth.regular_session)
    self.assertEqual(auth.primary_principal, "")
    self.assertEqual(auth.admin_context, "absent")
    auth.cleanup(final=True)
    self.assertIsNone(auth.anon_session)
