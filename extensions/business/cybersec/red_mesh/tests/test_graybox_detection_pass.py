"""RM-279 Phase 1: the graybox detection pass, its fetch wrapper and the detected_app record.

The detection functions are RM-166's; these tests inject a fake detector with the agreed
interface `detect_application(fetch) -> {product, version, markers, blocked}`.
"""

import io
import unittest
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh.graybox import app_detection
from extensions.business.cybersec.red_mesh.graybox.budget import RequestBudget
from extensions.business.cybersec.red_mesh.worker.web import app_detection_rules as rules
from extensions.business.cybersec.red_mesh.graybox.models import DiscoveryResult
from extensions.business.cybersec.red_mesh.graybox.worker import GrayboxLocalWorker
from extensions.business.cybersec.red_mesh.models.reports import AggregatedScanData
from .conftest import private_ok_client
from .test_finalization_aggregation import _Host
from .test_worker import _make_worker

WORKER = "extensions.business.cybersec.red_mesh.graybox.worker"


class _Adapter(requests.adapters.BaseAdapter):
  """Answers every request with `statuses.get(path, default)` and records what was sent."""

  def __init__(self, default=200, statuses=None, headers=None):
    self.default, self.statuses, self.sent = default, statuses or {}, []
    self.headers = headers or {}

  def send(self, request, **kwargs):
    self.sent.append((request.method, request.path_url))
    resp = requests.Response()
    resp.status_code = self.statuses.get(request.path_url, self.default)
    resp.url, resp.request = request.url, request
    resp.raw, resp.headers = io.BytesIO(b"ok"), dict(self.headers)
    return resp

  def close(self):
    pass


def _worker(adapter=None, budget=None, **overrides):
  """A worker whose login succeeds, with a real graybox client over a recording adapter."""
  worker = _make_worker(**overrides)
  worker.safety.validate_target.return_value = None
  worker.auth.preflight_check.return_value = None
  worker.auth.authenticate.return_value = True
  worker.auth.ensure_sessions.return_value = True
  worker.auth._auth_errors = []
  worker.auth._auth_diagnostics = []
  worker.auth.failure_reason.return_value = ""
  worker.discovery.discover_result.return_value = DiscoveryResult()
  if budget is not None:
    worker.request_budget = budget
  adapter = adapter or _Adapter()
  raw = requests.Session()
  raw.trust_env = False
  raw.mount("http://", adapter)
  worker.http_client = private_ok_client(
    worker.target_url, request_budget=worker.request_budget,
    auth_mode=worker.auth_mode)
  worker.auth.make_anonymous_session.side_effect = lambda: worker.http_client.wrap_session(raw)
  return worker, adapter


def _detector(paths, product=None, version=None, markers=(), blocked=False, method="GET"):
  calls = []

  def detect(fetch):
    for path in paths:
      calls.append(fetch(path, method=method))
    return {"product": product, "version": version, "markers": list(markers), "blocked": blocked}
  detect.calls = calls
  return detect


def _detector_posts(posts):
  def detect(fetch):
    for path, data in posts:
      fetch(path, method="POST", data=data)
    return {"product": None, "version": None, "markers": [], "blocked": False}
  return detect


def _record(worker):
  records = worker.state["detected_apps"]
  assert len(records) == 1, records
  return records[0]


class TestFetchWrapper(unittest.TestCase):

  def test_every_path_goes_through_the_graybox_client_charged_once(self):
    worker, adapter = _worker(budget=RequestBudget(remaining=50, total=50))
    worker.app_detector = _detector(["/", "/wp-json/", "/web/login"])
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [("GET", "/"), ("GET", "/wp-json/"), ("GET", "/web/login")])
    # The client charges each request; the wrapper does not charge again.
    self.assertEqual(worker.request_budget.remaining, 47)

  def test_out_of_scope_paths_never_reach_the_wire(self):
    worker, adapter = _worker()
    worker.app_detector = _detector(["//evil.example/x", "http://evil.example/", "relative"])
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [])

  def test_the_pass_stops_at_its_ceiling(self):
    worker, adapter = _worker(budget=RequestBudget(remaining=500, total=500))
    worker.app_detector = _detector([f"/p{i}" for i in range(40)])
    worker._run_detection_pass()
    self.assertEqual(len(adapter.sent), app_detection.DETECTION_CEILING)
    self.assertEqual(_record(worker)["product"], "unknown")
    self.assertEqual(_record(worker)["evidence"]["reason"], "budget")

  def test_no_post_and_no_query_unless_the_rules_allow_one(self):
    cases = (
      ({}, True),  # the default test job: auth_mode "required", no safety profile
      ({"auth_mode": "none"}, False),
      ({"auth_mode": "required", "safety_profile": "roe_strict"}, False),  # RM-164: no write under roe_strict
      ({"auth_mode": "required", "safety_profile": None}, True),
    )
    for overrides, allowed in cases:
      with self.subTest(overrides=overrides):
        worker, adapter = _worker(**overrides)
        worker.app_detector = _detector(["/xmlrpc.php"], method="POST")
        worker._run_detection_pass()
        query = _worker(**overrides)
        query[0].app_detector = _detector(["/?rest_route=/"])
        query[0]._run_detection_pass()
        self.assertEqual(adapter.sent, [("POST", "/xmlrpc.php")] if allowed else [])
        self.assertEqual(query[1].sent, [("GET", "/?rest_route=/")] if allowed else [])
        fixed = _worker(**overrides)  # the read-only POSTs of RM-166 (xmlrpc, Odoo) are fixed bodies, not writes
        fixed[0].app_detector = _detector_posts(list(rules.READONLY_POSTS))
        fixed[0]._run_detection_pass()
        self.assertEqual(len(fixed[1].sent) > 0, allowed)   # none and roe_strict: not even the read-only POSTs

  def test_an_out_of_scope_path_is_refused_not_sent(self):
    worker, adapter = _worker()
    worker.http_client = private_ok_client(
      worker.target_url, allowlist=["/app"], request_budget=worker.request_budget)
    raw = requests.Session()
    raw.trust_env = False
    raw.mount("http://", adapter)
    worker.auth.make_anonymous_session.side_effect = lambda: worker.http_client.wrap_session(raw)
    worker.app_detector = _detector(["/other", "/app/x"])
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [("GET", "/app/x")])
    self.assertEqual(_record(worker)["evidence"]["refused"], 1)

  def test_a_redirect_is_not_followed(self):
    adapter = _Adapter(default=302, headers={"Location": "/elsewhere"})
    worker, _ = _worker(adapter=adapter)
    worker.app_detector = _detector(["/"])
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [("GET", "/")])

  def test_the_first_429_ends_the_pass(self):
    worker, adapter = _worker(adapter=_Adapter(statuses={"/a": 429}))
    worker.app_detector = _detector(["/", "/a", "/b", "/c"], product="wordpress", markers=["x"])
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [("GET", "/"), ("GET", "/a")])
    self.assertEqual(_record(worker)["product"], "wordpress")  # a product seen before the block stays

  def test_an_open_breaker_at_entry_skips_the_pass(self):
    worker, adapter = _worker()
    worker.safety.breaker_open = True
    worker.app_detector = MagicMock()
    worker._run_detection_pass()
    worker.app_detector.assert_not_called()
    worker.safety.reset_breaker.assert_not_called()
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "blocked"))


class TestRecord(unittest.TestCase):

  def test_default_detector_is_the_shared_rules_over_the_client(self):
    # RM-166: the default detector sends only the module's constant paths; a catch-all host names no product.
    worker, adapter = _worker()
    worker._run_detection_pass()
    self.assertEqual(adapter.sent[0], ("GET", app_detection.rules.CANARY_PATH))
    self.assertLessEqual({path for _, path in adapter.sent[1:]}, set(app_detection.rules.CATCH_ALL_API_PATHS))
    self.assertEqual(_record(worker)["product"], "custom")
    worker, adapter = _worker(_Adapter(default=404))
    worker._run_detection_pass()
    self.assertLessEqual(len(adapter.sent), 12)
    self.assertTrue({path for _, path in adapter.sent} <= set(app_detection.DETECTION_PATHS))
    self.assertEqual(_record(worker)["product"], "custom")

  def test_custom_carries_the_framework_hint_and_a_product_none(self):
    # RM-279 §12.2 over the real client: a Flask host's Server header names the hint of a `custom` record.
    worker, _ = _worker(_Adapter(default=404, headers={"Server": "Werkzeug/3.0.6 Python/3.12.7"}))
    worker._run_detection_pass()
    self.assertEqual((_record(worker)["product"], _record(worker)["framework"]), ("custom", "flask"))
    worker, _ = _worker(_Adapter(default=403, headers={"Server": "Werkzeug/3.0.6 Python/3.12.7"}))
    worker._run_detection_pass()  # a blocked host is `unknown`: the hint is dropped with the product
    self.assertEqual((_record(worker)["product"], _record(worker)["framework"]), ("unknown", None))

  def test_product_from_the_detector(self):
    worker, _ = _worker()
    worker.app_detector = _detector(["/", "/wp-json/"], product="wordpress", version="6.4.2",
                                    markers=["generator", "wp-json"])
    worker._run_detection_pass()
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["version"]), ("wordpress", "6.4.2"))
    self.assertEqual(rec["evidence"]["markers"], ["generator", "wp-json"])
    self.assertEqual(rec["worker"], worker.local_worker_id)
    self.assertIsNone(rec["framework"])

  def test_answers_with_no_product_give_custom(self):
    worker, _ = _worker()
    worker.app_detector = _detector(["/", "/x"])
    worker._run_detection_pass()
    self.assertEqual(_record(worker)["product"], "custom")

  def test_a_block_with_no_product_gives_unknown_blocked_never_custom(self):
    for status in (403, 429):
      for blocked_path in ("/catch-all-xyz", "/wp-json/"):
        with self.subTest(status=status, path=blocked_path):
          worker, _ = _worker(adapter=_Adapter(statuses={blocked_path: status}))
          worker.app_detector = _detector(["/catch-all-xyz", "/", "/wp-json/"])
          worker._run_detection_pass()
          rec = _record(worker)
          self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "blocked"))

  def test_a_block_keeps_a_product_already_seen(self):
    worker, _ = _worker(adapter=_Adapter(statuses={"/wp-json/": 403}))
    worker.app_detector = _detector(["/", "/wp-json/"], product="wordpress", markers=["a", "b"])
    worker._run_detection_pass()
    self.assertEqual(_record(worker)["product"], "wordpress")

  def test_zero_budget_sends_nothing_and_is_unknown_budget_never_custom(self):
    worker, adapter = _worker(budget=RequestBudget(remaining=0, total=10))
    worker.app_detector = _detector(["/", "/x"])
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [])
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "budget"))
    self.assertEqual(worker.request_budget.exhausted_count, 0)  # a read, never a probing consume

  def test_a_budget_cut_keeps_a_confirmed_product(self):
    worker, _ = _worker(budget=RequestBudget(remaining=1, total=10))
    worker.app_detector = _detector(["/", "/x"], product="odoo", markers=["a", "b"])
    worker._run_detection_pass()
    self.assertEqual(_record(worker)["product"], "odoo")

  def test_a_detector_failure_is_recorded_and_the_job_goes_on(self):
    worker, _ = _worker()
    worker.app_detector = MagicMock(side_effect=RuntimeError("boom"))
    with patch(f"{WORKER}.MisconfigProbes"):
      worker.execute_job()
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "error"))
    self.assertFalse(worker.state["aborted"])
    self.assertTrue(worker.state["done"])

  def test_a_hostile_version_and_unprintable_markers_are_dropped(self):
    for version in ("<script>", "1.0\nX-Injected: 1", "x" * 40, "", "1.0\n"):
      with self.subTest(version=version):
        rec = app_detection.build_record({"product": "wordpress", "version": version,
                                          "markers": ["ok", "bad\nline", "caf\u00e9", "tab\t", "ok\n"]}, None)
        self.assertIsNone(rec["version"])
        self.assertEqual(rec["evidence"]["markers"], ["ok"])
    rec = app_detection.build_record({"product": "odoo", "version": "17.0+e-20240101"}, None)
    self.assertEqual(rec["version"], "17.0+e-20240101")
    self.assertEqual(app_detection.build_record({"product": "wordpress\n"}, None)["product"], "unknown")

  def test_a_malformed_result_after_answers_is_unknown_never_custom(self):
    for result in (None, "custom", ["wordpress"]):
      with self.subTest(result=result):
        worker, adapter = _worker()

        def detect(fetch, result=result):
          fetch("/")
          return result
        worker.app_detector = detect
        worker._run_detection_pass()
        self.assertEqual(adapter.sent, [("GET", "/")])
        rec = _record(worker)
        self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "error"))

  def test_a_malformed_detector_result_never_breaks_the_job(self):
    for result in ({"markers": 5}, "not a dict", None, {"product": 7, "markers": {"a": 1}}):
      for login_ok in (True, False):
        with self.subTest(result=result, login_ok=login_ok):
          worker, _ = _worker()
          worker.auth.authenticate.return_value = login_ok
          worker.app_detector = lambda fetch, result=result: result
          with patch(f"{WORKER}.MisconfigProbes"):
            worker.execute_job()
          self.assertTrue(worker.state["done"])
          self.assertEqual(_record(worker)["product"], "unknown")
          fatal = worker.state["graybox_results"].get("8000", {}).get("_graybox_fatal", {}).get("findings", [])
          # The only FATAL is the failed login's own; the pass adds none.
          self.assertEqual(len(fatal), 0 if login_ok else 1)
          self.assertEqual(worker.state["aborted"], not login_ok)

  def test_a_second_abort_after_a_failed_login_is_attested_and_keeps_the_first(self):
    from extensions.business.cybersec.red_mesh.graybox.safety import GrayboxAbort
    worker, _ = _worker()
    worker.auth.authenticate.return_value = False
    worker.app_detector = MagicMock(side_effect=GrayboxAbort("scope", reason_class="unauthorized_target"))
    worker.execute_job()
    self.assertEqual(worker.state["abort_phase"], "authentication")
    self.assertEqual(worker.state["abort_reason_class"], "auth_failed")
    lines = [str(c.args[0]) for c in worker.owner.P.call_args_list if c.args]
    lines += [str(c.args[0]) for c in getattr(worker.P, "call_args_list", []) if c.args]
    self.assertTrue(any("[ABORT-ATTESTATION]" in line and "phase=detection" in line
                        and "reason_class=unauthorized_target" in line for line in lines), lines)
    self.assertEqual(_record(worker)["evidence"]["reason"], "aborted")

  def test_a_non_stop_abort_from_the_pass_reaches_the_abort_handler(self):
    from extensions.business.cybersec.red_mesh.graybox.safety import GrayboxAbort
    worker, _ = _worker()
    worker.app_detector = MagicMock(side_effect=GrayboxAbort("scope", reason_class="unauthorized_target"))
    with patch(f"{WORKER}.MisconfigProbes"):
      worker.execute_job()
    self.assertTrue(worker.state["aborted"])
    self.assertEqual(worker.state["abort_reason_class"], "unauthorized_target")
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "aborted"))

  def test_a_bad_product_key_and_raw_markers_are_not_kept(self):
    rec = app_detection.build_record(
      {"product": "<script>", "version": "1", "markers": ["x" * 5000, 7] + ["m"] * 50}, None)
    self.assertEqual(rec["product"], "unknown")
    self.assertIsNone(rec["version"])
    self.assertLessEqual(len(rec["evidence"]["markers"]), app_detection.MAX_MARKERS)
    self.assertTrue(all(len(m) <= app_detection.MAX_MARKER_LEN for m in rec["evidence"]["markers"]))


class TestPlacement(unittest.TestCase):

  def test_the_pass_runs_after_the_lockout_checks(self):
    worker, _ = _worker()
    order = []
    worker._run_probe_phase = lambda result: order.append("probes")
    worker._run_weak_auth_phase = lambda result: order.append("weak_auth")
    worker.app_detector = lambda fetch: order.append("detection") or {}
    with patch(f"{WORKER}.MisconfigProbes") as mock_cls:
      mock_cls.return_value.run_lockout_checks.side_effect = lambda: order.append("lockout") or []
      worker.execute_job()
    self.assertEqual(order, ["probes", "weak_auth", "lockout", "detection"])

  def test_cancellation_during_the_pass_ends_it(self):
    worker, adapter = _worker()

    def detect(fetch):
      fetch("/")
      worker.stop()
      for path in ("/a", "/b"):
        fetch(path)
      return {"product": None}
    worker.app_detector = detect
    worker._run_detection_pass()
    self.assertEqual(adapter.sent, [("GET", "/")])
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "stopped"))

  def test_after_a_failed_login_the_pass_runs_anonymously_and_abort_phase_stays(self):
    worker, adapter = _worker()
    worker.auth.authenticate.return_value = False
    worker.auth.official_session = None
    worker.app_detector = _detector(["/", "/wp-json/"], product="wordpress", markers=["a", "b"])
    worker.execute_job()
    self.assertTrue(worker.state["aborted"])
    self.assertEqual(worker.state["abort_reason_class"], "auth_failed")
    self.assertEqual(worker.state["abort_phase"], "authentication")
    self.assertEqual(adapter.sent, [("GET", "/"), ("GET", "/wp-json/")])
    self.assertEqual(_record(worker)["product"], "wordpress")
    self.assertNotIn("_graybox_detect_app", worker.metrics.build().probe_breakdown or {})

  def test_a_safety_abort_runs_no_pass(self):
    worker, adapter = _worker()
    worker.safety.validate_target.return_value = "Target not authorized"
    worker.app_detector = _detector(["/"])
    worker.execute_job()
    self.assertEqual(adapter.sent, [])
    rec = _record(worker)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "aborted"))

  def test_a_stop_before_the_pass_records_stopped(self):
    worker, adapter = _worker()
    worker._run_probe_phase = lambda result: None
    worker._run_weak_auth_phase = lambda result: worker.stop()
    worker.app_detector = MagicMock()
    with patch(f"{WORKER}.MisconfigProbes"):
      worker.execute_job()
    worker.app_detector.assert_not_called()
    self.assertEqual(_record(worker)["evidence"]["reason"], "stopped")


class _SpendingProbe:
  """A scenario family that sends `n` requests through the client and reports one finding."""
  n = 3
  is_stateful = False
  requires_regular_session = False
  requires_auth = False

  def __init__(self, **kwargs):
    self.findings = []

  def run(self):
    from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxFinding
    session = _SpendingProbe.session_factory()
    for i in range(self.n):
      session.get(f"{_SpendingProbe.base}/scenario/{i}")
    return [GrayboxFinding(scenario_id="PT-X", title="x", status="not_vulnerable",
                           severity="INFO", owasp="A01:2021")]


class TestAddsNeverRemoves(unittest.TestCase):

  def _run(self, with_pass, lockout_spends=0):
    budget = RequestBudget(remaining=_SpendingProbe.n + lockout_spends, total=_SpendingProbe.n + lockout_spends)
    worker, adapter = _worker(budget=budget)
    _SpendingProbe.session_factory = worker.auth.make_anonymous_session
    _SpendingProbe.base = worker.target_url
    # A wrong record: the detector claims a product the target is not.
    worker.app_detector = _detector(["/", "/wp-json/"], product="wordpress", markers=["a", "b"])
    if not with_pass:
      worker._run_detection_pass = lambda: None
    entry = {"key": "_graybox_spend", "cls": "x.SpendingProbe"}

    def lockout():
      session = worker.auth.make_anonymous_session()
      for _ in range(lockout_spends):
        session.post(f"{worker.target_url}/login", data={"u": "x"})
      return []
    with patch(f"{WORKER}.GRAYBOX_PROBE_REGISTRY", [entry]), \
         patch.object(GrayboxLocalWorker, "_import_probe", staticmethod(lambda path: _SpendingProbe)), \
         patch(f"{WORKER}.MisconfigProbes") as mock_cls:
      mock_cls.return_value.run_lockout_checks.side_effect = lockout
      worker.execute_job()
    return worker, adapter, mock_cls

  def test_login_and_scenarios_equal_a_run_without_the_pass(self):
    with_pass, sent_with, _ = self._run(True)
    without, sent_without, _ = self._run(False)
    self.assertEqual(with_pass.state["graybox_results"], without.state["graybox_results"])
    auth = lambda w: {k: w.state["service_info"]["8000"]["_graybox_auth"][k]
                      for k in ("official_success", "regular_success", "failure_reason", "auth_errors")}
    self.assertEqual(auth(with_pass), auth(without))
    self.assertEqual(sent_with.sent, sent_without.sent)  # nothing left: the pass sends nothing
    rec = _record(with_pass)
    self.assertEqual((rec["product"], rec["evidence"]["reason"]), ("unknown", "budget"))

  def test_tight_budget_lockout_checks_still_run_and_the_pass_is_skipped(self):
    with_pass, sent_with, mock_with = self._run(True, lockout_spends=2)
    without, sent_without, _ = self._run(False, lockout_spends=2)
    mock_with.return_value.run_lockout_checks.assert_called_once()
    self.assertEqual(sent_with.sent, sent_without.sent)
    self.assertEqual(sent_with.sent.count(("POST", "/login")), 2)
    self.assertEqual(_record(with_pass)["evidence"]["reason"], "budget")


def _rec(worker, product, version=None, reason=None):
  evidence = {"markers": []}
  if reason:
    evidence["reason"] = reason
  return {"worker": worker, "product": product, "version": version, "framework": None, "evidence": evidence}


class TestJobLevelRecord(unittest.TestCase):

  def _node(self, host, worker_id, record):
    status = {"local_worker_id": worker_id, "detected_apps": [record], "open_ports": [80]}
    return host._get_aggregated_report({worker_id: status}, worker_cls=GrayboxLocalWorker)

  def test_two_workers_on_two_nodes_that_differ_give_unknown(self):
    host = _Host()
    node_a = self._node(host, "RM-1-a", _rec("RM-1-a", "wordpress", "6.4"))
    node_b = self._node(host, "RM-2-b", _rec("RM-2-b", "custom"))
    job = host._get_aggregated_report({"n1": node_a, "n2": node_b}, worker_cls=GrayboxLocalWorker)
    self.assertEqual(len(job["detected_apps"]), 2)
    self.assertEqual(job["detected_app"]["product"], "unknown")
    self.assertEqual(job["detected_app"]["evidence"]["reason"], "workers_differ")

  def test_agreeing_workers_give_one_record_and_unknown_does_not_conflict(self):
    host = _Host()
    node_a = self._node(host, "RM-1-a", _rec("RM-1-a", "odoo", "17.0"))
    node_b = self._node(host, "RM-2-b", _rec("RM-2-b", "odoo", "17.0"))
    node_c = self._node(host, "RM-3-c", _rec("RM-3-c", "unknown", reason="budget"))
    job = host._get_aggregated_report(
      {"n1": node_a, "n2": node_b, "n3": node_c}, worker_cls=GrayboxLocalWorker)
    self.assertEqual(len(job["detected_apps"]), 3)
    self.assertEqual((job["detected_app"]["product"], job["detected_app"]["version"]), ("odoo", "17.0"))
    self.assertNotIn("worker", job["detected_app"])

  def test_a_carried_job_record_is_recomputed(self):
    host = _Host()
    node_a = self._node(host, "RM-1-a", _rec("RM-1-a", "odoo"))
    node_a["detected_app"] = {"product": "wordpress"}  # stale value carried from an earlier merge
    job = host._get_aggregated_report({"n1": node_a}, worker_cls=GrayboxLocalWorker)
    self.assertEqual(job["detected_app"]["product"], "odoo")

  def test_the_aggregate_keeps_both_fields_through_the_archive_model(self):
    host = _Host()
    job = self._node(host, "RM-1-a", _rec("RM-1-a", "odoo", "17.0"))
    archived = AggregatedScanData.from_dict(job).to_dict()
    self.assertEqual(archived["detected_apps"], job["detected_apps"])
    self.assertEqual(archived["detected_app"], job["detected_app"])
    # A network scan has neither: the archive is unchanged.
    self.assertNotIn("detected_app", AggregatedScanData.from_dict({"open_ports": []}).to_dict())


if __name__ == "__main__":
  unittest.main()
