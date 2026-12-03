"""RM-273 Phase 3d1: the anonymous runner table and its dispatch under auth_mode none."""

import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.constants import (
  GRAYBOX_ANON_DEFAULT_CAP, GRAYBOX_ANON_LIST_CAP, GRAYBOX_PROBE_REGISTRY,
)
from extensions.business.cybersec.red_mesh.graybox import anonymous_runner
from extensions.business.cybersec.red_mesh.graybox.anonymous_runner import ANONYMOUS_RUNNER_TABLE
from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxFinding
from extensions.business.cybersec.red_mesh.graybox.models import DiscoveryResult
from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
  AccessControlConfig, GrayboxTargetConfig, IdorEndpoint,
)
from extensions.business.cybersec.red_mesh.graybox.probes.misconfig import MisconfigProbes
from extensions.business.cybersec.red_mesh.graybox.safety import GrayboxAbort

from .test_graybox_worker_anonymous import _none_worker
from .test_worker import _make_worker

WORKER = "extensions.business.cybersec.red_mesh.graybox.worker"


class TestTable(unittest.TestCase):

  def test_rows_caps_and_no_query(self):
    got = {r.scenario_id: (r.probe_key, r.method, r.cap_bytes, r.allow_query) for r in ANONYMOUS_RUNNER_TABLE}
    self.assertEqual(got, {
      "PT-A02-01": ("_graybox_misconfig", "_test_debug_exposure", GRAYBOX_ANON_DEFAULT_CAP, False),
      "PT-A02-02": ("_graybox_misconfig", "_test_cors", 0, False),
      "PT-A02-03": ("_graybox_misconfig", "_test_security_headers", 0, False),
      "PT-OAPI5-02": ("_graybox_api_access", "_test_bfla_anon_as_user", GRAYBOX_ANON_DEFAULT_CAP, False),
      "PT-OAPI9-01": ("_graybox_api_config", "_test_openapi_exposed", GRAYBOX_ANON_LIST_CAP, False),
    })

  def test_every_row_names_a_real_probe_method_and_registered_family(self):
    import importlib
    paths = {e["key"]: e["cls"] for e in GRAYBOX_PROBE_REGISTRY}
    for row in ANONYMOUS_RUNNER_TABLE:
      module, name = paths[row.probe_key].rsplit(".", 1)
      cls = getattr(importlib.import_module(
        f"extensions.business.cybersec.red_mesh.graybox.probes.{module}"), name)
      self.assertTrue(callable(getattr(cls, row.method)), row.method)
      self.assertNotEqual(row.method, "run")


class _FakeProbe:
  """Records which methods the dispatch calls; `run` must never be one."""
  calls = []
  fail_on = None

  def __init__(self, **kwargs):
    self.findings = []
    self.auth_mode = "required"
    self.kwargs = kwargs

  @classmethod
  def from_context(cls, context):
    return cls(context=context)

  def run(self):
    _FakeProbe.calls.append("run")

  def _emit(self, sid, status="vulnerable"):
    self.findings.append(GrayboxFinding(scenario_id=sid, title=sid, status=status, severity="LOW", owasp="A"))

  def run_safe(self, name, fn):
    self._guard(fn)

  def run_safe_scenario(self, sid, name, fn):
    self._guard(fn)

  def _guard(self, fn):
    if _FakeProbe.fail_on == fn.__name__:
      raise RuntimeError("boom")
    fn()

  def _test_debug_exposure(self):
    self._call("PT-A02-01")

  def _test_cors(self):
    self._call("PT-A02-02")

  def _test_security_headers(self):
    self._call("PT-A02-03")

  def _test_bfla_anon_as_user(self):
    self._call("PT-OAPI5-02")

  def _test_openapi_exposed(self):
    self._call("PT-OAPI9-01")

  def _call(self, sid):
    _FakeProbe.calls.append(sid)
    self._emit(sid)


def _run_phase(worker, **kw):
  _FakeProbe.calls, _FakeProbe.fail_on = [], kw.get("fail_on")
  worker.http_client = MagicMock(auth_mode="none")
  worker.http_client.record.return_value = {"refusals": [], "cuts": [], "crawl_refused": 0}
  with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
    worker._run_probe_phase(DiscoveryResult())
  return worker


class TestDispatch(unittest.TestCase):

  def test_only_table_methods_run_in_order_with_their_row_set_first(self):
    worker = _run_phase(_none_worker())
    self.assertEqual(_FakeProbe.calls, [r.scenario_id for r in ANONYMOUS_RUNNER_TABLE])
    self.assertNotIn("run", _FakeProbe.calls)
    set_rows = [c.args for c in worker.http_client.set_row.call_args_list]
    self.assertEqual(set_rows, [(r.scenario_id, r.cap_bytes, r.allow_query) for r in ANONYMOUS_RUNNER_TABLE] + [("",)])
    self.assertIn("graybox_probes", worker.state["completed_tests"])

  def test_per_row_result_holds_findings_and_a_record_that_is_then_reset(self):
    worker = _none_worker()
    worker.http_client = MagicMock(auth_mode="none")
    worker.http_client.record.side_effect = lambda: {"refusals": [{"scenario_id": "x"}], "cuts": [], "crawl_refused": 0}
    _FakeProbe.calls, _FakeProbe.fail_on = [], None
    with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
      worker._run_probe_phase(DiscoveryResult())
    results = worker.anonymous_results
    self.assertEqual(list(results), ["discovery"] + [r.scenario_id for r in ANONYMOUS_RUNNER_TABLE])
    self.assertEqual(results["discovery"]["record"]["refusals"], [{"scenario_id": "x"}])
    self.assertEqual([f.scenario_id for f in results["PT-A02-02"]["findings"]], ["PT-A02-02"])
    self.assertEqual(results["PT-A02-02"]["record"]["refusals"], [{"scenario_id": "x"}])
    self.assertEqual(worker.http_client.reset_record.call_count, len(ANONYMOUS_RUNNER_TABLE) + 1)

  def test_findings_are_stored_per_family_as_today(self):
    worker = _run_phase(_none_worker())
    stored = worker.state["graybox_results"][worker._port_key]
    self.assertEqual([f["scenario_id"] for f in stored["_graybox_misconfig"]["findings"]],
                     ["PT-A02-01", "PT-A02-02", "PT-A02-03"])
    self.assertEqual(set(stored), {"_graybox_misconfig", "_graybox_api_access", "_graybox_api_config"})

  def test_one_failing_row_does_not_stop_the_others(self):
    worker = _run_phase(_none_worker(), fail_on="_test_cors")
    self.assertEqual(_FakeProbe.calls, ["PT-A02-01", "PT-A02-03", "PT-OAPI5-02", "PT-OAPI9-01"])
    self.assertEqual(worker.anonymous_results["PT-A02-02"]["findings"], [])
    self.assertIn("PT-OAPI9-01", worker.anonymous_results)

  def test_probe_instances_run_as_none(self):
    seen = []
    orig = _FakeProbe._call
    _FakeProbe._call = lambda self, sid: (seen.append(self.auth_mode), orig(self, sid))
    try:
      _run_phase(_none_worker())
    finally:
      _FakeProbe._call = orig
    self.assertEqual(set(seen), {"none"})

  def test_abort_keeps_findings_so_far_and_propagates(self):
    worker = _none_worker()
    _FakeProbe.calls, _FakeProbe.fail_on = [], None
    worker.http_client = MagicMock(auth_mode="none")
    worker.http_client.record.return_value = {"refusals": [], "cuts": [], "crawl_refused": 0}
    original = _FakeProbe._test_cors
    _FakeProbe._test_cors = lambda self: (_ for _ in ()).throw(GrayboxAbort("stop"))
    try:
      with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
        with self.assertRaises(GrayboxAbort):
          worker._run_probe_phase(DiscoveryResult())
    finally:
      _FakeProbe._test_cors = original
    stored = worker.state["graybox_results"][worker._port_key]
    self.assertEqual([f["scenario_id"] for f in stored["_graybox_misconfig"]["findings"]],
                     ["PT-A02-01", "PT-A02-02"])  # 3d2: the interrupted row ends `no_result`

  def test_excluded_family_is_skipped(self):
    worker = _none_worker()
    worker.job_config.excluded_features = ["_graybox_api_access"]
    _run_phase(worker)
    self.assertEqual(_FakeProbe.calls, ["PT-A02-01", "PT-A02-02", "PT-A02-03", "PT-OAPI9-01"])

  def test_graybox_excluded_runs_no_row(self):
    worker = _none_worker()
    worker.job_config.excluded_features = ["graybox"]
    _run_phase(worker)
    self.assertEqual(_FakeProbe.calls, [])
    self.assertIn("graybox_probes", worker.state["completed_tests"])


class TestFixRound1(unittest.TestCase):

  def _worker(self):
    worker = _none_worker()
    worker.http_client = MagicMock(auth_mode="none")
    worker.http_client.record.return_value = {"refusals": [], "cuts": [], "crawl_refused": 0}
    return worker

  def _run(self, worker, importer=lambda path: _FakeProbe):
    _FakeProbe.calls, _FakeProbe.fail_on = [], None
    with patch.object(type(worker), "_import_probe", staticmethod(importer)):
      worker._run_probe_phase(DiscoveryResult())

  def test_family_construction_failure_skips_only_that_family(self):
    worker = self._worker()
    def importer(path):
      if "api_access" in path:
        raise ImportError("gone")
      return _FakeProbe
    self._run(worker, importer)
    self.assertEqual(_FakeProbe.calls, ["PT-A02-01", "PT-A02-02", "PT-A02-03", "PT-OAPI9-01"])
    stored = worker.state["graybox_results"][worker._port_key]
    self.assertEqual([f["scenario_id"] for f in stored["_graybox_api_access"]["findings"]],
                     ["PT-OAPI5-02", "ERR-_graybox_api_access"])  # 3d2: the called scenario ends `no_result`

  def test_row_error_survives_the_family_store(self):
    worker = self._worker()
    _FakeProbe.calls, _FakeProbe.fail_on = [], "_test_cors"
    with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
      worker._run_probe_phase(DiscoveryResult())
    ids = [f["scenario_id"] for f in worker.state["graybox_results"][worker._port_key]["_graybox_misconfig"]["findings"]]
    # the failed row is a called scenario with no row: 3d2 adds `inconclusive: no_result` beside the ERR row
    self.assertEqual(ids, ["PT-A02-01", "PT-A02-02", "PT-A02-03", "ERR-_graybox_misconfig"])

  def test_client_row_is_reset_after_the_table(self):
    worker = self._worker()
    self._run(worker)
    self.assertEqual(worker.http_client.set_row.call_args_list[-1].args, ("",))

  def test_breaker_resets_when_the_family_changes(self):
    worker = self._worker()
    self._run(worker)
    # the phase start, then one reset at each of the three family starts
    self.assertEqual(worker.safety.reset_breaker.call_count, 4)


class TestRequiredUnchanged(unittest.TestCase):

  def test_required_scan_never_touches_the_table(self):
    worker = _make_worker()
    worker.discovery.discover_result.return_value = DiscoveryResult()
    with patch.object(anonymous_runner, "run_anonymous_rows") as rows, \
         patch.object(type(worker), "_run_registered_probe") as registered, \
         patch.object(type(worker), "_ensure_active_sessions"):
      worker._run_probe_phase(DiscoveryResult())
    rows.assert_not_called()
    self.assertEqual(registered.call_count, len(GRAYBOX_PROBE_REGISTRY))

  def test_table_is_not_the_assignable_manifest(self):
    from extensions.business.cybersec.red_mesh.graybox.scenario_runtime import runtime_scenario_ids
    self.assertIn("PT-OAPI5-02", runtime_scenario_ids())  # the manifest keeps its own rows


class TestSliceOwnership(unittest.TestCase):

  def test_legacy_rows_skip_on_a_worker_that_does_not_own_them(self):
    # Real probe classes: a SLICE worker without the first manifest id owns no legacy family.
    worker = _none_worker()
    worker.job_config.assigned_scenario_ids = ["PT-OAPI9-01"]
    worker.http_client = MagicMock(auth_mode="none")
    worker.http_client.record.return_value = {"refusals": [], "cuts": [], "crawl_refused": 0}
    called = []
    with patch.object(MisconfigProbes, "_test_cors", lambda self: called.append("cors")), \
         patch.object(MisconfigProbes, "_test_debug_exposure", lambda self: called.append("debug")), \
         patch.object(MisconfigProbes, "_test_security_headers", lambda self: called.append("hdr")), \
         patch("extensions.business.cybersec.red_mesh.graybox.probes.api_config.ApiConfigProbes._test_openapi_exposed",
               lambda self: called.append("openapi")), \
         patch("extensions.business.cybersec.red_mesh.graybox.probes.api_access.ApiAccessProbes._test_bfla_anon_as_user",
               lambda self: called.append("anon")):
      worker._run_probe_phase(DiscoveryResult())
    self.assertEqual(called, ["openapi"])


class TestCorsRouteLimitUnderNone(unittest.TestCase):

  def _probe(self, mode):
    cfg = GrayboxTargetConfig(access_control=AccessControlConfig(
      idor_endpoints=[IdorEndpoint(path="/records/{id}/")]))
    auth = MagicMock()
    auth.anon_session.get.return_value = MagicMock(headers={}, status_code=200)
    probe = MisconfigProbes(
      target_url="http://t.local", auth_manager=auth, target_config=cfg, safety=MagicMock(),
      discovered_routes=["/api/items/", "/about/"])
    probe.auth_mode = mode
    return probe, auth.anon_session.get

  def _paths(self, get):
    return [c.args[0].replace("http://t.local", "") for c in get.call_args_list]

  def test_none_tests_only_root_and_discovered_api_routes(self):
    probe, get = self._probe("none")
    probe._test_cors()
    self.assertEqual(self._paths(get), ["/", "/api/items/"])

  def test_required_still_tests_configured_endpoints(self):
    probe, get = self._probe("required")
    probe._test_cors()
    self.assertEqual(self._paths(get), ["/", "/records/1/", "/api/items/"])


if __name__ == "__main__":
  unittest.main()
