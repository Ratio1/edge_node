"""RM-281 temporary guards: the workers abort a job whose snapshot says `credential_attempts: auth_only`.

Phase 1 stores the key but does not enforce it (RM-164 Phase 2 does). The launcher refuses such a launch
(`test_api.py`); a worker of this phase that is handed one anyway (a newer launcher, mixed versions) must not
scan. These tests, and the guards, are deleted by RM-164 Phase 2 (`git grep ROE_ENFORCEMENT_UNAVAILABLE`).
"""
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.tenancy.engagements import ROE_ENFORCEMENT_UNAVAILABLE
from extensions.business.cybersec.red_mesh.worker import PentestLocalWorker

from .test_finalization_aggregation import _Host
from .test_worker import _make_worker


class TestGrayboxGuard(unittest.TestCase):
  def test_an_auth_only_snapshot_aborts_before_any_phase_and_records_the_fatal_finding(self):
    worker = _make_worker(engagement_credential_attempts="auth_only")
    worker.auth.cleanup = MagicMock()
    phases = ("_run_preflight_phase", "_run_authentication_phase", "_run_discovery_phase", "_run_probe_phase",
              "_run_weak_auth_phase", "_run_lockout_checks")
    patched = {phase: MagicMock() for phase in phases}
    with patch.multiple(worker, **patched):
      worker.execute_job()
    for phase in phases:
      patched[phase].assert_not_called()
    self.assertTrue(worker.state["aborted"])
    self.assertEqual((worker.state["abort_reason_class"], worker.state["abort_phase"]),
                     (ROE_ENFORCEMENT_UNAVAILABLE, "admission"))
    (fatal,) = worker.state["graybox_results"]["8000"]["_graybox_fatal"]["findings"]
    self.assertEqual((fatal["title"], fatal["evidence"]), ("Scan aborted", [f"error={ROE_ENFORCEMENT_UNAVAILABLE}"]))
    # An unknown value aborts too (allow-list: only an absent value or `allowed` scans), and the check runs
    # before the execution guard, so the evidence survives a guard that would deny.
    for value in ("bogus", "AUTH_ONLY"):
      guarded = _make_worker(engagement_credential_attempts=value)
      guarded.owner._require_worker_execution = MagicMock(side_effect=ValueError("deny"))
      guarded.execute_job()
      self.assertEqual((guarded.state["aborted"], guarded.state["abort_reason_class"]), (True, ROE_ENFORCEMENT_UNAVAILABLE))
    # The other snapshot values run as before.
    other = _make_worker(engagement_credential_attempts="allowed")
    other.safety.validate_target.return_value = "stop here"
    other.auth.cleanup = MagicMock()
    other.execute_job()
    self.assertEqual(other.state["abort_reason_class"], "unauthorized_target")


class _Deferred:
  """A worker thread that runs when the test says so, and is never alive."""
  created = []

  def __init__(self, *, target, daemon):
    self.target = target
    _Deferred.created.append(self)

  def start(self):
    pass

  def is_alive(self):
    return False


def _network_job(credential_attempts="auth_only"):
  """Two real network workers of one job on this node, their threads not yet run."""
  from .test_tenant_execution_effects import _worker_identity_fixture
  from extensions.business.cybersec.red_mesh.services.launch import launch_local_jobs
  plugin, owner, config, _record, _artifacts = _worker_identity_fixture("network")
  config["engagement_credential_attempts"] = credential_attempts
  _Deferred.created = []
  with patch("extensions.business.cybersec.red_mesh.worker.base.threading.Thread", _Deferred):
    workers = launch_local_jobs(owner, job_id="job", target="192.0.2.1", launcher="launcher", start_port=10, end_port=20,
                                nr_local_workers_override=2, job_config=config, execution_identity=("job", 2, "node-1", 3))
  assert len(workers) == 2 and len(_Deferred.created) == 2
  return plugin, owner, workers, list(_Deferred.created)


def _closed_node_report(plugin, workers):
  """What `_maybe_close_jobs` collects from the workers, merged as `_close_job` merges it into the node report."""
  host = MagicMock(scan_jobs={"job": workers}, completed_jobs_reports={}, lst_completed_jobs=[], P=MagicMock())
  plugin._maybe_close_jobs(host)
  host._close_job.assert_called_once_with("job", canceled=False)
  return _Host()._get_aggregated_report(host.completed_jobs_reports["job"], worker_cls=PentestLocalWorker)


class TestNetworkGuard(unittest.TestCase):
  def test_workers_abort_without_a_probe_publish_a_completed_report_and_the_job_closes(self):
    plugin, owner, workers, threads = _network_job()
    with patch("extensions.business.cybersec.red_mesh.worker.pentest_worker.socket.socket",
               side_effect=AssertionError("no probe on an auth_only asset")), \
         patch.object(PentestLocalWorker, "_execute_phase", side_effect=AssertionError("no phase")):
      for thread in threads:
        thread.target()
    for worker in workers.values():
      self.assertEqual((worker.state["done"], worker.state.get("canceled"), worker.state.get("execution_denied")),
                       (True, False, None))
      self.assertEqual(worker.state["ports_scanned"], [])
      status = worker.get_status()
      self.assertEqual((status["aborted"], status["abort_reason"], status["abort_phase"], status["abort_reason_class"]),
                       (True, ROE_ENFORCEMENT_UNAVAILABLE, "admission", ROE_ENFORCEMENT_UNAVAILABLE))
    report = _closed_node_report(plugin, workers)
    self.assertEqual((report["aborted"], report["abort_reason"], report["abort_reason_class"]),
                     (True, ROE_ENFORCEMENT_UNAVAILABLE, ROE_ENFORCEMENT_UNAVAILABLE))
    self.assertNotIn("canceled", [key for key, value in report.items() if value is True])

  def test_the_abort_precedes_the_execution_guard_is_a_metric_and_an_unknown_value_aborts_too(self):
    for value in ("auth_only", "bogus"):
      with self.subTest(value=value):
        _plugin, owner, workers, threads = _network_job(value)
        owner._require_worker_execution = MagicMock(side_effect=ValueError("deny"))
        for thread in threads:
          thread.target()
        for worker in workers.values():
          self.assertEqual((worker.state["aborted"], worker.state["abort_reason_class"], worker.state.get("execution_denied")),
                           (True, ROE_ENFORCEMENT_UNAVAILABLE, None))
          self.assertEqual((worker.metrics.abort_count, worker.metrics._aborts[0]["phase"],
                            worker.metrics._aborts[0]["reason_class"]), (1, "admission", ROE_ENFORCEMENT_UNAVAILABLE))

  def test_a_worker_with_another_value_is_not_stopped(self):
    for value in ("allowed", None):
      with self.subTest(value=value):
        _plugin, _owner, workers, threads = _network_job(value)
        with patch("extensions.business.cybersec.red_mesh.worker.pentest_worker.socket.socket",
                   side_effect=AssertionError("reached the first probe")) as sockets:
          threads[0].target()
        sockets.assert_called()
        self.assertNotIn("aborted", next(iter(workers.values())).get_status())

  # -- finalization of the pass ---------------------------------------------------------------------------

  def _finalize(self, node_reports, *, job_pass=1, run_mode="SINGLEPASS"):
    from .test_api import TestPhase2PassFinalization
    case = TestPhase2PassFinalization()
    plugin, job_specs = case._build_finalize_plugin(job_pass=job_pass, run_mode=run_mode)
    Plugin = case._get_plugin_class()
    job_specs["workers"] = {addr: job_specs["workers"]["worker-A"] for addr in node_reports}
    plugin._collect_node_reports = MagicMock(return_value=node_reports)
    plugin._get_aggregated_report = _Host()._get_aggregated_report
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "run_mode": run_mode, "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 7, "breakdown": {}}, []))
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    job_specs["pass_reports"] = [{"pass_nr": 1, "pass_report_cid": "QmPass1", "risk_score": 40}] if job_pass > 1 else []
    Plugin._maybe_finalize_pass(plugin)
    reports = [call[0][0] for call in plugin.r1fs.add_json.call_args_list if "pass_nr" in call[0][0]]
    events = [call.args[1] for call in plugin._emit_timeline_event.call_args_list]
    return job_specs, reports, events

  @staticmethod
  def _ran_on_a_newer_node():
    """A sibling node that enforced the key and probed: no abort fields, probes attempted."""
    return {"start_port": 21, "end_port": 30, "open_ports": [22], "ports_scanned": 10, "nr_open_ports": 1,
            "service_info": {}, "web_tests_info": {}, "completed_tests": ["scan_ports_step_completed"],
            "port_protocols": {"22": "ssh"}, "port_banners": {}, "correlation_findings": [],
            "scan_metrics": {"probes_attempted": 4, "probes_completed": 4}}

  def test_every_worker_aborted_on_pass_one_fails_the_job_with_the_reason_class(self):
    plugin, _owner, workers, threads = _network_job()
    for thread in threads:
      thread.target()
    job_specs, reports, events = self._finalize({"worker-A": _closed_node_report(plugin, workers)})
    self.assertEqual((job_specs["job_status"], job_specs["failure_class"]), ("FAILED", "scan_aborted"))
    self.assertIn(ROE_ENFORCEMENT_UNAVAILABLE, job_specs["failure_message"])
    self.assertIn("scan_aborted", events)
    self.assertNotIn("finalized", events)

  def test_a_sibling_node_that_ran_makes_a_scan_with_the_reason_kept_and_every_row_of_the_pass_a_gap(self):
    from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
    from .test_engagement_findings import LedgerFinalizationOwner, finding
    plugin, _owner, workers, threads = _network_job()
    for thread in threads:
      thread.target()
    node_reports = {"worker-report": _closed_node_report(plugin, workers), "ran-report": self._ran_on_a_newer_node()}
    # The real finalization, archive hook and ledger recorder over two finished nodes; one findings row per sibling.
    owner = LedgerFinalizationOwner([finding("f1", "s1", port=443), finding("f2", "s2", port=443)])
    from extensions.business.cybersec.red_mesh.mixins.live_progress import _LiveProgressMixin
    owner._merge_worker_metrics = _LiveProgressMixin._merge_worker_metrics  # two nodes: the real metrics merge
    owner.r1fs.values.update(node_reports)
    owner.job["workers"]["node-b"] = {"finished": True, "report_cid": "ran-report", "start_port": 443, "end_port": 443}
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "FINALIZED")
    self.assertNotIn("failure_class", owner.job)
    (archived,) = owner.archives
    pass_report = owner.r1fs.values[archived["pass_reports"][0]["report_cid"]]
    self.assertEqual((pass_report["aborted"], pass_report["abort_reason"], pass_report["abort_reason_class"]),
                     (True, ROE_ENFORCEMENT_UNAVAILABLE, ROE_ENFORCEMENT_UNAVAILABLE))
    # The recorded ledger entry: the pass is a gap for every in-scope row, the sibling's included.
    changes = owner.r1fs.values[archived["pass_reports"][0]["pass_changes_cid"]]
    self.assertEqual((changes["coverage"]["aborted"], changes["coverage"]["abort_reason_class"]),
                     (True, ROE_ENFORCEMENT_UNAVAILABLE))
    fields = owner.ledger_fields()
    self.assertEqual(fields["checkpoint"]["gap"]["network"]["state"]["cause"], "aborted")
    # Both siblings' findings are seen on the pass, and neither counts as tested.
    self.assertEqual([(row["times_seen"], row["last_tested"]) for row in fields["checkpoint"]["rows"].values()], [(1, None)] * 2)

  def test_a_monitor_pass_that_all_workers_aborted_is_recorded_and_the_schedule_continues(self):
    plugin, _owner, workers, threads = _network_job()
    for thread in threads:
      thread.target()
    job_specs, (pass_report,), events = self._finalize(
      {"worker-A": _closed_node_report(plugin, workers)}, job_pass=2, run_mode="CONTINUOUS_MONITORING")
    self.assertEqual(job_specs["job_status"], "RUNNING")
    self.assertNotIn("failure_class", job_specs)
    self.assertIn("pass_aborted", events)
    self.assertNotIn("scan_aborted", events)
    self.assertEqual(pass_report["abort_reason_class"], ROE_ENFORCEMENT_UNAVAILABLE)


if __name__ == "__main__":
  unittest.main()
