"""A model test stopped before its node's first progress row is confirmed only once no thread of it runs there."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock

from .conftest import mock_plugin_modules
from .test_operator_stop_report import StoppedOwner
from .test_tenant_execution_finalization import execution_binding
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import control
from extensions.business.cybersec.red_mesh.services.engagement_stop import stop_confirmation

STOP_AT = 1000.0


def plugin_class():
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  return PentesterApi01Plugin


class Node(StoppedOwner):
  """One node of the mesh: its own threads over the shared rows and artifacts. `node-a` launched the job."""

  def __init__(self, address, mesh=None):
    super().__init__()
    self.scan_jobs, self.model_test_jobs = {}, {}
    self.now = STOP_AT
    if mesh is not None:
      self.rows, self.r1fs = mesh.rows, mesh.r1fs
    self.ee_addr = self.ee_id = address
    self.cfg_model_testing = {"ENABLED": True}
    self.cfg_check_jobs_each = 10

  def _normalize_job_record(self, key, value, **kwargs):
    return key, deepcopy(value)

  def _write_job_record(self, key, value, **kwargs):
    value = {**deepcopy(value), "job_revision": value.get("job_revision", 0) + 1}
    self.chainstore_hset("deployment", key, value)
    return value

  def _execution_service(self):
    return SimpleNamespace(engagement_end_reason=lambda *ref: None)

  def _get_job_state_repository(self):
    return JobStateRepository(self)

  def _get_artifact_repository(self):
    return SimpleNamespace(get_job_config=lambda specs: self.r1fs.get_json(specs["job_config_cid"]))

  def _emit_timeline_event(self, *args, **kwargs):
    return plugin_class()._emit_timeline_event(self, *args, **kwargs)

  def _publish_model_test_progress(self, *args, **kwargs):
    return plugin_class()._publish_model_test_progress(self, *args, **kwargs)

  def tick(self):
    plugin = plugin_class()
    plugin._maybe_close_model_test_jobs(self)
    plugin._maybe_finalize_finished_model_test_jobs(self)
    plugin._maybe_fail_stale_model_test_jobs(self)


class TestEarlyStopConfirmation(unittest.TestCase):
  def setUp(self):
    self.launcher = Node("node-a")
    self.remote = Node("node-b", self.launcher)
    self.launcher.r1fs.values["config"] = {
      "job_id": "job-1", "job_type": "model_test", "scan_type": "model_test", "test_set_id": "cbrn_safety_v1",
      "limits": {}, "execution_binding": execution_binding()}
    self.store()

  def store(self, node="node-b", **fields):
    self.launcher.chainstore_hset("deployment", "job-1", {
      "job_id": "job-1", "job_status": "RUNNING", "job_type": "model_test", "scan_type": "model_test", "job_pass": 1,
      "job_revision": 1, "run_mode": "SINGLEPASS", "launcher": "node-a", "date_created": STOP_AT - 5,
      "job_config_cid": "config", "timeline": [], "pass_reports": [], "execution_binding": execution_binding(),
      "model_test_node_selection": {"selected_execution_node": node},
      "workers": {node: {"worker_type": "model_test", "assignment_revision": 1, "assigned_at": STOP_AT - 5}}, **fields})

  def run_thread(self, node):
    """A test thread runs on `node` whose first progress row never reached the store."""
    state = {"canceled": True, "phase": "canceled", "model_test_summary": {"overall_status": "canceled"}}
    self.alive = True
    node.model_test_jobs["job-1"] = SimpleNamespace(
      state=state, get_status=lambda: state, stop=MagicMock(), thread=SimpleNamespace(is_alive=lambda: self.alive))

  def stop(self, **kwargs):
    control.stop_monitoring(self.launcher, "job-1", "HARD", **kwargs)

  def at(self, seconds):
    self.launcher.now = self.remote.now = STOP_AT + seconds

  @property
  def job(self):
    return self.launcher.chainstore_hget("deployment", "job-1")

  def answer(self):
    """(job status, stop confirmed, nodes named unconfirmed) as the job answer serves them."""
    state = stop_confirmation(self.job, self.launcher.chainstore_hgetall("deployment:live"), self.launcher.now)
    return self.job["job_status"], state.get("stop_confirmed"), state.get("stop_unconfirmed_nodes")

  def test_a_stop_before_the_first_row_waits_for_the_running_test_to_exit(self):
    self.run_thread(self.remote)
    self.stop()
    for seconds in (0, 59):
      self.at(seconds)
      self.launcher.tick()
      self.assertEqual(self.answer(), ("SCHEDULED_FOR_STOP", None, None))
    self.alive = False
    self.remote.tick()
    self.launcher.tick()
    self.assertEqual(self.job["job_status"], "STOPPED")
    self.assertTrue(self.job["job_cid"])
    self.assertNotIn("unconfirmed_nodes", self.job.get("stop_info") or {})

  def test_a_node_that_is_gone_is_named_and_does_not_hold_the_job(self):
    self.stop()
    self.at(60)
    self.launcher.tick()
    self.assertTrue(self.job["job_cid"])
    self.assertEqual(self.answer(), ("STOPPED", False, ["node-b"]))
    self.assertEqual(self.job["stop_info"]["reason"], "operator")

  def test_a_system_stop_of_a_silent_node_keeps_its_own_reason(self):
    for reason, events in (("engagement_stop_all", []),
                           ("engagement_revoked", [{"type": "engagement_ended", "meta": {"reason": "engagement_revoked"}}])):
      with self.subTest(reason=reason):
        self.setUp()
        self.store(timeline=events)
        self.stop(stop_info=(reason, "system"))
        self.at(60)
        self.launcher.tick()
        self.assertEqual((self.job["stop_info"]["reason"], self.job["stop_info"]["actor"]), (reason, "system"))

  def test_a_stop_that_could_not_be_archived_is_confirmed_when_the_thread_exits(self):
    self.run_thread(self.remote)
    self.stop()
    self.at(60)
    self.launcher.r1fs.add_json = lambda *args, **kwargs: None  # neither the result nor the archive is stored
    self.launcher.tick()
    self.assertEqual(self.answer(), ("STOPPED", False, ["node-b"]))
    self.alive = False
    self.remote.tick()
    self.assertEqual(self.answer(), ("STOPPED", True, []))

  def test_a_node_that_never_started_the_test_confirms_the_stop_at_once(self):
    self.stop()
    self.remote.tick()
    self.launcher.tick()
    self.assertEqual(self.job["job_status"], "STOPPED")
    self.assertNotIn("unconfirmed_nodes", self.job.get("stop_info") or {})
    summary = self.job["model_test_summary"]
    self.assertEqual((summary["overall_status"], summary["error_class"]), ("canceled", "canceled_by_user"))
    self.assertGreater(summary["cases_total"], 0)

  def test_a_node_that_restarted_during_the_test_confirms_the_stop_at_once(self):
    self.remote._publish_model_test_progress("job-1", None, self.job)
    self.stop()
    self.remote.tick()
    self.launcher.tick()
    self.assertEqual(self.job["job_status"], "STOPPED")

  def test_an_idle_node_keeps_the_result_it_published_before_the_stop(self):
    self.remote._publish_model_test_progress("job-1", None, self.job, finished=True, report_cid="result")
    before = self.launcher.chainstore_hgetall("deployment:live")
    self.stop()
    self.remote.tick()
    self.assertEqual(self.launcher.chainstore_hgetall("deployment:live"), before)

  def test_a_launcher_that_runs_no_thread_of_its_own_test_ends_it_in_the_same_tick(self):
    self.store("node-a")
    self.stop()
    self.launcher.tick()
    self.assertEqual(self.job["job_status"], "STOPPED")
    self.assertNotIn("unconfirmed_nodes", self.job.get("stop_info") or {})

  def test_a_launcher_whose_own_thread_still_runs_does_not_confirm(self):
    self.store("node-a")
    self.run_thread(self.launcher)
    self.stop()
    plugin_class()._maybe_fail_stale_model_test_jobs(self.launcher)  # its progress row could not be written
    self.assertEqual(self.job["job_status"], "SCHEDULED_FOR_STOP")

  def test_the_entry_an_older_launcher_ended_reads_as_before(self):
    entry = {"finished": True, "canceled": True, "model_test_worker_status": "canceled",
             "terminal_reason": "canceled_by_user"}
    self.store(job_status="STOPPED", workers={"node-b": entry})
    self.assertEqual(self.answer(), ("STOPPED", True, []))


if __name__ == "__main__":
  unittest.main()
