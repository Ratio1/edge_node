"""RM-362: a stopped job is unconfirmed until every assigned node's threads of it exited."""
import unittest
from unittest.mock import MagicMock, patch

from .conftest import mock_plugin_modules  # noqa: F401  (installs the plugin stubs)
from . import test_api
from . import test_scan_event_anchors as anchors
from .test_engagement_end_stop import EngagementOwner
from extensions.business.cybersec.red_mesh.constants import MAX_CONTINUOUS_PASSES
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import control, finalization, query
from extensions.business.cybersec.red_mesh.services.engagement_stop import overdue_nodes, stop_confirmation
from extensions.business.cybersec.red_mesh.services.reconciliation import reconcile_workers_from_live

AT = 1000.0  # when the stop is served


class TestStopConfirmation(unittest.TestCase):
  """Three nodes share one store: A (the launcher) and C scan the job, B does not."""

  def setUp(self):
    self.mesh = anchors.TestStopServedByAnotherNode()
    self.A, self.B, self.C = self.mesh.A, self.mesh.B, self.mesh.C
    self.now = AT
    self.a, self.b, self.c = self.mesh._nodes()
    for owner in (self.a, self.b, self.c):
      self._clock(owner)
    self.plugin = test_api.TestPhase2PassFinalization()._get_plugin_class()

  def _clock(self, owner):
    owner.time = lambda: self.now
    owner._get_job_from_cstore = lambda job_id, owner=owner: JobStateRepository(owner).get_job(job_id)

  def _close(self, owner):
    """The stopped thread exits: the node closes its job as its next tick does."""
    self.mesh._scanning_node(owner)
    self.plugin._close_job(owner, "job-1", canceled=True)

  def _read(self):
    job = query.get_job_data(self.b, "job-1")["job"]
    return job.get("stop_confirmed"), job.get("stop_unconfirmed_nodes")

  def _record(self):
    return JobStateRepository(self.b).get_job("job-1")

  def test_a_stop_is_confirmed_once_every_node_closed(self):
    control.stop_monitoring(self.b, "job-1", "HARD")
    self.assertEqual(self._record()["job_status"], "STOPPED")  # what the other nodes halt on
    self.assertEqual(self._read(), (False, []))
    self._close(self.a)
    self.assertEqual(self._read(), (False, []))
    self._close(self.c)
    self.assertEqual(self._read(), (True, []))

  def test_a_silent_node_is_named_after_the_limit(self):
    control.stop_monitoring(self.b, "job-1", "HARD")
    self._close(self.a)
    self.now = AT + 59
    self.assertEqual(self._read(), (False, []))
    self.now = AT + 60
    self.assertEqual(self._read(), (False, [self.C]))

  def test_a_job_whose_only_node_serves_the_stop_is_confirmed_when_its_thread_exits(self):
    anchors._store_job(self.a, anchors._job(job_status="RUNNING", run_mode="SINGLEPASS", job_pass=1,
                            workers={self.A: {"finished": False}}))
    worker = self.a.scan_jobs["job-1"]["w"]
    control.stop_monitoring(self.a, "job-1", "HARD")
    worker.stop.assert_called_once()
    self.assertIn("job-1", self.a.scan_jobs)  # the close step publishes its partial report
    self.assertEqual(self._read(), (False, []))
    self._close(self.a)
    self.assertEqual(self._read(), (True, []))

  def test_a_serving_node_without_a_thread_of_the_job_is_confirmed_at_once(self):
    anchors._store_job(self.a, anchors._job(job_status="RUNNING", run_mode="SINGLEPASS", job_pass=1,
                            workers={self.B: {"finished": False}}))
    control.stop_monitoring(self.b, "job-1", "HARD")
    self.assertEqual(self._read(), (True, []))

  def _only_node_a(self, **job):
    anchors._store_job(self.a, anchors._job(**{"job_status": "RUNNING", "run_mode": "SINGLEPASS", "job_pass": 1,
                                               "workers": {self.A: {"finished": False}}, **job}))

  def _delete_with_a_partial_purge(self, owner):
    with patch.object(control, "purge_job", return_value={"status": "partial"}):
      self.assertEqual(control.stop_and_delete_job(owner, "job-1")["status"], "partial")

  def test_a_stop_after_a_refused_stop_and_delete_waits_for_the_running_thread(self):
    self._only_node_a()
    self.mesh._scanning_node(self.a)  # reads are copies, as in the store: the refused stop leaves the record untouched
    with patch.object(control, "_write_job_record", return_value=None):
      self.assertEqual(control.stop_and_delete_job(self.a, "job-1")["status_code"], 503)
    control.stop_monitoring(self.a, "job-1", "HARD")
    self.assertEqual(self._read(), (False, []))
    self._close(self.a)
    self.assertEqual(self._read(), (True, []))

  def test_a_stop_and_delete_with_a_partial_purge_is_confirmed_when_the_thread_exits(self):
    self._only_node_a()
    self.a.scan_jobs["job-1"]["w"].state = {"done": False}
    self._delete_with_a_partial_purge(self.a)
    self.assertEqual(self.a.scan_jobs["job-1"]["w"].state["engagement_halt"], "operator")
    self.assertEqual(self._read(), (False, []))
    self._close(self.a)
    self.now = AT + 60
    self.assertEqual(self._read(), (True, []))

  def test_a_stop_and_delete_with_a_partial_purge_is_confirmed_at_once_by_a_node_without_a_thread(self):
    self._only_node_a()
    self.a.scan_jobs = {}
    self._delete_with_a_partial_purge(self.a)
    self.assertEqual(self._read(), (True, []))

  def test_a_stop_and_delete_is_not_confirmed_while_the_model_test_thread_runs(self):
    self._only_node_a(job_type="model_test", workers={
      self.A: {"worker_type": "model_test", "model_test_worker_status": "running", "finished": False}})
    worker = MagicMock()
    self.a.scan_jobs, self.a.model_test_jobs = {}, {"job-1": worker}
    self._delete_with_a_partial_purge(self.a)
    worker.stop.assert_called_once()
    self.assertEqual(self._read(), (False, []))
    self.assertEqual(self.a.model_test_jobs, {"job-1": worker})  # `_maybe_close_model_test_jobs` confirms it

  def test_a_thread_that_exits_after_its_own_node_deleted_the_job_leaves_no_file_row_or_archive(self):
    self._only_node_a()
    evidence = self.mesh._scanning_node(self.a)
    self.assertEqual(control.stop_and_delete_job(self.a, "job-1")["status"], "success")
    self.assertIn("job-1", self.a.scan_jobs)  # still tracked, so its close step runs
    self.plugin._close_job(self.a, "job-1", canceled=True)
    self.assertNotIn(evidence, self.a.store["r1fs"])
    self.assertFalse([body for body in self.a.store["r1fs"].values() if "graybox_results" in body])
    self.assertEqual(self.mesh._live_rows(self.a), {})
    archived = []
    self._finalize(lambda key, job: archived.append(key))
    self.assertEqual(archived, [])
    self.assertIsNone(self._record())

  def test_a_hard_stop_marks_the_serving_and_the_polling_nodes_reports_cut_short(self):
    for node in (self.a, self.c):
      node.scan_jobs["job-1"]["w"].state = {"done": False}
    control.stop_monitoring(self.a, "job-1", "HARD")
    self.mesh._poll(self.c)
    for node in (self.a, self.c):
      self.assertEqual(node.scan_jobs["job-1"]["w"].state["engagement_halt"], "operator")

  def test_a_stop_by_the_system_is_not_blamed_on_the_operator_in_the_report(self):
    anchors._store_job(self.a, {**self._record(), "job_status": "STOPPED", "stop_info": {"reason": "worker_unreachable"}})
    self.c.scan_jobs["job-1"]["w"].state = {"done": False}
    self.mesh._poll(self.c)
    self.assertEqual(self.c.scan_jobs["job-1"]["w"].state["engagement_halt"], "worker_unreachable")

  def _check_jobs(self, owner):
    """The node's periodic job check (`_maybe_launch_jobs`)."""
    owner._PentesterApi01Plugin__last_checked_jobs, owner.cfg_check_jobs_each = 0, 15
    owner._get_worker_entry = lambda job_id, spec: spec["workers"].get(owner.ee_addr)
    self.plugin._maybe_launch_jobs(owner)

  def test_a_node_that_never_started_a_stopped_job_confirms_it(self):
    self.c.scan_jobs = {}
    control.stop_monitoring(self.b, "job-1", "HARD")
    self._close(self.a)
    self._check_jobs(self.c)
    self.assertEqual(self._read(), (True, []))

  def test_a_node_that_restarted_before_it_closed_a_stopped_job_confirms_it(self):
    row = {"job_id": "job-1", "worker_addr": self.C, "pass_nr": 1, "progress": 40.0, "finished": False}
    JobStateRepository(self.c).put_live_progress(f"job-1:{self.C}", row)
    control.stop_monitoring(self.b, "job-1", "HARD")
    self._close(self.a)
    self._check_jobs(self.c)  # its thread still runs
    self.assertEqual(self._read(), (False, []))
    self.c.scan_jobs = {}  # the restart
    self._check_jobs(self.c)
    self.assertEqual(self._read(), (True, []))
    self.assertEqual(self.mesh._live_rows(self.b)[f"job-1:{self.C}"]["progress"], 40.0)

  def test_an_idle_node_keeps_the_report_its_unmatched_row_names(self):
    control.stop_monitoring(self.b, "job-1", "HARD")
    self._close(self.a)
    self._close(self.c)
    self.c.scan_jobs = {}
    job = self._record()
    job["workers"][self.C]["assignment_revision"] = 2  # announced again while its thread ran
    anchors._store_job(self.a, job)
    self.assertEqual(self._read(), (False, []))
    report = self.mesh._live_rows(self.b)[f"job-1:{self.C}"]["report_cid"]
    self._check_jobs(self.c)
    self.assertEqual(self._read(), (True, []))
    self.assertEqual(self.mesh._live_rows(self.b)[f"job-1:{self.C}"]["report_cid"], report)

  def test_an_idle_node_does_not_repair_the_stop_time_mark_of_an_older_record(self):
    self.c.scan_jobs = {}
    anchors._store_job(self.a, anchors._job(job_status="STOPPED", job_pass=1, workers={
      self.C: {"finished": True, "canceled": True}}))
    self._check_jobs(self.c)
    self.assertEqual(self._read(), (False, [self.C]))

  def test_an_older_record_is_not_read_as_confirmed(self):
    # A node on the old code marked its own entry when it served the stop, before its threads exited.
    anchors._store_job(self.a, anchors._job(job_status="STOPPED", job_pass=1, workers={
      self.A: {"finished": True, "canceled": True}, self.C: {"finished": False}}))
    self.assertEqual(self._read(), (False, [self.A, self.C]))  # no stop time: the limit counts as passed

  def test_an_archive_stub_answers_the_node_list_it_was_stored_with(self):
    stub = {"job_id": "job-1", "job_status": "STOPPED", "job_cid": "QmArchive"}
    for stop_info, expected in (({"unconfirmed_nodes": [self.C]}, (False, [self.C])),
                                ({"unconfirmed_nodes": []}, (True, [])),
                                ({"reason": "operator"}, (None, None))):  # stored before this rule: unknown
      anchors._store_job(self.a, anchors._job(**stub, stop_info=stop_info))
      self.assertEqual(self._read(), expected)

  def test_the_list_reads_the_same_stop_state_as_the_job(self):
    control.stop_monitoring(self.b, "job-1", "HARD")
    self._close(self.a)
    self.now = AT + 60
    listed = query.list_network_jobs(self.b)["job-1"]
    self.assertEqual((listed["stop_confirmed"], listed["stop_unconfirmed_nodes"]), (False, [self.C]))

  def _finalize(self, build_archive):
    self.a._build_job_archive = build_archive
    self.a._normalize_job_record = lambda job_id, raw: (job_id, raw) if raw else (None, None)  # None: a deleted job
    with patch.object(finalization, "poll_misp_auto_push"), \
         patch.object(finalization, "_poll_automatic_analysis", return_value=(None, False)):
      finalization.maybe_finalize_pass(self.a)

  def test_the_launcher_holds_the_archive_until_confirmed_or_the_limit(self):
    control.stop_monitoring(self.b, "job-1", "HARD")
    anchors._store_job(self.a, {**self._record(), "pass_reports": [{"pass_nr": 1, "report_cid": "pass1"}]})
    archived = []
    build = lambda key, job: archived.append(dict(job["stop_info"]))
    self._finalize(build)
    self.assertEqual(archived, [])
    self.now = AT + 60
    self._finalize(build)
    self.assertEqual(archived[0]["unconfirmed_nodes"], [self.A, self.C])
    anchors._store_job(self.a, {**self._record(), "stop_info": archived[0]})  # as `_write_job_record` stored it
    with patch.object(finalization, "_write_job_record") as write:  # the build failed: only the build is retried
      self._finalize(build)
    self.assertEqual((len(archived), write.called), (2, False))

  def test_a_purge_after_the_archive_releases_the_partial_reports_of_the_stopped_pass(self):
    evidence = [self.mesh._scanning_node(node) for node in (self.a, self.c)]
    control.stop_monitoring(self.a, "job-1", "HARD")
    for node in (self.a, self.c):
      self.plugin._close_job(node, "job-1", canceled=True)
    reports = [row["report_cid"] for row in self.mesh._live_rows(self.b).values()]
    self.assertEqual(len(set(reports)), 2)
    anchors._store_job(self.a, {**self._record(), "pass_reports": [{"pass_nr": 1, "report_cid": "pass1"}]})

    def archive(key, job):  # as `_build_job_archive`: the stub drops the workers, then the rows are cleared
      cid = self.a.add_json({"job_id": "job-1", "passes": []})
      reports.append(self.a.add_json({"unread": True}))  # a saved report the pass was built without
      anchors._store_job(self.a, anchors._job(job_status="STOPPED", job_cid=cid, stop_info={
        **job["stop_info"], "missing_reports": [{"node": self.C, "report_cid": reports[-1]}]}))
      for node in (self.A, self.C):
        JobStateRepository(self.a).delete_live_progress(f"job-1:{node}")

    self._finalize(archive)
    self.assertEqual(self._read(), (True, []))
    self.assertEqual(control.purge_job(self.b, "job-1")["status"], "success")
    self.assertFalse({*reports, *evidence} & set(self.a.store["r1fs"]))

  def test_a_closed_node_is_not_named_overdue_by_a_stop_all(self):
    control.stop_monitoring(self.b, "job-1", "HARD")
    self._close(self.a)
    job = self._record()
    job["execution_binding"] = {"participant_order": [self.A, self.C]}
    job["timeline"] = [{"type": "stopped",
                        "meta": {"reason": "engagement_stop_all", "stop_all_at": "1970-01-01T00:00:00+00:00"}}]
    self.assertEqual(overdue_nodes(self.b, job), [self.C])

  def test_a_halted_remote_workers_canceled_flag_reaches_the_launcher(self):
    worker = self.c.scan_jobs["job-1"]["w"]
    self.mesh._scanning_node(self.c)
    worker.state = {"canceled": True}
    self.plugin._close_job(self.c, "job-1", canceled=True)
    self.a._job_state_repository = JobStateRepository(self.a)
    self.assertTrue(reconcile_workers_from_live(self.a, "job-1"))
    self.assertIs(self._record()["workers"][self.C]["canceled"], True)

  def test_a_node_does_not_start_a_thread_for_a_stopped_job(self):
    owner = MagicMock(scan_jobs={}, completed_jobs_reports={}, ee_addr=self.A, cfg_check_jobs_each=15,
                      _PentesterApi01Plugin__last_checked_jobs=0)
    owner.time.return_value = AT
    owner.chainstore_hgetall.return_value = {"job-1": anchors._job(job_status="STOPPED", workers={self.A: {}})}
    owner._normalize_job_record = lambda job_id, raw: (job_id, raw)
    owner._get_worker_entry = lambda job_id, spec: spec["workers"][self.A]
    self.plugin._maybe_launch_jobs(owner)
    owner._execution_operation_allowed.assert_not_called()


class TestStopArchivedWithItsPass(unittest.TestCase):
  """A job that ends STOPPED when its pass finalizes is archived once its nodes confirmed, or after the limit."""

  def _archived(self, reason, **node_b):
    """(stop reason, stop_confirmed, stop_unconfirmed_nodes) the archive stub of the stopped job answers."""
    owner = EngagementOwner(continuous=reason in ("soft_stop", "max_passes"))
    owner.current_allowed = False
    if reason == "soft_stop":
      owner.job["job_status"] = "SCHEDULED_FOR_STOP"
    elif reason == "max_passes":
      owner.job["job_pass"] = MAX_CONTINUOUS_PASSES
    else:
      owner.r1fs.values["worker-report"].update(engagement_halt=reason)
    owner.job["workers"]["node-b"] = {"finished": True, "report_cid": "worker-report", **node_b}
    finalization.maybe_finalize_pass(owner)
    if node_b:
      self.assertEqual(owner.archives, [])
      owner.now += 60
      finalization.maybe_finalize_pass(owner)
    self.assertEqual(len(owner.archives), 1)
    stub = {**owner.archives[0], "job_cid": "QmArchive"}
    answer = stop_confirmation(stub, {}, owner.time())
    return stub["stop_info"]["reason"], answer.get("stop_confirmed"), answer.get("stop_unconfirmed_nodes")

  def test_a_job_archived_after_every_node_stopped_reads_confirmed(self):
    for reason in ("engagement_expired", "engagement_revoked", "soft_stop", "max_passes"):
      with self.subTest(reason=reason):
        self.assertEqual(self._archived(reason), (reason, True, []))

  def test_a_node_that_has_not_confirmed_is_named_in_the_archive(self):
    # The mark older code wrote when it served a stop, before its threads exited.
    for reason in ("engagement_expired", "soft_stop", "max_passes"):
      with self.subTest(reason=reason):
        self.assertEqual(self._archived(reason, canceled=True, report_cid=None), (reason, False, ["node-b"]))


if __name__ == "__main__":
  unittest.main()
