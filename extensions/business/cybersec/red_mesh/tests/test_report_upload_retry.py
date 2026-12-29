"""A node whose report upload fails keeps the report and tries again; the job waits for it, and always ends."""
from collections import Counter
from copy import deepcopy
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
from extensions.business.cybersec.red_mesh.services.engagement_stop import stop_confirmation
from extensions.business.cybersec.red_mesh.services.reconciliation import pending_uploads, reconcile_workers_from_live

from .conftest import mock_plugin_modules
from .test_engagement_end_stop import EngagementOwner
from .test_execution_binding_models import binding_payload

ME = "node-b"


def plugin_class():
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  return PentesterApi01Plugin


class Store:
  """The file store of every node; `down` fails each call, `hold` keeps an upload of the first job running until it is
  set, `during` runs once in the middle of an upload."""

  def __init__(self, values):
    self.values, self.down, self.hold, self.uploads, self.deleted = values, False, None, 0, []
    self.during = None

  def add_json(self, value, **kwargs):
    self.uploads += 1
    if self.hold is not None and value.get("start_port") == 444:
      self.hold.wait(10)
    if self.during:
      during, self.during = self.during, None
      during()
    if self.down:
      raise OSError("store down")
    cid = f"artifact-{self.uploads}"
    self.values[cid] = deepcopy(value)
    return cid

  def get_json(self, cid, **kwargs):
    return None if self.down else deepcopy(self.values.get(cid))

  def delete_file(self, cid, **kwargs):
    self.deleted.append(cid)
    self.values.pop(cid, None)
    return True


class Mesh:
  """The launcher `node-a`, whose report is saved, and the node `node-b` that closes its part. One clock and store."""

  def __init__(self, *, ended=None, claim=None, ports=(444,)):
    self.launcher = launcher = EngagementOwner(continuous=False, reason=ended)
    launcher.current_allowed = False  # no queued analysis: the pass is recorded on this tick
    launcher.job["execution_binding"] = binding_payload()
    launcher.job["workers"][ME] = {"start_port": 444, "end_port": 444, "finished": False}
    launcher.ended = ended
    launcher._execution_service = lambda: SimpleNamespace(engagement_stop_state=self._engagement)
    self.store = launcher.r1fs = Store(launcher.r1fs.values)
    self.jobs, self.live, self.released = {}, {}, {}
    for owner in (launcher, node := SimpleNamespace()):
      owner.chainstore_hget = lambda hkey, key, **kwargs: deepcopy(self._hash(hkey).get(key))
      owner.chainstore_hgetall = lambda hkey, **kwargs: deepcopy(self._hash(hkey))
      owner.chainstore_hkeys = lambda hkey, **kwargs: list(self._hash(hkey))
      owner.chainstore_hset = self._hset
    launcher._get_job_state_repository = lambda: JobStateRepository(launcher)
    self.node, self.node_clock_ahead = node, 0
    self.plugin = plugin_class()
    node.ee_addr = node.ee_id = ME
    node.cfg_instance_id, node.r1fs, node.time = "deployment", self.store, lambda: launcher.now + self.node_clock_ahead
    node.P, node._log_audit_event, node._forget_execution_identity = MagicMock(), MagicMock(), MagicMock()
    node._count_all_findings, node.log = MagicMock(return_value=0), MagicMock()
    node.global_shmem = {"location_data": {"ip": "192.0.2.1"}}
    node._normalize_job_record = lambda key, raw: (key, raw)
    node._get_job_config = lambda specs: {}
    node._redact_report = lambda report: report
    node._get_aggregated_report = lambda reports, worker_cls=None: dict(next(iter(reports.values())))
    node._execution_live_meta, node._report_uploads, node.scan_jobs = {}, {}, {}
    node.completed_jobs_reports, node.lst_completed_jobs, node._stored_report_cids = {}, [], {}
    node._close_job = lambda job_id, **kwargs: self.plugin._close_job(node, job_id, **kwargs)
    self.claim = claim
    self.scan("job-1", ports)

  def _engagement(self, *ref):
    if self.launcher.ended == "unreadable":
      raise OSError("down")
    return {"generation": 0, "stop_all_at": None, "ended": self.launcher.ended}

  def _hash(self, hkey):
    if hkey == "deployment":
      return {**({"job-1": self.launcher.job} if self.launcher.job else {}), **self.jobs}
    return {"deployment:live": self.live, "deployment:r1fs_released": self.released}.get(hkey, {})

  def _hset(self, hkey, key, value, **kwargs):
    if hkey == "deployment:live":
      self.live.pop(key, None) if value is None else self.live.update({key: deepcopy(value)})
    elif hkey == "deployment":
      self.launcher.job = deepcopy(value)
    elif hkey == "deployment:r1fs_released":
      self.released[key] = value
    return True

  def scan(self, job_id, ports):
    """`node-b` runs one thread of the job, and it has finished."""
    report = {**self.store.values["worker-report"], "start_port": ports[0], "end_port": ports[-1],
              "open_ports": list(ports), **({"engagement_halt": self.claim} if self.claim else {})}
    thread = MagicMock(initial_ports=list(ports), initiator="node-a", _checkpoint_context=None,
                       state={"ports_scanned": list(ports), "open_ports": list(ports), "canceled": bool(self.claim),
                              **({"engagement_halt": self.claim} if self.claim else {})})
    thread.thread.is_alive.return_value = False
    thread.get_status.return_value = report
    self.node.scan_jobs[job_id] = {"w": thread}

  def node_tick(self, now, *, wait=True):
    self.launcher.now = now
    self.plugin._maybe_close_jobs(self.node)
    self.plugin._maybe_retry_report_uploads(self.node)
    self.plugin._maybe_drop_deleted_reports(self.node)
    if wait:
      for upload in list(self.node._report_uploads.values()):
        if upload["thread"]:
          upload["thread"].join(10)
      self.plugin._maybe_retry_report_uploads(self.node)

  def launcher_tick(self, now):
    self.launcher.now = now
    reconcile_workers_from_live(self.launcher, "job-1")
    maybe_finalize_pass(self.launcher)

  def run(self, start, stop, step=5, store_back_at=None):
    for now in range(start, stop + 1, step):
      if store_back_at is not None and now >= store_back_at:
        self.store.down = False
      self.node_tick(now)
      self.launcher_tick(now)

  @property
  def job(self):
    return self.launcher.job

  @property
  def row(self):
    return self.live.get(f"job-1:{ME}")

  def pass_nodes(self):
    [ref] = self.job["pass_reports"]
    return set(self.store.values[ref["report_cid"]]["worker_reports"])


class TestAFailedReportUploadIsTriedAgain(unittest.TestCase):

  def assert_missing(self, mesh, reason, reports=1):
    info = mesh.job["stop_info"]
    self.assertEqual((mesh.job["job_status"], info["reason"], info["missing_reports"], len(mesh.job["pass_reports"])),
                     ("STOPPED", reason, [{"node": ME, "report_cid": None}], reports))

  def assert_stopped_and_the_other_report_kept(self, mesh, now):
    """No pass while the store is down for the launcher too; once it is back, one with the report of node-a."""
    self.assert_missing(mesh, "worker_error", reports=0)
    mesh.store.down = False
    mesh.launcher_tick(now)
    self.assert_missing(mesh, "worker_error")
    self.assertEqual(mesh.pass_nodes(), {"node-a"})

  def test_a_second_try_that_succeeds_completes_the_job_with_both_reports(self):
    mesh = Mesh()
    mesh.store.down = True
    mesh.run(100, 100)
    self.assertEqual((mesh.row["finished"], mesh.row["upload_pending_since"]), (True, 100))
    self.assertNotIn("error_class", mesh.row)
    self.assertEqual(mesh.job["job_status"], "RUNNING")
    mesh.run(105, 115, store_back_at=115)
    self.assertEqual((mesh.job["job_status"], mesh.pass_nodes()), ("FINALIZED", {"node-a", ME}))
    self.assertNotIn("stop_info", mesh.job)
    self.assertNotIn("upload_pending_since", mesh.row)
    self.assertEqual(mesh.node._report_uploads, {})

  def test_a_store_that_never_comes_back_gives_up_and_names_the_node(self):
    mesh = Mesh()
    mesh.store.down = True
    mesh.run(100, 395)
    self.assertEqual((mesh.job["job_status"], mesh.store.uploads), ("RUNNING", 5))
    mesh.run(400, 400)
    self.assertEqual((mesh.row["error_class"], mesh.store.uploads), ("report_storage_failed", 6))
    self.assert_missing(mesh, "worker_error", reports=0)
    mesh.run(405, 600)
    self.assertEqual(mesh.store.uploads, 6)
    self.assert_stopped_and_the_other_report_kept(mesh, 635)
    mesh.run(640, 800)
    self.assertEqual((mesh.row.get("report_cid"), mesh.node._report_uploads, mesh.pass_nodes()), (None, {}, {"node-a"}))

  def test_a_store_outage_longer_than_the_read_wait_loses_no_report(self):
    for ended, status in ((None, "FINALIZED"), ("engagement_revoked", "STOPPED")):
      with self.subTest(ended=ended):
        mesh = Mesh(ended=ended, claim=ended)
        mesh.store.down = True
        mesh.run(100, 480, store_back_at=390)  # 290 s: past the 240 s read wait, before the last try at 300 s
        self.assertEqual((mesh.job["job_status"], mesh.pass_nodes()), (status, {"node-a", ME}))
        self.assertNotIn("missing_reports", mesh.job.get("stop_info") or {})

  def test_the_grace_after_the_end_does_not_give_up_on_a_node_that_still_tries(self):
    mesh = Mesh(ended="engagement_revoked", claim="engagement_revoked")
    thread = mesh.node.scan_jobs.pop("job-1")
    mesh.launcher_tick(100)  # the grace starts, 100 s before the upload first fails
    mesh.node.scan_jobs["job-1"] = thread
    mesh.store.down = True
    mesh.run(200, 560, store_back_at=495)
    self.assertEqual((mesh.job["job_status"], mesh.job["stop_info"]["reason"], mesh.pass_nodes()),
                     ("STOPPED", "engagement_revoked", {"node-a", ME}))

  def test_a_node_that_is_gone_is_given_up_by_the_grace(self):
    mesh = Mesh(ended="engagement_revoked", claim="engagement_revoked")
    mesh.store.down = True
    mesh.run(100, 110)
    mesh.store.down = False
    for now in range(115, 406, 5):
      mesh.launcher_tick(now)
    self.assertEqual((mesh.job["job_status"], mesh.pass_nodes()), ("STOPPED", {"node-a"}))
    self.assertEqual(mesh.job["stop_info"]["missing_reports"], [{"node": ME, "report_cid": None}])

  def test_a_node_that_is_gone_while_the_engagement_is_in_force_ends_the_job_at_the_bound(self):
    for since in (100, 10 ** 9, "bad"):  # the row's own clock is not trusted
      with self.subTest(since=since):
        mesh = Mesh()
        mesh.store.down = True
        mesh.run(100, 100)
        mesh.live[f"job-1:{ME}"]["upload_pending_since"] = since
        mesh.launcher_tick(519)
        self.assertEqual(mesh.job["job_status"], "RUNNING")
        mesh.launcher_tick(520)
        if since == "bad":  # not a pending upload: ignored, as a finished row of an older node is
          self.assertEqual(mesh.job["job_status"], "RUNNING")
        else:
          self.assert_stopped_and_the_other_report_kept(mesh, 550)

  def test_an_error_of_another_node_does_not_end_the_job_before_the_upload_is_settled(self):
    mesh = Mesh()
    mesh.job["workers"]["node-c"] = {"start_port": 445, "end_port": 445, "finished": False}
    mesh.live["job-1:node-c"] = {"job_id": "job-1", "worker_addr": "node-c", "pass_nr": 1, "finished": True,
                                 "error_class": "launch_failed"}
    mesh.store.down = True
    mesh.run(100, 130)
    self.assertEqual(mesh.job["job_status"], "RUNNING")
    mesh.run(135, 150, store_back_at=140)
    self.assertEqual((mesh.job["job_status"], mesh.job["stop_info"]["reason"]), ("STOPPED", "worker_error"))
    self.assertIsNotNone(mesh.job["workers"][ME]["report_cid"])

  def test_a_dead_node_does_not_end_the_job_before_the_upload_of_another_is_settled(self):
    mesh = Mesh()
    mesh.job["workers"]["node-c"] = {"start_port": 445, "end_port": 445, "finished": False, "assigned_at": -1000,
                                     "reannounce_count": 3, "last_reannounce_at": -1000}
    launcher = mesh.launcher
    launcher.cfg_check_jobs_each, launcher.current_allowed = 0, True

    def check(now):
      launcher.now, launcher._last_worker_reconcile_check = now, 0
      mesh.plugin._maybe_reannounce_worker_assignments(launcher)

    mesh.store.down = True
    mesh.node_tick(100)
    check(100)
    self.assertEqual(mesh.job["job_status"], "RUNNING")
    mesh.store.down = False
    mesh.node_tick(115)
    check(115)
    self.assertEqual((mesh.job["job_status"], mesh.job["stop_info"]["reason"], mesh.job["stop_info"]["missing_reports"]),
                     ("STOPPED", "worker_unreachable", [{"node": "node-c", "report_cid": None}]))

  def test_another_job_is_closed_and_confirms_its_stop_while_a_first_upload_hangs(self):
    mesh = Mesh()
    mesh.store.hold = threading.Event()
    self.addCleanup(mesh.store.hold.set)
    mesh.jobs["job-2"] = {**deepcopy(mesh.job), "job_id": "job-2", "job_status": "STOPPED",
                          "stop_info": {"reason": "operator", "at": "1970-01-01T00:01:39+00:00"}}
    mesh.scan("job-2", (80,))
    mesh.node_tick(100, wait=False)
    self.assertNotIn("report_cid", mesh.row)
    self.assertIsNotNone(mesh.live[f"job-2:{ME}"]["report_cid"])
    self.assertTrue(stop_confirmation(mesh.jobs["job-2"], mesh.live, 101)["stop_confirmed"])
    mesh.store.hold.set()
    mesh.node_tick(105)
    self.assertIsNotNone(mesh.row["report_cid"])

  def test_an_upload_that_works_at_once_closes_the_job_in_the_same_tick(self):
    mesh = Mesh()
    mesh.node_tick(100, wait=False)
    self.assertIsNotNone(mesh.row["report_cid"])
    mesh.launcher_tick(100)
    self.assertEqual((mesh.job["job_status"], mesh.pass_nodes()), ("FINALIZED", {"node-a", ME}))

  def test_seven_jobs_with_slow_uploads_all_get_their_retries(self):
    mesh = Mesh()
    tries, ends = Counter(), {}

    def add_json(report, **kwargs):  # 90 s a call; the first two of each job time out
      port, end = report["start_port"], mesh.launcher.now + 90
      tries[port] += 1
      if threading.current_thread() is threading.main_thread():
        mesh.launcher.now = end  # a call on the tick holds the tick
      else:
        ends[threading.current_thread()] = end
        while mesh.launcher.now < end:
          time.sleep(0.001)
      if tries[port] < 3:
        raise OSError("timeout")
      return f"report-{port}"

    mesh.store.add_json = add_json
    self.addCleanup(setattr, mesh.launcher, "now", 10 ** 6)
    ports = [444, *range(1, 7)]
    for port in ports[1:]:
      mesh.jobs[f"job-{port + 1}"] = {**deepcopy(mesh.job), "job_id": f"job-{port + 1}"}
      mesh.scan(f"job-{port + 1}", (port,))
    now = 100
    while now <= 400:
      mesh.launcher.now = now
      for thread, end in list(ends.items()):
        if end <= now:
          thread.join(10)
      mesh.node_tick(now, wait=False)
      now = max(now, mesh.launcher.now) + 5
    self.assertEqual(tries, Counter({port: 3 for port in ports}))
    self.assertEqual({row.get("report_cid") for row in mesh.live.values()}, {f"report-{port}" for port in ports})

  def test_a_node_whose_clock_is_off_is_waited_for_on_the_clock_of_the_launcher(self):
    for ahead in (-430, 430):
      with self.subTest("a healthy upload", ahead=ahead):
        mesh = Mesh()
        mesh.node_clock_ahead = ahead
        mesh.store.during = lambda: mesh.launcher_tick(100)
        mesh.run(100, 105)
        self.assertEqual((mesh.job["job_status"], mesh.pass_nodes()), ("FINALIZED", {"node-a", ME}))
      with self.subTest("another node failed", ahead=ahead):
        mesh = Mesh()
        mesh.node_clock_ahead = ahead
        mesh.job["workers"]["node-c"] = {"start_port": 445, "end_port": 445, "finished": False}
        mesh.live["job-1:node-c"] = {"job_id": "job-1", "worker_addr": "node-c", "pass_nr": 1, "finished": True,
                                     "error_class": "launch_failed"}
        mesh.store.down = True
        mesh.run(100, 130)
        self.assertEqual(mesh.job["job_status"], "RUNNING")
        mesh.run(135, 150, store_back_at=140)
        self.assertIsNotNone(mesh.job["workers"][ME]["report_cid"])
      with self.subTest("the node is gone", ahead=ahead):
        mesh = Mesh()
        mesh.node_clock_ahead = ahead
        mesh.store.down = True
        mesh.run(100, 100)
        mesh.launcher_tick(519)
        self.assertEqual(mesh.job["job_status"], "RUNNING")
        mesh.launcher_tick(520)
        self.assert_stopped_and_the_other_report_kept(mesh, 550)

  def waits(self):
    """A launcher that waits for the upload of `job-1`, and a function that starts the wait for one more job, with
    this listing of the jobs, and returns the waits by job."""
    mesh = Mesh()
    mesh.store.down = True
    mesh.run(100, 100)
    row, listing = mesh.row, mesh.launcher.chainstore_hkeys

    def wait_for(job_id, listed=listing):
      mesh.jobs[job_id] = {**deepcopy(mesh.job), "job_id": job_id}
      mesh.launcher.now += 5
      mesh.launcher.chainstore_hkeys = listed
      pending_uploads(mesh.launcher, mesh.jobs[job_id], {f"{job_id}:{ME}": {**row, "job_id": job_id}})
      return {key[0]: wait for key, wait in mesh.launcher._upload_waits.items()}

    return mesh, wait_for

  def test_the_wait_for_a_deleted_job_is_forgotten(self):
    mesh, wait_for = self.waits()
    self.assertEqual(set(wait_for("job-2")), {"job-1", "job-2"})
    del mesh.jobs["job-2"]
    self.assertEqual(set(wait_for("job-3")), {"job-1", "job-3"})

  def test_the_wait_for_an_open_job_is_not_begun_again(self):
    for case, listed, readable in (("a listing without it", ["job-2"], True), ("a failed read", ["job-1", "job-2"], False),
                                   ("no listing", None, False), ("an empty listing", [], False)):
      with self.subTest(case):
        mesh, wait_for = self.waits()
        [first] = mesh.launcher._upload_waits.values()
        if not readable:
          mesh.launcher.chainstore_hget = lambda **kwargs: None
        waits = wait_for("job-2", lambda **kwargs: listed)
        self.assertEqual((set(waits), waits.get("job-1")), ({"job-1", "job-2"}, first))

  def test_an_upload_that_hangs_past_the_bound_is_given_up_and_published_if_it_ends_after_all(self):
    mesh = Mesh()
    mesh.store.down = True
    mesh.node_tick(100)
    mesh.store.hold, mesh.store.down = threading.Event(), False
    self.addCleanup(mesh.store.hold.set)
    mesh.node_tick(115, wait=False)
    mesh.node_tick(520, wait=False)
    self.assertEqual(mesh.row["error_class"], "report_storage_failed")
    mesh.store.hold.set()
    mesh.node_tick(525)
    self.assertIsNotNone(mesh.row["report_cid"])
    self.assertEqual(mesh.node._report_uploads, {})

  def test_an_operator_stop_is_confirmed_at_once_and_the_archive_waits_for_the_late_report(self):
    mesh = Mesh()
    mesh.store.down = True
    mesh.run(100, 100)
    mesh.job.update(job_status="STOPPED", stop_info={"reason": "operator", "at": "1970-01-01T00:01:41+00:00"},
                    pass_reports=[{"pass_nr": 1, "report_cid": "earlier"}])
    self.assertTrue(stop_confirmation(mesh.job, mesh.live, 101)["stop_confirmed"])
    mesh.run(105, 140)
    self.assertEqual(mesh.launcher.archives, [])
    mesh.run(145, 150, store_back_at=145)
    [archive] = mesh.launcher.archives[:1]
    self.assertEqual(archive["stop_info"]["partial_reports"], [{"report_cid": mesh.row["report_cid"]}])

  def test_the_node_does_not_scan_again_while_it_retries(self):
    mesh = Mesh()
    mesh.store.down = True
    mesh.node_tick(100)
    node = mesh.node
    mesh.job["run_mode"] = "CONTINUOUS_MONITORING"
    node._PentesterApi01Plugin__last_checked_jobs, node.cfg_check_jobs_each = 0, 1
    node._get_worker_entry = lambda job_id, specs: specs["workers"].get(ME)
    node._execution_operation_allowed = lambda *args, **kwargs: True
    mesh.job["workers"][ME]["assignment_revision"] = 1
    mesh.plugin._maybe_launch_jobs(node)
    self.assertEqual((node.scan_jobs, list(node.completed_jobs_reports)), ({}, ["job-1"]))

  def test_a_finished_row_of_an_older_node_is_still_ignored(self):
    mesh = Mesh()
    mesh.live[f"job-1:{ME}"] = {"job_id": "job-1", "worker_addr": ME, "pass_nr": 1, "finished": True}
    for now in (100, 5000):
      mesh.launcher_tick(now)
    self.assertEqual((mesh.job["job_status"], mesh.job["workers"][ME]["finished"]), ("RUNNING", False))


class TestAResultOfADeletedJobIsDropped(unittest.TestCase):

  def delete(self, mesh):
    mesh.launcher.job = None
    mesh.live.clear()

  def assert_nothing_left(self, mesh, stored):
    self.assertEqual((mesh.launcher.job, mesh.live, mesh.node._report_uploads), (None, {}, {}))
    self.assertEqual(set(mesh.store.values), stored)
    self.assert_no_reports_held(mesh)

  def assert_no_reports_held(self, mesh):
    self.assertFalse(mesh.node.completed_jobs_reports.get("job-1"))
    self.assertNotIn("job-1", mesh.node.lst_completed_jobs)

  def with_evidence(self, mesh):
    """The thread of `job-1` stored an evidence file while it scanned."""
    mesh.store.values["evidence"] = {}
    mesh.node.scan_jobs["job-1"]["w"].get_status.return_value["graybox_results"] = {
      "444": {"probe": {"findings": [{"evidence_artifacts": [{"raw_evidence_cid": "evidence"}]}]}}}

  def test_a_pending_retry_is_dropped(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    mesh.store.down = True
    mesh.node_tick(100)
    self.delete(mesh)
    mesh.store.down = False
    for now in (101, 115, 400):
      mesh.node_tick(now)
    self.assert_nothing_left(mesh, stored)
    self.assertEqual(mesh.store.uploads, 1)

  def test_a_first_upload_that_ends_after_the_delete_leaves_no_file(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    mesh.store.hold = threading.Event()
    self.addCleanup(mesh.store.hold.set)
    mesh.node_tick(100, wait=False)
    self.delete(mesh)
    mesh.node_tick(105, wait=False)
    self.assert_no_reports_held(mesh)
    [upload] = mesh.node._report_uploads.values()
    self.assertEqual((upload["report"], upload["local_reports"], upload["local_workers"]), (None, None, None))
    mesh.store.hold.set()
    mesh.node_tick(110)
    self.assert_nothing_left(mesh, stored)
    self.assertEqual(mesh.store.deleted, ["artifact-1"])

  def test_an_upload_that_ends_after_the_delete_leaves_no_file(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    mesh.store.down = True
    mesh.node_tick(100)
    mesh.store.down, mesh.store.hold = False, threading.Event()
    self.addCleanup(mesh.store.hold.set)
    mesh.node_tick(115, wait=False)
    self.delete(mesh)
    mesh.node_tick(120, wait=False)
    mesh.store.hold.set()
    mesh.node_tick(125)
    self.assert_nothing_left(mesh, stored)
    self.assertEqual(mesh.store.deleted, ["artifact-2"])

  def test_a_thread_that_exits_after_the_delete_uploads_nothing(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    self.delete(mesh)
    mesh.node_tick(100)
    self.assert_nothing_left(mesh, stored)
    self.assertEqual(mesh.store.uploads, 0)

  def test_a_delete_while_the_reports_are_merged_leaves_no_progress_row(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    merge = mesh.node._get_aggregated_report

    def merge_then_delete(*args, **kwargs):
      mesh.launcher.job = None  # its rows were deleted just before this node wrote its last one
      return merge(*args, **kwargs)

    mesh.node._get_aggregated_report = merge_then_delete
    mesh.node_tick(100)
    self.assert_nothing_left(mesh, stored)
    self.assertEqual(mesh.store.uploads, 0)

  def test_a_delete_while_a_thread_still_runs_drops_the_reports_when_it_exits(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    self.with_evidence(mesh)
    workers = mesh.node.scan_jobs["job-1"]
    running = workers["w2"] = MagicMock(initial_ports=[445], initiator="node-a", state={})
    running.thread.is_alive.return_value = True
    running.get_status.return_value = {"start_port": 445, "end_port": 445}
    mesh.node_tick(100)  # the first thread is done, its report is held
    self.delete(mesh)
    mesh.node_tick(105)
    self.assertIn("job-1", mesh.node.scan_jobs)
    running.thread.is_alive.return_value = False
    mesh.node_tick(110)
    self.assert_nothing_left(mesh, stored)
    self.assertEqual(mesh.store.uploads, 0)

  def test_a_delete_after_the_last_retry_drops_the_reports_and_their_evidence(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    self.with_evidence(mesh)
    mesh.store.down = True
    for now in range(100, 405, 5):
      mesh.node_tick(now)
    self.assertEqual((mesh.node._report_uploads, mesh.store.uploads), ({}, 6))
    self.delete(mesh)
    mesh.node_tick(5000)  # a node that sees the delete late
    self.assert_nothing_left(mesh, stored)

  def test_a_delete_of_a_job_whose_report_is_stored_drops_the_reports(self):
    mesh = Mesh()
    mesh.node_tick(100)
    report_cid = mesh.row["report_cid"]
    self.delete(mesh)
    mesh.released[report_cid] = {"ts": 100}  # the purge read the row and deleted the file
    mesh.node_tick(5000)
    self.assert_no_reports_held(mesh)
    self.assertEqual(mesh.store.deleted, [])

  def test_a_report_stored_too_late_for_the_purge_to_see_it_is_deleted(self):
    mesh = Mesh()
    stored = set(mesh.store.values)
    self.with_evidence(mesh)
    mesh.node_tick(100)  # stored while the purge, which has read the job's files already, still runs
    self.delete(mesh)
    mesh.node_tick(105)
    self.assert_nothing_left(mesh, stored)

  def test_a_job_that_is_not_deleted_keeps_its_reports(self):
    for status in ("RUNNING", "STOPPED", "FINALIZED", "unreadable"):
      with self.subTest(status=status):
        mesh = Mesh()
        mesh.node_tick(100)
        held = deepcopy(mesh.node.completed_jobs_reports)
        if status == "unreadable":  # the record fails to read and stays listed
          mesh.node.chainstore_hget = lambda **kwargs: None
        else:
          mesh.job["job_status"] = status
        mesh.node_tick(105)
        self.assertTrue(held["job-1"])
        self.assertEqual((mesh.node.completed_jobs_reports, mesh.node.lst_completed_jobs, mesh.store.deleted),
                         (held, ["job-1"], []))

  def test_jobs_whose_reports_are_held_are_not_read_one_by_one(self):
    mesh = Mesh()
    for number in (2, 3):
      mesh.jobs[f"job-{number}"] = {**deepcopy(mesh.job), "job_id": f"job-{number}"}
      mesh.scan(f"job-{number}", (80 + number,))
    mesh.node_tick(100)
    self.assertEqual(sum(map(bool, mesh.node.completed_jobs_reports.values())), 3)
    mesh.node.chainstore_hget = MagicMock(side_effect=mesh.node.chainstore_hget)
    mesh.node.chainstore_hkeys = MagicMock(side_effect=mesh.node.chainstore_hkeys)
    mesh.plugin._maybe_drop_deleted_reports(mesh.node)
    self.assertEqual((mesh.node.chainstore_hget.call_count, mesh.node.chainstore_hkeys.call_count), (0, 1))

  def test_a_job_missing_from_one_listing_keeps_its_reports_while_its_record_reads(self):
    mesh = Mesh()
    mesh.node_tick(100)
    for listing in ([], None, OSError("down")):
      with self.subTest(listing=listing):
        mesh.node.chainstore_hkeys = MagicMock(side_effect=[listing])
        mesh.plugin._maybe_drop_deleted_reports(mesh.node)
        self.assertTrue(mesh.node.completed_jobs_reports["job-1"])
        self.assertEqual(mesh.store.deleted, [])

  def test_a_delete_does_not_touch_another_job(self):
    mesh = Mesh()
    mesh.jobs["job-2"] = {**deepcopy(mesh.job), "job_id": "job-2"}
    mesh.scan("job-2", (80,))
    mesh.node_tick(100)
    self.delete(mesh)
    mesh.node_tick(105)
    self.assert_no_reports_held(mesh)
    self.assertTrue(mesh.node.completed_jobs_reports["job-2"])
    self.assertEqual(mesh.node.lst_completed_jobs, ["job-2"])
    self.assertIn(mesh.node._stored_report_cids["job-2"], mesh.store.values)


class TestAnEndThatOnlyTheWorkerSaw(unittest.TestCase):
  """The report of `node-b`, which would say why it was cut short, is never stored. Its row says it instead."""

  def failed(self, *, launcher, claim="engagement_revoked"):
    mesh = Mesh(claim=claim)
    mesh.launcher.ended = launcher
    mesh.store.down = True
    mesh.run(100, 395)
    self.assertEqual(mesh.job["job_status"], "RUNNING")
    mesh.node_tick(400)
    mesh.store.down = False
    mesh.launcher_tick(400)
    return mesh

  def outcome(self, mesh):
    return mesh.job["job_status"], mesh.job["stop_info"]["reason"], len(mesh.job["pass_reports"])

  def test_a_launcher_that_cannot_read_the_engagement_takes_the_reason_and_keeps_the_other_report(self):
    mesh = self.failed(launcher="unreadable")
    self.assertEqual(mesh.row["engagement_halt"], "engagement_revoked")
    self.assertEqual(self.outcome(mesh), ("STOPPED", "engagement_revoked", 1))
    self.assertEqual((mesh.pass_nodes(), mesh.job["stop_info"]["missing_reports"]),
                     ({"node-a"}, [{"node": ME, "report_cid": None}]))

  def test_a_reason_the_launcher_reads_as_wrong_is_a_worker_error(self):
    self.assertEqual(self.outcome(self.failed(launcher=None)), ("STOPPED", "worker_error", 1))

  def test_a_wrong_reason_does_not_stop_the_nodes_that_still_run(self):
    mesh = Mesh(claim="engagement_revoked")
    mesh.job["workers"]["node-c"] = {"start_port": 445, "end_port": 445, "finished": False}
    mesh.store.down = True
    mesh.run(100, 400)
    mesh.store.down = False
    mesh.run(405, 1500, step=60)
    self.assertEqual((mesh.job["job_status"], mesh.job["workers"][ME]["finished"]), ("RUNNING", True))
    self.assertNotIn("engagement_end", mesh.job)

  def test_an_end_the_launcher_sees_before_the_pass_is_over_is_the_reason(self):
    mesh = Mesh(claim="engagement_revoked")
    mesh.job["workers"]["node-c"] = {"start_port": 445, "end_port": 445, "finished": False}
    mesh.store.down = True
    mesh.run(100, 400)
    mesh.store.down, mesh.launcher.ended, mesh.launcher.reason = False, "engagement_revoked", "engagement_revoked"
    mesh.live["job-1:node-c"] = {"job_id": "job-1", "worker_addr": "node-c", "pass_nr": 1, "finished": True,
                                 "canceled": True, "report_cid": "worker-report"}
    mesh.run(405, 480)
    self.assertEqual(self.outcome(mesh), ("STOPPED", "engagement_revoked", 1))

  def test_a_real_worker_error_stays_one(self):
    # no reason, one that is no engagement end, and a node that never ran its part
    for error, reason in (("report_storage_failed", None), ("report_storage_failed", "operator"),
                          ("report_storage_failed", "made_up"), ("launch_failed", "engagement_revoked")):
      with self.subTest(error=error, reason=reason):
        mesh = Mesh()
        mesh.launcher.ended = "unreadable"
        mesh.live[f"job-1:{ME}"] = {"job_id": "job-1", "worker_addr": ME, "pass_nr": 1, "finished": True,
                                    "error_class": error, "engagement_halt": reason}
        mesh.launcher_tick(100)
        self.assertEqual(self.outcome(mesh), ("STOPPED", "worker_error", 1))
        self.assertEqual(mesh.pass_nodes(), {"node-a"})
