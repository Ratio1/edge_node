"""A job stopped by an operator, or a continuous pass, while a node still retries its report upload.

Both nodes run the plugin's own loop (`process`); only the scan thread, the clock and the stores are fake."""
from contextlib import ExitStack
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.services import control

from .test_operator_stop_report import PORTS, StoppedOwner, plugin_class

A, B = PORTS
PLUGIN = "extensions.business.cybersec.red_mesh.pentester_api_01"


class NodeStore:
  """One node's way to the shared file store; while `down`, its uploads fail."""

  def __init__(self, files):
    self.files, self.down, self.uploads = files, False, 0

  def __getattr__(self, name):
    return getattr(self.files, name)

  def add_json(self, value, **kwargs):
    self.uploads += 1
    if self.down:
      raise OSError("store down")
    return self.files.add_json(value, **kwargs)


class Scan:
  """The thread of one node's part. It exits when it is stopped, unless it is `slow`, or when it is `done`."""

  def __init__(self, port, report):
    self.state = {"ports_scanned": [port], "open_ports": [port]}
    self.initial_ports, self.initiator, self.local_worker_id, self._checkpoint_context = [port], A, "w", None
    self.report, self.done, self.stopped, self.slow = report, False, False, False
    self.thread = SimpleNamespace(is_alive=lambda: not (self.done or (self.stopped and not self.slow)))
    self.stop_event = SimpleNamespace(is_set=lambda: self.stopped)

  def stop(self):
    self.stopped = True
    self.state["canceled"] = True

  def get_status(self):
    return {**deepcopy(self.report), **self.state}


def new_node(name, shared=None, *, continuous=False):
  """A plugin whose store, clock, records and archives are those of `StoppedOwner`; the loop steps that one stubs with `P`
  stay the plugin's own."""
  owner = StoppedOwner(continuous=continuous)
  fakes = {key: value for cls in reversed(StoppedOwner.__mro__[:3]) for key, value in vars(cls).items()
           if not key.startswith("__") and (key == "P" or value is not StoppedOwner.P)}
  fakes.update(get_data_folder=lambda self: "/nonexistent",  # no checkpoint files
               _get_instance_data_subfolder=lambda self: "node")
  node = type("Node", (plugin_class(),), fakes)()
  vars(node).update(vars(owner))
  node.ee_addr = node.ee_id = name
  if shared is not None:
    node.rows, node.r1fs = shared.rows, shared.r1fs.files
  node.report = node.r1fs.values[f"report-{name}"]
  node.report.pop("engagement_halt", None)
  node.r1fs = NodeStore(node.r1fs)
  node.scan_jobs, node.model_test_jobs, node._report_uploads, node._stored_report_cids = {}, {}, {}, {}
  node._execution_live_meta, node._active_execution_identities = {}, {}
  node.global_shmem = {"location_data": {"ip": "192.0.2.1"}}
  node.current_allowed = True
  node.cfg_llm_agent = {"ENABLED": False}
  node.cfg_warmup_delay = node.cfg_check_jobs_each = 0
  node._last_worker_reconcile_check = node._last_live_hsync_at = 0
  node._PentesterApi01Plugin__last_checked_jobs = node._PentesterApi01Plugin__warmupstart = 0
  node._PentesterApi01Plugin__warmup_done = True
  node._semaphore_get_keys = lambda: []
  node.chainstore_hsync = lambda **kwargs: None  # one shared store: there is nothing to fetch
  node._build_job_archive = lambda key, specs: None if node.no_archive else StoppedOwner._build_job_archive(node, key, specs)
  node.no_archive = False
  return node


class Pair:
  """The launcher `node-a` and `node-b`, each scanning one port of the job."""

  def __init__(self, test, *, continuous=False):
    self.launcher = new_node(A, continuous=continuous)
    self.other = new_node(B, self.launcher)
    self.now = 0
    self.scan()
    stack = ExitStack()
    test.addCleanup(stack.close)
    nothing = lambda *args, **kwargs: None
    # duties of the loop that have no part in a stop or an upload
    for name in ("_discard_drained_manual_analysis", "_maybe_retire_tenant_integration_records", "_maybe_publish_node_ip",
                 "_maybe_launch_model_test_jobs", "_publish_live_progress", "_maybe_anchor_agreements",
                 "_maybe_cleanup_checkpoints", "_maybe_close_model_test_jobs", "_maybe_finalize_finished_model_test_jobs",
                 "_maybe_fail_stale_model_test_jobs", "_write_final_marker"):
      stack.enter_context(patch.object(plugin_class(), name, nothing))
    for name in ("scan_event_sweep", "signed_sweep", "anchor_sender_tick", "release_deleted_files"):
      stack.enter_context(patch(f"{PLUGIN}.{name}", nothing))

  def scan(self):
    for node in (self.launcher, self.other):
      node.scan_jobs = {"job-1": {"w": Scan(PORTS[node.ee_addr], node.report)}}
      node.completed_jobs_reports = {}

  def finish(self):
    for node in (self.launcher, self.other):
      node.scan_jobs["job-1"]["w"].done = True

  def tick(self, now, *nodes):
    for node in nodes or (self.other, self.launcher):
      node.now = now
      node.process()
      for upload in list(node._report_uploads.values()):
        if upload["thread"]:
          upload["thread"].join(10)

  def run(self, start, stop, *nodes, step=5):
    for now in range(start, stop + 1, step):
      self.tick(now, *nodes)

  @property
  def job(self):
    return self.launcher.job

  def pass_nodes(self, nr=0):
    return set(self.launcher.r1fs.values[self.job["pass_reports"][nr]["report_cid"]]["worker_reports"])


def assert_stopped_with_a_cut_short_pass(test, pair, reason="worker_error"):
  archive = pair.launcher.archive
  test.assertEqual((pair.job["job_status"], archive["stop_info"]["reason"], archive["stop_info"]["actor"]),
                   ("STOPPED", reason, "system"))
  test.assertEqual(archive["stop_info"]["missing_reports"], [{"node": B, "report_cid": None}])
  [report] = archive["passes"]
  test.assertEqual((set(report["worker_reports"]), report["aborted"], report["abort_reason"]),
                   ({A}, True, f"run cut short ({reason})"))
  test.assertEqual((len(pair.launcher.archives), pair.job.get("next_pass_at")), (1, None))


class TestAnOperatorStopDuringAPendingRetry(unittest.TestCase):

  def stopped(self):
    """The operator stops the job at 1000, and node-b cannot store its partial report at 1005."""
    pair = Pair(self)
    pair.other.r1fs.down = True
    pair.launcher.stop(now=1000)
    pair.tick(1005)
    return pair

  def missing(self, pair):
    return [entry["node"] for entry in pair.launcher.archive["stop_info"].get("missing_reports", [])]

  def test_the_stop_is_confirmed_while_the_node_still_retries(self):
    pair = self.stopped()
    self.assertTrue(pair.launcher.confirmation())
    self.assertEqual((pair.job.get("job_cid"), list(pair.other._report_uploads)), (None, ["job-1"]))

  def test_a_last_try_that_succeeds_past_the_grace_keeps_the_report(self):
    pair = self.stopped()
    pair.run(1010, 1300)
    self.assertEqual((pair.job["job_status"], pair.job.get("job_cid"), pair.job["pass_reports"]), ("STOPPED", None, []))
    pair.other.r1fs.down = False
    pair.run(1305, 1320)
    self.assertEqual(set(pair.launcher.archive["passes"][0]["worker_reports"]), {A, B})
    self.assertEqual((self.missing(pair), len(pair.launcher.archives)), ([], 1))

  def test_a_node_that_gives_up_is_named_and_the_job_is_archived(self):
    pair = self.stopped()
    pair.run(1010, 1320)
    self.assertEqual(set(pair.launcher.archive["passes"][0]["worker_reports"]), {A})
    self.assertEqual((self.missing(pair), len(pair.launcher.archives)), ([B], 1))
    self.assertEqual(pair.launcher.archive["stop_info"]["unconfirmed_nodes"], [])

  def test_a_node_that_dies_during_its_retry_does_not_hold_the_job(self):
    pair = self.stopped()
    pair.run(1010, 1290)
    pair.run(1295, 1420, pair.launcher)
    self.assertEqual(set(pair.launcher.archive["passes"][0]["worker_reports"]), {A})
    self.assertEqual(self.missing(pair), [B])

  def test_a_retry_that_succeeds_after_the_pass_was_stored_leaves_the_node_named(self):
    pair = Pair(self)
    pair.other.r1fs.down = pair.launcher.no_archive = True
    slow = pair.other.scan_jobs["job-1"]["w"]
    slow.slow = True
    pair.launcher.stop(now=1000)
    pair.run(1005, 1300)
    self.assertEqual(pair.pass_nodes(), {A})
    slow.done = True
    pair.run(1305, 1310)
    self.assertEqual(list(pair.other._report_uploads), ["job-1"])
    pair.other.r1fs.down = pair.launcher.no_archive = False
    pair.run(1315, 1330)
    self.assertEqual(set(pair.launcher.archive["passes"][0]["worker_reports"]), {A})
    self.assertEqual(self.missing(pair), [B])
    [late] = [cid for cid, value in pair.launcher.r1fs.values.items() if value.get("start_port") == PORTS[B]
              and value.get("node_ip")]
    self.assertIn({"report_cid": late}, pair.launcher.archive["stop_info"]["partial_reports"])  # a purge finds it

  def test_a_delete_leaves_no_row_no_archive_and_no_upload(self):
    pair = self.stopped()
    pair.launcher.r1fs.values.pop(f"report-{A}")  # the fixture's own files, which no record names
    pair.launcher.r1fs.values.pop(f"report-{B}")
    pair.tick(1010)
    result = control.stop_and_delete_job(pair.launcher, "job-1")
    self.assertEqual(result["status"], "success")
    uploads = pair.other.r1fs.uploads
    pair.other.r1fs.down = False
    pair.run(1015, 1500)
    self.assertEqual((pair.job, pair.launcher.live, pair.launcher.archives), (None, {}, []))
    self.assertEqual((pair.other.r1fs.uploads, pair.other._report_uploads, pair.launcher.r1fs.values), (uploads, {}, {}))


class TestAContinuousPassWithAPendingUpload(unittest.TestCase):

  def pending(self):
    pair = Pair(self, continuous=True)
    pair.other.r1fs.down = True
    pair.finish()
    pair.run(1005, 1300)
    self.assertEqual((pair.job["job_status"], pair.job["pass_reports"], pair.job.get("next_pass_at")),
                     ("RUNNING", [], None))
    return pair

  def test_a_retry_that_succeeds_completes_the_pass(self):
    pair = self.pending()
    pair.other.r1fs.down = False
    pair.run(1305, 1315)
    self.assertEqual((pair.job["job_status"], pair.pass_nodes()), ("RUNNING", {A, B}))
    self.assertNotIn("pass_aborted", [event["type"] for event in pair.job["timeline"]])
    self.assertIsNotNone(pair.job["next_pass_at"])

  def test_a_retry_that_gives_up_keeps_the_pass_cut_short_and_names_the_node(self):
    pair = self.pending()
    pair.run(1305, 1320)
    assert_stopped_with_a_cut_short_pass(self, pair)

  def test_a_retry_that_gives_up_waits_for_the_partial_report_of_a_node_that_still_scans(self):
    pair = Pair(self, continuous=True)
    pair.other.r1fs.down = pair.other.scan_jobs["job-1"]["w"].done = True
    pair.run(1005, 1330)
    assert_stopped_with_a_cut_short_pass(self, pair)

  def test_a_job_where_no_node_stored_a_report_stops_without_a_pass(self):
    pair = Pair(self, continuous=True)
    pair.launcher.r1fs.down = pair.other.r1fs.down = True
    pair.finish()
    pair.run(1005, 1500)
    self.assertEqual((pair.job["job_status"], pair.job["stop_info"]["reason"], pair.job["pass_reports"]),
                     ("STOPPED", "worker_error", []))
    self.assertEqual([entry["node"] for entry in pair.job["stop_info"]["missing_reports"]], [A, B])


class TestAJobStoppedBecauseOneNodeFailed(unittest.TestCase):
  """The report the other node saved, or saves after the stop, is kept in a pass that is cut short and not analyzed."""

  def each_pair(self, check):
    """Single-pass and continuous; node-a has finished its part, or still scans when the job stops."""
    for continuous in (False, True):
      for finished in (True, False):
        with self.subTest(continuous=continuous, finished=finished):
          pair = Pair(self, continuous=continuous)
          pair.launcher.cfg_llm_agent = {"ENABLED": True}
          pair.launcher.scan_jobs["job-1"]["w"].done = finished
          check(pair, finished)
          self.assertEqual((pair.launcher.executor.submissions, pair.launcher.provider_calls), ([], []))

  def run_without_node_b(self, pair, start, stop):
    """Only node-a runs; `Pair` stubs the progress rows, so the one of its running scan is published here."""
    for now in range(start, stop + 1, 5):
      scans = pair.launcher.scan_jobs.get("job-1")
      if scans and not scans["w"].done and pair.job["job_status"] == "RUNNING":
        pair.launcher.publish(A, finished=False, started_at=1005, last_seen_at=now)
      pair.tick(now, pair.launcher)

  def test_a_node_that_cannot_store_its_report(self):
    def check(pair, _finished):
      pair.other.r1fs.down = pair.other.scan_jobs["job-1"]["w"].done = True
      pair.run(1005, 1340)
      assert_stopped_with_a_cut_short_pass(self, pair)
    self.each_pair(check)

  def test_a_node_that_could_not_start_its_part(self):
    def check(pair, _finished):
      pair.run(1005, 1010, pair.launcher)
      pair.launcher.publish(B, error_class="launch_failed")
      pair.run(1015, 1030, pair.launcher)
      assert_stopped_with_a_cut_short_pass(self, pair)
    self.each_pair(check)

  def test_a_node_that_is_unreachable(self):
    def check(pair, _finished):
      self.run_without_node_b(pair, 1005, 2000)  # the archive waits until the stop counts as unconfirmed on node-b
      assert_stopped_with_a_cut_short_pass(self, pair, "worker_unreachable")
    self.each_pair(check)

  def test_no_pass_is_stored_when_no_node_saved_a_report(self):
    def check(pair, finished):
      pair.launcher.r1fs.down = True
      self.run_without_node_b(pair, 1005, 2200)
      self.assertEqual((pair.job["job_status"], pair.job["stop_info"]["reason"], pair.job["pass_reports"],
                        pair.launcher.archives),
                       ("STOPPED", "worker_error" if finished else "worker_unreachable", [], []))
      self.assertEqual([entry["node"] for entry in pair.job["stop_info"]["missing_reports"]], [A, B])
    self.each_pair(check)

  def test_a_delete_before_the_pass_is_built_stores_nothing(self):
    def check(pair, _finished):
      pair.launcher.r1fs.values.pop(f"report-{A}")  # the fixture's own files, which no record names
      pair.launcher.r1fs.values.pop(f"report-{B}")
      self.run_without_node_b(pair, 1005, 1540)
      pair.launcher.now = 1545
      pair.launcher._maybe_reannounce_worker_assignments()
      self.assertEqual((pair.job["job_status"], pair.job["pass_reports"]), ("STOPPED", []))
      self.assertEqual(control.stop_and_delete_job(pair.launcher, "job-1")["status"], "success")
      pair.run(pair.launcher.now, pair.launcher.now + 500, pair.launcher)
      self.assertEqual((pair.job, pair.launcher.live, pair.launcher.archives, pair.launcher.r1fs.values),
                       (None, {}, [], {}))
    self.each_pair(check)


if __name__ == "__main__":
  unittest.main()
