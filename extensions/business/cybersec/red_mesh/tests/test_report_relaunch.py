"""A node that finished a pass never scans it again by itself, however late the launcher uses its result.

Every node runs the plugin's own loop (`process`), its launch decision included; only the scan thread, the clock and the
stores are fake."""
from contextlib import ExitStack
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.models import WorkerProgress
from extensions.business.cybersec.red_mesh.services import control

from .test_operator_stop_report import PORTS, plugin_class
from .test_report_stop_and_retry import A, B, PLUGIN, Scan, new_node

C = "node-c"
START = 1000


class Nodes:
  """The launcher `node-a` and the other nodes of one job. `scan_seconds` is how long each launch of a node scans; the
  last value repeats."""

  def __init__(self, test, *others, continuous=True, scan_seconds=None):
    self.now, self.launches, self.scan_seconds = START, [], scan_seconds or {}
    launcher = new_node(A, continuous=continuous)
    self.nodes = {A: launcher}
    for number, name in enumerate(others):
      port = 444 + number
      launcher.r1fs.values.setdefault(f"report-{name}", {**launcher.report, "start_port": port, "end_port": port,
                                                         "open_ports": [port]})
      launcher.job["workers"][name] = {"finished": False, "start_port": port, "end_port": port}
    for name in set(PORTS) - {A, *others}:
      del launcher.job["workers"][name]
    for worker in launcher.job["workers"].values():
      worker["assignment_revision"] = 1
    for name in others:
      self.nodes[name] = new_node(name, launcher)
    for node in self.nodes.values():
      node.scan_jobs, node.cfg_check_jobs_each = {}, 15
    stack = ExitStack()
    test.addCleanup(stack.close)
    nothing = lambda *args, **kwargs: None
    for name in ("_discard_drained_manual_analysis", "_maybe_retire_tenant_integration_records", "_maybe_publish_node_ip",
                 "_publish_live_progress", "_maybe_anchor_agreements", "_maybe_cleanup_checkpoints",
                 "_execution_denial_reason"):  # None: the next pass is allowed
      stack.enter_context(patch.object(plugin_class(), name, nothing))
    for name in ("scan_event_sweep", "signed_sweep", "anchor_sender_tick", "release_deleted_files"):
      stack.enter_context(patch(f"{PLUGIN}.{name}", nothing))
    stack.enter_context(patch(f"{PLUGIN}.get_worker_checkpoint_config", lambda owner: {"ENABLED": False}))
    stack.enter_context(patch(f"{PLUGIN}.launch_local_jobs", self.launch))

  def launch(self, owner, *, job_id, start_port, **kwargs):
    name = owner.ee_addr
    seconds = self.scan_seconds.get(name, [60])
    scan = Scan(start_port, owner.report)
    scan.ends_at = self.now + seconds[min(self.count(name), len(seconds) - 1)]
    self.launches.append((name, self.job["job_pass"], self.job["workers"][name]["assignment_revision"]))
    return {"w": scan}

  def count(self, name):
    return sum(launch[0] == name for launch in self.launches)

  def restart(self, name):
    """The process of the node starts again: only what the stores hold is left."""
    down = self.nodes[name].r1fs.down
    self.nodes[name] = new_node(name, self.nodes[A])
    self.nodes[name].scan_jobs, self.nodes[name].cfg_check_jobs_each = {}, 15
    self.nodes[name].r1fs.down = down

  def down(self, *names, down=True):
    for name in names:
      self.nodes[name].r1fs.down = down

  def tick(self, now, *names):
    self.now = now
    for name in names or [*list(self.nodes)[1:], A]:
      node = self.nodes[name]
      node.now = now
      for scans in node.scan_jobs.values():
        scans["w"].done = now >= scans["w"].ends_at
        if self.row(name):  # as `_publish_live_progress`, which replaces the row; the job can end during a scan
          _, pass_nr, _, revision = node._active_execution_identities["job-1"]
          node.live[f"job-1:{name}"] = WorkerProgress(
            job_id="job-1", worker_addr=name, pass_nr=pass_nr, assignment_revision_seen=revision, progress=0.0,
            phase="port_scan", ports_scanned=0, ports_total=1, open_ports_found=[], completed_tests=[], updated_at=now,
            started_at=node._execution_live_meta["job-1"]["started_at"], last_seen_at=now, finished=False).to_dict()
      node.process()
      for upload in list(node._report_uploads.values()):
        if upload["thread"]:
          upload["thread"].join(10)

  def run(self, stop, *names, step=5):
    for now in range(self.now + step, stop + 1, step):
      self.tick(now, *names)

  @property
  def job(self):
    return self.nodes[A].job

  def row(self, name):
    return self.nodes[A].live.get(f"job-1:{name}")

  def events(self, kind):
    return [event for event in self.job["timeline"] if event["type"] == kind]


class TestAFinishedPassIsNotScannedAgain(unittest.TestCase):

  def assert_stopped_once(self, nodes, *missing):
    self.assertEqual(nodes.job["job_status"], "STOPPED")
    archive = nodes.nodes[A].archive
    self.assertEqual((archive["stop_info"]["reason"], archive["stop_info"]["missing_reports"]),
                     ("worker_error", [{"node": node, "report_cid": None} for node in missing]))
    [report] = archive["passes"]
    self.assertEqual((set(report["worker_reports"]), report["aborted"]), (set(nodes.nodes) - set(missing), True))
    self.assertEqual(len(nodes.nodes[A].archives), 1)

  def test_a_withheld_error_does_not_start_the_pass_again(self):
    for names in ((A, B), (A, B, C)):
      with self.subTest(nodes=len(names)):
        failing = names[-2:]
        nodes = Nodes(self, *names[1:], scan_seconds={names[-1]: [210, 60]})  # 150 s after the other one
        nodes.down(*failing)
        nodes.run(START + 6 * 3600, step=15)
        self.assertEqual(sorted(nodes.launches), [(name, 1, 1) for name in names])
        if names[0] in failing:
          info = nodes.job["stop_info"]
          self.assertEqual((nodes.job["job_status"], info["reason"], nodes.job["pass_reports"]),
                           ("STOPPED", "worker_error", []))
          self.assertEqual([entry["node"] for entry in info["missing_reports"]], [A, B])
        else:
          self.assert_stopped_once(nodes, *failing)

  def test_the_other_report_is_kept_when_its_upload_succeeds_after_the_error(self):
    nodes = Nodes(self, B, C, scan_seconds={C: [210, 60]})
    nodes.down(B, C)
    nodes.run(START + 400)
    self.assertEqual((nodes.row(B)["error_class"], nodes.job["job_status"]), ("report_storage_failed", "RUNNING"))
    nodes.down(B, C, down=False)
    nodes.run(START + 1200)
    self.assertEqual(len(nodes.launches), 3)
    self.assert_stopped_once(nodes, B)

  def test_a_pass_whose_late_uploads_succeed_ends_once_and_the_next_one_starts(self):
    nodes = Nodes(self, B, C, scan_seconds={C: [210, 60]})
    nodes.down(B, C)
    nodes.run(START + 300)
    nodes.down(B, C, down=False)
    nodes.run(START + 460)
    self.assertEqual((nodes.job["job_status"], len(nodes.events("pass_completed"))), ("RUNNING", 1))
    self.assertEqual(nodes.job["job_pass"], 2)
    self.assertEqual(sorted(nodes.launches), [(name, nr, 1) for name in (A, B, C) for nr in (1, 2)])

  def test_a_report_the_launcher_has_not_used_yet_does_not_start_the_pass_again(self):
    nodes = Nodes(self, B)
    nodes.run(START + 60)
    nodes.run(START + 400, B)  # the launcher is away
    self.assertIsNotNone(nodes.row(B)["report_cid"])
    self.assertEqual(nodes.count(B), 1)

  def test_a_failed_launch_is_not_tried_again_while_its_error_is_withheld(self):
    nodes = Nodes(self, B, C)
    nodes.down(B)
    launch = nodes.launch
    refused = MagicMock(side_effect=RuntimeError("no thread"))
    with patch(f"{PLUGIN}.launch_local_jobs",
               lambda owner, **kwargs: (refused if owner.ee_addr == C else launch)(owner, **kwargs)):
      nodes.run(START + 100, B, A)
      nodes.run(START + 200)  # node-c starts late: node-b already retries its upload
      self.assertEqual((nodes.job["job_status"], refused.call_count), ("RUNNING", 1))
      nodes.run(START + 1200)
    self.assertEqual((refused.call_count, nodes.count(B)), (1, 1))
    self.assert_stopped_once(nodes, B, C)

  def test_a_single_pass_job_is_scanned_once(self):
    nodes = Nodes(self, B, C, continuous=False, scan_seconds={C: [210, 60]})
    nodes.down(B, C)
    nodes.run(START + 400)
    nodes.restart(B)
    nodes.run(START + 3600)
    self.assertEqual(len(nodes.launches), 3)
    self.assert_stopped_once(nodes, B, C)

  def test_a_node_that_restarts_after_it_finished_does_not_start_the_pass_again(self):
    # with its error withheld, and back after the time a report may take to be stored
    for case, gone, back in (("error", 400, 400), ("past the bound", 100, 520)):
      with self.subTest(case):
        nodes = Nodes(self, B, C, scan_seconds={C: [210, 60]})
        nodes.down(B, C)
        nodes.run(START + gone)
        nodes.run(START + back, A, C)
        nodes.restart(B)
        nodes.run(START + 3600)
        self.assertEqual(len(nodes.launches), 3)
        self.assert_stopped_once(nodes, B, C)

  def test_a_close_that_fails_half_way_ends_the_job(self):
    nodes = Nodes(self, B)
    nodes.nodes[B]._redact_report = MagicMock(side_effect=ValueError("bad report"))
    nodes.run(START + 200)
    self.assertEqual(nodes.count(B), 1)
    self.assert_stopped_once(nodes, B)


class TestTheJobRecordCannotBeReadAtTheClose(unittest.TestCase):

  def fail_reads(self, nodes, in_pass, failing=None, first=1):
    """Reads of the job record by node-b answer None, as the store does for an error: those with these numbers during
    its close of this pass, or (None) every one from the read number `first` of that close until `lost` is emptied. The
    job stays listed."""
    node, close, lost = nodes.nodes[B], plugin_class()._close_job, []
    read, reads = node.chainstore_hget, []

    def hget(hkey, key, **kwargs):
      if hkey == "deployment" and lost:
        reads.append(key)
        if len(reads) >= first if failing is None else len(reads) in failing:
          return None
      return read(hkey=hkey, key=key, **kwargs)

    def close_job(job_id, **kwargs):
      if nodes.job["job_pass"] == in_pass:
        lost.append(True)
      close(node, job_id, **kwargs)
      if failing is not None:
        lost.clear()

    node.chainstore_hget, node._close_job = hget, close_job
    return lost

  def test_a_failed_read_loses_no_report_and_scans_nothing_again(self):
    for failing in ((1,), (2,), (1, 2), (4,)):  # 4: the read for the row that names the stored report
      with self.subTest(failing=failing):
        nodes = Nodes(self, B)
        self.fail_reads(nodes, 2, failing)
        nodes.run(START + 220)
        reports = nodes.job["pass_reports"]
        self.assertEqual((nodes.job["job_status"], len(reports)), ("RUNNING", 2))
        for report in reports:
          self.assertEqual(set(nodes.nodes[A].r1fs.values[report["report_cid"]]["worker_reports"]), {A, B})
        self.assertEqual([launch for launch in nodes.launches if launch[0] == B], [(B, 1, 1), (B, 2, 1)])

  def outage(self):
    """node-b cannot read the record from its close on."""
    nodes = Nodes(self, B, continuous=False)
    nodes.nodes[B]._redact_report = lambda report: {**report, "redacted": True}
    lost = self.fail_reads(nodes, 1)
    nodes.run(START + 100)
    self.assertEqual((nodes.job["job_status"], list(nodes.nodes[B]._report_uploads)), ("RUNNING", ["job-1"]))
    return nodes, lost

  def test_the_report_is_redacted_and_stored_when_the_record_can_be_read_again(self):
    nodes, lost = self.outage()
    lost.clear()
    nodes.run(START + 120)
    self.assertEqual((nodes.job["job_status"], nodes.count(B)), ("FINALIZED", 1))
    self.assertEqual(set(nodes.nodes[A].archive["passes"][0]["worker_reports"]), {A, B})
    [stored] = [value for value in nodes.nodes[A].r1fs.values.values()
                if value.get("node_ip") and value["start_port"] == 444]
    self.assertTrue(stored["redacted"])

  def test_a_record_that_is_never_read_again_ends_the_job_at_the_bound(self):
    nodes, _ = self.outage()
    nodes.run(START + 470)
    self.assertEqual(nodes.job["job_status"], "RUNNING")
    nodes.run(START + 490)
    self.assertEqual((nodes.job["job_status"], nodes.count(B)), ("STOPPED", 1))
    self.assertEqual(nodes.nodes[A].archive["stop_info"]["missing_reports"], [{"node": B, "report_cid": None}])
    nodes.run(START + 550)
    self.assertIsNone(nodes.row(B))  # no sign of life after the bound

  def test_a_stored_report_is_used_while_the_record_can_never_be_read_again(self):
    for in_pass in (1, 2):
      with self.subTest(in_pass=in_pass):
        nodes = Nodes(self, B)
        self.fail_reads(nodes, in_pass, first=3)  # the close reads the record twice, then its report is stored
        while len(nodes.job["pass_reports"]) < in_pass and nodes.now < START + 900:
          nodes.run(nodes.now + 5)
        self.assertNotIn("stop_info", nodes.job)
        report = nodes.job["pass_reports"][in_pass - 1]
        self.assertEqual(set(nodes.nodes[A].r1fs.values[report["report_cid"]]["worker_reports"]), {A, B})
        self.assertEqual(sorted(nodes.launches), [(name, nr, 1) for name in (A, B) for nr in range(1, in_pass + 1)])

  def stored_in_an_outage(self):
    """node-b stored its report and cannot read the record any more; the launcher is away."""
    nodes = Nodes(self, B, continuous=False)
    self.fail_reads(nodes, 1, first=3)
    nodes.run(START + 60)
    nodes.run(START + 80, B)
    return nodes

  def test_the_row_keeps_the_stored_report_until_the_launcher_is_back(self):
    nodes = self.stored_in_an_outage()
    report_cid = nodes.row(B)["report_cid"]
    nodes.run(START + 600, B)
    self.assertEqual(nodes.row(B)["report_cid"], report_cid)
    nodes.run(START + 640)
    self.assertEqual((nodes.job["job_status"], len(nodes.launches)), ("FINALIZED", 2))
    self.assertEqual(set(nodes.nodes[A].archive["passes"][0]["worker_reports"]), {A, B})

  def test_a_report_stored_in_an_outage_is_not_used_for_a_higher_revision(self):
    nodes = self.stored_in_an_outage()
    nodes.job["workers"][B]["assignment_revision"] = 2
    nodes.run(START + 100)
    self.assertIsNotNone(nodes.row(B)["report_cid"])
    worker = nodes.job["workers"][B]
    self.assertEqual((nodes.row(B)["assignment_revision_seen"], worker["finished"], worker.get("report_cid")), (1, False, None))

  def test_a_job_deleted_after_its_report_was_stored_in_an_outage_leaves_nothing(self):
    nodes = self.stored_in_an_outage()
    node, report_cid = nodes.nodes[B], nodes.row(B)["report_cid"]
    self.assertEqual(node._report_uploads, {})
    del nodes.nodes[A].rows["deployment"]["job-1"]
    nodes.run(START + 120, B)
    self.assertEqual((node.completed_jobs_reports, nodes.row(B)), ({"job-1": {}}, None))
    self.assertNotIn(report_cid, node.r1fs.values)

  def test_a_stopped_job_waits_for_a_node_that_cannot_read_the_record(self):
    nodes, lost = self.outage()
    nodes.nodes[A].stop(now=nodes.now)
    nodes.run(START + 420)  # past the grace of the stop, before the launcher's bound for an upload
    lost.clear()
    nodes.run(START + 470)
    self.assertEqual((nodes.job["job_status"], nodes.count(B)), ("STOPPED", 1))
    self.assertEqual(set(nodes.nodes[A].archive["passes"][0]["worker_reports"]), {A, B})

  def test_a_job_deleted_meanwhile_drops_the_report(self):
    nodes, _ = self.outage()
    del nodes.nodes[A].rows["deployment"]["job-1"]
    nodes.run(START + 200)
    node = nodes.nodes[B]
    self.assertEqual((node._report_uploads, node.completed_jobs_reports, node.r1fs.uploads, nodes.row(B)),
                     ({}, {"job-1": {}}, 0, None))

  def test_a_job_stopped_meanwhile_keeps_the_report(self):
    nodes, lost = self.outage()
    nodes.nodes[A].stop(now=nodes.now)
    lost.clear()
    nodes.run(START + 200)
    self.assertEqual((nodes.job["job_status"], nodes.count(B)), ("STOPPED", 1))
    self.assertEqual(set(nodes.nodes[A].archive["passes"][0]["worker_reports"]), {A, B})


class TestARestartWithThePendingUploadLost(unittest.TestCase):

  def in_first_upload(self, **kwargs):
    """node-b's process ends inside its first upload, while storage is healthy."""
    nodes = Nodes(self, B, **kwargs)
    nodes.run(START + 60)
    with patch.object(plugin_class(), "_start_report_upload", side_effect=SystemExit), self.assertRaises(SystemExit):
      nodes.run(START + 80, B)
    row = nodes.row(B)
    self.assertEqual((row["finished"], row.get("report_cid"), row.get("error_class")), (True, None, None))
    return nodes

  def test_the_pass_is_scanned_again_and_completes(self):
    for continuous in (True, False):
      with self.subTest(continuous=continuous):
        # the second scan takes longer than the launcher waits for a report
        nodes = self.in_first_upload(continuous=continuous, scan_seconds={B: [60, 900]})
        nodes.restart(B)
        nodes.run(START + 985)
        self.assertEqual(nodes.launches.count((B, 1, 1)), 2)
        self.assertNotIn("stop_info", nodes.job)
        if continuous:
          [report] = nodes.job["pass_reports"]
          self.assertEqual(nodes.job["job_status"], "RUNNING")
          self.assertEqual(set(nodes.nodes[A].r1fs.values[report["report_cid"]]["worker_reports"]), {A, B})
        else:
          self.assertEqual(nodes.job["job_status"], "FINALIZED")
          self.assertEqual(set(nodes.nodes[A].archive["passes"][0]["worker_reports"]), {A, B})

  def test_each_restart_while_storage_fails_gives_one_more_scan_and_the_job_ends(self):
    for restarts in ((200,), (100, 200, 300)):
      with self.subTest(restarts=len(restarts)):
        nodes = Nodes(self, B, C, scan_seconds={C: [210, 60]})
        nodes.down(B, C)
        for at in restarts:
          nodes.run(START + at)
          self.assertIsNotNone(nodes.row(B).get("upload_pending_since"))
          nodes.restart(B)
        nodes.run(START + 6 * 3600, step=15)
        self.assertEqual((nodes.count(A), nodes.count(B), nodes.count(C)), (1, 1 + len(restarts), 1))
        self.assertEqual((nodes.job["job_status"], nodes.job["stop_info"]["reason"]), ("STOPPED", "worker_error"))

  def test_after_the_time_the_launcher_waits_the_report_is_lost(self):
    nodes = self.in_first_upload()
    nodes.now = START + 500  # the launcher is away, so the pass is still open
    nodes.restart(B)
    nodes.run(START + 560, B)
    self.assertEqual((nodes.count(B), nodes.row(B)["error_class"]), (1, "report_storage_failed"))

  def test_a_job_that_was_stopped_or_deleted_meanwhile_is_not_scanned_again(self):
    for case in ("stopped", "deleted"):
      with self.subTest(case):
        nodes = self.in_first_upload()
        if case == "stopped":
          control.stop_and_delete_job(nodes.nodes[A], "job-1")
        else:
          del nodes.nodes[A].rows["deployment"]["job-1"]
        nodes.restart(B)
        nodes.run(START + 200, B)
        self.assertEqual(nodes.count(B), 1)


class TestALaunchThatIsStillDue(unittest.TestCase):

  def test_a_node_that_restarts_in_the_middle_of_a_pass_scans_it(self):
    nodes = Nodes(self, B)
    nodes.run(START + 30)
    nodes.restart(B)
    nodes.run(START + 110)
    self.assertEqual(nodes.launches.count((B, 1, 1)), 2)
    self.assertEqual(len(nodes.job["pass_reports"]), 1)

  def test_a_higher_revision_of_the_launcher_starts_the_pass_again(self):
    for restarted in (False, True):
      with self.subTest(restarted=restarted):
        nodes = Nodes(self, B)
        nodes.run(START + 60)
        nodes.run(START + 80, B)
        nodes.nodes[A].live.pop(f"job-1:{B}")  # its row never reached the launcher
        nodes.run(START + 150, A)
        self.assertEqual(nodes.job["workers"][B]["assignment_revision"], 2)
        if restarted:
          nodes.restart(B)
        nodes.run(START + 240)
        self.assertEqual([launch for launch in nodes.launches if launch[0] == B], [(B, 1, 1), (B, 1, 2)])
        self.assertEqual(len(nodes.job["pass_reports"]), 1)

  def test_a_row_of_an_older_version_that_does_not_say_how_it_ended_does_not_block_the_pass(self):
    nodes = Nodes(self, B)
    nodes.nodes[A].publish(B)
    nodes.run(START + 100)
    self.assertEqual((nodes.count(B), len(nodes.job["pass_reports"])), (1, 1))


if __name__ == "__main__":
  unittest.main()
