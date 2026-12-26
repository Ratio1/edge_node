"""A job stopped by an operator keeps the partial report of the pass it cut short."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from types import SimpleNamespace
from itertools import product
import unittest
from unittest.mock import patch

from .test_engagement_end_stop import EngagementOwner, loop_tick, plugin_class
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import control, finalization
from extensions.business.cybersec.red_mesh.services.engagement_stop import STOP_ALL_REASON, stop_confirmation
from extensions.business.cybersec.red_mesh.services.query import get_job_report

PORTS = {"node-a": 443, "node-b": 444}
DELETION_LABELS = ("Stop and delete requested", "Job stopped and deleted")  # what a node stores now, and what older ones stored


class StoppedOwner(EngagementOwner):
  """The launcher (node-a) of a two-node job that is running, with a real store of records, live rows and archives."""

  def __init__(self, *, continuous=False):
    self.rows = {"deployment": {}, "deployment:live": {}}
    super().__init__(continuous=continuous)
    self.reads_fail = set()
    self.anchored = []
    self.job["workers"] = {node: {"finished": False, "start_port": port, "end_port": port}
                           for node, port in PORTS.items()}
    report = self.r1fs.values.pop("worker-report")
    for node, port in PORTS.items():
      self.r1fs.values[f"report-{node}"] = {**report, "start_port": port, "end_port": port, "open_ports": [port],
                                            "engagement_halt": "operator"}
    read = self.r1fs.get_json
    self.r1fs.get_json = lambda cid, **kwargs: None if cid in self.reads_fail else read(cid, **kwargs)
    self.r1fs.delete_file = lambda cid, **kwargs: bool(self.r1fs.values.pop(cid, None))
    thread = SimpleNamespace(state={"done": False}, stop=lambda: None)
    self.scan_jobs = {"job-1": {"w": thread}}
    self.cfg_archive_verify_retries = 1

  def chainstore_hgetall(self, hkey):
    return deepcopy(self.rows.get(hkey) or {})

  def chainstore_hget(self, hkey, key):
    return self.chainstore_hgetall(hkey).get(key)

  def chainstore_hkeys(self, hkey):
    return list(self.chainstore_hgetall(hkey))

  def chainstore_hset(self, hkey, key, value):
    rows = self.rows.setdefault(hkey, {})
    if value is None:
      rows.pop(key, None)
    else:
      rows[key] = deepcopy(value)
    return True

  @property
  def job(self):
    return self.rows["deployment"].get("job-1")

  @job.setter
  def job(self, value):
    self.rows["deployment"]["job-1"] = value

  @property
  def live(self):
    return self.rows["deployment:live"]

  def _get_job_state_repository(self):
    return JobStateRepository(self)

  def _write_job_record(self, key, value, **kwargs):
    return plugin_class()._write_job_record(self, key, value, **kwargs)

  def _job_record_deleted(self, job_id):
    return plugin_class()._job_record_deleted(self, job_id)

  def _build_job_archive(self, key, job_specs):
    self.archives.append(deepcopy(job_specs))
    return plugin_class()._build_job_archive(self, key, job_specs)

  def _clear_live_progress(self, job_id, nodes):
    for node in nodes:
      self.live.pop(f"{job_id}:{node}", None)

  def stop(self, now=1000):
    self.now = now
    return control.stop_monitoring(self, "job-1", "HARD")

  def stop_and_delete(self, label):
    """A stop and delete, stored by a node whose version writes `label`."""
    answer = control.stop_and_delete_job(self, "job-1")
    if self.job is not None:
      [event] = [event for event in self.job["timeline"] if event["label"] in DELETION_LABELS]
      event["label"] = label
    return answer["status"]

  def stop_all(self, now=1000):
    self.now = now
    for node in PORTS:
      self.r1fs.values[f"report-{node}"]["engagement_halt"] = STOP_ALL_REASON
    at = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
    for record in (self.job, self.r1fs.values["config"]):
      record["execution_binding"]["participant_order"] = list(PORTS)
    return finalization.stop_for_stop_all(self, deepcopy(self.job), {"generation": 1, "stop_all_at": at})

  def publish(self, node, **row):
    """The node's closing `:live` row, as the launcher sees it. Only the loop copies it to the record."""
    self.live[f"job-1:{node}"] = {
      "job_id": "job-1", "worker_addr": node, "pass_nr": self.job["job_pass"], "finished": True,
      "assignment_revision_seen": self.job["workers"][node].get("assignment_revision", 1), **row}

  def save(self, node):
    self.publish(node, canceled=True, report_cid=f"report-{node}")

  def tick(self, now):
    self.now = now
    with patch.object(finalization, "record_stopped", side_effect=lambda *_, **event: self.anchored.append(event)):
      loop_tick(self)

  def confirmation(self):
    return stop_confirmation(self.job, self.live, self.now)["stop_confirmed"]

  @property
  def archive(self):
    return self.r1fs.values[self.job["job_cid"]]


class TestOperatorStopKeepsThePartialReport(unittest.TestCase):

  def assert_one_cut_short_pass(self, owner, nodes):
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], owner.job["stop_info"]["actor"]),
                     ("STOPPED", "operator", "user"))
    [report] = owner.archive["passes"]
    self.assertEqual((report["aborted"], report["abort_reason"]), (True, "run cut short (operator)"))
    self.assertEqual(set(report["worker_reports"]), set(nodes))
    served = get_job_report(owner, "job-1", report["aggregated_report_cid"], checked_job=owner.job)["report"]
    self.assertEqual(sorted(served["open_ports"]), sorted(PORTS[node] for node in nodes))
    self.assertEqual((owner.executor.submissions, owner.provider_calls), ([], []))  # no analysis
    self.assertEqual([event["type"] for event in owner.archive["timeline"]].count("stopped"), 1)
    self.assertEqual(owner.anchored, [])  # the stop anchored itself
    self.assertEqual(len(owner.archives), 1)

  def test_a_stopped_first_pass_keeps_the_report_of_every_node(self):
    owner = StoppedOwner()
    owner.stop()
    owner.tick(1005)
    self.assertNotIn("job_cid", owner.job)
    owner.save("node-a")
    owner.save("node-b")
    owner.tick(1010)
    self.assert_one_cut_short_pass(owner, ["node-a", "node-b"])
    self.assertNotIn("missing_reports", owner.job["stop_info"])
    self.assertEqual(owner.job["stop_info"]["unconfirmed_nodes"], [])

  def test_the_copy_works_without_the_periodic_fetch(self):
    owner = StoppedOwner()
    owner.cfg_distributed_job_reconciliation = {"LIVE_HSYNC_ENABLED": False}
    owner.stop()
    owner.save("node-a")
    owner.save("node-b")
    owner.tick(1010)
    self.assert_one_cut_short_pass(owner, ["node-a", "node-b"])
    self.assertEqual(owner.fetches, [])

  def test_a_silent_node_is_asked_for_its_row_only_during_the_wait(self):
    owner = StoppedOwner()
    owner.stop()
    for now in (1010, 1110, 1300, 1400, 2000):
      owner.tick(now)
    self.assertEqual(owner.fetches, [(now, node) for now in (1010, 1110) for node in PORTS])

  def test_a_node_that_names_an_error_does_not_rewrite_the_record_on_every_tick(self):
    owner = StoppedOwner()
    owner.stop()
    owner.publish("node-b", error_class="report_storage_failed")
    owner.tick(1010)
    revision = owner.job["job_revision"]
    for now in (1011, 1012, 1400):
      owner.tick(now)
    self.assertLessEqual(owner.job["job_revision"], revision + 1)  # the end of the wait names the nodes once

  def test_a_silent_node_is_waited_for_and_then_named(self):
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    owner.tick(1299)
    self.assertNotIn("job_cid", owner.job)
    owner.tick(1300)
    self.assert_one_cut_short_pass(owner, ["node-a"])
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])
    self.assertEqual(owner.job["stop_info"]["unconfirmed_nodes"], ["node-b"])

  def test_a_node_that_could_not_save_its_report_is_named_without_a_wait(self):
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    owner.publish("node-b", error_class="report_storage_failed")
    owner.tick(1010)
    self.assert_one_cut_short_pass(owner, ["node-a"])
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def test_a_node_that_is_only_marked_finished_counts_as_a_missing_report(self):
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    owner.job["workers"]["node-b"] = {"finished": True}
    for now in (1010, 1300):
      owner.tick(now)
    self.assert_one_cut_short_pass(owner, ["node-a"])
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def test_a_saved_report_that_stays_unreadable_is_retried_and_then_named(self):
    owner = StoppedOwner()
    owner.reads_fail = {"report-node-b"}
    owner.stop()
    owner.save("node-a")
    owner.save("node-b")
    for now in (1010, 1100, 1249):
      owner.tick(now)
      self.assertEqual((owner.job["job_status"], owner.job.get("job_cid")), ("STOPPED", None))
    owner.tick(1280)
    self.assert_one_cut_short_pass(owner, ["node-a"])
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])

  def test_a_stop_with_no_report_at_all_stays_stopped_without_a_pass(self):
    owner = StoppedOwner()
    owner.stop()
    for now in (1010, 1300, 5000):
      owner.tick(now)
    self.assertEqual((owner.job["job_status"], owner.job["pass_reports"], owner.archives), ("STOPPED", [], []))
    self.assertEqual([entry["node"] for entry in owner.job["stop_info"]["missing_reports"]], ["node-a", "node-b"])

  def test_reports_that_never_read_end_the_collecting(self):
    owner = StoppedOwner()
    owner.reads_fail = {"report-node-a", "report-node-b"}
    owner.stop()
    owner.save("node-a")
    owner.save("node-b")
    for now in (1010, 1300, 1330):
      owner.tick(now)
    self.assertEqual((owner.job["job_status"], owner.job["pass_reports"], owner.archives), ("STOPPED", [], []))
    self.assertTrue(owner.job["stop_info"]["pass_report_unavailable"])
    self.assertEqual(owner.job["stop_info"]["partial_reports"],
                     [{"report_cid": "report-node-a"}, {"report_cid": "report-node-b"}])
    revision = owner.job["job_revision"]
    owner.tick(1400)
    self.assertEqual(owner.job["job_revision"], revision)

  def test_a_store_that_refuses_the_pass_report_ends_the_collecting(self):
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    owner.save("node-b")
    owner.r1fs.add_json = lambda *args, **kwargs: None
    for now in (1010, 1310, 1311, 1312, 1313):
      owner.tick(now)
    self.assertTrue(owner.job["stop_info"]["pass_report_unavailable"])
    self.assertNotIn("collecting", owner.job)

  def second_pass(self):
    """A continuous job with one stored pass whose second pass runs."""
    owner = StoppedOwner(continuous=True)
    for node in PORTS:
      owner.r1fs.values[f"report-{node}"].pop("engagement_halt")
      owner.save(node)
    owner.current_allowed = False  # no analysis: the first pass is recorded on this tick
    owner.tick(100)
    owner.tick(200)
    self.assertEqual((owner.job["job_pass"], len(owner.job["pass_reports"])), (2, 1))
    owner.scan_jobs = {"job-1": {"w": SimpleNamespace(state={"done": False}, stop=lambda: None)}}
    return owner

  def test_a_stop_in_a_later_pass_keeps_the_earlier_passes_and_adds_the_cut_short_one_once(self):
    owner = self.second_pass()
    owner.stop()
    owner.save("node-a")
    owner.tick(1300)
    self.assertEqual([(report["pass_nr"], report.get("aborted")) for report in owner.archive["passes"]],
                     [(1, None), (2, True)])
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def finalized_during(self, context, stop, *, purge_fails=False):
    """Every report of pass 2 is in; `stop` is stored just before the finalization's write `context`."""
    owner = self.second_pass()
    for node in PORTS:
      owner.publish(node, report_cid=f"report-{node}")
    write, seen = StoppedOwner._write_job_record, []

    def racing(owner, key, value, **kwargs):
      if kwargs.get("context") == context and not seen:
        seen.append(context)
        stop(owner)
      return write(owner, key, value, **kwargs)

    if purge_fails:
      owner.r1fs.delete_file = lambda cid, **kwargs: False
    with patch.object(StoppedOwner, "_write_job_record", racing):
      for now in (1000, 1010, 1400):
        owner.tick(now)
    self.assertEqual(seen, [context])
    return owner

  def test_a_stop_stored_while_a_later_pass_is_finalized_keeps_that_pass(self):
    for context in ("finalize_collecting", "finalize_finalizing"):
      with self.subTest(context=context):
        owner = self.finalized_during(context, lambda owner: owner.stop(now=owner.now))
        self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "operator"))
        self.assertEqual([report["pass_nr"] for report in owner.archive["passes"]], [1, 2])
        self.assertEqual(set(owner.archive["passes"][1]["worker_reports"]), set(PORTS))
        self.assertNotIn("missing_reports", owner.archive["stop_info"])
        self.assertNotIn("collecting", owner.job)
        self.assertEqual(len(owner.archives), 1)

  def test_a_deletion_stored_while_a_later_pass_is_finalized_brings_nothing_back(self):
    for context, label in product(("finalize_collecting", "finalize_finalizing"), DELETION_LABELS):
      with self.subTest(context=context, label=label):
        owner = self.finalized_during(context, lambda owner: owner.stop_and_delete(label), purge_fails=True)
        self.assertEqual((owner.job["job_status"], owner.job.get("job_cid"), owner.archives), ("STOPPED", None, []))
        owner.r1fs.delete_file = lambda cid, **kwargs: bool(owner.r1fs.values.pop(cid, None))
        self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
        self.assertIsNone(owner.job)
        self.assertEqual([cid for cid, value in owner.r1fs.values.items() if "pass_nr" in value], [])

  def reports_in(self, *, later, stopped):
    """Every report of the first or second pass is in; `stopped` when an operator stop cut the pass short."""
    owner = self.second_pass() if later else StoppedOwner()
    if stopped:
      owner.stop()
    for node in PORTS:
      owner.publish(node, canceled=stopped, report_cid=f"report-{node}")
    return owner

  def on_pass_stored(self, owner, act):
    """Another node acts right after the launcher saved the pass report, before the record names it."""
    add, seen = owner.r1fs.add_json, []

    def racing(payload, **kwargs):
      cid = add(payload, **kwargs)
      if not seen and "aggregated_report_cid" in payload:
        seen.append(cid)
        act()
      return cid
    owner.r1fs.add_json = racing
    return seen

  def assert_nothing_left(self, owner, before):
    """The record is gone, nothing was archived and no file is in storage that was not there before the pass."""
    self.assertEqual((owner.job, owner.archives), (None, []))
    self.assertEqual(set(owner.r1fs.values) - before, set())

  def test_a_purge_while_the_pass_is_stored_leaves_no_file(self):
    for later, stopped, label in product((False, True), (False, True), DELETION_LABELS):
      with self.subTest(later=later, stopped=stopped, label=label):
        owner = self.reports_in(later=later, stopped=stopped)
        owner.current_allowed = False
        before = set(owner.r1fs.values)
        answers = []
        seen = self.on_pass_stored(owner, lambda: answers.append(owner.stop_and_delete(label)))
        for now in (1010, 1400):
          owner.tick(now)
        self.assertEqual((len(seen), answers), (1, ["success"]))
        self.assert_nothing_left(owner, before)

  def test_a_failed_removal_after_a_purge_does_not_keep_the_other_file(self):
    owner = self.reports_in(later=False, stopped=True)
    before, delete, tried = set(owner.r1fs.values), owner.r1fs.delete_file, []

    def purge():
      owner.stop_and_delete(DELETION_LABELS[0])
      owner.r1fs.delete_file = lambda cid, **kwargs: tried.append(cid) or (len(tried) > 1 and delete(cid))
    self.on_pass_stored(owner, purge)
    owner.tick(1010)
    self.assertEqual(set(owner.r1fs.values) - before, {tried[0]})
    self.assertLessEqual(set(tried), set(owner.rows["deployment:r1fs_released"]))  # every node's release tick retries

  def test_a_partial_purge_while_the_pass_is_stored_keeps_the_deletion(self):
    for later, stopped, label, deletes in product((False, True), (False, True), DELETION_LABELS, (False, True)):
      with self.subTest(later=later, stopped=stopped, label=label, deletes=deletes):
        owner = self.reports_in(later=later, stopped=stopped)
        owner.current_allowed = False
        before, delete, answers = set(owner.r1fs.values), owner.r1fs.delete_file, []

        def partial_purge():
          owner.r1fs.delete_file = lambda cid, **kwargs: False
          answers.append(owner.stop_and_delete(label))
          if deletes:  # storage works again when the launcher removes its files
            owner.r1fs.delete_file = delete
        seen = self.on_pass_stored(owner, partial_purge)
        for now in (1010, 1400):
          owner.tick(now)
        self.assertEqual((len(seen), answers), (1, ["partial"]))
        self.assertTrue(finalization.is_stopped_and_deleted(owner.job))
        self.assertEqual((owner.job.get("job_cid"), owner.archives), (None, []))
        self.assertEqual(seen[0] in owner.r1fs.values, not deletes)
        owner.r1fs.delete_file = delete
        self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
        self.assert_nothing_left(owner, before)

  def test_a_deletion_that_overwrites_the_stored_pass_is_not_archived_and_leaves_no_file(self):
    """The other node read the record before the launcher's write `context` and stores its deletion right after it."""
    for later, context in product((False, True), ("finalize_finalizing", "stopped_pass", "stop_confirmation")):
      with self.subTest(later=later, context=context):
        owner = self.reports_in(later=later, stopped=True)
        before, delete, write, seen = set(owner.r1fs.values), owner.r1fs.delete_file, StoppedOwner._write_job_record, []

        def racing(owner, key, value, **kwargs):
          if kwargs.get("context") != context or seen:
            return write(owner, key, value, **kwargs)
          old = deepcopy(owner.job)
          written = write(owner, key, value, **kwargs)
          seen.append(context)
          owner.job = old
          owner.r1fs.delete_file = lambda cid, **kwargs: False
          owner.stop_and_delete(DELETION_LABELS[0])
          owner.r1fs.delete_file = delete
          return written

        with patch.object(StoppedOwner, "_write_job_record", racing):
          for now in (1010, 1400):
            owner.tick(now)
        self.assertEqual(seen, [context])
        self.assertTrue(finalization.is_stopped_and_deleted(owner.job))
        self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
        self.assert_nothing_left(owner, before)

  def test_an_ordinary_stop_while_the_pass_is_stored_keeps_the_pass(self):
    for later in (False, True):
      with self.subTest(later=later):
        owner = self.reports_in(later=later, stopped=False)
        owner.current_allowed = False
        seen = self.on_pass_stored(owner, lambda: owner.stop(now=owner.now))
        for now in (1010, 1400):
          owner.tick(now)
        self.assertEqual(len(seen), 1)
        self.assertEqual([report["pass_nr"] for report in owner.archive["passes"]], [1, 2] if later else [1])
        self.assertEqual(set(owner.archive["passes"][-1]["worker_reports"]), set(PORTS))

  def test_a_record_that_cannot_be_read_again_does_not_lose_the_pass(self):
    for later, listed in product((False, True), (True, False)):
      with self.subTest(later=later, listed=listed):
        owner = self.reports_in(later=later, stopped=True)

        def unavailable(*args, **kwargs):
          raise RuntimeError("store unavailable")

        def outage():
          owner.chainstore_hget = lambda hkey, key: None
          if not listed:
            owner.chainstore_hkeys = unavailable
        seen = self.on_pass_stored(owner, outage)
        owner.tick(1010)
        self.assertEqual(len(seen), 1)
        self.assertIn(seen[0], [ref["report_cid"] for ref in owner.job["pass_reports"]])
        self.assertIn(seen[0], owner.r1fs.values)
        del owner.__dict__["chainstore_hget"]
        owner.__dict__.pop("chainstore_hkeys", None)
        owner.tick(1400)
        self.assertEqual([report["pass_nr"] for report in owner.archive["passes"]], [1, 2] if later else [1])

  def archive_files(self, owner):
    return [cid for cid, value in owner.r1fs.values.items() if "archive_version" in value]

  @contextmanager
  def at_archive_moment(self, owner, moment, act):
    """Another node acts once, at `moment` of the archive build. `act` gets the record that a node still held
    which had not seen the launcher's last write."""
    add, store, finish, seen = owner.r1fs.add_json, owner.chainstore_hset, finalization._finish_pass, []
    clear = owner._clear_live_progress

    def once(old):
      if not seen:
        seen.append(moment)
        act(old)

    def saving(payload, **kwargs):
      cid = add(payload, **kwargs)
      if moment == "file saved" and "archive_version" in payload:
        once(owner.job)
      return cid

    def storing(hkey, key, value):
      old = deepcopy(owner.job)
      answer = store(hkey=hkey, key=key, value=value)
      if hkey == "deployment" and value:
        ended = value["job_status"] == "FINALIZED" or "unconfirmed_nodes" in (value.get("stop_info") or {})
        if moment == ("file named" if value.get("job_cid") else "end stored" if ended else None):
          once(old)
      return answer

    def finishing(*args, **kwargs):
      if moment == "before the end":
        once(owner.job)
      return finish(*args, **kwargs)

    def clearing(*args):
      clear(*args)
      if moment == "cleanup started":
        once(owner.job)
    owner.r1fs.add_json, owner.chainstore_hset, owner._clear_live_progress = saving, storing, clearing
    with patch.object(finalization, "_finish_pass", finishing):
      yield seen

  ENDS = ("completed", "cut short", "stopped")

  def ending(self, end):
    """The reports of the last pass are in. `cut short`: the nodes stopped, but the launcher's record does not say so."""
    owner = self.reports_in(later=False, stopped=end == "stopped")
    owner.current_allowed = False
    if end == "completed":
      for node in PORTS:
        del owner.r1fs.values[f"report-{node}"]["engagement_halt"]
    return owner

  def test_a_job_deleted_while_it_is_archived_leaves_no_archive(self):
    moments = [*product(("before the end", "end stored", "file saved"), ("purge", "partial", "overwrite")),
               ("file named", "overwrite")]
    for end, (moment, how) in product(self.ENDS, moments):
      finalized = end == "completed" and moment != "before the end"
      if finalized and how == "partial":
        continue  # a stored FINALIZED job is only purged, and a purge that fails does not mark it deleted
      with self.subTest(end=end, moment=moment, how=how):
        owner = self.ending(end)
        before, delete = set(owner.r1fs.values), owner.r1fs.delete_file

        def delete_job(old):
          revision = owner.job.get("job_revision", 0)
          if how == "overwrite":
            owner.job = {**old, **({"job_status": "FINALIZING"} if finalized else {})}
          if how != "purge":  # the purge fails, so the deleted record waits for another one
            owner.r1fs.delete_file = lambda cid, **kwargs: False
          if finalized and how == "purge":
            control.purge_job(owner, "job-1")
          else:
            owner.stop_and_delete(DELETION_LABELS[0])
          owner.r1fs.delete_file = delete
          if how == "overwrite":  # both nodes wrote from the same record, so the revisions do not tell them apart
            owner.job["job_revision"] = revision

        with (self.at_archive_moment(owner, moment, delete_job) as seen,
              patch.object(finalization, "enqueue_misp_auto_push") as push):
          for now in (1010, 1400):
            owner.tick(now)
        self.assertEqual((seen, self.archive_files(owner)), ([moment], []))
        if moment == "before the end":
          push.assert_not_called()
        if how != "purge":
          self.assertTrue(finalization.is_stopped_and_deleted(owner.job))
          self.assertIsNone(owner.job.get("job_cid"))
          self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
        self.assertIsNone(owner.job)
        self.assertEqual(set(owner.r1fs.values) - before, set())

  def test_a_purge_after_the_archive_is_named_leaves_no_pass_report(self):
    for end, moment in product(self.ENDS, ("file named", "cleanup started")):
      with self.subTest(end=end, moment=moment):
        owner = self.ending(end)
        before, answers = set(owner.r1fs.values), []

        def purge(old):
          self.assertTrue(owner.job["job_cid"])
          answers.append(control.purge_job(owner, "job-1")["status"])

        with self.at_archive_moment(owner, moment, purge):
          for now in (1010, 1400):
            owner.tick(now)
        self.assertEqual((answers, owner.job), (["success"], None))
        self.assertEqual(set(owner.r1fs.values) - before, set())

  def model_test(self):
    """A model test whose worker has finished, on its launcher."""
    owner = StoppedOwner()
    owner.cfg_model_testing = {"ENABLED": True}
    owner.job.update(job_type="model_test", scan_type="model_test",
                     model_test_node_selection={"selected_execution_node": "node-a"},
                     workers={"node-a": {"finished": True, "report_cid": "model-result"}})
    owner.r1fs.values["config"].update(job_type="model_test", scan_type="model_test")
    owner.r1fs.values["model-result"] = {"job_id": "job-1", "status": "completed"}
    return owner

  def test_a_model_test_deleted_while_it_is_archived_leaves_no_archive(self):
    for moment, how in product(("file saved", "record checked"), ("purge", "partial", "unread", "unlisted")):
      with self.subTest(moment=moment, how=how):
        owner = self.model_test()
        before, delete, write = set(owner.r1fs.values), owner.r1fs.delete_file, owner._write_job_record

        def unavailable(*args, **kwargs):
          raise RuntimeError("store unavailable")

        def act(old):
          if how in ("purge", "partial"):
            if how == "partial":
              owner.r1fs.delete_file = lambda cid, **kwargs: False
            owner.stop_and_delete(DELETION_LABELS[0])
            owner.r1fs.delete_file = delete
          else:
            owner.chainstore_hget = lambda hkey, key: None
            if how == "unlisted":
              owner.chainstore_hkeys = unavailable

        def writing(key, value, **kwargs):
          if moment == "record checked" and kwargs.get("context") == "model_test_archive_prune":
            act(owner.job)
          return write(key, value, **kwargs)

        owner._write_job_record = writing
        with self.at_archive_moment(owner, moment, act):
          self.assertEqual(plugin_class()._maybe_finalize_finished_model_test_jobs(owner), [])
        if how in ("unread", "unlisted"):  # no deletion: the file stays
          self.assertEqual(len(self.archive_files(owner)), 1)
          continue
        self.assertEqual(self.archive_files(owner), [])
        if how == "partial":
          self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
        self.assertIsNone(owner.job)
        self.assertEqual(set(owner.r1fs.values) - before, set())

  def test_a_record_that_cannot_be_read_again_does_not_lose_the_archive(self):
    for end, moment, listed in product(self.ENDS, ("file saved", "file named"), (True, False)):
      with self.subTest(end=end, moment=moment, listed=listed):
        owner = self.ending(end)

        def unavailable(*args, **kwargs):
          raise RuntimeError("store unavailable")

        def outage(old):
          owner.chainstore_hget = lambda hkey, key: None
          if not listed:
            owner.chainstore_hkeys = unavailable

        with self.at_archive_moment(owner, moment, outage) as seen:
          owner.tick(1010)
        self.assertEqual((seen, len(self.archive_files(owner))), ([moment], 1))
        self.assertEqual(len([value for value in owner.r1fs.values.values() if "aggregated_report_cid" in value]), 1)
        del owner.__dict__["chainstore_hget"]
        owner.__dict__.pop("chainstore_hkeys", None)
        owner.tick(1400)
        self.assertEqual([report["pass_nr"] for report in owner.archive["passes"]], [1])

  def test_a_stop_in_a_later_pass_with_no_report_archives_the_earlier_passes(self):
    owner = self.second_pass()
    owner.stop()
    owner.tick(1300)
    self.assertEqual([report["pass_nr"] for report in owner.archive["passes"]], [1])

  def test_the_confirmation_does_not_wait_for_the_archive(self):
    owner = StoppedOwner()
    owner.reads_fail = {"report-node-b"}
    owner.stop()
    self.assertFalse(owner.confirmation())
    owner.save("node-a")
    owner.save("node-b")
    owner.tick(1010)
    self.assertNotIn("job_cid", owner.job)
    self.assertTrue(owner.confirmation())

  def test_a_report_saved_straight_to_the_record_is_not_named_as_missing(self):
    owner = StoppedOwner()
    owner.stop()
    owner.job["workers"]["node-a"].update(finished=True, canceled=True, report_cid="report-node-a")
    owner.tick(1005)
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])
    revision = owner.job["job_revision"]
    owner.tick(1006)
    self.assertEqual(owner.job["job_revision"], revision)
    owner.save("node-b")
    owner.tick(1010)
    self.assert_one_cut_short_pass(owner, ["node-a", "node-b"])
    self.assertNotIn("missing_reports", owner.archive["stop_info"])

  def stored_without_an_archive(self):
    """The pass is stored without the report of node-b; the archive could not be built yet."""
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    with patch.object(owner, "_build_job_archive", return_value=None):
      owner.tick(1300)
    self.assertEqual((len(owner.job["pass_reports"]), owner.job.get("job_cid")), (1, None))
    return owner

  def test_a_report_that_arrives_after_the_pass_is_stored_stays_named(self):
    owner = self.stored_without_an_archive()
    owner.save("node-b")
    owner.tick(1310)
    self.assert_one_cut_short_pass(owner, ["node-a"])
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])

  def test_a_node_whose_report_is_in_the_stored_pass_is_not_named(self):
    owner = self.stored_without_an_archive()
    owner.job["stop_info"]["missing_reports"].append({"node": "node-a", "report_cid": "report-node-a"})
    owner.tick(1310)
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def test_a_stored_pass_that_cannot_be_read_keeps_the_named_nodes(self):
    owner = self.stored_without_an_archive()
    owner.reads_fail = {owner.job["pass_reports"][0]["report_cid"]}
    owner.tick(1310)
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def test_an_archived_job_is_left_as_it_is_by_a_late_row(self):
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    owner.tick(1300)
    before = deepcopy(owner.job)
    self.assertIn("job_cid", before)
    owner.live["job-1:node-b"] = {"job_id": "job-1", "worker_addr": "node-b", "pass_nr": 1, "finished": True,
                                  "canceled": True, "report_cid": "report-node-b"}
    owner.tick(1310)
    self.assertEqual((owner.job, len(owner.archives)), (before, 1))

  def test_a_job_stopped_long_ago_is_left_as_it_is(self):
    owner = StoppedOwner()
    owner.stop()
    owner.save("node-a")
    before = deepcopy(owner.job)
    owner.tick(1000 + 86400)
    self.assertEqual(owner.job, before)

  def assert_deleted_for_good(self, owner, label):
    owner.r1fs.delete_file = lambda cid, **kwargs: False  # the purge cannot finish: the record is kept for a retry
    self.assertEqual(owner.stop_and_delete(label), "partial")
    owner.save("node-b")
    kept, writes = deepcopy(owner.job), len(owner.r1fs.writes)
    for now in (owner.now + 10, owner.now + 300):
      owner.tick(now)
    self.assertEqual((owner.job, owner.archives, len(owner.r1fs.writes)), (kept, [], writes))
    owner.r1fs.delete_file = lambda cid, **kwargs: True
    late = deepcopy(owner.live)
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    owner.live.update(late)  # a node that is late writes its row again
    owner.tick(owner.now + 10)
    self.assertEqual((owner.job, owner.archives, len(owner.r1fs.writes)), (None, [], writes))

  def test_stop_and_delete_in_the_first_pass_brings_nothing_back(self):
    for label in DELETION_LABELS:
      with self.subTest(label=label):
        owner = StoppedOwner()
        owner.now = 1000
        self.assert_deleted_for_good(owner, label)

  def test_stop_and_delete_in_a_later_pass_brings_nothing_back(self):
    for label in DELETION_LABELS:
      with self.subTest(label=label):
        owner = self.second_pass()
        owner.now = 1000
        self.assert_deleted_for_good(owner, label)


class TestAStopAllKeepsThePartialReport(unittest.TestCase):

  def test_the_pass_is_kept_as_cut_short_by_the_stop_all_and_the_confirmation_comes_first(self):
    owner = StoppedOwner()
    self.assertTrue(owner.stop_all())
    owner.reads_fail = {"report-node-b"}
    for node in PORTS:
      owner.save(node)
    owner.tick(1010)
    self.assertNotIn("job_cid", owner.job)
    self.assertTrue(owner.confirmation())
    owner.reads_fail = set()
    owner.tick(1041)
    [report] = owner.archive["passes"]
    self.assertEqual((report["abort_reason"], set(report["worker_reports"])),
                     (f"run cut short ({STOP_ALL_REASON})", set(PORTS)))
    self.assertEqual((owner.archive["stop_info"]["reason"], owner.archive["stop_info"]["actor"]),
                     (STOP_ALL_REASON, "system"))
    self.assertNotIn("missing_reports", owner.archive["stop_info"])
    self.assertEqual((owner.executor.submissions, owner.provider_calls, owner.anchored), ([], [], []))
    self.assertEqual([event["type"] for event in owner.archive["timeline"]].count("stopped"), 1)

  def test_a_silent_node_is_reported_overdue_during_the_wait_and_named_in_the_archive(self):
    owner = StoppedOwner()
    self.assertTrue(owner.stop_all())
    owner.save("node-a")
    for now in (1059, 1060, 1100):
      owner.tick(now)
    [overdue] = [event for event in owner.job["timeline"] if event["type"] == "stop_all_overdue"]
    self.assertEqual((overdue["meta"]["nodes"], owner.job.get("job_cid")), (["node-b"], None))
    owner.tick(1300)
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])
    self.assertEqual(owner.archive["stop_info"]["unconfirmed_nodes"], ["node-b"])

  def test_reports_that_never_read_end_the_collecting_with_the_stop_all_as_the_reason(self):
    owner = StoppedOwner()
    owner.reads_fail = {"report-node-a", "report-node-b"}
    self.assertTrue(owner.stop_all())
    for node in PORTS:
      owner.save(node)
    for now in (1010, 1300, 1330):
      owner.tick(now)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], owner.archives),
                     ("STOPPED", STOP_ALL_REASON, []))
    self.assertTrue(owner.job["stop_info"]["pass_report_unavailable"])


class TestASystemStopWaitsForItsNodesBeforeTheArchive(unittest.TestCase):

  def given_up(self):
    """The engagement ended and the grace gave up on node-b, which is only slow."""
    owner = StoppedOwner()
    owner.reason = "engagement_revoked"
    owner.r1fs.values["report-node-a"]["engagement_halt"] = "engagement_revoked"
    owner.save("node-a")
    for now in (1000, 1300):
      owner.tick(now)
    self.assertEqual((owner.job["job_status"], owner.job.get("job_cid")), ("STOPPED", None))
    return owner

  def test_a_node_that_answers_within_the_limit_is_confirmed_and_its_late_report_is_kept(self):
    owner = self.given_up()
    owner.save("node-b")
    owner.tick(1310)
    self.assertEqual(owner.archive["stop_info"]["unconfirmed_nodes"], [])
    self.assertIn({"report_cid": "report-node-b"}, owner.archive["stop_info"]["partial_reports"])
    self.assertEqual((len(owner.archives), owner.live), (1, {}))

  def test_a_silent_node_is_named_in_the_archive_after_the_limit(self):
    owner = self.given_up()
    owner.tick(1359)
    self.assertNotIn("job_cid", owner.job)
    owner.tick(1360)
    self.assertEqual(owner.archive["stop_info"]["unconfirmed_nodes"], ["node-b"])
    self.assertEqual([event["type"] for event in owner.archive["timeline"]].count("stopped"), 1)

  def test_a_failed_archive_keeps_the_rows_that_name_a_report(self):
    owner = StoppedOwner()
    for node in PORTS:
      owner.r1fs.values[f"report-{node}"]["engagement_halt"] = "engagement_revoked"
      owner.save(node)
    owner._build_job_archive = lambda *args: None
    owner.tick(1000)
    self.assertEqual((owner.job["job_status"], set(owner.live)), ("STOPPED", {"job-1:node-a", "job-1:node-b"}))


class TestAContinuousPassThatLacksAReport(unittest.TestCase):
  """The engagement is in force, so the job goes on; only the pass is cut short."""

  def monitor(self, *, unreadable=("report-node-b",)):
    owner = StoppedOwner(continuous=True)
    owner.reads_fail, owner.current_allowed = set(unreadable), False  # no analysis: a whole pass ends on its tick
    for node in PORTS:
      owner.r1fs.values[f"report-{node}"].pop("engagement_halt")
      owner.save(node)
    return owner

  def stored_pass(self, owner, ref):
    return owner.r1fs.values[ref["report_cid"]]

  def collect(self, owner, *, until=400):
    for now in (100, 200, 339):
      owner.tick(now)
      self.assertEqual((owner.job["pass_reports"], owner.job.get("next_pass_at")), ([], None))
    owner.tick(until)

  def assert_next_pass_runs(self, owner):
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 1))
    self.assertNotIn("stop_info", owner.job)
    self.assertNotIn("collecting", owner.job)
    owner.tick(owner.job["next_pass_at"])
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 2))

  def test_a_report_that_reads_during_the_wait_is_in_the_pass(self):
    owner = self.monitor()
    owner.tick(100)
    owner.reads_fail = set()
    owner.tick(140)
    [ref] = owner.job["pass_reports"]
    self.assertEqual(set(self.stored_pass(owner, ref)["worker_reports"]), set(PORTS))
    self.assertNotIn("aborted", self.stored_pass(owner, ref))

  def test_a_launcher_that_restarts_during_the_wait_reads_the_saved_reports_again(self):
    owner = self.monitor()
    owner.tick(100)
    owner._collected_reports = {}
    owner.reads_fail = set()
    reads, read = [], owner.r1fs.get_json
    owner.r1fs.get_json = lambda cid, **kwargs: reads.append(cid) or read(cid, **kwargs)
    owner.tick(140)
    self.assertLessEqual({"report-node-a", "report-node-b"}, set(reads))
    [ref] = owner.job["pass_reports"]
    self.assertEqual(set(self.stored_pass(owner, ref)["worker_reports"]), set(PORTS))
    self.assertNotIn("aborted", self.stored_pass(owner, ref))

  def test_a_launcher_that_restarts_on_every_tick_of_the_wait_keeps_the_saved_reports_and_the_limit(self):
    owner = self.monitor()
    for now in (100, 200, 339, 400):
      self.assertEqual(owner.job["pass_reports"], [])
      owner._collected_reports = {}
      owner.tick(now)
    [ref] = owner.job["pass_reports"]
    self.assertEqual(set(self.stored_pass(owner, ref)["worker_reports"]), {"node-a"})
    self.assert_next_pass_runs(owner)

  def test_the_last_allowed_pass_without_a_report_ends_the_job_stopped_with_the_node_named(self):
    owner = self.monitor()
    with patch.object(finalization, "MAX_CONTINUOUS_PASSES", 1):
      self.collect(owner)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], owner.job["stop_info"]["progress"]),
                     ("STOPPED", "max_passes", None))
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])
    [report] = owner.archive["passes"]
    self.assertTrue(report["aborted"])
    self.assertEqual([event["pass_nr"] for event in owner.anchored], [1])  # anchored as stopped
    self.assertNotIn("completed:1", [intent["key"] for intent in owner.job.get("anchor_intents") or []])

  def test_a_report_that_stays_unreadable_cuts_the_pass_short_and_the_next_pass_runs(self):
    owner = self.monitor()
    owner.current_allowed = True
    self.collect(owner)
    [ref] = owner.job["pass_reports"]
    report = self.stored_pass(owner, ref)
    self.assertEqual((report["aborted"], set(report["worker_reports"])), (True, {"node-a"}))
    self.assertIn("node-b", report["abort_reason"])
    [event] = [event for event in owner.job["timeline"] if event["type"] == "pass_aborted"]
    self.assertEqual(event["meta"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])
    self.assertEqual((owner.executor.submissions, owner.provider_calls), ([], []))
    self.assert_next_pass_runs(owner)

  def test_a_node_only_marked_finished_cuts_the_pass_short_without_a_wait(self):
    owner = self.monitor(unreadable=())
    del owner.live["job-1:node-b"]
    owner.job["workers"]["node-b"] = {"finished": True}
    owner.tick(100)
    [ref] = owner.job["pass_reports"]
    self.assertIn("node-b", self.stored_pass(owner, ref)["abort_reason"])
    self.assert_next_pass_runs(owner)

  def test_a_pass_with_no_readable_report_is_skipped_and_the_next_pass_runs(self):
    owner = self.monitor(unreadable=("report-node-a", "report-node-b"))
    self.collect(owner)
    self.assertEqual(owner.job["pass_reports"], [])
    self.assertEqual([event["type"] for event in owner.job["timeline"]].count("pass_aborted"), 1)
    self.assert_next_pass_runs(owner)

  def test_a_stop_after_a_skipped_pass_never_starts_another(self):
    owner = self.monitor(unreadable=("report-node-a", "report-node-b"))
    self.collect(owner)
    due = owner.job["next_pass_at"]
    owner.scan_jobs = {}
    owner.stop(now=due - 1)
    for now in (due, due + 400):
      owner.tick(now)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("STOPPED", 1))
    self.assertEqual({entry["report_cid"] for entry in owner.job["stop_info"]["missing_reports"]},
                     {"report-node-a", "report-node-b"})

  def test_a_soft_stop_during_the_wait_ends_the_job_with_the_node_named_and_not_complete(self):
    owner = self.monitor()
    owner.tick(100)
    control.stop_monitoring(owner, "job-1", "SOFT")
    writes = owner.job["job_revision"]
    owner.tick(101)  # the retry interval holds
    self.assertEqual(owner.job["job_revision"], writes)
    owner.tick(400)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], owner.job["stop_info"]["progress"]),
                     ("STOPPED", "soft_stop", None))
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])
    self.assertEqual(owner.archive["stop_info"], owner.job["stop_info"])
    self.assertNotIn("completed:1", [intent["key"] for intent in owner.job.get("anchor_intents") or []])

  def test_a_hard_stop_during_the_wait_stays_stopped(self):
    owner = self.monitor()
    owner.tick(100)
    owner.stop(now=110)
    for now in (120, 160, 359):
      owner.tick(now)
      self.assertEqual((owner.job["job_status"], owner.job.get("job_cid")), ("STOPPED", None))
    owner.tick(400)
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])

  def test_a_soft_stop_between_two_passes_ends_the_job_at_once(self):
    for unreadable in ((), ("report-node-a", "report-node-b")):  # after a whole pass, and after a skipped one
      with self.subTest(unreadable=unreadable):
        owner = self.monitor(unreadable=unreadable)
        owner.tick(100)
        if unreadable:
          owner.tick(400)
        owner.now = owner.job["next_pass_at"] - 50
        control.stop_monitoring(owner, "job-1", "SOFT")
        owner.tick(owner.now + 1)
        self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "soft_stop"))
        self.assertEqual(owner.job["stop_info"]["progress"], None if unreadable else 100.0)
        self.assertEqual("job_cid" in owner.job, not unreadable)  # no archive without a pass

  def test_a_job_stopped_in_a_later_pass_still_names_the_report_an_earlier_pass_lacks(self):
    owner = self.monitor()
    self.collect(owner)
    owner.tick(owner.job["next_pass_at"])
    owner.scan_jobs = {"job-1": {"w": SimpleNamespace(state={"done": False}, stop=lambda: None)}}
    owner.stop(now=1000)
    owner.reads_fail = set()
    for node in PORTS:
      owner.save(node)
    owner.tick(1010)
    self.assertEqual(len(owner.archive["passes"]), 2)
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])

  def test_a_late_report_of_a_pass_that_ended_without_it_is_named_once(self):
    owner = self.monitor(unreadable=())
    del owner.live["job-1:node-b"]
    owner.job["workers"]["node-b"] = {"finished": True}
    owner.tick(100)
    owner.save("node-b")
    owner.now = 110
    control.stop_monitoring(owner, "job-1", "SOFT")
    owner.tick(111)
    self.assertEqual(owner.archive["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-node-b"}])

  def test_a_launcher_that_exits_after_the_pass_is_stored_still_goes_on(self):
    owner = self.monitor()
    with patch.object(finalization, "_finish_pass"):
      self.collect(owner)
    self.assertEqual(owner.job["job_status"], "FINALIZING")
    owner._collected_reports = {}
    owner.tick(410)
    self.assertEqual(len(owner.job["pass_reports"]), 1)
    self.assert_next_pass_runs(owner)


if __name__ == "__main__":
  unittest.main()
