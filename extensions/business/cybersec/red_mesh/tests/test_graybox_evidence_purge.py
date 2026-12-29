"""RM-060 Phase F: a job purge deletes the graybox evidence blobs its worker reports point at."""
import shutil
import tempfile
import threading
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.models.report_review import ReportReviewState
from extensions.business.cybersec.red_mesh.services import checkpoint, control
from .test_checkpoint_gc import _live_row, _Owner as _DiskOwner
from .test_triage_purge import _PurgeOwner, _PurgeRepo
from .test_triage_store import TENANT_A


def _worker_report(*evidence_cids):
  return {"graybox_results": {"8000": {"_p": {"findings": [
    {"status": "vulnerable", "evidence_artifacts": [{"raw_evidence_cid": cid} for cid in evidence_cids]},
  ]}}}}


class _Repo(_PurgeRepo):
  def __init__(self, owner):
    super().__init__(owner)

  def delete(self, cid, **kwargs):
    self.owner.deleted.append(cid)
    return True


class _Owner(_PurgeOwner):
  def __init__(self):
    super().__init__()
    self.deleted = []

  def _get_artifact_repository(self):
    return _Repo(self)

  def add_graybox_job(self, job_id, tenant, report_cid, report):
    record = self.add_job(job_id, tenant=tenant)
    self.archives[f"arch-{job_id}"]["passes"][0]["worker_reports"] = {"node-a": {"report_cid": report_cid}}
    self.archives[report_cid] = report
    record["workers"] = {"node-a": {"report_cid": report_cid, "finished": True}}
    return record


class TestPurgeDeletesEvidence(unittest.TestCase):
  def setUp(self):
    self.owner = _Owner()

  def test_purge_job_deletes_evidence_cids(self):
    self.owner.add_graybox_job("job-1", TENANT_A, "rep-1", _worker_report("ev-1", "ev-2"))
    result = control.purge_job(self.owner, "job-1", checked_job=deepcopy(self.owner.hashes["inst"]["job-1"]))
    self.assertEqual(result["status"], "success", result)
    self.assertIn("ev-1", self.owner.deleted)
    self.assertIn("ev-2", self.owner.deleted)

  def test_unreadable_own_report_is_kept_and_reported(self):
    self.owner.add_graybox_job("job-1", TENANT_A, "rep-1", _worker_report("ev-1"))
    del self.owner.archives["rep-1"]  # its evidence CIDs cannot be listed: deleting it would orphan them
    result = control.purge_job(self.owner, "job-1", checked_job=deepcopy(self.owner.hashes["inst"]["job-1"]))
    self.assertNotIn("rep-1", self.owner.deleted)
    self.assertEqual(result["kept_unreadable_reports"], ["rep-1"])

  def test_readable_reports_have_no_kept_entry(self):
    self.owner.add_graybox_job("job-1", TENANT_A, "rep-1", _worker_report("ev-1"))
    result = control.purge_job(self.owner, "job-1", checked_job=deepcopy(self.owner.hashes["inst"]["job-1"]))
    self.assertNotIn("kept_unreadable_reports", result)
    self.assertIn("rep-1", self.owner.deleted)

  def test_force_purge_deletes_evidence_cids(self):
    record = self.owner.add_graybox_job("job-1", TENANT_A, "rep-1", _worker_report("ev-1"))
    control._force_purge_job(self.owner, "job-1", record, [])
    self.assertIn("ev-1", self.owner.deleted)


def _gap(*report_cids):
  """A `pass_aborted` event of a pass that lacks reports, as `_record_pass_gap` writes it."""
  missing = [{"node": f"node-{cid}", "report_cid": cid} for cid in report_cids]
  return {"type": "pass_aborted", "meta": {"pass_nr": 1, "abort_reason_class": "report_missing", "missing_reports": missing}}


class TestPurgeDeletesReportsNamedOnce(unittest.TestCase):
  """Report files that no worker entry, live row or pass report names any more."""

  def setUp(self):
    self.owner = _Owner()
    self.owner.scan_jobs = {}
    self.owner._emit_timeline_event = lambda job, kind, label, **kwargs: job.setdefault("timeline", []).append(
      {"type": kind, "label": label})
    self.record = self.owner.add_job("job-1", tenant=TENANT_A)
    self.record["job_status"] = "STOPPED"

  def assert_deleted(self, result, *cids):
    self.assertEqual(result["status"], "success", result)
    self.assertLessEqual(set(cids), set(self.owner.deleted))

  def test_stop_and_delete_of_a_stopped_job_keeps_the_report_lists_of_the_first_stop(self):
    self.owner.archives["partial"] = _worker_report("ev-1")
    self.owner.archives["missing"] = _worker_report()
    self.record["stop_info"] = {"reason": "operator", "partial_reports": [{"report_cid": "partial"}],
                                "missing_reports": [{"node": "node-b", "report_cid": "missing"},
                                                    {"node": "node-c", "report_cid": None}]}
    self.assert_deleted(control.stop_and_delete_job(self.owner, "job-1"), "partial", "ev-1", "missing")

  def test_a_pass_gap_of_the_record_or_the_archive_is_deleted(self):
    for cid in ("record-gap", "archive-gap"):
      self.owner.archives[cid] = _worker_report(f"ev-{cid}")
    self.record["timeline"] = [_gap("record-gap")]
    self.owner.archives["arch-job-1"]["timeline"] = [_gap("archive-gap", None)]
    self.assert_deleted(control.purge_job(self.owner, "job-1"),
                        "record-gap", "ev-record-gap", "archive-gap", "ev-archive-gap")

  def test_malformed_report_names_do_not_break_the_purge(self):
    self.record["stop_info"] = {"partial_reports": "x", "missing_reports": [None, "x", {"report_cid": 7}]}
    self.record["timeline"] = [None, {"type": "pass_aborted"}, {"type": "pass_aborted", "meta": "x"},
                               {"type": "pass_aborted", "meta": {"missing_reports": {"report_cid": "x"}}}]
    self.assert_deleted(control.purge_job(self.owner, "job-1"), "arch-job-1")

  def one_failed_read(self, nth):
    """The `nth` read of the record of `job-1` fails; it stays listed."""
    real, reads = self.owner.chainstore_hget, []

    def read(hkey, key, **kwargs):
      if (hkey, key) == ("inst", "job-1"):
        reads.append(key)
        if len(reads) == nth:
          return None
      return real(hkey=hkey, key=key, **kwargs)

    return patch.object(self.owner, "chainstore_hget", read)

  def assert_a_bulk_purge_keeps_the_job_then_deletes(self, nth, *cids):
    with self.one_failed_read(nth):
      result = control.purge_all_jobs(self.owner)
    self.assertEqual(([row["outcome"] for row in result["outcomes"]], self.owner.deleted), (["retained"], []), result)
    self.assertIn("job-1", self.owner.hashes["inst"])
    self.assert_deleted(control.purge_all_jobs(self.owner), *cids)
    self.assertNotIn("job-1", self.owner.hashes["inst"])

  def test_a_bulk_purge_whose_read_of_an_archived_job_fails_leaves_no_report_behind(self):
    self.record["job_status"] = "FINALIZED"
    self.record.pop("workers", None)  # the archive stub names its archive only
    self.owner.archives["arch-job-1"]["passes"][0]["worker_reports"] = {"node-b": {"report_cid": "report"}}
    self.owner.archives["report"] = _worker_report("evidence")
    self.assert_a_bulk_purge_keeps_the_job_then_deletes(1, "arch-job-1", "report", "evidence")

  def test_a_bulk_purge_whose_read_after_the_stop_fails_leaves_no_report_behind(self):
    self.record.update(job_status="RUNNING", workers={})
    del self.record["job_cid"]
    self.owner.hashes["inst:live"] = {"job-1:node-b": {"report_cid": "report"}}  # only this row names it
    self.owner.archives["report"] = _worker_report("evidence")
    with patch.object(control, "_store_stop", lambda owner, job_id, specs, *args, **kwargs:
                      self.owner.hashes["inst"].update({job_id: deepcopy(specs)}) or True):
      self.assert_a_bulk_purge_keeps_the_job_then_deletes(2, "report", "evidence")

  def failed_row(self, hkey, key):
    """The row stays listed and reads None."""
    real = self.owner.chainstore_hgetall
    return patch.object(self.owner, "chainstore_hgetall", lambda hkey, _bad=(hkey, key), **kwargs: {
      field: None if (hkey, field) == _bad else row for field, row in real(hkey=hkey, **kwargs).items()})

  def test_a_row_that_names_a_file_and_cannot_be_read_keeps_the_job_and_a_retry_deletes_the_file(self):
    self.owner.archives["named"] = _worker_report()
    for hkey, key, row in (("inst:live", "job-1:node-b", {"report_cid": "named"}),
                           ("inst:rulebook_review:submissions", "job-1:nis2", {"submissions": [{"cid": "named"}]})):
      with self.subTest(hkey=hkey):
        self.owner.deleted.clear()
        self.owner.hashes["inst"]["job-1"] = self.record
        self.owner.hashes[hkey] = {key: row}
        with self.failed_row(hkey, key):
          result = control.purge_job(self.owner, "job-1")
        self.assertEqual((result["status"], result.get("error_code"), self.owner.deleted),
                         ("partial", "purge_artifacts_unreadable", []), result)
        self.assertIn("job-1", self.owner.hashes["inst"])
        self.assertIn(key, self.owner.hashes[hkey])
        self.assert_deleted(control.purge_job(self.owner, "job-1"), "named")

  def test_a_signed_file_or_reviewed_file_whose_row_cannot_be_read_is_kept_and_a_retry_deletes_it(self):
    signed = {"job_id": "job-1", "cid": "signed", "tenant_id": TENANT_A}
    decision = ReportReviewState(job_id="job-1", pass_nr=1, state="rejected",
                                 reviewed_cid="reviewed").to_dict()
    actions = {"purge": lambda: control.purge_job(self.owner, "job-1")["status"] == "partial",
               "force purge": lambda: control._force_purge_job(self.owner, "job-1", self.record, []) == (0, 1)}
    for hkey, key, row, cid in (("inst:report_signed", "job-1:1:1", signed, "signed"),
                                ("inst:report_review", "job-1:1", decision, "reviewed")):
      for name, kept in actions.items():
        with self.subTest(hkey=hkey, action=name):
          self.owner.deleted.clear()
          self.owner.hashes["inst"]["job-1"] = self.record
          self.owner.hashes[hkey] = {key: row}
          with self.failed_row(hkey, key):
            self.assertTrue(kept())
          self.assertEqual(self.owner.deleted, [])
          self.assertIn("job-1", self.owner.hashes["inst"])
          self.assertEqual(self.owner.hashes[hkey], {key: row})
          self.assert_deleted(control.purge_job(self.owner, "job-1"), cid)
          self.assertEqual(self.owner.hashes[hkey], {})

  def test_a_review_row_unreadable_in_the_final_cleanup_leaves_the_purge_partial_and_the_readable_row_is_removed(self):
    rows = {f"job-1:{nr}": ReportReviewState(job_id="job-1", pass_nr=nr, state="rejected",
                                             reviewed_cid=f"reviewed-{nr}").to_dict() for nr in (1, 2)}
    self.owner.hashes["inst:report_review"] = dict(rows)
    real = self.owner.chainstore_hgetall
    with patch.object(self.owner, "chainstore_hgetall", lambda hkey, **kwargs: {
        key: None if (hkey, key) == ("inst:report_review", "job-1:2") and "reviewed-2" in self.owner.deleted else row
        for key, row in real(hkey=hkey, **kwargs).items()}):  # its read fails once the files are deleted
      result = control.purge_job(self.owner, "job-1")
    self.assertEqual((result["status"], result.get("error_code")), ("partial", "purge_artifact_delete_failed"), result)
    self.assertEqual(self.owner.hashes["inst:report_review"], {"job-1:2": rows["job-1:2"]})
    self.assertIn("job-1", self.owner.hashes["inst"])
    self.assert_deleted(control.purge_job(self.owner, "job-1"), "reviewed-1", "reviewed-2")
    self.assertEqual(self.owner.hashes["inst:report_review"], {})

  def test_a_row_deleted_while_the_rows_are_read_does_not_hold_the_purge(self):
    real = self.owner.chainstore_hgetall  # listed, then deleted by its node before it was read
    for gone, key in (("inst:live", "job-1:node-b"), ("inst:report_signed", "job-1:1:1"), ("inst:report_review", "job-1:1")):
      with self.subTest(hkey=gone):
        self.owner.hashes["inst"]["job-1"] = self.record
        with patch.object(self.owner, "chainstore_hgetall", lambda hkey, **kwargs: {
            **real(hkey=hkey, **kwargs), **({key: None} if hkey == gone and "job-1" in self.owner.hashes["inst"] else {})}):
          result = control.purge_job(self.owner, "job-1")
        self.assert_deleted(result, "arch-job-1")

  def test_a_report_published_while_the_files_are_deleted_leaves_the_purge_partial_and_a_retry_deletes_it(self):
    self.owner.archives["late"] = _worker_report()
    delete = _Repo.delete

    def publish(repo, cid, **kwargs):  # another node names its stored report after the purge listed the rows
      self.owner.hashes.setdefault("inst:live", {})["job-1:node-b"] = {"report_cid": "late", "finished": True}
      return delete(repo, cid, **kwargs)
    with patch.object(_Repo, "delete", publish):
      result = control.purge_job(self.owner, "job-1")
    self.assertEqual((result["status"], result.get("error_code")), ("partial", "purge_artifact_delete_failed"), result)
    self.assertIn("job-1:node-b", self.owner.hashes["inst:live"])
    self.assertIn("job-1", self.owner.hashes["inst"])
    self.assert_deleted(control.purge_job(self.owner, "job-1"), "late")

  def test_a_late_row_that_cannot_be_read_leaves_the_purge_partial_and_a_retry_deletes_its_report(self):
    self.owner.archives["late"] = _worker_report()
    delete, listing, live = _Repo.delete, self.owner.chainstore_hgetall, "inst:live"

    def publish(repo, cid, **kwargs):
      self.owner.hashes.setdefault(live, {})["job-1:node-b"] = {"report_cid": "late", "finished": True}
      return delete(repo, cid, **kwargs)

    def unread(hkey, **kwargs):
      rows = listing(hkey=hkey, **kwargs)
      return {key: None for key in rows} if hkey == live else rows
    with patch.object(_Repo, "delete", publish), patch.object(self.owner, "chainstore_hgetall", unread):
      result = control.purge_job(self.owner, "job-1")
    self.assertEqual((result["status"], result.get("error_code")), ("partial", "purge_artifact_delete_failed"), result)
    self.assertEqual(self.owner.hashes[live]["job-1:node-b"]["report_cid"], "late")
    self.assertIn("job-1", self.owner.hashes["inst"])
    self.assert_deleted(control.purge_job(self.owner, "job-1"), "late")

  def test_a_purge_deletes_the_report_that_only_the_final_marker_of_this_node_names(self):
    folder = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
    disk = _DiskOwner(folder)
    for name in ("ee_addr", "get_data_folder", "_get_instance_data_subfolder", "diskapi_save_pickle_to_data",
                 "diskapi_delete_file", "diskapi_delete_directory"):
      setattr(self.owner, name, getattr(disk, name))
    self.record["job_pass"] = 1
    self.record["workers"] = {disk.ee_addr: {"assignment_revision": 1}}
    self.owner.archives["stored"] = _worker_report()
    checkpoint.save_final_marker(disk, "job-1", 1, _live_row(job_id="job-1", cid="stored", revision=1))
    with patch.object(_Repo, "delete", return_value=False):
      self.assertEqual(control.purge_job(self.owner, "job-1")["status"], "partial")
    self.assertIsNotNone(checkpoint.load_final_marker(disk, "job-1", 1))
    self.assert_deleted(control.purge_job(self.owner, "job-1"), "stored")
    self.assertIsNone(checkpoint.load_final_marker(disk, "job-1", 1))

  def purge_with_a_last_read_of_none(self, then):
    """Purge while `then` runs with the last file delete; every read of the record after it answers None."""
    real, late = self.owner.chainstore_hget, []

    def delete(repo, cid, **kwargs):
      if not late:
        late.append(cid)
        then()
      repo.owner.deleted.append(cid)
      return True

    def read(hkey, key, **kwargs):
      return None if late and (hkey, key) == ("inst", "job-1") else real(hkey=hkey, key=key, **kwargs)

    with patch.object(_Repo, "delete", delete), patch.object(self.owner, "chainstore_hget", read):
      return control.purge_job(self.owner, "job-1")

  def test_an_archive_written_during_the_purge_is_kept_findable_when_the_last_record_read_fails(self):
    del self.record["job_cid"]  # stopped, not archived yet
    self.record["stop_info"] = {"partial_reports": [{"report_cid": "partial"}]}
    self.owner.archives.update({"partial": _worker_report(), "late-archive": {"passes": []}})
    result = self.purge_with_a_last_read_of_none(lambda: self.owner.hashes["inst"].update(
      {"job-1": {**self.record, "job_cid": "late-archive", "job_revision": 1}}))
    self.assertEqual(result["status"], "partial", result)
    self.assertIn("job-1", self.owner.hashes["inst"])
    self.assert_deleted(control.purge_job(self.owner, "job-1"), "late-archive")

  def test_a_record_deleted_by_another_node_during_the_purge_does_not_hold_it(self):
    self.assert_deleted(self.purge_with_a_last_read_of_none(lambda: self.owner.hashes["inst"].pop("job-1")), "arch-job-1")

  def test_a_record_that_cannot_be_read_is_named_as_such_and_the_answer_claims_no_more_than_was_kept(self):
    with self.one_failed_read(1):
      result = control.purge_job(self.owner, "job-1", known_job=self.record)
    self.assertEqual((result["status"], result["error_code"]), ("partial", "purge_artifacts_unreadable"), result)
    self.assertIn("job record could not be read", result["detail"])
    self.assertIn("the job's R1FS files and records were kept", result["detail"])
    self.assertNotIn("nothing deleted", result["detail"])  # a stop-and-delete has removed the local checkpoints by now

  def test_a_failed_delete_of_a_pass_gap_report_leaves_the_purge_partial(self):
    self.owner.archives["gap"] = _worker_report()
    self.record["timeline"] = [_gap("gap")]
    with patch.object(_Repo, "delete", lambda repo, cid, **kwargs: cid != "gap"):
      result = control.purge_job(self.owner, "job-1")
    self.assertEqual((result["status"], result["cids_failed"]), ("partial", 1), result)
    self.assertIn("job-1", self.owner.hashes["inst"])

  def test_a_purge_overlapped_by_the_archive_write_is_partial_and_the_retry_deletes_the_archive(self):
    del self.record["job_cid"]  # stopped, not archived yet

    def delete(repo, cid, **kwargs):
      repo.owner.deleted.append(cid)
      if "late-archive" not in repo.owner.archives:  # the launcher commits its archive while the purge deletes
        repo.owner.archives["late-archive"] = {"passes": [{"aggregated_report_cid": "late-aggregate"}]}
        repo.owner.hashes["inst"]["job-1"] = {**self.record, "job_cid": "late-archive", "job_revision": 1}
      return True

    self.record["stop_info"] = {"partial_reports": [{"report_cid": "partial"}]}
    self.owner.archives["partial"] = _worker_report()
    with patch.object(_Repo, "delete", delete):
      result = control.purge_job(self.owner, "job-1")
      self.assertEqual((result["status"], result["error_code"]), ("partial", "purge_artifact_delete_failed"), result)
      self.assertIn("job-1", self.owner.hashes["inst"])
      self.assert_deleted(control.purge_job(self.owner, "job-1"), "late-archive", "late-aggregate")
    self.assertNotIn("job-1", self.owner.hashes["inst"])

  def test_stop_and_delete_of_a_finalized_job_without_an_archive_deletes_it(self):
    self.record["job_status"] = "FINALIZED"
    del self.record["job_cid"]
    self.assert_deleted(control.stop_and_delete_job(self.owner, "job-1"))
    self.assertNotIn("job-1", self.owner.hashes["inst"])

  def test_stop_and_delete_of_a_failed_job_deletes_it(self):
    self.record["job_status"] = "FAILED"
    self.assert_deleted(control.stop_and_delete_job(self.owner, "job-1"), "arch-job-1")
    self.assertNotIn("job-1", self.owner.hashes["inst"])

  def test_stop_and_delete_of_a_failed_model_test_stops_its_live_thread_even_when_the_purge_is_partial(self):
    self.record.update(job_status="FAILED", job_type="model_test")
    stopped = threading.Event()
    self.owner.model_test_jobs = {"job-1": SimpleNamespace(stop=stopped.set)}
    with patch.object(_Repo, "delete", lambda repo, cid, **kwargs: False):
      result = control.stop_and_delete_job(self.owner, "job-1")
    self.assertEqual(result["status"], "partial", result)
    self.assertTrue(stopped.is_set())

  def test_stop_and_delete_of_an_archived_finalized_job_deletes_its_files_and_no_others(self):
    record = self.owner.add_graybox_job("job-2", TENANT_A, "report", _worker_report("evidence"))
    self.owner.archives["arch-job-2"]["passes"][0]["aggregated_report_cid"] = "aggregate"
    other = self.owner.add_graybox_job("job-3", TENANT_A, "other-report", _worker_report("other-evidence"))
    self.assertEqual(record["job_status"], "FINALIZED")
    self.assert_deleted(control.stop_and_delete_job(self.owner, "job-2"))
    self.assertEqual(sorted(self.owner.deleted), ["aggregate", "arch-job-2", "evidence", "report"])
    self.assertNotIn("job-2", self.owner.hashes["inst"])
    self.assertEqual(self.owner.hashes["inst"]["job-3"], other)
