"""RM-341 phase 1: scan lifecycle anchors (launched, stopped, completed) through the RM-337 outbox.

The steps only record intents; the plugin tick (`scan_events.sweep`) anchors them."""
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from .conftest import mock_plugin_modules  # noqa: F401  (installs the plugin stubs)
from .test_attestation_anchor_outbox import FakeOwner
from .test_attestation_registry_sink import REGISTRY, FakeAccount, FakeChain
from . import test_api
from extensions.business.cybersec.red_mesh.attestation_v2 import list_anchors, read_body
from extensions.business.cybersec.red_mesh.attestation_v2 import scan_events
from extensions.business.cybersec.red_mesh.attestation_v2.log import attestation_log
from extensions.business.cybersec.red_mesh.attestation_v2.outbox import drain
from extensions.business.cybersec.red_mesh.attestation_v2.registry import RegistrySink
from extensions.business.cybersec.red_mesh.repositories import ArtifactRepository, JobStateRepository
from extensions.business.cybersec.red_mesh.services import control, finalization, launch_api

BINDING = test_api._bound_context(candidates=("0xai_node1",)).build_binding("0xai_node1", ["0xai_node1"]).to_dict()
TENANT = BINDING["tenant_id"]


def _owner(store=None):
  owner = FakeOwner(store)
  owner.P = MagicMock()
  owner.clock = 0.0

  def tick():  # every call is past the sweep throttle
    owner.clock += 100
    return owner.clock
  owner.time = tick
  return owner


def _job(scan_type="network", **extra):
  return {"job_id": "job-1", "launcher": "0xai_node1", "scan_type": scan_type, "execution_binding": dict(BINDING), **extra}


def _full_body(owner, row, tenant_id=TENANT):
  return json.loads(read_body(owner, tenant_id, row["event_key"]))


def _body(owner, row):
  return _full_body(owner, row)["payload"]


def _store_job(owner, job):
  JobStateRepository(owner).put_job(job["job_id"], job)


def _stored_intents(owner, job_id="job-1"):
  return JobStateRepository(owner).get_job(job_id).get("anchor_intents")


def _signed(owner, revision=1, cid="QmSigned", job_id="job-1", **extra):
  """One signed report revision whose anchor is pending, as an upload this node launched leaves it."""
  owner.store["r1fs"][cid] = {}
  owner.chainstore_hset("jobs:report_signed", f"{job_id}:1:{revision}", {
    "job_id": job_id, "tenant_id": TENANT, "pass_nr": 1, "revision": revision, "cid": cid, "sha256": "0" * 64,
    "uploaded_at": "2026-12-20T00:00:00Z", "signers": [], "anchor_state": "pending", "launcher": "0xai_node1", **extra})


def _report_file(test, data):
  handle = tempfile.NamedTemporaryFile(delete=False)
  handle.write(data)
  handle.close()
  test.addCleanup(os.unlink, handle.name)
  return handle.name


def _anchors(owner, job_id="job-1", event_type=None):
  return [row for row in list_anchors(owner, TENANT, job_id) if event_type is None or row["event_type"] == event_type]


class TestScanEventSweep(unittest.TestCase):

  def test_recording_an_intent_does_no_io_and_queues_nothing(self):
    owner = _owner()
    owner.chainstore_hset = owner.chainstore_hget = owner.chainstore_hgetall = owner.add_json = MagicMock()
    job = _job()
    scan_events.record_launched(owner, job, workers={"0xai_a": {}}, engagement={"engagement_hash": "e" * 64})
    scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=1)
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmR")
    self.assertEqual([i["key"] for i in job["anchor_intents"]], ["launched", "stopped:SOFT:1", "completed:1"])
    for call in (owner.chainstore_hset, owner.chainstore_hget, owner.chainstore_hgetall, owner.add_json):
      call.assert_not_called()

  def test_blackbox_and_greybox_launches_anchor_with_their_item_types_and_the_engagement_hash(self):
    owner = _owner()
    for scan_type, job_id, item_type in (("network", "job-bb", 9), ("webapp", "job-gb", 10)):
      job = _job(scan_type, job_id=job_id, blockchain_attestation_enabled=False)
      scan_events.record_launched(owner, job, workers={"0xai_b": {}, "0xai_a": {}},
                                  engagement={"engagement_hash": "e" * 64, "declared_source_ips": ["10.1.1.1"]})
      _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 2)
    for scan_type, job_id, item_type in (("network", "job-bb", 9), ("webapp", "job-gb", 10)):
      row = _anchors(owner, job_id)[0]
      self.assertEqual((row["category"], row["event_type"], row["item_type"], row["status"]), (3, 7, item_type, "queued"))
      self.assertEqual(_body(owner, row), {"job_id": job_id, "engagement_hash": "e" * 64, "scan_type": scan_type,
                                           "nodes": ["0xai_a", "0xai_b"], "ips": ["10.1.1.1"]})
      self.assertEqual(_stored_intents(owner, job_id), [])  # queued: dropped from the record

  def test_intents_survive_a_restart_and_only_the_launcher_node_anchors_them(self):
    first = _owner()
    job = _job()
    scan_events.record_launched(first, job, workers={"0xai_a": {}}, engagement={"engagement_hash": "e" * 64})
    _store_job(first, job)
    other = _owner(first.store)
    other.ee_addr = "0xai_other"
    self.assertEqual(scan_events.sweep(other), 0)
    restarted = _owner(first.store)  # a new process on the same CStore and R1FS
    self.assertEqual(scan_events.sweep(restarted), 1)
    self.assertEqual(len(_anchors(restarted)), 1)

  def test_an_anchor_is_a_function_of_its_intent_so_another_writer_lands_on_the_same_row_and_hash(self):
    job = _job()
    scan_events.record_stopped(_owner(), job, stop_type="SOFT", pass_nr=1)
    first, second = _owner(), _owner()  # two nodes with nothing shared but the job record
    for owner in (first, second):
      _store_job(owner, job)
      self.assertEqual(scan_events.sweep(owner), 1)
    [row_a], [row_b] = _anchors(first), _anchors(second)
    self.assertEqual(row_a["event_key"], "scan:job-1:stopped:SOFT:1")
    self.assertEqual((row_a["hash"], _full_body(first, row_a)["occurred_at"]),
                     (row_b["hash"], job["anchor_intents"][0]["at"]))

  def test_a_caller_supplied_stop_type_outside_soft_and_hard_is_recorded_as_unknown(self):
    job = _job()
    scan_events.record_stopped(_owner(), job, stop_type="ACCT-0x1234 secret", pass_nr=1)
    self.assertEqual([i["key"] for i in job["anchor_intents"]], ["stopped:UNKNOWN:1"])
    self.assertEqual(job["anchor_intents"][0]["stop_type"], "UNKNOWN")

  def test_a_deployment_without_an_attestation_key_records_no_scan_intent(self):
    owner = _owner()
    owner.cfg_attestation = {"PRIVATE_KEY": ""}
    job = _job()
    scan_events.record_launched(owner, job, workers={})
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmR")
    self.assertNotIn("anchor_intents", job)
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 0)
    self.assertEqual(_anchors(owner), [])

  def test_a_model_test_records_no_scan_intent(self):
    owner = _owner()
    job = _job("model_test", job_type="model_test")  # tenant-bound; its hard stop goes through the scan stop path
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    self.assertNotIn("anchor_intents", job)

  def test_sweep_is_throttled(self):
    owner = _owner()
    owner.time = lambda: 1000.0
    self.assertEqual(scan_events.sweep(owner), 0)
    job = _job()
    scan_events.record_launched(owner, job, workers={})
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 0)  # same instant: skipped
    owner.time = lambda: 1000.0 + scan_events.SWEEP_SECONDS
    self.assertEqual(scan_events.sweep(owner), 1)

  def test_completed_hashes_the_stored_report_bytes_floats_included_and_a_re_run_pass_anchors_once(self):
    owner = _owner()
    report = {"pass_nr": 1, "date_started": 1000000.25, "duration": 12.5, "risk_score": 25.0, "findings": [{"id": "f1"}]}
    stored = json.dumps(report).encode()  # whatever serialization R1FS wrote: the bytes are hashed as they are
    owner.get_file = lambda cid, **kwargs: _report_file(self, stored)
    job = _job()
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmReport")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmReport")  # the pass finishes again after a resume
    self.assertEqual(len(job["anchor_intents"]), 1)
    _store_job(owner, job)
    scan_events.sweep(owner)
    scan_events.sweep(owner)
    rows = _anchors(owner)
    self.assertEqual(len(rows), 1)
    self.assertEqual(_body(owner, rows[0]), {"job_id": "job-1", "pass": 1, "report_cid": "QmReport",
                                             "report_sha256": hashlib.sha256(stored).hexdigest()})

  def test_an_unreadable_report_keeps_the_intent_and_the_next_sweep_anchors_it(self):
    owner = _owner()
    owner.get_file = MagicMock(side_effect=FileNotFoundError("gone"))
    job = _job()
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmReport")
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 0)
    self.assertEqual(_anchors(owner), [])
    self.assertEqual([i["key"] for i in _stored_intents(owner)], ["completed:1"])
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')  # R1FS is back
    self.assertEqual(scan_events.sweep(owner), 1)
    self.assertEqual(len(_anchors(owner, event_type=9)), 1)
    self.assertEqual([i["key"] for i in _stored_intents(owner)], ["completed:1"])  # R6: kept until archived

  def test_a_soft_stop_then_a_hard_stop_each_anchor_with_their_own_body(self):
    owner = _owner()
    job = _job()
    scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=2)
    scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=2)  # a repeated request
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=2)
    _store_job(owner, job)
    scan_events.sweep(owner)
    bodies = sorted((_body(owner, row)["stop_type"], _body(owner, row)["pass"]) for row in _anchors(owner))
    self.assertEqual(bodies, [("HARD", 2), ("SOFT", 2)])

  def test_the_signed_sweep_reads_the_signed_rows_only_and_the_scan_sweep_the_jobs_only(self):
    owner = _owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner)
    read = owner.chainstore_hgetall
    hkeys = []
    owner.chainstore_hgetall = lambda hkey, **kwargs: hkeys.append(hkey) or read(hkey, **kwargs)
    scan_events.sweep(owner)
    self.assertEqual(hkeys, [JobStateRepository(owner)._jobs_hkey])
    hkeys.clear()
    self.assertEqual(scan_events.signed_sweep(owner), 1)
    self.assertEqual(hkeys, ["jobs:report_signed"])
    del owner.chainstore_hgetall
    self.assertEqual([row["event_key"] for row in _anchors(owner, "job-1:1:1")], ["job-1:1:1"])

  def test_the_signed_sweep_is_throttled_and_never_raises(self):
    owner = _owner()
    owner.time = lambda: 1000.0
    self.assertEqual(scan_events.signed_sweep(owner), 0)
    _signed(owner)
    self.assertEqual(scan_events.signed_sweep(owner), 0)  # same instant: skipped
    owner.time = lambda: 1000.0 + scan_events.SIGNED_SWEEP_SECONDS
    with patch.object(owner, "chainstore_hgetall", side_effect=TimeoutError("cstore")):
      self.assertEqual(scan_events.signed_sweep(owner), 0)
    owner.time = lambda: 1000.0 + 2 * scan_events.SIGNED_SWEEP_SECONDS
    self.assertEqual(scan_events.signed_sweep(owner), 1)

  def test_a_tick_touches_at_most_the_job_cap_and_the_cursor_reaches_every_job(self):
    owner = _owner()
    total = scan_events.MAX_JOBS_PER_SWEEP * 2 + 20
    for number in range(total):
      job = _job(job_id=f"job-{number:04d}")
      scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
      _store_job(owner, job)
    queued = [scan_events.sweep(owner) for _ in range(3)]
    self.assertEqual(queued, [scan_events.MAX_JOBS_PER_SWEEP, scan_events.MAX_JOBS_PER_SWEEP, 20])

  def test_sweep_never_raises_and_an_untenanted_job_records_no_intent(self):
    owner = _owner()
    with patch.object(scan_events, "anchor_event", side_effect=RuntimeError("cstore down")):
      job = _job()
      scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
      _store_job(owner, job)
      self.assertEqual(scan_events.sweep(owner), 0)
    self.assertEqual([i["key"] for i in _stored_intents(owner)], ["stopped:HARD:1"])  # retried next sweep
    owner.chainstore_hgetall = MagicMock(side_effect=TimeoutError("cstore"))
    self.assertEqual(scan_events.sweep(owner), 0)
    bare = {"job_id": "j"}
    scan_events.record_stopped(owner, bare, stop_type="HARD", pass_nr=1)
    self.assertNotIn("anchor_intents", bare)


  def test_an_untenanted_job_is_skipped_quietly_every_tick(self):
    owner = _owner()
    job = {"job_id": "job-1", "launcher": "0xai_node1", "job_status": "FINALIZED"}
    _store_job(owner, job)
    for _ in range(3):
      self.assertEqual(scan_events.sweep(owner), 0)
    warnings = [c for c in owner.P.call_args_list if c.kwargs.get("color") == "y"]
    self.assertEqual(warnings, [])
    self.assertLessEqual(owner.P.call_count, 1)  # at most one note per job per process

  def test_a_purge_keeps_the_job_until_its_owed_signed_anchor_is_written(self):
    owner = _owner()
    owner._normalize_job_record = lambda job_id, raw: (job_id, raw)
    owner._log_audit_event = MagicMock()
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner)
    add_json, owner.add_json = owner.add_json, lambda payload, **kwargs: None  # R1FS down: no anchor body stored
    result = control.purge_job(owner, "job-1")
    self.assertEqual((result["status"], result["error_code"]), ("partial", "attestation_failed"))
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))
    owner.add_json = add_json  # R1FS back
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    self.assertEqual([row["event_key"] for row in _anchors(owner, "job-1:1:1") if row["category"] == 2], ["job-1:1:1"])  # subject: the report id

  def test_a_force_purge_deletes_nothing_while_an_owed_intent_cannot_be_anchored(self):
    owner = _owner()
    job = _job(job_status="FINALIZED", pass_report_cid="QmPass")
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    _store_job(owner, job)
    owner.store["r1fs"]["QmPass"] = {}
    owner.add_json = lambda payload, **kwargs: None
    errors = []
    self.assertEqual(control._force_purge_job(owner, "job-1", job, errors), (0, 1))
    self.assertEqual(errors[0]["detail"], "attestation_failed")
    self.assertIn("QmPass", owner.store["r1fs"])

  def _purgeable_owner(self):
    owner = _owner()
    owner._normalize_job_record = lambda job_id, raw: (job_id, raw)
    owner._log_audit_event = MagicMock()
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')
    return owner

  def test_a_written_completed_anchor_is_answered_after_a_failed_purge_deleted_its_report(self):
    owner = self._purgeable_owner()
    job = _job(job_status="FINALIZED")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass")
    self.assertEqual(scan_events.settle(owner, job), 0)
    owner.get_file = MagicMock(side_effect=FileNotFoundError("gone"))  # the purge deleted it, then failed
    self.assertEqual(scan_events.settle(owner, job), 0)
    self.assertEqual(len(_anchors(owner, event_type=9)), 1)

  def test_a_purge_of_an_archived_job_anchors_and_deletes_its_pinned_pass_report(self):
    owner = self._purgeable_owner()
    owner.store["r1fs"].update({"QmArchive": {"passes": []}, "QmPass": {}})
    job = _job(job_status="FINALIZED", job_cid="QmArchive")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass")
    _store_job(owner, job)
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    self.assertEqual(len(_anchors(owner, event_type=9)), 1)
    self.assertNotIn("QmPass", owner.store["r1fs"])

  def test_stop_and_delete_anchors_the_stop_before_the_job_is_deleted(self):
    owner = self._purgeable_owner()
    owner.scan_jobs, owner.ee_addr, owner._emit_timeline_event = {}, "0xai_node1", MagicMock()
    _store_job(owner, _job(job_status="RUNNING", job_pass=1, workers={"0xai_node1": {}}))
    with patch.object(control, "emit_lifecycle_event"), patch.object(control, "build_stop_info", return_value={}):
      self.assertEqual(control.stop_and_delete_job(owner, "job-1")["status"], "success")
    self.assertIsNone(JobStateRepository(owner).get_job("job-1"))
    self.assertEqual([row["event_key"] for row in _anchors(owner)], ["scan:job-1:stopped:HARD:1"])

  def test_stop_and_delete_of_an_already_stopped_job_records_no_new_hard_stop(self):
    owner = self._purgeable_owner()
    owner.scan_jobs, owner.ee_addr, owner._emit_timeline_event = {}, "0xai_node1", MagicMock()
    _store_job(owner, _job(job_status="STOPPED", job_pass=1, workers={"0xai_node1": {"finished": True}}))
    with patch.object(control, "emit_lifecycle_event"), patch.object(control, "build_stop_info", return_value={}):
      self.assertEqual(control.stop_and_delete_job(owner, "job-1")["status"], "success")
    self.assertEqual(_anchors(owner), [])

  def test_purge_all_keeps_a_job_whose_owed_anchor_cannot_be_written(self):
    owner = self._purgeable_owner()
    job = _job(job_status="FINALIZED")
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    _store_job(owner, job)
    owner.add_json = lambda payload, **kwargs: None  # R1FS down: no anchor body stored
    control.purge_all_jobs(owner)
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))

  def test_maintenance_cleanup_keeps_the_rows_of_a_job_that_owes_an_unwritable_anchor(self):
    from extensions.business.cybersec.red_mesh.services import data_maintenance
    owner = self._purgeable_owner()
    job = _job(job_status="FINALIZED")
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    _store_job(owner, job)
    owner.add_json = lambda payload, **kwargs: None
    inventory = MagicMock()
    inventory.hkeys.return_value = ["jobs"]
    inventory.is_account_hkey.return_value = False
    inventory.job_of.return_value = "job-1"
    result = data_maintenance.cleanup(owner, inventory, [{"hkey": "jobs", "field": "job-1", "expected_sha256": "x"}],
                                      MagicMock(), lambda job_id: control.deleting_job_sources(owner, job_id))
    self.assertEqual(result["outcomes"][0]["outcome"], "partial")
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))



class _Docs:
  """A document store double: put, get and delete by CID."""

  def __init__(self):
    self.files = {}

  def put(self, envelope):
    cid = f"Qm{len(self.files) + 1}"
    self.files[cid] = envelope
    return cid

  def get(self, cid):
    return self.files.get(cid)

  def delete(self, cid):
    return self.files.pop(cid, None) is not None


def _pdf(raw=b"%PDF reviewed"):
  from types import SimpleNamespace
  return SimpleNamespace(raw=raw, sha256_hex=hashlib.sha256(raw).hexdigest(), filename="reviewed.pdf",
                         mime="application/pdf", size_bytes=len(raw),
                         changed_after_signing=False)


class TestReviewIsNotAttested(unittest.TestCase):
  """RM-364: a report decision and its reviewer PDF are stored, never anchored."""

  def _owner(self):
    owner = _owner()
    owner._log_audit_event = MagicMock()
    owner._normalize_job_record = lambda job_id, raw: (job_id, raw)
    owner._get_job_from_cstore = lambda job_id: JobStateRepository(owner).get_job(job_id)
    return owner

  def _keyed_job(self, owner):
    job = _job(job_status="FINALIZED")
    _store_job(owner, job)
    scan_events.anchor_scan_event(owner, job, "launched", {"engagement_hash": "", "scan_type": "network", "nodes": [],
                                                           "ips": []}, key="launched", occurred_at="2026-12-19T00:00:00Z")

  def _decide(self, owner, expected=0, verdict="approved", **kwargs):
    from extensions.business.cybersec.red_mesh.services.report_review import approve_report, reject_report
    decide = approve_report if verdict == "approved" else reject_report
    return decide(owner, "job-1", expected_review_revision=expected, note="Wrong scope", actor="alice", reviewer=None,
                  **kwargs)

  def _upload(self, owner, pdf, docs):
    from extensions.business.cybersec.red_mesh.services.report_review import upload_reviewed_report
    return upload_reviewed_report(owner, "job-1", pdf, actor="alice", documents=docs)

  def _row(self, owner):
    return JobStateRepository(owner).get_report_review("job-1", 1)

  def _drain(self, owner):
    """Every queued anchor sent through the real registry sink; returns the hashes of the calls it made."""
    chain = FakeChain()
    signed = []
    sink = RegistrySink(chain, REGISTRY, 84532, FakeAccount(),
                        lambda types, values: signed.append(values[-1][2:]) or "0x" + "ee" * 65)
    drain(owner, sink)
    return signed

  def test_approve_reject_and_reviewed_pdfs_with_a_key_write_no_outbox_row_and_send_nothing(self):
    owner, docs = self._owner(), _Docs()
    self._keyed_job(owner)
    before = JobStateRepository(owner).list_all_attest()
    self.assertEqual(self._upload(owner, _pdf(), docs)["error"], "review_required")  # no verdict yet
    with_decision, later = _pdf(b"%PDF one"), _pdf(b"%PDF two")
    self.assertEqual(self._decide(owner, reviewed=with_decision, documents=docs)["review_status"], "approved")
    self.assertEqual(self._upload(owner, later, docs)["reviewedDocument"]["sha256"], later.sha256_hex)
    self.assertTrue(self._upload(owner, later, docs)["idempotent_replay"])
    self.assertEqual(len(docs.files), 1)  # the first file is unpinned: the latest wins
    self.assertEqual(self._decide(owner, expected=1, verdict="rejected")["review_status"], "rejected")
    scan_events.sweep(owner)
    scan_events.signed_sweep(owner)
    self.assertEqual(JobStateRepository(owner).list_all_attest(), before)
    self.assertEqual(self._drain(owner), [row["hash"] for row in before.values()])  # the launch anchor only

  def _store_old_decision(self, owner, **extra):
    """A decision row as stored with the old anchor fields; written raw, `put_report_review` would drop them."""
    repo = JobStateRepository(owner)
    owner.chainstore_hset(repo._report_review_hkey, repo.report_review_key("job-1", 1), {
      "job_id": "job-1", "pass_nr": 1, "state": "approved", "review_revision": 1, "reviewer": "alice",
      "attest_owed": True, "tenant_id": TENANT, "launcher": "0xai_node1", "item_type": "blackbox",
      "reviewed_on_verdict": True, **extra})

  def test_a_sent_leftover_reviewed_row_reads_no_file_and_is_not_resent_or_in_the_way_of_a_purge(self):
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    owner.store["r1fs"]["QmReviewed"] = {}
    self._store_old_decision(owner, reviewed_cid="QmReviewed", reviewed_sha256="b" * 64)
    repo = JobStateRepository(owner)
    key = f"scan:job-1:reviewed:1:1:{'b' * 16}"
    repo.put_attest(TENANT, key, {
      "hash": "b" * 64, "content_sha256": "b" * 64, "cid": "QmOld", "tx_hash": "0x" + "cd" * 32, "status": "sent",
      "sent_at": time.time(), "attempts": 0, "last_error": None, "tenant_id": TENANT, "event_key": key,
      "subject_id": "job-1", "category": 4, "event_type": 10, "item_type": 12, "account_id": None,
      "created_at": 1_766_000_000})
    files = MagicMock(side_effect=OSError("no file read for this row"))
    self.assertEqual(attestation_log(owner, TENANT, {}, offset=0, limit=25, files=files)["total"], 0)
    files.assert_not_called()
    self.assertEqual(scan_events.job_anchors(owner, TENANT, "job-1"), [])
    self.assertEqual(self._drain(owner), [])
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    self.assertIsNone(self._row(owner))
    self.assertNotIn("QmReviewed", owner.store["r1fs"])

  def test_a_force_purge_deletes_nothing_while_the_review_rows_cannot_be_listed(self):
    owner = self._owner()
    job = _job(job_status="FINALIZED", pass_report_cid="QmPass")
    _store_job(owner, job)
    owner.store["r1fs"].update({"QmPass": {}, "QmLive": {}})
    owner.chainstore_hset("jobs:live", "job-1:1:0xai_node1", {"report_cid": "QmLive"})
    self._store_old_decision(owner)
    review_hkey, listing = JobStateRepository(owner)._report_review_hkey, owner.chainstore_hgetall

    def unreadable(hkey):
      if hkey == review_hkey:
        raise TimeoutError("cstore")
      return listing(hkey=hkey)
    owner.chainstore_hgetall = unreadable
    errors = []
    self.assertEqual(control._force_purge_job(owner, "job-1", job, errors), (0, 1))
    self.assertEqual([error["detail"] for error in errors], ["purge_artifact_delete_failed"])
    self.assertLessEqual({"QmPass", "QmLive"}, set(owner.store["r1fs"]))
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))
    self.assertIsNotNone(owner.chainstore_hget(hkey="jobs:live", key="job-1:1:0xai_node1"))
    self.assertIsNotNone(self._row(owner))

  def test_maintenance_cleanup_deletes_nothing_while_the_review_rows_cannot_be_listed(self):
    from extensions.business.cybersec.red_mesh.services import data_maintenance
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    review_hkey, listing = JobStateRepository(owner)._report_review_hkey, owner.chainstore_hgetall

    def unreadable(hkey):
      if hkey == review_hkey:
        raise TimeoutError("cstore")
      return listing(hkey=hkey)
    owner.chainstore_hgetall = unreadable
    inventory, delete_file = MagicMock(), MagicMock()
    inventory.hkeys.return_value = ["jobs"]
    inventory.is_account_hkey.return_value = False
    inventory.job_of.return_value = "job-1"
    inventory.instance.return_value = "jobs"
    inventory.row_hash.return_value = "x"
    inventory.classify.return_value = (data_maintenance.OLD, "old_job")
    inventory.anchors_owed.return_value = False
    inventory.files.return_value = ([], True)
    inventory.kept_files.return_value = (set(), True)
    result = data_maintenance.cleanup(owner, inventory, [{"hkey": "jobs", "field": "job-1", "expected_sha256": "x"}],
                                      delete_file, lambda job_id: control.deleting_job_sources(owner, job_id))
    self.assertEqual(result["outcomes"][0]["outcome"], "partial")
    delete_file.assert_not_called()
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))

  def test_leftover_review_rows_are_never_sent_and_break_neither_drain_list_nor_purge(self):
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    repo = JobStateRepository(owner)
    key = "scan:job-1:verdict:1:1"
    leftover = {"hash": "a" * 64, "cid": "QmOld", "tx_hash": None, "status": "queued", "attempts": 0, "last_error": None,
                "tenant_id": TENANT, "event_key": key, "subject_id": "job-1", "category": 4, "event_type": 10,
                "item_type": 12, "account_id": None, "created_at": 1_766_000_000,
                "display": {"pass": 1, "verdict": "approved", "revision": 1}}
    repo.put_attest(TENANT, key, leftover)
    self._store_old_decision(owner)
    scan_events.signed_sweep(owner)
    self.assertEqual(self._drain(owner), [])
    self.assertEqual(repo.get_attest(TENANT, key), leftover)
    self.assertEqual(scan_events.job_anchors(owner, TENANT, "job-1"), [])
    self.assertEqual(attestation_log(owner, TENANT, {}, offset=0, limit=25)["total"], 0)
    self.assertEqual(self._decide(owner, expected=1, verdict="rejected")["review_revision"], 2)
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    self.assertIsNone(self._row(owner))

  def test_a_purge_deletes_a_decision_and_its_reviewed_file_while_nothing_can_be_anchored(self):
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    owner.store["r1fs"]["QmReviewed"] = {}
    self._store_old_decision(owner, reviewed_cid="QmReviewed")
    owner.add_json = lambda payload, **kwargs: None  # R1FS takes no new body
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    self.assertIsNone(self._row(owner))
    self.assertNotIn("QmReviewed", owner.store["r1fs"])

  def test_an_unreadable_current_row_answers_503_and_is_never_overwritten(self):
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    self._decide(owner)
    repo = JobStateRepository(owner)
    stored = self._row(owner)
    owner.store["cstore"][repo._report_review_hkey]["job-1:1"] = None  # listed, its read answers None
    for result in (self._decide(owner, verdict="rejected"), self._upload(owner, _pdf(), _Docs())):
      self.assertEqual((result["error"], result["status_code"], result["retryable"]),
                       ("review_state_unavailable", 503, True))
    self.assertIsNone(self._row(owner))  # nothing written over it
    owner.store["cstore"][repo._report_review_hkey]["job-1:1"] = stored
    self.assertEqual(self._row(owner), stored)

  def test_a_refused_row_put_writes_no_audit(self):
    from extensions.business.cybersec.red_mesh.repositories.cstore import ReportReviewStoreError
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    real = owner.chainstore_hset
    owner.chainstore_hset = lambda hkey, key, value, **kw: (False if hkey.endswith(":report_review")
                                                             else real(hkey, key, value, **kw))
    with self.assertRaises(ReportReviewStoreError):
      self._decide(owner)
    owner.chainstore_hset = real
    self.assertEqual(JobStateRepository(owner).get_report_review_audit("job-1"), [])

  def test_a_retry_after_a_crash_past_the_row_put_re_puts_the_row_and_appends_its_audit(self):
    for expected in (0, 1):  # the original request (N-1), then a replay at N
      owner = self._owner()
      _store_job(owner, _job(job_status="FINALIZED"))
      repo_type = type(JobStateRepository(owner))
      with patch.object(repo_type, "append_report_review_audit", side_effect=RuntimeError("crash")):
        with self.assertRaises(RuntimeError):
          self._decide(owner)
      row = self._row(owner)
      puts = []
      real = owner.chainstore_hset
      owner.chainstore_hset = lambda hkey, key, value, **kw: puts.append(hkey) or real(hkey, key, value, **kw)
      from extensions.business.cybersec.red_mesh.services.report_review import approve_report
      result = approve_report(owner, "job-1", expected_review_revision=expected, actor="alice", reviewer=None,
                              note="Wrong scope")
      self.assertTrue(result.get("idempotent_replay"), result)
      self.assertIn(JobStateRepository(owner)._report_review_hkey, puts)
      self.assertEqual(self._row(owner), row)
      audit = JobStateRepository(owner).get_report_review_audit("job-1")
      self.assertEqual([(a["review_revision"], a["state"]) for a in audit], [(1, "approved")])


class TestReleaseAtDeletion(unittest.TestCase):
  """Slice 4: a job's sources go only after each anchor they owe passes the release check, read under the purge lock."""

  def _owner(self):
    owner = _owner()
    owner._normalize_job_record = lambda job_id, raw: (job_id, raw)
    owner._log_audit_event = MagicMock()
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')
    return owner

  def _attest_puts_unconfirmed(self, owner):
    hset = owner.chainstore_hset

    def landing_locally(hkey, key, value, **kwargs):
      landed = hset(hkey, key, value, **kwargs)
      return False if hkey == "jobs:attest:rows" else landed
    owner.chainstore_hset = landing_locally

  def test_a_signed_anchor_whose_put_lands_only_locally_keeps_the_pdf_and_the_row(self):
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner)
    self._attest_puts_unconfirmed(owner)
    result = control.purge_job(owner, "job-1")
    self.assertEqual((result["status"], result["error_code"]), ("partial", "attestation_failed"))
    self.assertIn("QmSigned", owner.store["r1fs"])
    self.assertIsNotNone(owner.chainstore_hget("jobs:report_signed", "job-1:1:1"))

  def test_a_pending_signed_row_of_an_absent_job_is_kept_until_its_anchor_is_written(self):
    owner = self._owner()
    _signed(owner)
    owner.add_json = lambda payload, **kwargs: None  # R1FS down: no anchor body stored
    with self.assertRaises(control.AnchorsOwed):
      with control.deleting_job_sources(owner, "job-1"):
        pass
    del owner.add_json
    with control.deleting_job_sources(owner, "job-1"):
      pass
    self.assertEqual([row["event_key"] for row in _anchors(owner, "job-1:1:1")], ["job-1:1:1"])

  def test_a_signed_revision_written_after_the_settle_survives_and_the_purge_is_partial(self):
    owner = self._owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner)
    settle = control._owed_anchors_written

    def settle_then_upload(*args):
      settled = settle(*args)
      _signed(owner, revision=2, cid="QmLater")
      return settled
    with patch.object(control, "_owed_anchors_written", settle_then_upload):
      result = control.purge_job(owner, "job-1")
    self.assertEqual(result["status"], "partial")
    self.assertIn("QmLater", owner.store["r1fs"])
    self.assertIsNotNone(owner.chainstore_hget("jobs:report_signed", "job-1:1:2"))

  def test_a_purge_collects_from_the_record_read_under_the_lock_not_a_stale_snapshot(self):
    owner = self._owner()
    owner.store["r1fs"]["QmPass"] = {}
    stale = _job(job_status="FINALIZED")
    job = dict(stale)
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass")
    _store_job(owner, job)
    self.assertEqual(control.purge_job(owner, "job-1", checked_job=stale)["status"], "success")
    self.assertNotIn("QmPass", owner.store["r1fs"])

  def test_a_force_purge_collects_from_the_current_record_not_its_raw_payload(self):
    owner = self._owner()
    owner.store["r1fs"]["QmPass"] = {}
    stale = _job(job_status="FINALIZED")
    job = dict(stale)
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass")
    _store_job(owner, job)
    self.assertEqual(control._force_purge_job(owner, "job-1", stale, [])[1], 0)
    self.assertNotIn("QmPass", owner.store["r1fs"])

  def test_a_force_purge_whose_pass_report_delete_fails_keeps_the_job_record(self):
    owner = self._owner()
    owner.store["r1fs"]["QmPass"] = {}
    job = _job(job_status="FINALIZED")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass")
    _store_job(owner, job)
    owner.delete_file = lambda cid, **kwargs: False
    self.assertEqual(control._force_purge_job(owner, "job-1", job, [])[1], 1)
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))

  def test_purge_all_keeps_a_record_written_back_after_its_pass(self):
    owner = self._owner()
    owner.store["r1fs"]["QmArchive"] = {"passes": []}
    job = _job(job_status="FINALIZED", job_cid="QmArchive")
    _store_job(owner, job)
    purge = control.purge_job

    def purge_then_write_back(*args, **kwargs):
      result = purge(*args, **kwargs)
      _store_job(owner, job)  # a late writer re-creates the record
      return result
    with patch.object(control, "purge_job", purge_then_write_back):
      control.purge_all_jobs(owner)
    self.assertIsNotNone(JobStateRepository(owner).get_job("job-1"))

  def test_maintenance_on_a_node_that_did_not_launch_the_job_cleans_its_rows(self):
    from extensions.business.cybersec.red_mesh.services import data_maintenance
    owner = self._owner()
    owner.ee_addr = "0xai_node2"
    _store_job(owner, _job(job_status="FINALIZED"))
    inventory = MagicMock()
    inventory.hkeys.return_value = ["jobs"]
    inventory.is_account_hkey.return_value = False
    inventory.job_of.return_value = "job-1"
    inventory.instance.return_value = "jobs"
    inventory.row_hash.return_value = "x"
    inventory.classify.return_value = (data_maintenance.OLD, "old_job")
    inventory.anchors_owed.return_value = False
    inventory.files.return_value = ([], True)
    inventory.kept_files.return_value = (set(), True)
    result = data_maintenance.cleanup(owner, inventory, [{"hkey": "jobs", "field": "job-1", "expected_sha256": "x"}],
                                      MagicMock(), lambda job_id: control.deleting_job_sources(owner, job_id))
    self.assertEqual(result["outcomes"][0]["outcome"], "deleted")
    self.assertIsNone(JobStateRepository(owner).get_job("job-1"))

  def test_without_a_key_an_explicit_purge_drops_never_keyed_signed_anchors_with_a_log_line(self):
    owner = self._owner()
    owner.cfg_attestation = {}
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner)
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "success")
    self.assertNotIn("QmSigned", owner.store["r1fs"])
    self.assertTrue(any("no attestation key" in str(call) for call in owner.P.call_args_list))

  def test_a_corrupt_binding_has_no_tenant(self):
    self.assertIsNone(scan_events._tenant_id({"execution_binding": "corrupt"}))


class TestScanEventWiring(unittest.TestCase):
  """The steps record intents only, and a failing recorder leaves the step's result unchanged."""

  def _sweep_launch(self, harness, launch, **kwargs):
    plugin = harness._build_mock_plugin(job_id="job-wired")
    with patch.object(scan_events, "anchor_event") as inline:
      result = launch(plugin, **kwargs)
    self.assertNotIn("error", result)
    inline.assert_not_called()  # the launch queued nothing itself
    job = dict(result["job_specs"])
    owner = _owner()
    owner.ee_addr = job["launcher"]
    _store_job(owner, job)
    scan_events.sweep(owner)
    return owner, job

  def test_a_network_launch_records_the_intent_with_the_engagement_hash_whatever_the_flag(self):
    harness = test_api.TestPhase1ConfigCID()
    for enabled in (False, True):
      plugin = harness._build_mock_plugin(job_id=f"job-{enabled}")
      result = harness._launch_network(plugin, blockchain_attestation_enabled=enabled)
      self.assertNotIn("error", result)
      self.assertEqual([i["key"] for i in result["job_specs"]["anchor_intents"]], ["launched"])
      self.assertEqual(result["job_specs"]["anchor_intents"][0]["engagement_hash"], "e" * 64)

  def test_a_network_launch_is_anchored_as_blackbox_by_the_sweep(self):
    owner, job = self._sweep_launch(test_api.TestPhase1ConfigCID(), test_api.TestPhase1ConfigCID()._launch_network)
    row = list_anchors(owner, job["execution_binding"]["tenant_id"], "job-wired")[0]
    self.assertEqual((row["event_type"], row["item_type"]), (7, 9))

  def test_a_greybox_launch_is_anchored_end_to_end(self):
    harness = test_api.TestPhase1ConfigCID()
    owner, job = self._sweep_launch(harness, harness._launch_webapp)
    self.assertEqual(job["scan_type"], "webapp")
    rows = list_anchors(owner, job["execution_binding"]["tenant_id"], "job-wired")
    self.assertEqual([(r["event_type"], r["item_type"]) for r in rows], [(7, 10)])
    body = _full_body(owner, rows[0], job["execution_binding"]["tenant_id"])["payload"]
    self.assertEqual((body["scan_type"], body["engagement_hash"]), ("webapp", "e" * 64))

  def test_stop_records_a_hard_and_a_soft_intent_and_survives_a_recorder_failure(self):
    harness = test_api.TestPhase2PassFinalization()
    for run_mode, stop_type in (("SINGLEPASS", "HARD"), ("CONTINUOUS_MONITORING", "SOFT")):
      plugin, job_specs = harness._build_finalize_plugin(run_mode=run_mode)
      job_specs["execution_binding"] = dict(BINDING)
      plugin.chainstore_hget.return_value = job_specs
      result = control.stop_monitoring(plugin, job_specs["job_id"], stop_type=stop_type, checked_job=job_specs)
      self.assertNotIn("error", result)
      self.assertEqual([i["key"] for i in job_specs["anchor_intents"]], [f"stopped:{stop_type}:1"])
      with patch.object(scan_events, "_tenant_id", side_effect=RuntimeError("binding broke")):
        plugin, job_specs = harness._build_finalize_plugin(run_mode=run_mode)
        plugin.chainstore_hget.return_value = job_specs
        self.assertNotIn("error", control.stop_monitoring(plugin, job_specs["job_id"], stop_type=stop_type, checked_job=job_specs))

  def test_last_pass_records_completed_and_a_middle_pass_does_not_and_a_recorder_failure_still_finalizes(self):
    harness = test_api.TestPhase2PassFinalization()
    plugin_cls = harness._get_plugin_class()
    for run_mode, failing, expected in (("SINGLEPASS", False, ["completed:1"]), ("CONTINUOUS_MONITORING", False, []),
                                        ("SINGLEPASS", True, [])):
      plugin, job_specs = harness._build_finalize_plugin(run_mode=run_mode)
      harness._configure_successful_pass_finalization(plugin, job_specs)
      job_specs["execution_binding"] = dict(BINDING)
      job_specs["blockchain_attestation_enabled"] = True
      with patch.object(scan_events, "_tenant_id", **({"side_effect": RuntimeError("broke")} if failing else {"wraps": scan_events._tenant_id})):
        plugin_cls._maybe_finalize_pass(plugin)
      intents = job_specs.get("anchor_intents") or []
      self.assertEqual([i["key"] for i in intents], expected)
      if run_mode == "SINGLEPASS":
        self.assertEqual(job_specs["job_status"], "FINALIZED")
        if expected:
          self.assertTrue(intents[0]["report_cid"])


class TestLaunchProofGate(unittest.TestCase):
  """RM-367: with attestation on, a launch or a next pass whose anchor cannot be recorded starts nothing."""

  def _plugin(self, **attestation):
    plugin = test_api.TestPhase1ConfigCID._build_mock_plugin(job_id="job-gate")
    plugin.cfg_attestation = {**plugin.cfg_attestation, **attestation}
    return plugin

  def _launch(self, plugin):
    return test_api.TestPhase1ConfigCID()._launch_network(plugin)

  def _audited(self, plugin):
    return [call.args[0] for call in plugin._log_audit_event.call_args_list]

  def test_attestation_off_admits_a_launch_and_marks_nothing(self):
    plugin = self._plugin(PRIVATE_KEY="", REGISTRY_ADDRESS="")
    plugin.chainstore_hget.return_value = None  # no anchor row anywhere
    result = self._launch(plugin)
    self.assertNotIn("error", result)
    self.assertNotIn("unanchored", result)
    self.assertNotIn("anchor_intents", result["job_specs"])

  def test_an_unreachable_chain_never_refuses_a_launch(self):
    plugin = self._plugin(RPC_URL="http://127.0.0.1:9", CHAIN_ID=1)
    with patch.object(RegistrySink, "__init__", side_effect=AssertionError("the gate must not reach the chain")):
      result = self._launch(plugin)
    self.assertNotIn("error", result)
    self.assertEqual([i["key"] for i in result["job_specs"]["anchor_intents"]], ["launched"])

  def test_a_launch_with_no_registry_address_is_refused_and_leaves_nothing(self):
    plugin = self._plugin(REGISTRY_ADDRESS="  ")
    with patch.object(launch_api, "emit_lifecycle_event") as emitted:
      result = self._launch(plugin)
    self.assertEqual((result["error"], result["status_code"], result["reason"]),
                     ("attestation_not_recordable", 409, "registry_missing"))
    plugin.r1fs.add_json.assert_not_called()
    plugin.chainstore_hset.assert_not_called()
    plugin._emit_timeline_event.assert_not_called()
    emitted.assert_not_called()
    self.assertEqual(self._audited(plugin), ["launch_refused"])

  def test_launch_is_refused_when_the_intent_cannot_be_recorded(self):
    plugin = self._plugin()
    with patch.object(scan_events, "_tenant_id", side_effect=RuntimeError("binding broke")):
      result = self._launch(plugin)
    self.assertEqual((result["error"], result["reason"]), ("attestation_not_recordable", "intent_not_recorded"))
    plugin.r1fs.add_json.assert_not_called()
    plugin.chainstore_hset.assert_not_called()
    self.assertEqual(self._audited(plugin), ["launch_refused"])

  def test_a_refused_job_record_write_refuses_the_launch_and_removes_its_config(self):
    plugin = self._plugin()
    type(plugin)._write_job_record = lambda *args, **kwargs: None  # each MagicMock has a class of its own
    with patch.object(launch_api, "emit_lifecycle_event") as emitted, \
         patch.object(ArtifactRepository, "delete") as deleted:
      result = self._launch(plugin)
    self.assertEqual((result["error"], result["reason"]), ("attestation_not_recordable", "intent_not_recorded"))
    self.assertEqual([call.args[0] for call in deleted.call_args_list], ["QmFakeConfigCID"])
    emitted.assert_not_called()
    self.assertNotIn("scan_launched", self._audited(plugin))

  def test_a_refused_web_application_record_write_also_removes_the_stored_credentials(self):
    plugin = self._plugin()
    stored = []
    plugin.r1fs.add_json.side_effect = lambda *args, **kwargs: stored.append(f"QmCID{len(stored)}") or stored[-1]
    type(plugin)._write_job_record = lambda *args, **kwargs: None
    with patch.object(ArtifactRepository, "delete") as deleted:
      result = test_api.TestPhase1ConfigCID()._launch_webapp(plugin)
    self.assertEqual(result["reason"], "intent_not_recorded")
    self.assertEqual(len(stored), 2)  # the credentials and the config that names them
    self.assertEqual(sorted(call.args[0] for call in deleted.call_args_list), stored)

  def test_a_raising_record_write_removes_the_config_and_credentials_only_when_no_record_landed(self):
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    for keys, removed in (([], True), (["job-gate"], False), (RuntimeError("store down"), False)):
      with self.subTest(keys=keys):
        plugin, stored = self._plugin(), []
        plugin.r1fs.add_json.side_effect = lambda *args, **kwargs: stored.append(f"QmCID{len(stored)}") or stored[-1]
        plugin.chainstore_hget.return_value = None  # also the answer of a failed read: it proves nothing
        plugin.chainstore_hkeys.side_effect = [keys]
        plugin._job_record_deleted = lambda job_id: plugin_cls._job_record_deleted(plugin, job_id)
        type(plugin)._write_job_record = MagicMock(side_effect=OSError("write failed"))
        with patch.object(ArtifactRepository, "delete") as deleted, self.assertRaisesRegex(OSError, "write failed"):
          test_api.TestPhase1ConfigCID()._launch_webapp(plugin)
        self.assertEqual(len(stored), 2)  # the credentials and the config that names them
        self.assertEqual(sorted(call.args[0] for call in deleted.call_args_list), stored if removed else [])

  def test_an_unconfirmed_record_write_refuses_the_launch_only_when_the_record_is_provably_absent(self):
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    cases = (("present", True, ["job-gate"], False), ("absent", False, [], True),
             ("listing fails", False, RuntimeError("store down"), False))
    for attesting, (case, landed, keys, refused) in ((on, case) for on in (True, False) for case in cases):
      with self.subTest(case, attesting=attesting):
        plugin, stored, jobs = self._plugin(**({} if attesting else {"PRIVATE_KEY": "", "REGISTRY_ADDRESS": ""})), [], {}
        plugin.r1fs.add_json.side_effect = lambda *args, **kwargs: stored.append(f"QmCID{len(stored)}") or stored[-1]
        plugin.chainstore_hset.side_effect = lambda hkey, key, value: landed and jobs.update({key: value}) or False
        plugin.chainstore_hget.side_effect = lambda hkey, key: deepcopy(jobs.get(key))
        plugin.chainstore_hkeys.side_effect = [keys]
        plugin._job_record_deleted = lambda job_id: plugin_cls._job_record_deleted(plugin, job_id)
        type(plugin)._write_job_record = plugin_cls._write_job_record
        with patch.object(launch_api, "emit_lifecycle_event") as emitted, \
             patch.object(ArtifactRepository, "delete") as deleted:
          result = test_api.TestPhase1ConfigCID()._launch_webapp(plugin)
        self.assertEqual(len(stored), 2)  # the credentials and the config that names them
        self.assertEqual(sorted(call.args[0] for call in deleted.call_args_list), stored if refused else [])
        self.assertEqual((result.get("error"), result.get("status_code"), result.get("reason")),
                         (None, None, None) if not refused else
                         ("attestation_not_recordable", 409, "intent_not_recorded") if attesting else
                         ("job_config_store_failed", None, None))
        self.assertEqual(emitted.called, not refused)
        self.assertEqual([event for event in self._audited(plugin) if event in ("scan_launched", "launch_refused")],
                         ["scan_launched"] if not refused else ["launch_refused"] if attesting else [])

  def _launch_on_a_store(self, emit):
    """Launch through the real guarded record write on a store that reads back; `emit(job_specs, jobs)` stands in
    for the SOC delivery. Answers the launch result and the stored job."""
    plugin = self._plugin()
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    jobs = {}
    plugin.chainstore_hset.side_effect = lambda hkey, key, value, **kw: jobs.update({key: deepcopy(value)}) or True
    plugin.chainstore_hget.side_effect = lambda hkey, key: deepcopy(jobs.get(key))
    type(plugin)._write_job_record = plugin_cls._write_job_record
    with patch.object(launch_api, "emit_lifecycle_event", side_effect=lambda owner, job, **kw: emit(job, jobs)):
      result = self._launch(plugin)
    self.assertNotIn("error", result)
    self.assertIn("scan_launched", self._audited(plugin))
    return result, jobs["job-gate"]

  def test_the_soc_status_of_the_launch_event_is_stored_on_the_job(self):
    result, stored = self._launch_on_a_store(
      lambda job, jobs: job.update(soc_event_status={"assessment_notice_status": "sent"}))
    self.assertEqual(stored["soc_event_status"], {"assessment_notice_status": "sent"})
    self.assertEqual([i["key"] for i in stored["anchor_intents"]], ["launched"])

  def test_a_failed_launch_event_still_answers_the_stored_job(self):
    def fail(job, jobs):
      raise RuntimeError("adapter down")
    result, stored = self._launch_on_a_store(fail)
    self.assertEqual((result["job_specs"]["job_id"], stored["job_status"]), ("job-gate", "RUNNING"))

  def test_a_failed_write_of_the_soc_status_still_answers_the_stored_job(self):
    real, lost = JobStateRepository.get_job, []

    def get_job(repo, job_id):
      if lost:
        raise RuntimeError("store down")
      return real(repo, job_id)

    def emit(job, jobs):
      job["soc_event_status"] = {"assessment_notice_status": "sent"}
      lost.append(True)
    with patch.object(JobStateRepository, "get_job", get_job):
      result, stored = self._launch_on_a_store(emit)
    self.assertEqual((result["job_specs"]["job_id"], stored["job_status"]), ("job-gate", "RUNNING"))
    self.assertNotIn("soc_event_status", stored)

  def test_a_stop_stored_while_the_launch_event_is_sent_survives(self):
    for status in ("STOPPED", "SCHEDULED_FOR_STOP"):
      with self.subTest(status=status):
        def emit(job, jobs):
          jobs["job-gate"].update(job_status=status, stop_info={"reason": "operator"},
                                  job_revision=jobs["job-gate"]["job_revision"] + 1)
          job["soc_event_status"] = {"assessment_notice_status": "sent"}
        _, stored = self._launch_on_a_store(emit)
        self.assertEqual((stored["job_status"], stored["stop_info"]), (status, {"reason": "operator"}))

  def test_a_worker_update_stored_while_the_launch_event_is_sent_survives(self):
    def emit(job, jobs):
      jobs["job-gate"]["workers"]["node-1"]["finished"] = True
      jobs["job-gate"]["job_revision"] += 1
      job["soc_event_status"] = {"assessment_notice_status": "sent"}
    _, stored = self._launch_on_a_store(emit)
    self.assertIs(stored["workers"]["node-1"]["finished"], True)
    self.assertEqual(stored["soc_event_status"], {"assessment_notice_status": "sent"})

  def test_the_launch_answer_names_what_is_not_anchored(self):
    engagement_key = f"{TENANT}:{test_api._engagement()['engagement_id']}:activated:1"
    contract_key = f"{TENANT}:c_2:activated:2"
    service = SimpleNamespace(store=SimpleNamespace(get=lambda kind, tenant_id: {}),
                              _engagement_contract=lambda tenant, sha256: ("c_2", None))
    real = test_api._stub_launch_actor

    def stub(plugin, *args, **kwargs):
      real(plugin, *args, **kwargs)
      plugin._execution_service = lambda: service
      return plugin

    def launch(rows, listed=None):
      plugin = self._plugin()
      plugin.chainstore_hgetall.side_effect = lambda hkey: listed if hkey.endswith(":attest:rows") else {}
      plugin.chainstore_hget.side_effect = lambda hkey, key: rows(key.replace("\x1f", "|").split("|")[-1])
      with patch.object(test_api, "_stub_launch_actor", stub):
        result = self._launch(plugin)
      self.assertNotIn("error", result)
      return result.get("unanchored")

    owed = {"pending": True}
    self.assertEqual(launch({}.get, {}), ["engagement", "contract"])
    self.assertEqual(launch({engagement_key: owed}.get, {}), ["contract"])
    self.assertIsNone(launch({engagement_key: owed, contract_key: {"status": "queued"}}.get))

    def unreadable(key):
      raise RuntimeError("store down")
    self.assertIsNone(launch(unreadable))
    # ChainStore answers None for a getter that failed as well: the listing still names that field.
    failed = {f"{TENANT}\x1f{engagement_key}": None}
    self.assertIsNone(launch({}.get, failed))
    self.assertIsNone(launch({}.get, None))  # the listing failed too

  def test_a_next_pass_is_held_until_an_anchor_can_be_recorded(self):
    harness = test_api.TestPhase2PassFinalization()
    plugin, job_specs = harness._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    job_specs.update(next_pass_at=1, execution_binding=dict(BINDING))
    plugin.cfg_attestation = {**plugin.cfg_attestation, "REGISTRY_ADDRESS": ""}
    harness._configure_successful_pass_finalization(plugin, job_specs)
    plugin._emit_timeline_event = lambda job, event_type, label, **kw: job.setdefault("timeline", []).append(
      {"type": event_type, "label": label, "meta": kw.get("meta") or {}})
    plugin._pass_holds = {}
    plugin_cls = harness._get_plugin_class()
    # every other authority of the pass allows it: only the gate decides
    for name, answer in (("_execution_denial_reason", None), ("_stop_if_stop_all", False),
                         ("_stop_if_engagement_ended", False)):
      patcher = patch.object(finalization, name, return_value=answer)
      patcher.start()
      self.addCleanup(patcher.stop)
    for now in (1000100.0, 1000200.0):
      plugin.time.return_value = now
      plugin_cls._maybe_finalize_pass(plugin)
    self.assertEqual(job_specs["job_pass"], 1)
    self.assertEqual(job_specs["job_status"], "RUNNING")
    self.assertEqual([e["meta"]["reason"] for e in job_specs["timeline"] if e["type"] == "execution_denied"],
                     ["attestation_not_recordable"])
    plugin.cfg_attestation = {**plugin.cfg_attestation, "REGISTRY_ADDRESS": REGISTRY}
    plugin.time.return_value = 1000300.0
    plugin_cls._maybe_finalize_pass(plugin)
    self.assertEqual(job_specs["job_pass"], 2)

  def test_stop_and_finalization_are_never_refused(self):
    harness = test_api.TestPhase2PassFinalization()
    plugin, job_specs = harness._build_finalize_plugin(run_mode="SINGLEPASS")
    plugin.cfg_attestation = {**plugin.cfg_attestation, "REGISTRY_ADDRESS": ""}
    job_specs["execution_binding"] = dict(BINDING)
    plugin.chainstore_hget.return_value = job_specs
    self.assertNotIn("error", control.stop_monitoring(plugin, job_specs["job_id"], stop_type="HARD",
                                                      checked_job=job_specs))
    plugin, job_specs = harness._build_finalize_plugin(run_mode="SINGLEPASS")
    plugin.cfg_attestation = {**plugin.cfg_attestation, "REGISTRY_ADDRESS": ""}
    harness._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["execution_binding"] = dict(BINDING)
    harness._get_plugin_class()._maybe_finalize_pass(plugin)
    self.assertEqual(job_specs["job_status"], "FINALIZED")


class TestScanToSink(unittest.TestCase):
  """A real-shaped finalized pass (floats) goes through the intent and the sweep to the outbox with the stored bytes' hash."""

  def _finalize(self, run_mode, status=None, scan_type=None):
    harness = test_api.TestPhase2PassFinalization()
    plugin, job_specs = harness._build_finalize_plugin(run_mode=run_mode)
    stored = {}
    original = plugin.r1fs.add_json.side_effect

    def add_json(data, show_logs=True):
      cid = original(data, show_logs)
      stored[cid] = data
      return cid
    plugin.r1fs.add_json.side_effect = add_json
    harness._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["execution_binding"] = dict(BINDING)
    if status:
      job_specs["job_status"] = status
    if scan_type:
      job_specs["scan_type"] = scan_type
    harness._get_plugin_class()._maybe_finalize_pass(plugin)
    return job_specs, stored

  def test_single_pass_and_a_stopped_monitor_anchor_the_stored_pass_report_hash(self):
    for run_mode, status in (("SINGLEPASS", None), ("CONTINUOUS_MONITORING", "SCHEDULED_FOR_STOP")):
      job_specs, stored = self._finalize(run_mode, status)
      intents = job_specs["anchor_intents"]
      self.assertEqual([i["key"] for i in intents], ["completed:1"], run_mode)
      cid = intents[0]["report_cid"]
      raw = json.dumps(stored[cid]).encode()  # floats (risk, timestamps) as R1FS persisted them
      self.assertIn(b".", raw)
      owner = _owner()
      owner.ee_addr = job_specs["launcher"]
      owner.get_file = lambda c, **kwargs: _report_file(self, raw)
      _store_job(owner, _job(job_id=job_specs["job_id"], launcher=job_specs["launcher"], anchor_intents=intents))
      self.assertEqual(scan_events.sweep(owner), 1)
      row = _anchors(owner, job_specs["job_id"], event_type=9)[0]
      self.assertEqual(_body(owner, row)["report_sha256"], hashlib.sha256(raw).hexdigest(), run_mode)
      self.assertEqual(_body(owner, row)["report_cid"], cid)

  def test_an_attestation_flagged_job_anchors_launched_and_completed_in_the_outbox(self):
    harness = test_api.TestPhase2PassFinalization()
    plugin, job_specs = harness._build_finalize_plugin(run_mode="SINGLEPASS")
    harness._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["execution_binding"] = dict(BINDING)
    job_specs["blockchain_attestation_enabled"] = True
    owner = _owner()
    owner.ee_addr = job_specs["launcher"]
    scan_events.record_launched(owner, job_specs, workers={"0xai_node1": {}})
    harness._get_plugin_class()._maybe_finalize_pass(plugin)
    self.assertEqual(sorted(i["key"] for i in job_specs["anchor_intents"]), ["completed:1", "launched"])
    raw = b'{"stored": 1.5}'
    owner.get_file = lambda c, **kwargs: _report_file(self, raw)
    _store_job(owner, job_specs)
    self.assertEqual(scan_events.sweep(owner), 2)
    self.assertEqual(sorted(r["event_type"] for r in _anchors(owner, job_specs["job_id"])), [7, 9])

  def test_a_greybox_job_anchors_launched_and_completed_as_greybox(self):
    job_specs, stored = self._finalize("SINGLEPASS", scan_type="webapp")
    intents = job_specs["anchor_intents"]
    owner = _owner()
    owner.ee_addr = job_specs["launcher"]
    raw = json.dumps(stored[intents[0]["report_cid"]]).encode()
    owner.get_file = lambda c, **kwargs: _report_file(self, raw)
    job = _job("webapp", job_id=job_specs["job_id"], launcher=job_specs["launcher"])
    scan_events.record_launched(owner, job, workers={"0xai_node1": {}})
    job["anchor_intents"] = job["anchor_intents"] + intents
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 2)
    rows = _anchors(owner, job_specs["job_id"])
    self.assertEqual(sorted((r["event_type"], r["item_type"]) for r in rows), [(7, 10), (9, 10)])


class TestReportPinnedForItsAnchor(unittest.TestCase):

  def test_archive_cleanup_keeps_a_report_whose_completed_anchor_is_owed(self):
    harness = test_api.TestPhase3Archive()
    plugin_cls = harness._get_plugin_class()
    for owed, expected_kept in ((True, True), (False, False)):
      plugin, job_specs, _, _ = harness._build_archive_plugin()
      if owed:
        job_specs["anchor_intents"] = [{"key": "completed:1", "event_type": "completed", "pass_nr": 1, "report_cid": "QmPassReport1"}]
      plugin_cls._build_job_archive(plugin, "test-job", job_specs)
      deleted = [c[0][0] for c in plugin.r1fs.delete_file.call_args_list]
      self.assertEqual("QmPassReport1" not in deleted, expected_kept, owed)

  def test_the_sweep_keeps_an_archived_jobs_anchored_report_pinned_and_drops_its_intent(self):
    owner = _owner()
    deleted = []
    owner.delete_file = lambda cid, **kwargs: deleted.append(cid) or True
    owner.get_file = MagicMock(side_effect=FileNotFoundError("gone"))
    job = _job(job_status="FINALIZED", job_cid="QmArchive")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass1")
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 0)
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')
    self.assertEqual(scan_events.sweep(owner), 1)
    # the bytes whose SHA-256 is on chain stay downloadable: never unpinned, found by the anchor once the intent left
    self.assertEqual((deleted, _stored_intents(owner)), ([], []))
    self.assertEqual(scan_events.anchored_report_cids(owner, job), {"QmPass1": 1})

  def test_a_row_written_before_report_cid_was_displayed_names_its_report_from_the_body(self):
    owner = _owner()
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')
    job = _job(job_status="FINALIZED", job_cid="QmArchive")
    scan_events.record_completed(owner, job, pass_nr=2, report_cid="QmPass2")
    _store_job(owner, job)
    scan_events.sweep(owner)
    rows = owner.store["cstore"]["jobs:attest:rows"]
    for field, row in rows.items():
      rows[field] = {**row, "display": {"pass": 2}}
    self.assertEqual(scan_events.anchored_report_cids(owner, job), {"QmPass2": 2})

  def test_a_completed_intent_and_its_report_pin_survive_a_refused_re_put_of_a_cached_row_and_a_restart(self):
    owner = _owner()
    deleted = []
    owner.delete_file = lambda cid, **kwargs: deleted.append(cid) or True
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')
    job = _job(job_status="FINALIZED", job_cid="QmArchive")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass1")
    _store_job(owner, job)
    self.assertIsNotNone(scan_events._anchor_intent(owner, job, job["anchor_intents"][0]))  # confirmed, cached
    rows = owner.store["cstore"]["jobs:attest:rows"]
    for field in rows:  # a drain write that landed locally only: the stored row no longer equals the cached one
      rows[field] = {**rows[field], "status": "failed"}
    for node in (owner, _owner(owner.store)):  # the same process, then a restart
      node.delete_file, node.get_file = owner.delete_file, owner.get_file
      node.confirm_writes = False  # every re-put is refused
      scan_events.sweep(node)
      self.assertEqual(len(_stored_intents(node)), 1)
      self.assertEqual(deleted, [])
    restarted = _owner(owner.store)
    restarted.delete_file, restarted.get_file = owner.delete_file, owner.get_file
    scan_events.sweep(restarted)  # the re-put lands: the intent goes, the report stays pinned
    self.assertEqual((_stored_intents(restarted), deleted), ([], []))

  def test_a_completed_intent_anchored_before_the_archive_stays_until_the_archive_commits(self):
    deleted = []
    owner = _owner()
    owner.delete_file = lambda cid, **kwargs: deleted.append(cid) or True
    owner.get_file = lambda cid, **kwargs: _report_file(self, b'{"a":1}')
    job = _job(job_status="FINALIZED")  # no job_cid yet: the archive failed and is retried
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass1")
    _store_job(owner, job)
    scan_events.sweep(owner)
    self.assertEqual((len(_stored_intents(owner)), deleted), (1, []))  # the archive still reads the report
    stored = JobStateRepository(owner).get_job("job-1")
    _store_job(owner, {**stored, "job_cid": "QmArchive"})  # the archive retry commits
    owner._anchor_sweep_at = 0
    scan_events.sweep(owner)
    self.assertEqual((_stored_intents(owner), deleted, len(_anchors(owner, event_type=9))), ([], [], 1))

  def test_an_absent_report_counts_as_unpinned_only_when_the_relay_and_ipfs_both_say_not_pinned(self):
    # Probe (rm01 Kubo): the relay's pin/rm of a CID it does not pin answers 500 with this message.
    relay_not_pinned = ('Error deleting file QmPass1: Failed to notify relay to unpin CID QmPass1: '
                        '{"Message":"not pinned or pinned indirectly","Code":0,"Type":"error"}')
    relay_timeout = "Error deleting file QmPass1: Error notifying relay to unpin CID QmPass1: Read timed out"
    for error, pinned_here, dropped in ((relay_not_pinned, False, True), (relay_not_pinned, None, False),
                                        (relay_not_pinned, True, False), (relay_timeout, False, False)):
      def refuse(cid, **kwargs):
        raise RuntimeError(error)
      owner = _owner()
      owner.delete_file = refuse
      with patch("extensions.business.cybersec.red_mesh.services.data_maintenance.pinned_locally",
                 return_value=pinned_here):  # the purge's unpin of a pass report
        self.assertEqual(scan_events.unpin_report(owner, "QmPass1"), dropped, (error, pinned_here))


class TestSweepOffTheTick(unittest.TestCase):
  """With R1FS or its relay hanging, a sweep pass never waits on it: the call runs on an anchor thread, its result
  lands on a later pass, and a failed call waits longer after each failure."""

  def _pass(self, owner, clock, advance, sweep=scan_events.sweep):
    clock[0] += advance
    started = time.monotonic()
    sweep(owner)
    self.assertLess(time.monotonic() - started, 1.0)

  @staticmethod
  def _settle_threads():
    for thread in threading.enumerate():
      if thread.name == "anchor-sweep":
        thread.join(5)

  def test_a_hanging_report_read_never_holds_the_sweep_and_the_anchor_lands_on_a_later_pass_once_it_answers(self):
    owner, clock = _owner(), [1000.0]
    owner.time = lambda: clock[0]
    relay = {"up": threading.Event(), "answer": False, "calls": 0}
    self.addCleanup(relay["up"].set)

    def get_file(cid, **kwargs):
      relay["calls"] += 1
      relay["up"].wait(10)
      if not relay["answer"]:
        raise FileNotFoundError("relay timeout")
      return _report_file(self, b'{"a":1}')
    owner.get_file = get_file
    job = _job(job_status="FINALIZED", job_cid="QmArchive")
    scan_events.record_completed(owner, job, pass_nr=1, report_cid="QmPass1")
    _store_job(owner, job)
    self._pass(owner, clock, 0)  # the report read hangs on its thread
    self._pass(owner, clock, 20)  # still running: no second call
    self.assertEqual((relay["calls"], len(_stored_intents(owner))), (1, 1))
    relay["up"].set()  # the relay answers: refused
    self._settle_threads()
    for advance, calls in ((20, 1), (20, 1), (20, 2), (50, 2)):  # the refusal lands, then waits 30 s, then 60 s
      self._pass(owner, clock, advance)
      self.assertEqual((relay["calls"], len(_stored_intents(owner))), (calls, 1), advance)
    relay["answer"] = True
    self._pass(owner, clock, 20)
    self.assertEqual((relay["calls"], _stored_intents(owner)), (3, []))
    self.assertEqual(len(_anchors(owner, event_type=9)), 1)

  def test_a_hanging_r1fs_add_never_holds_the_signed_sweep(self):
    owner, clock = _owner(), [1000.0]
    owner.time = lambda: clock[0]
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner)
    up = threading.Event()
    self.addCleanup(up.set)
    add_json = owner.add_json
    owner.add_json = lambda payload, **kwargs: up.wait(10) and add_json(payload, **kwargs)
    self._pass(owner, clock, 0, scan_events.signed_sweep)
    self.assertEqual(_anchors(owner, "job-1:1:1"), [])
    up.set()
    self._settle_threads()
    self._pass(owner, clock, 20, scan_events.signed_sweep)
    self.assertEqual(len(_anchors(owner, "job-1:1:1")), 1)

  def test_failing_report_reads_for_24_hours_never_starve_a_healthy_anchor_and_every_failing_key_is_retried(self):
    """40 archived jobs whose report read hangs 45 s then fails, for 24 h of 10 s passes; a new healthy job every
    3 h must be anchored on the pass it first appears in."""
    owner, clock, cond = _owner(), [0.0], threading.Condition()
    owner.time = lambda: clock[0]
    hanging, calls = {}, {}

    def get_file(cid, **kwargs):  # the relay times out after 45 s of simulated time, then fails
      calls[cid] = calls.get(cid, 0) + 1
      with cond:
        end = clock[0] + 45
        hanging[threading.current_thread()] = end
        cond.wait_for(lambda: clock[0] >= end, timeout=10)
      raise FileNotFoundError("relay timeout")
    owner.get_file = get_file
    self.addCleanup(lambda: [clock.__setitem__(0, 1e12), cond.acquire(), cond.notify_all(), cond.release()])
    for n in range(40):
      job = dict(_job(job_status="FINALIZED", job_cid="QmArchive"), job_id=f"job-a{n:02d}")
      scan_events.record_completed(owner, job, pass_nr=1, report_cid=f"QmFail{n:02d}")
      _store_job(owner, job)
    with patch.object(scan_events, "SWEEP_WAIT_SECONDS", 0):
      for tick in range(1, 24 * 360 + 1):
        clock[0] += scan_events.SWEEP_SECONDS
        with cond:
          cond.notify_all()
          ended = [thread for thread, end in hanging.items() if end <= clock[0]]
        for thread in ended:  # the timed-out calls land before this pass, as their outcomes would
          thread.join(5)
          hanging.pop(thread)
        healthy = tick % 1080 == 0 and f"job-z{tick // 1080}"
        if healthy:
          job = dict(_job(), job_id=healthy)
          scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=1)
          _store_job(owner, job)
        scan_events.sweep(owner)
        if healthy:
          for thread in threading.enumerate():
            if thread.name == "anchor-sweep" and thread not in hanging:
              thread.join(0.5)
          self.assertEqual(len(_anchors(owner, healthy)), 1, f"{healthy} not anchored on its first pass")
    self.assertEqual(len(calls), 40)
    self.assertGreaterEqual(min(calls.values()), 2, "a failing key was never retried")

  def test_a_slow_job_record_write_never_holds_the_sweep_and_the_intent_leaves_once_it_lands(self):
    owner = _owner()
    job = _job()
    scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=1)
    _store_job(owner, job)
    hset, writers = owner.chainstore_hset, []

    def slow_hset(hkey, key, value, **kwargs):
      if key == "job-1":  # the job record: a CStore peer that answers after 2 s
        writers.append(threading.current_thread())
        time.sleep(2)
      return hset(hkey, key, value, **kwargs)
    owner.chainstore_hset = slow_hset
    started = time.monotonic()
    self.assertEqual(scan_events.sweep(owner), 0)  # the write still runs: its outcome lands on a later pass
    self.assertLess(time.monotonic() - started, scan_events.SWEEP_WAIT_SECONDS + 0.1)
    self._settle_threads()
    self.assertEqual((_stored_intents(owner), len(_anchors(owner))), ([], 1))
    self.assertNotIn(threading.main_thread(), writers)

  def test_a_sweep_thread_the_os_refuses_frees_its_slot_and_logs_once(self):
    owner = _owner()
    job = _job()
    scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=1)
    _store_job(owner, job)
    start, refusals = threading.Thread.start, [RuntimeError("can't start new thread")] * 3

    def flaky_start(thread):
      if thread.name == "anchor-sweep" and refusals:
        raise refusals.pop()
      return start(thread)
    with patch.object(threading.Thread, "start", flaky_start):
      for _ in range(3):
        self.assertEqual(scan_events.sweep(owner), 0)
      self.assertEqual(scan_events.sweep(owner), 1)
    self.assertEqual(scan_events.anchor_slots(owner)._value, scan_events.ANCHOR_THREADS)
    self.assertEqual(_stored_intents(owner), [])
    logged = [call for call in owner.P.call_args_list if "thread not started" in call.args[0]]
    self.assertEqual(len(logged), 1)

  def test_an_outcome_whose_call_settled_its_own_key_after_the_pass_is_dropped_on_the_next_pass(self):
    owner = _owner()
    job = _job()
    scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=1)
    _store_job(owner, job)
    hset = owner.chainstore_hset

    def slow_hset(hkey, key, value, **kwargs):
      if key == "job-1":  # the intent drop lands after the pass stopped waiting
        time.sleep(0.5)
      return hset(hkey, key, value, **kwargs)
    owner.chainstore_hset = slow_hset
    self.assertEqual(scan_events.sweep(owner), 0)
    self._settle_threads()
    self.assertEqual(_stored_intents(owner), [])
    scan_events.sweep(owner)
    state = scan_events._scheduler(owner)
    self.assertEqual((state["ended"], state["owed"]), ({}, {}))


  def test_a_request_anchor_thread_the_os_refuses_frees_its_slot(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    owner = _owner()
    with patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
      for _ in range(scan_events.ANCHOR_THREADS + 1):
        with self.assertRaises(RuntimeError):
          PentesterApi01Plugin._within_anchor_deadline(owner, lambda: 1)
    self.assertEqual(scan_events.anchor_slots(owner)._value, scan_events.ANCHOR_THREADS)


class TestRetriesByDueTime(unittest.TestCase):
  """The sweeps' shared scheduler (`scan_events._run_due`) replayed on simulated time: each 10 s pass the cursor offers
  the owed keys of its 50-job batch, then the due keys run. A call holds its slot for its simulated duration."""

  def _replay(self, jobs, owed, behave, *, seconds, arrivals=None):
    """`owed`: job id -> its keys (a settled key leaves); `arrivals`: key -> the time it becomes owed (default 0).
    `behave(key, start)` -> (seconds the call holds its slot, True when it settles). Returns ({key: [start times]}, {key: time first offered})."""
    owner, ids = _owner(), sorted(jobs)
    state, starts, offered, held, events = scan_events._scheduler(owner), {}, {}, {}, {}
    self.addCleanup(lambda: [event.set() for event in events.values()])
    clock, cursor = 0, 0

    def work_of(key):
      def work():
        events.setdefault(key, threading.Event()).wait(10)
        if not held[key][2]:
          raise RuntimeError("r1fs")
        return 1
      return work
    while clock < seconds:
      batch, cursor = ids[cursor:cursor + scan_events.MAX_JOBS_PER_SWEEP], (cursor + scan_events.MAX_JOBS_PER_SWEEP) % len(ids)
      owed_keys = {key for keys in owed.values() for key in keys}
      scan_events._drop_unowed(owner, lambda key: key not in owed_keys)
      for job_id in batch:
        for key in [key for key in owed.get(job_id, ()) if clock >= (arrivals or {}).get(key, 0)]:
          offered.setdefault(key, clock)
          scan_events._owe(owner, key, work_of(key), now=clock)
      for key, _value in scan_events._run_due(owner, now=clock, until=time.monotonic(), limit=50):
        owed = {job_id: [k for k in keys if k != key] for job_id, keys in owed.items()}
      with state["lock"]:
        running = dict(state["running"])
      for key in running:
        if key not in held:  # started on this pass
          starts.setdefault(key, []).append(clock)
          held[key] = (clock, *behave(key, clock))
          events.setdefault(key, threading.Event())
      clock += scan_events.SWEEP_SECONDS
      for key, thread in running.items():
        if held[key][0] + held[key][1] <= clock:  # its call ends before the next pass
          events.pop(key).set()
          thread.join(5)
          held.pop(key)
    return starts, offered

  @staticmethod
  def _jobs(count=6500):
    return [f"job-{n:05d}" for n in range(count)]

  def test_a_healthy_key_runs_within_one_backoff_window_whatever_the_number_of_failing_keys_and_its_batch(self):
    jobs = self._jobs()
    for count, batch in ((1, 0), (7, 64), (100, 129)):
      failing = [("scan", jobs[n * 61], "x") for n in range(count)]
      healthy = ("scan", jobs[batch * 50 + 7], "x")
      owed = {key[1]: [key] for key in failing}
      owed.setdefault(healthy[1], []).append(healthy)
      starts, offered = self._replay(jobs, owed, lambda key, start: (90, key == healthy), seconds=7000,
                                     arrivals={healthy: 4600})  # 100 new failing keys take 4500 s to fail once
      self.assertLessEqual(starts[healthy][0] - offered[healthy], scan_events.MAX_RETRY_SECONDS, count)

  def test_a_recovered_key_in_a_third_batch_runs_while_two_failing_keys_in_other_batches_keep_retrying(self):
    """g17: 6500 jobs, a 90 s failing completion intent in batches 1 and 2, a recovered one in batch 3."""
    jobs = self._jobs()
    first, second, recovered = (("scan", jobs[n * 50], "completed:1") for n in range(3))
    recovery = 2600
    starts, _offered = self._replay(
      jobs, {key[1]: [key] for key in (first, second, recovered)},
      lambda key, start: (90, key == recovered and start >= recovery), seconds=8 * 1300)
    self.assertLessEqual(starts[recovered][-1], recovery + scan_events.MAX_RETRY_SECONDS + 2 * 90)
    self.assertGreaterEqual(min(len(starts[first]), len(starts[second])), 8)

  def test_two_fast_failing_keys_back_off_across_laps_and_never_hold_back_a_healthy_key_in_their_batch(self):
    """g16 rr2: two intents with 2 s R1FS failures and a healthy third in one batch of 6500 jobs."""
    jobs = self._jobs()
    failing, healthy = [("scan", jobs[n], "x") for n in range(2)], ("scan", jobs[2], "x")
    starts, offered = self._replay(jobs, {key[1]: [key] for key in (*failing, healthy)},
                                   lambda key, start: (2, key == healthy), seconds=3 * 1300)
    self.assertLessEqual(starts[healthy][0] - offered[healthy], scan_events.MAX_RETRY_SECONDS)
    self.assertTrue(all(len(starts[key]) > 3 for key in failing))  # backoff state outlives a lap

  def test_scan_retries_never_starve_a_recovered_signed_retry(self):
    """g16 rr1: 40 scan intents whose unpin fails after 46 s and a signed report that recovers after failing."""
    jobs = self._jobs(41)
    scans, signed = [("scan", jobs[n], "completed:1") for n in range(40)], ("signed", jobs[40])
    recovery = 600
    starts, _offered = self._replay(jobs, {key[1]: [key] for key in (*scans, signed)},
                                    lambda key, start: (46, key == signed and start >= recovery), seconds=12000)
    # one retry slot: at most every other retry that came due before it runs first
    self.assertLessEqual(starts[signed][-1], recovery + scan_events.MAX_RETRY_SECONDS + 40 * 50)
    self.assertGreaterEqual(min(len(starts[key]) for key in scans), 2)


class TestEveryStopIsRecorded(unittest.TestCase):
  """Each transition to a stop (spec §1.1) writes its intent in the same job-record write; stop-and-delete and
  completed are proven above (`test_stop_and_delete_anchors_the_stop_before_the_job_is_deleted`, the finalize test)."""

  def _monitor_stop(self, stop_type):
    plugin, job_specs = test_api.TestPhase2PassFinalization()._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    job_specs["execution_binding"] = dict(BINDING)
    plugin.chainstore_hget.return_value = job_specs
    written = []
    with patch.object(control, "_write_job_record", side_effect=lambda o, k, job, context: written.append(json.loads(json.dumps(job)))):
      control.stop_monitoring(plugin, job_specs["job_id"], stop_type=stop_type, checked_job=job_specs)
    return written[-1]

  def _unreachable_stop(self):
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    plugin = MagicMock()
    plugin.cfg_instance_id, plugin.ee_addr, plugin.cfg_check_jobs_each = "test-instance", "node-launcher", 15
    plugin.cfg_attestation = {"PRIVATE_KEY": "0x" + "11" * 32}
    plugin.cfg_distributed_job_reconciliation = {"STARTUP_TIMEOUT": 30, "STALE_GRACE": 20, "MAX_REANNOUNCE_ATTEMPTS": 3}
    plugin._last_worker_reconcile_check = 0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin.time.return_value = 100.0
    job = {"job_id": "job-3", "job_status": "RUNNING", "job_pass": 2, "run_mode": "SINGLEPASS", "launcher": "node-launcher",
           "date_created": 10.0, "execution_binding": dict(BINDING), "timeline": [], "pass_reports": [],
           "workers": {"worker-C": {"start_port": 1, "end_port": 9, "assignment_revision": 4, "assigned_at": 10.0,
                                    "reannounce_count": 3}}}
    plugin.chainstore_hgetall.side_effect = lambda *, hkey: {"job-3": dict(job)} if hkey == "test-instance" else {}
    plugin.chainstore_hget.return_value = dict(job)
    PentesterApi01Plugin._maybe_reannounce_worker_assignments(plugin)
    return plugin.chainstore_hset.call_args.kwargs["value"]

  def _worker_error_stop(self, runs=1):
    from extensions.business.cybersec.red_mesh.services.reconciliation import reconcile_workers_from_live
    job = {"job_id": "job-1", "job_status": "RUNNING", "job_pass": 2, "launcher": "launcher-A", "execution_binding": dict(BINDING),
           "workers": {"worker-A": {"start_port": 1, "end_port": 10, "assignment_revision": 3}}}
    live = {"job-1:worker-A": {"job_id": "job-1", "worker_addr": "worker-A", "pass_nr": 2, "assignment_revision_seen": 3,
                               "progress": 50.0, "phase": "failed", "finished": True, "report_cid": None,
                               "error_class": "launch_failed", "updated_at": 100.0}}
    owner, repo = MagicMock(), MagicMock()
    owner.ee_addr, owner.cfg_attestation = "launcher-A", {"PRIVATE_KEY": "0x" + "11" * 32}
    repo.get_job.return_value = job
    owner._get_job_state_repository.return_value = repo
    owner._normalize_job_record.return_value = ("job-1", job)
    written = []
    owner._write_job_record.side_effect = lambda key, specs, context: written.append(json.loads(json.dumps(specs)))
    for _ in range(runs):
      reconcile_workers_from_live(owner, "job-1", live_payloads=live)
    return written[-1]

  def test_each_stop_transition_persists_its_intent_in_the_job_record_write(self):
    for label, stop, status, key in (
        ("soft", lambda: self._monitor_stop("SOFT"), "SCHEDULED_FOR_STOP", "stopped:SOFT:1"),
        ("other caller text", lambda: self._monitor_stop("later"), "SCHEDULED_FOR_STOP", "stopped:UNKNOWN:1"),
        ("hard", lambda: self._monitor_stop("HARD"), "STOPPED", "stopped:HARD:1"),
        ("worker unreachable", self._unreachable_stop, "STOPPED", "stopped:HARD:2"),
        ("live worker_error", self._worker_error_stop, "STOPPED", "stopped:HARD:2")):
      with self.subTest(label):
        persisted = stop()
        self.assertEqual((persisted["job_status"], [i["key"] for i in persisted.get("anchor_intents") or []]), (status, [key]))

  def test_reconciling_a_worker_error_job_twice_records_one_stop_intent(self):
    self.assertEqual([i["key"] for i in self._worker_error_stop(runs=2)["anchor_intents"]], ["stopped:HARD:2"])

  def test_a_stop_is_recorded_beside_a_first_intent_that_is_not_a_dict(self):
    job = _job(anchor_intents=["garbage"])
    scan_events.record_stopped(_owner(), job, stop_type="HARD", pass_nr=1)
    self.assertEqual(job["anchor_intents"][0], "garbage")
    self.assertEqual([i["key"] for i in job["anchor_intents"][1:]], ["stopped:HARD:1"])

  def test_a_malformed_intent_holding_the_stop_key_does_not_hide_the_real_stop(self):
    job = _job(anchor_intents=[{"key": "stopped:HARD:1"}])
    scan_events.record_stopped(_owner(), job, stop_type="HARD", pass_nr=1)
    self.assertEqual(job["anchor_intents"][1]["event_type"], "stopped")

  def test_soft_then_hard_stop_from_one_snapshot_keep_both_intents(self):
    plugin, snapshot = test_api.TestPhase2PassFinalization()._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    snapshot["execution_binding"] = dict(BINDING)
    stored = {"job": json.loads(json.dumps(snapshot))}
    plugin.chainstore_hget.side_effect = lambda **kwargs: json.loads(json.dumps(stored["job"]))

    def write(owner, key, job, context):
      stored["job"] = json.loads(json.dumps(job))
      return job

    with patch.object(control, "_write_job_record", side_effect=write):
      for stop_type in ("SOFT", "HARD"):
        control.stop_monitoring(plugin, snapshot["job_id"], stop_type=stop_type, checked_job=json.loads(json.dumps(snapshot)))
    self.assertEqual((stored["job"]["job_status"], [i["key"] for i in stored["job"]["anchor_intents"]]),
                     ("STOPPED", ["stopped:SOFT:1", "stopped:HARD:1"]))

  def test_a_stop_whose_record_reread_answers_none_is_refused_before_any_side_effect(self):
    plugin, snapshot = test_api.TestPhase2PassFinalization()._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    plugin.chainstore_hget.side_effect = lambda **kwargs: None
    with patch.object(control, "_write_job_record") as write:
      result = control.stop_monitoring(plugin, snapshot["job_id"], stop_type="HARD", checked_job=snapshot)
    self.assertEqual((result["status_code"], write.called), (503, False))

  def test_a_soft_stop_after_a_stored_hard_stop_is_refused_as_terminal(self):
    plugin, snapshot = test_api.TestPhase2PassFinalization()._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    plugin.chainstore_hget.side_effect = lambda **kwargs: dict(snapshot, job_status="STOPPED")
    with patch.object(control, "_write_job_record") as write:
      result = control.stop_monitoring(plugin, snapshot["job_id"], stop_type="SOFT", checked_job=dict(snapshot))
    self.assertEqual((result["error"], write.called), ("job_not_running", False))


class TestStopServedByAnotherNode(unittest.TestCase):
  """Node B serves a stop or a delete of a job node A launched; A and C scan it."""

  A, B, C = "0xai_node1", "0xai_node2", "0xai_node3"

  def _node(self, addr, store, scanning=False):
    owner = _owner(store)
    owner.ee_addr = addr
    owner._normalize_job_record = lambda job_id, raw: (job_id, raw)
    owner._log_audit_event, owner._emit_timeline_event = MagicMock(), MagicMock()
    owner.chainstore_hkeys = lambda hkey: [  # as the store: a deleted field is not listed
      key for key, value in owner.store["cstore"].get(hkey, {}).items() if value is not None]
    owner.model_test_jobs = {}
    owner.scan_jobs, owner._report_uploads, owner._stored_report_cids = {}, {}, {}
    owner.completed_jobs_reports, owner.lst_completed_jobs = {}, []
    if scanning:
      worker = MagicMock()
      worker.thread.is_alive.return_value = True
      worker.stop_event.is_set.return_value = False
      owner.scan_jobs["job-1"] = {"w": worker}
    return owner

  def _nodes(self, **job):
    a = self._node(self.A, None, scanning=True)
    b, c = self._node(self.B, a.store), self._node(self.C, a.store, scanning=True)
    _store_job(a, _job(**{"job_status": "RUNNING", "run_mode": "SINGLEPASS", "job_pass": 1,
                          "workers": {self.A: {"finished": False}, self.C: {"finished": False}}, **job}))
    return a, b, c

  def _poll(self, *owners):
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    for owner in owners:
      plugin_cls._maybe_stop_canceled_jobs(owner)

  def test_stop_delete_and_purge_all_stop_the_workers_of_every_other_node(self):
    def stop_then_purge(b):  # both before A or C polls: they never see STOPPED, only the missing record
      control.stop_monitoring(b, "job-1", "HARD")
      return control.purge_job(b, "job-1")

    for action, deletes in ((lambda b: control.stop_monitoring(b, "job-1", "HARD"), False), (stop_then_purge, True),
                            (lambda b: control.stop_and_delete_job(b, "job-1"), True), (control.purge_all_jobs, True)):
      a, b, c = self._nodes()
      model_worker = MagicMock()  # the same poll stops a model test whose record was deleted
      model_worker.stop_event.is_set.return_value = False
      result = action(b)
      self.assertNotIn("error", result)
      if deletes:
        self.assertEqual((result["status"], JobStateRepository(b).get_job("job-1")), ("success", None))
        c.model_test_jobs = {"job-1": model_worker}
      self._poll(a, c)
      for owner in (a, c):
        owner.scan_jobs["job-1"]["w"].stop.assert_called_once()
      self.assertEqual(model_worker.stop.called, bool(c.model_test_jobs))

  def _scanning_node(self, owner):
    """Make `owner`'s worker one that can publish and close; returns the evidence file it stored while scanning."""
    evidence = owner.add_json({"kind": "redmesh_graybox_evidence"})
    read = owner.chainstore_hget  # a copy per read: what A edits without writing stays on A
    owner.chainstore_hget = lambda hkey, key, **kwargs: json.loads(json.dumps(read(hkey, key)))
    status = {"scan_type": "webapp", "graybox_results": {"443": {"probe": {"findings": [
      {"evidence_artifacts": [{"raw_evidence_cid": evidence}]}]}}}}
    worker = owner.scan_jobs["job-1"]["w"]
    worker.get_status.return_value = status
    worker.state, worker.initial_ports, worker._checkpoint_context = {}, [443], None
    worker.metrics.build.return_value.to_dict.return_value = {}
    owner._get_aggregated_report = lambda reports, worker_cls=None: dict(next(iter(reports.values())))
    owner._redact_report, owner._get_job_config = (lambda report: report), (lambda specs: {})
    owner._count_all_findings, owner._forget_execution_identity = MagicMock(return_value=1), MagicMock()
    owner.global_shmem, owner.log, owner._last_progress_publish = {"location_data": {"ip": "10.0.0.1"}}, MagicMock(), 0
    return evidence

  def _live_rows(self, owner):
    return {key: row for key, row in owner.chainstore_hgetall(hkey="jobs:live").items() if row is not None}

  def test_a_purge_after_a_stop_releases_the_report_another_node_published(self):
    a, b, _ = self._nodes()
    evidence = self._scanning_node(a)
    control.stop_monitoring(b, "job-1", "HARD")
    test_api.TestPhase2PassFinalization()._get_plugin_class()._close_job(a, "job-1", canceled=True)
    report = self._live_rows(b)[f"job-1:{self.A}"]["report_cid"]
    self.assertEqual(control.purge_job(b, "job-1")["status"], "success")
    self.assertLessEqual({report, evidence}, set(b.chainstore_hgetall(hkey="jobs:r1fs_released")))
    self.assertFalse({report, evidence} & set(a.store["r1fs"]))
    self.assertEqual(self._live_rows(b), {})

  def test_a_worker_that_ends_after_the_purge_leaves_no_file_and_no_live_row(self):
    a, b, _ = self._nodes()
    evidence = self._scanning_node(a)
    control.stop_monitoring(b, "job-1", "HARD")
    self.assertEqual(control.purge_job(b, "job-1")["status"], "success")
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    plugin_cls._publish_live_progress(a)  # the periodic publish runs before the poll that stops the worker
    self.assertEqual(self._live_rows(b), {})
    self._poll(a)
    plugin_cls._close_job(a, "job-1", canceled=True)
    self.assertEqual(self._live_rows(b), {})
    self.assertEqual(a.store["r1fs"].get(evidence), None)
    self.assertIn(evidence, a.chainstore_hgetall(hkey="jobs:r1fs_released"))
    self.assertFalse([body for body in a.store["r1fs"].values() if "graybox_results" in body])
    self.assertIsNone(JobStateRepository(b).get_job("job-1"))

  def _plugin_writes(self, owner):
    """Make `owner` store job records through the plugin's writer; returns the plugin class."""
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    owner.__class__ = type("PluginWriterOwner", (FakeOwner,), {"_write_job_record": plugin_cls._write_job_record})
    return plugin_cls

  def test_a_write_that_ends_after_the_purge_does_not_recreate_the_job(self):
    a, b, _ = self._nodes()
    self._plugin_writes(a)

    def slow_soc(owner, job_specs, **kwargs):  # the purge lands while the stop on A is still telling the SOC
      self.assertEqual(control.purge_job(b, "job-1")["status"], "success")
      job_specs["soc_event_status"] = {"last_status": "sent"}

    with patch.object(control, "emit_lifecycle_event", slow_soc):
      control.stop_monitoring(a, "job-1", "HARD")
    self.assertIsNone(JobStateRepository(b).get_job("job-1"))

  def test_a_late_write_does_not_recreate_a_purged_archived_job(self):
    a, b, _ = self._nodes()
    plugin_cls = self._plugin_writes(a)
    repo = JobStateRepository(a)
    repo.put_job("job-1", _job(
      job_status="FINALIZED", run_mode="SINGLEPASS", target="example.com", launcher=self.A,
      job_cid=a.add_json({"job_id": "job-1", "passes": []}), job_config_cid=a.add_json({"target": "example.com"}),
      start_port=1, end_port=443, date_created=1.0, date_completed=2.0))
    stored = dict(repo.get_job("job-1"))
    self.assertNotIn("job_revision", stored)  # the archive stub keeps none
    self.assertIsNotNone(plugin_cls._write_job_record(a, "job-1", dict(stored)))  # an export on a live archived job
    stored = dict(repo.get_job("job-1"))  # rewritten: still a stub without a revision
    self.assertNotIn("job_revision", stored)
    self.assertEqual(control.purge_job(b, "job-1")["status"], "success")
    self.assertIsNone(plugin_cls._write_job_record(a, "job-1", stored))
    self.assertIsNone(repo.get_job("job-1"))

  def test_only_a_stored_copy_of_an_unlisted_job_is_refused(self):
    a, _, _ = self._nodes()
    plugin_cls = self._plugin_writes(a)
    repo = JobStateRepository(a)
    write = lambda job: plugin_cls._write_job_record(a, job["job_id"], job)
    self.assertIsNotNone(write(_job(job_id="job-new", job_status="RUNNING")))  # first write of a launch: not listed yet
    stored = dict(repo.get_job("job-new"))
    read, listing = a.chainstore_hget, a.chainstore_hkeys
    a.chainstore_hget = lambda **kwargs: None  # the record fails to read and stays listed
    self.assertIsNotNone(write(dict(stored)))
    a.chainstore_hkeys = MagicMock(side_effect=RuntimeError("store down"))  # in doubt: written
    self.assertIsNotNone(write(dict(stored)))
    a.chainstore_hget, a.chainstore_hkeys = read, listing
    repo.delete_job("job-new")
    a._log_audit_event.reset_mock()
    self.assertIsNone(write(dict(stored)))
    self.assertIsNone(repo.get_job("job-new"))
    self.assertEqual(a._log_audit_event.call_args.args[0], "stale_write_detected")
    repo.put_job("job-new", stored)  # a restore writes the row back directly; later writes go through again
    self.assertIsNotNone(write(dict(repo.get_job("job-new"))))

  def test_a_purge_during_the_report_upload_leaves_no_file_and_no_live_row(self):
    a, b, _ = self._nodes()
    evidence = self._scanning_node(a)
    control.stop_monitoring(b, "job-1", "HARD")
    add = a.add_json

    def add_json(payload, **kwargs):
      if "graybox_results" in json.dumps(payload):
        self.assertEqual(control.purge_job(b, "job-1")["status"], "success")
      return add(payload, **kwargs)

    a.add_json = add_json
    test_api.TestPhase2PassFinalization()._get_plugin_class()._close_job(a, "job-1", canceled=True)
    self.assertEqual(self._live_rows(b), {})
    self.assertEqual(a.store["r1fs"].get(evidence), None)
    self.assertFalse([body for body in a.store["r1fs"].values() if "graybox_results" in body])

  def test_a_job_record_that_fails_to_read_stops_no_worker(self):
    a, _, _ = self._nodes()
    a.model_test_jobs = {"job-1": MagicMock()}
    a.model_test_jobs["job-1"].stop_event.is_set.return_value = False
    a.chainstore_hget = lambda **kwargs: None  # every read fails: `chainstore_hget` answers None for an error
    self._poll(a)
    a.chainstore_hkeys = MagicMock(side_effect=RuntimeError("store down"))  # and the listing too
    self._poll(a)
    a.scan_jobs["job-1"]["w"].stop.assert_not_called()
    a.model_test_jobs["job-1"].stop.assert_not_called()

  def test_a_hard_stop_leaves_every_scanning_nodes_entry_open_until_its_thread_exits(self):
    from extensions.business.cybersec.red_mesh.services.engagement_stop import overdue_nodes
    for serving in (1, 2):  # B does not scan the job, C does
      nodes = self._nodes()
      control.stop_monitoring(nodes[serving], "job-1", "HARD")
      job = JobStateRepository(nodes[0]).get_job("job-1")
      self.assertEqual((job["job_status"], set(job["workers"])), ("STOPPED", {self.A, self.C}))
      self.assertFalse(any(entry["finished"] for entry in job["workers"].values()))
      job["execution_binding"] = {"participant_order": [self.A, self.C]}
      job["timeline"] = [{"type": "stopped", "meta": {"reason": "engagement_stop_all", "stop_all_at": "1970-01-01T00:00:00+00:00"}}]
      self.assertEqual(overdue_nodes(nodes[0], job), [self.A, self.C])

  def test_a_stop_the_record_did_not_take_tells_no_soc_and_answers_no_success(self):
    for action in (control.stop_monitoring, control.stop_and_delete_job):
      for written in (None, {"job_id": "job-1", "job_status": "FINALIZED"}):  # refused; or the job ended meanwhile
        _, b, _ = self._nodes()
        args = ("HARD",) if action is control.stop_monitoring else ()
        with patch.object(control, "_write_job_record", return_value=written), \
             patch.object(control, "emit_lifecycle_event") as soc:
          result = action(b, "job-1", *args)
        self.assertEqual((result["error"], result["status_code"]), ("unavailable", 503))
        soc.assert_not_called()
        self.assertIsNotNone(JobStateRepository(b).get_job("job-1"))

  def test_every_job_record_writer_stores_from_a_node_that_did_not_launch_the_job(self):
    from extensions.business.cybersec.red_mesh.services import (
      misp_export, opencti_export, rulebook_assessment, stix_export, suricata_correlation, taxii_export)
    plugin_cls = test_api.TestPhase2PassFinalization()._get_plugin_class()
    owner_cls = type("PluginWriterOwner", (FakeOwner,), {"_write_job_record": plugin_cls._write_job_record})
    for module in (control, misp_export, opencti_export, rulebook_assessment, stix_export, suricata_correlation, taxii_export):
      with self.subTest(module=module.__name__):
        owner = owner_cls(addr=self.B)
        owner._log_audit_event = MagicMock()
        _store_job(owner, _job(job_status="RUNNING"))
        job = {**JobStateRepository(owner).get_job("job-1"), "written_by": self.B}
        module._write_job_record(owner, "job-1", job, **({} if module is suricata_correlation else {"context": "test"}))
        self.assertEqual(JobStateRepository(owner).get_job("job-1").get("written_by"), self.B)


class TestSweepIsolation(unittest.TestCase):
  """RM-335 R8: one bad job, intent or signed row is skipped (or dropped, D3); the sweep goes on to the next."""

  def test_an_unparseable_binding_and_a_job_write_that_raises_do_not_stop_the_next_job(self):
    owner = _owner()
    for job_id, binding in (("job-0", "not a binding"), ("job-1", dict(BINDING)), ("job-2", dict(BINDING))):
      job = _job(job_id=job_id)
      scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
      job["execution_binding"] = binding
      _store_job(owner, job)
    owner.hset_raises = ["job-1"]  # the job-record write of job-1 times out
    scan_events.sweep(owner)
    self.assertEqual(len(_anchors(owner, "job-2")), 1)

  def test_a_stopped_intent_without_a_pass_does_not_block_the_next_intent(self):
    owner = _owner()
    job = _job()
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    broken = {"key": "stopped:HARD:0", "event_type": "stopped", "stop_type": "HARD"}  # no pass_nr
    job["anchor_intents"] = [broken, *job["anchor_intents"]]
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 1)
    self.assertEqual(_stored_intents(owner), [broken])

  def test_a_malformed_first_intent_is_dropped_an_unknown_kind_kept_and_the_valid_one_anchored(self):
    owner = _owner()
    job = _job()
    scan_events.record_stopped(owner, job, stop_type="HARD", pass_nr=1)
    future = {"key": "future:1", "event_type": "future"}
    job["anchor_intents"] = ["junk", {"key": 1, "event_type": "stopped"}, future, *job["anchor_intents"]]
    _store_job(owner, job)
    self.assertEqual(scan_events.sweep(owner), 1)
    self.assertEqual(len(_anchors(owner)), 1)
    self.assertEqual(_stored_intents(owner), [future])

  def test_a_malformed_first_signed_row_does_not_stop_the_signed_sweep(self):
    owner = _owner()
    _store_job(owner, _job(job_status="FINALIZED"))
    _signed(owner, job_id="job-0", tenant_id=["bad"])
    _signed(owner)
    self.assertEqual(scan_events.signed_sweep(owner), 1)
    self.assertEqual(len(_anchors(owner, "job-1:1:1")), 1)
