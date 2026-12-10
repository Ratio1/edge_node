"""RM-291 phase 5: audit segment compaction in R1FS. Same fakes as test_audit_checkpoint: an in-memory CStore, a fake
registry chain and (here) a fake R1FS. No call reaches a real service."""
import copy
import hashlib
import json
import unittest
from datetime import timedelta
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.services import audit_checkpoint as ac
from extensions.business.cybersec.red_mesh.services import audit_chain_verify as acv
from extensions.business.cybersec.red_mesh.services import audit_compaction as compaction
from extensions.business.cybersec.red_mesh.services import engagement_anchor as ea
from extensions.business.cybersec.red_mesh.services.audit_export import ExportRefused, export_chain
from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
from extensions.business.cybersec.red_mesh.tenancy import audit_segments
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.adapters import cstore_audit
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import AUDIT_LOCK, entry_hash, new_body
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError, TenantStoreError

from .test_audit_checkpoint import NAMESPACE, PluginCase, T0, CheckpointCase  # noqa: F401


class FakeR1fs:
  """`add_json` and `get_json` as R1FS has them: a miss reads None, a CID carries a nonce (one document uploaded twice
has two CIDs). It has no `get_file`: a read that reached for one would fail."""

  def __init__(self):
    self.docs, self.adds, self.down, self.on_add = {}, 0, False, None
    self.reads, self.timeouts, self.relay = 0, [], True
    self.secrets = {}  # cid -> the secret it was encrypted with; a read with another secret returns nothing

  def add_json(self, payload, show_logs=False, secret=None):
    if self.on_add:
      self.on_add()
    if self.down:
      raise ConnectionError("r1fs down")
    self.adds += 1
    text = json.dumps(payload, sort_keys=True)
    cid = "Qm" + hashlib.sha256(f"{self.adds}{text}".encode()).hexdigest()[:40]
    self.docs[cid] = json.loads(text)
    self.secrets[cid] = secret
    return cid

  def get_upload_status(self, cid):
    return {"relay_published": self.relay, "relay_status": "published" if self.relay else "queued"}

  def get_json(self, cid, secret=None, timeout=None):
    self.reads += 1
    self.timeouts.append(timeout)
    if self.down:
      raise ConnectionError("r1fs down")
    if cid in self.secrets and self.secrets[cid] != secret:
      return None
    return copy.deepcopy(self.docs.get(cid))


class CompactionCase(CheckpointCase):
  """70 entries, a checkpoint per 10, every range anchored and verified; segments of 20 entries."""

  def setUp(self):
    super().setUp()
    self.r1fs = FakeR1fs()
    self.host.r1fs = self.r1fs
    self.host.cfg_redmesh_secret_store_key = "segment-key-0001"  # a dedicated deployment key
    self.host.cfg_redmesh_secret_store_key_version = "v1"
    self.clock = [1000.0]
    self.host.time = lambda: self.clock[0]
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.add(70)
    for minute in range(4):
      self.sweep(minutes=minute)
    self.assertEqual([row["status"] for row in self.rows()], ["verified"] * 7)
    self.snapshot = [self.audit.raw_entry(seq) for seq in range(1, 71)]

  def compact(self, size=20, audit=None, sweeps=4, settle=True, **kwargs):
    """`sweeps` runs of the compactor (one segment is written per sweep, one is acted on once it has settled), the clock
    moved past the settle time before each one after the first unless `settle` is False."""
    audit = audit or self.audit
    written = 0
    with patch.object(audit_segments, "SEGMENT_ENTRIES", size):
      for sweep in range(sweeps):
        if sweep and settle:
          self.clock[0] += audit_segments.SEGMENT_SETTLE_SECONDS + 1
        written += compaction.compact_due(self.host, self.store, audit, **kwargs)
    return written

  def fresh(self):
    return CstoreAuditStore(self.host, NAMESPACE)

  def in_cstore(self, seq):
    return self.mem.fields.get((self.audit.chain_key, f"{seq:012d}")) is not None

  def records(self):
    return self.fresh().segments()

  def held(self):
    """The compactor's sweep state for the namespace (`compact_due`)."""
    return self.host.__dict__.setdefault("_audit_segment_held", {}).setdefault(NAMESPACE, {"partial": {}, "cleaned": None, "confirmed": {}})


class TestCompaction(CompactionCase):
  def test_the_segment_size_is_a_code_constant_of_500_entries_and_no_setting(self):
    self.assertEqual(audit_segments.SEGMENT_ENTRIES, 500)
    self.host.cfg_attestation["AUDIT_SEGMENT_ENTRIES"] = 20  # a node's config cannot change the layout
    self.assertNotIn("AUDIT_SEGMENT_ENTRIES", get_attestation_config(self.host))

  def test_whole_verified_checkpoint_ranges_move_to_segments_and_the_tail_stays(self):
    self.compact()
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()], [(1, 20), (21, 40), (41, 60)])
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 61)))
    self.assertTrue(all(self.in_cstore(seq) for seq in range(61, 71)))  # 61-70 is below the segment size

  def test_the_segment_is_one_r1fs_document_of_the_stored_entries_and_its_record_names_it(self):
    self.compact()
    first = self.records()[0]
    document = self.r1fs.docs[first["cid"]]
    self.assertEqual(document["entries"], self.snapshot[:20])  # unchanged and in seq order
    self.assertEqual(first["last_entry_hash"], self.snapshot[19]["entry_hash"])
    self.assertEqual(first["checkpoint_key"], f"{20:012d}")
    self.assertEqual([row["seq_to"] for row in first["checkpoints"]], [10, 20])
    self.assertEqual(first["first_occurred_at"], self.snapshot[0]["occurred_at"])

  def test_only_verified_ranges_compact(self):
    row = self.row(30)  # 21-30 is not verified: the segment 21-40 must wait
    self.mem.fields[self.store._location("audit_checkpoint", (NAMESPACE, f"{30:012d}"))] = {**row, "status": "submitted"}
    self.compact()
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()], [(1, 20)])
    self.assertTrue(all(self.in_cstore(seq) for seq in range(21, 71)))

  def test_nothing_compacts_before_a_full_segment_of_verified_ranges_exists(self):
    self.compact(size=100)
    self.assertEqual(self.records(), [])
    self.assertEqual(self.r1fs.adds, 0)

  def test_the_two_newest_entries_never_leave_cstore(self):
    self.compact(size=10)  # the head is 70: a segment ending at 69 or 70 would take the entries an append links to
    self.compact(size=10)
    self.assertEqual(self.records()[-1]["seq_to"], 60)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(61, 71)))

  def test_checkpoint_rows_fold_into_the_segment_record_and_stay_readable(self):
    before = {ids: row for ids, row in self.store.list_audit_checkpoints(NAMESPACE)[0].items()}
    self.compact()
    live = [key for (hkey, key) in self.mem.fields if "audit-checkpoints" in hkey and self.mem.fields[(hkey, key)] is not None]
    self.assertEqual(len(live), 1)  # only 61-70 is left in the checkpoint hkey
    rows, invalid = self.store.list_audit_checkpoints(NAMESPACE)
    self.assertEqual((rows, invalid), (before, []))  # the same rows, no tombstone counted as invalid
    self.assertEqual(self.store.get("audit_checkpoint", NAMESPACE, f"{20:012d}"), before[(NAMESPACE, f"{20:012d}")])

  def test_the_sweep_leaves_folded_rows_out_of_its_window(self):
    self.compact()
    recent = self.store.list_audit_checkpoints(NAMESPACE, recent=50)[0]
    self.assertEqual([ids[1] for ids in recent], [f"{70:012d}"])

  def test_the_tenant_index_points_at_the_segment(self):
    self.compact()
    index = self.audit._tenant_key("tenant-x")
    values = {key: self.mem.fields[(index, key)] for (hkey, key) in list(self.mem.fields) if hkey == index}
    self.assertEqual(values[f"{1:012d}"], {"segment": 20})
    self.assertEqual(values[f"{61:012d}"], 61)  # the tail is indexed as before

  def test_the_next_checkpoint_continues_after_the_folded_rows(self):
    self.compact()
    self.add(25)
    cut = ac.cut_due(self.host, self.store, self.fresh(), now=T0 + timedelta(minutes=10))
    self.assertEqual(cut, [80, 90])

  def test_a_segment_is_compacted_once_when_the_sweep_runs_it_again(self):
    self.compact()
    adds = self.r1fs.adds
    self.compact()
    self.assertEqual((self.r1fs.adds, len(self.records())), (adds, 3))


class TestReadsAcrossSegments(CompactionCase):
  def tenant_page(self, audit):
    return audit.list(tenant_id="tenant-x", limit=500)

  def test_a_page_reads_the_same_before_and_after_compaction(self):
    before = (self.audit.list(limit=500), self.tenant_page(self.audit), self.audit.list(action="settings_changed", cursor=15, limit=30))
    self.compact()
    audit = self.fresh()
    after = (audit.list(limit=500), self.tenant_page(audit), audit.list(action="settings_changed", cursor=15, limit=30))
    self.assertEqual(after, before)
    self.assertEqual(len(before[0]["entries"]), 70)

  def test_verify_and_export_read_the_same_before_and_after_compaction(self):
    def verify(audit):
      for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
        self.host.__dict__.pop(name, None)
      result = acv.verify_chain(self.host, self.store, audit)
      return {key: value for key, value in result.items() if key not in ("checked_at", "segments")}
    def export(audit):
      return {key: value for key, value in export_chain(self.host, self.store, audit, seq_from=1, seq_to=40).items() if key != "exported_at"}
    before = (verify(self.audit), export(self.audit))
    self.assertTrue(before[0]["ok"])
    self.compact()
    audit = self.fresh()
    self.assertEqual((verify(audit), export(audit)), before)

  def test_an_unreachable_segment_reads_unavailable_for_its_range_and_breaks_nothing(self):
    self.compact()
    self.r1fs.down = True
    audit = self.fresh()
    page = audit.list(limit=500)
    self.assertEqual([entry["seq"] for entry in page["entries"]], list(range(61, 71)))
    self.assertEqual([(r["seq_from"], r["seq_to"], r["reason"]) for r in page["unavailable"]],
                     [(1, 20, "segment_unavailable"), (21, 40, "segment_unavailable"), (41, 60, "segment_unavailable")])
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertIsNone(result["break"])  # the tail still verifies against the segment's last hash, and breaks nothing
    self.assertEqual((result["ok"], result["status"]), (False, "partial"))  # but unread data is never `ok`
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in result["unavailable_segments"]], [(1, 20), (21, 40), (41, 60)])
    with self.assertRaises(ExportRefused) as refused:
      export_chain(self.host, self.store, self.fresh(), seq_from=1, seq_to=40)
    self.assertEqual((refused.exception.status_code, refused.exception.error), (503, "segment_unavailable"))

  def test_a_tenant_view_names_no_foreign_range_of_an_unavailable_segment(self):
    self.compact()
    self.r1fs.down = True
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    result = acv.verify_chain(self.host, self.store, self.fresh(), tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["status"]), (False, "partial"))
    self.assertTrue(result["unavailable_segments"])
    self.assertTrue(all(set(item) == {"reason"} for item in result["unavailable_segments"]))

  def test_the_tail_is_still_checked_when_a_segment_is_unreachable(self):
    self.compact()
    self.r1fs.down = True
    entry = self.audit.raw_entry(65)
    self.mem.fields[(self.audit.chain_key, f"{65:012d}")] = {**entry, "object": {"kind": "tenant", "id": "forged"}}
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"]["seq"], 65)

  def test_a_segment_whose_content_does_not_match_its_record_is_a_break(self):
    self.compact()
    record = self.records()[1]
    document = self.r1fs.docs[record["cid"]]
    document["entries"][3]["object"] = {"kind": "tenant", "id": "forged"}
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"], {"kind": "segment", "seq_from": 21, "seq_to": 40, "reason": "segment_mismatch"})

  def test_a_replaced_segment_with_another_last_entry_is_a_break_too(self):
    self.compact()
    record = self.records()[0]
    self.r1fs.docs[record["cid"]]["entries"] = self.r1fs.docs[record["cid"]]["entries"][:-1]
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertEqual(result["break"]["reason"], "segment_mismatch")
    self.assertEqual(self.fresh().list(limit=500)["unavailable"][0]["reason"], "segment_mismatch")  # never shown as entries


  def test_an_export_of_a_mismatched_segment_is_refused_as_such(self):
    self.compact()
    record = self.records()[0]
    self.r1fs.docs[record["cid"]]["entries"][0]["object"] = {"kind": "tenant", "id": "forged"}
    with self.assertRaises(ExportRefused) as refused:
      export_chain(self.host, self.store, self.fresh(), seq_from=1, seq_to=20)
    self.assertEqual((refused.exception.status_code, refused.exception.error), (409, "segment_mismatch"))


class TestFailures(CompactionCase):
  def test_an_unreachable_r1fs_keeps_the_entries_in_cstore_and_blocks_no_append(self):
    self.r1fs.down = True
    self.compact()
    self.assertEqual(self.records(), [])
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 71)))
    self.add(1)  # an append is not held up
    self.assertEqual(self.audit.head()[0], 71)

  def test_a_failed_read_back_keeps_the_entries_and_writes_no_record(self):
    with patch.object(self.r1fs, "get_json", return_value={"entries": []}):
      self.compact()
    self.assertEqual(self.records(), [])
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 71)))

  def test_a_tampered_entry_is_never_compacted(self):
    entry = self.audit.raw_entry(5)
    self.mem.fields[(self.audit.chain_key, f"{5:012d}")] = {**entry, "object": {"kind": "tenant", "id": "forged"}}
    self.compact()
    self.assertEqual(self.records(), [])  # the first segment holds entry 5; the later ones wait behind it
    self.assertTrue(self.in_cstore(5))

  def test_the_audit_lock_is_held_only_around_the_field_removal(self):
    held = []
    self.r1fs.on_add = lambda: held.append(AUDIT_LOCK._is_owned())
    removals = []
    real = self.mem.chainstore_hset

    def hset(*, hkey, key, value):
      if hkey == self.audit.chain_key and value is None:
        removals.append(AUDIT_LOCK._is_owned())
      return real(hkey=hkey, key=key, value=value)
    self.host.chainstore_hset = hset
    self.compact()
    self.assertEqual(set(held), {False})
    self.assertEqual(set(removals), {True})
    self.assertEqual(len(removals), 60)

  def stop_after_removals(self, count):
    """A `spent` that turns true once `count` entry fields have been removed from the chain hkey."""
    removed = []
    real = self.mem.chainstore_hset

    def hset(*, hkey, key, value):
      if hkey == self.audit.chain_key and value is None:
        removed.append(key)
      return real(hkey=hkey, key=key, value=value)
    self.host.chainstore_hset = hset
    return lambda: len(removed) >= count

  def test_an_interrupted_removal_resumes_and_the_entries_read_throughout(self):
    self.compact(spent=self.stop_after_removals(5))  # stops inside the first segment
    self.assertEqual([entry["seq"] for entry in self.fresh().list(limit=500)["entries"]], list(range(1, 71)))
    self.compact()
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 61)))
    self.assertEqual(len(self.records()), 3)

  def test_a_slot_still_in_cstore_reads_from_cstore_while_r1fs_is_down(self):  # ruling 9
    self.compact(spent=self.stop_after_removals(5))  # 1-5 are gone from CStore, 6-70 are not
    self.r1fs.down = True
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    audit = self.fresh()
    page = audit.list(limit=500)
    self.assertEqual([entry["seq"] for entry in page["entries"]], list(range(6, 71)))
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in page["unavailable"]][:1], [(1, 5)])
    result = acv.verify_chain(self.host, self.store, audit)
    self.assertIsNone(result["break"])  # a slot in CStore is read from CStore, a break there would show
    self.assertEqual(result["status"], "partial")
    self.assertEqual(export_chain(self.host, self.store, audit, seq_from=11, seq_to=20)["entries"][0]["seq"], 11)
    with self.assertRaises(ExportRefused):
      export_chain(self.host, self.store, audit, seq_from=1, seq_to=10)  # the removed slots are the segment's alone

  def test_a_verified_row_whose_entries_left_cstore_keeps_its_state_while_r1fs_is_down(self):
    """A live verified row over a compacted range: an unreadable segment is unavailable, never a digest mismatch."""
    with patch.object(self.store, "drop_folded_audit_checkpoints", lambda *args, **kwargs: None):
      self.compact()  # 1-60 leave CStore, their rows stay live
    self.assertFalse(self.in_cstore(5))
    before, reads = self.row(10), self.r1fs.reads
    self.r1fs.down = True
    ea.sweep(self.host, self.store, now=T0 + timedelta(hours=7), audit=self.fresh())  # past the re-read interval
    self.assertEqual(self.r1fs.reads, reads)  # the sweep before a launch reads no segment
    self.assertEqual((self.row(10)["status"], self.row(10).get("reason")), ("verified", None))
    self.assertEqual(self.row(10), before)  # no status, reason or stamp change


class TestTwoNodes(CompactionCase):
  def test_two_nodes_compact_one_range_once(self):
    node_a, node_b = self.fresh(), self.fresh()
    self.compact(audit=node_a)
    self.compact(audit=node_b)
    self.assertEqual(self.r1fs.adds, 3)  # one document per segment, not per node
    self.assertEqual(len(self.records()), 3)


class TestRemovalModel(CompactionCase):
  """RM-291 phase 5 fix round 2: write, settle, remove only what equals the archive, a conflict stops."""

  def clear_caches(self):
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)

  def verify(self, audit=None, **kwargs):
    self.clear_caches()
    return acv.verify_chain(self.host, self.store, audit or self.fresh(), **kwargs)

  def put_record(self, record):
    self.mem.fields[(self.audit.segment_key, audit_segments.segment_field(record["seq_to"]))] = record

  def rewrite_segment(self, index, prev, change=False):
    """Segment `index` as a forger would serve it: its first entry linked to `prev`, every hash after it recomputed, the
    record and its last folded row following; the document matches the record."""
    record = self.records()[index]
    document = copy.deepcopy(self.r1fs.docs[record["cid"]])
    link = prev
    if change:
      document["entries"][-1]["object"] = {"kind": "tenant", "id": "forged"}  # the last: only the segment's end changes
    for entry in document["entries"]:
      entry["prev_hash"] = link
      entry["entry_hash"] = entry_hash({key: value for key, value in entry.items() if key not in ("prev_hash", "entry_hash")}, link)
      link = entry["entry_hash"]
    cid = f"QmForged{index}"
    self.r1fs.docs[cid] = document
    checkpoints = copy.deepcopy(record["checkpoints"])
    checkpoints[-1]["root_hash"] = link
    self.put_record({**record, "cid": cid, "prev_hash": prev, "last_entry_hash": link, "checkpoints": checkpoints})
    return link

  # settle
  def test_nothing_derived_from_a_record_happens_before_it_settles(self):
    self.compact(sweeps=1)
    self.assertEqual(len(self.records()), 1)
    self.compact(sweeps=2, settle=False)  # the same day: the record has been seen identical, but not 24 h apart
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 71)))
    self.assertEqual(self.audit._get(self.audit._tenant_key("tenant-x"), f"{1:012d}"), 1)  # no pointer either
    self.assertEqual(len(self.row_keys()), 7)
    self.clock[0] += audit_segments.SEGMENT_SETTLE_SECONDS + 1  # 24 h on
    self.compact(sweeps=1, settle=False)
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 21)))

  def row_keys(self):
    return [key for (hkey, key), value in self.mem.fields.items() if "audit-checkpoints" in hkey and value is not None]

  def test_a_record_write_that_timed_out_never_folds_or_removes_before_it_settles(self):
    real = self.mem.chainstore_hset

    def timed_out(*, hkey, key, value):
      real(hkey=hkey, key=key, value=value)  # the value exists on this node only
      return False if hkey == self.audit.segment_key else True
    self.host.chainstore_hset = timed_out
    self.compact(sweeps=3, settle=False)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 71)))
    self.assertEqual(len(self.row_keys()), 7)

  def test_two_different_records_at_one_key_stop_removal(self):
    self.compact(sweeps=1)
    record = self.records()[0]
    self.r1fs.docs["QmOther"] = copy.deepcopy(self.r1fs.docs[record["cid"]])
    self.put_record({**record, "cid": "QmOther"})  # another node's record for the same range
    self.compact(sweeps=3)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 21)))  # the conflicting range stays whole
    self.put_record(record)  # even once it reads as the first again
    self.compact(sweeps=2)
    self.assertTrue(self.in_cstore(1))

  def test_a_record_that_overlaps_another_stops_all_removal(self):
    self.compact(sweeps=2)
    first = self.records()[0]
    self.put_record({**first, "seq_from": 5, "seq_to": 25, "checkpoint_key": f"{25:012d}"})  # overlaps; no longer a clean layout
    self.compact(sweeps=2)
    self.assertTrue(self.in_cstore(21))

  # equal to the archive
  def test_a_live_entry_changed_between_sweeps_is_kept_and_reported(self):
    self.compact(sweeps=1)
    entry = self.audit.raw_entry(5)
    self.mem.fields[(self.audit.chain_key, f"{5:012d}")] = {**entry, "object": {"kind": "tenant", "id": "forged"}}
    self.compact(sweeps=2)
    self.assertTrue(self.in_cstore(5))  # kept
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 5)))  # those that equal the archive left
    self.assertEqual(self.mem.fields[(self.audit.chain_key, f"{5:012d}")]["object"]["id"], "forged")
    result = self.verify()
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"], {"kind": "segment", "seq_from": 1, "seq_to": 20, "seq": 5, "reason": "segment_mismatch"})

  def test_a_healthy_recheck_inside_the_settle_window_does_not_stop_compaction(self):
    self.compact(sweeps=1)
    before = self.row(10)["checked_at"]
    self.sweep(hours=7)  # past ANCHOR_REREAD_SECONDS: every verified row is read back and re-stamped `checked_at`
    self.assertNotEqual(self.row(10)["checked_at"], before)
    self.compact(sweeps=3)
    self.assertFalse(self.in_cstore(5))
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()][:2], [(1, 20), (21, 40)])

  def test_a_recheck_during_the_upload_does_not_fail_the_sweep_and_a_changed_root_does(self):
    key = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))
    kept, real = self.mem.fields[key], self.r1fs.get_json
    for field, value, written in (("root_hash", "ab" * 32, []), ("checked_at", "2099-01-01T00:00:00+00:00", [(1, 20)])):
      with self.subTest(field=field):
        def get_json(cid, secret=None, timeout=None):  # the read-back: after the group was read, before the rereads
          self.mem.fields[key] = {**kept, field: value}
          return real(cid, secret=secret, timeout=timeout)
        with patch.object(self.r1fs, "get_json", get_json):
          self.compact(sweeps=1)
        self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()], written)
        self.mem.fields[key] = kept

  def test_a_changed_compared_field_of_a_verified_row_is_a_conflict(self):
    self.compact(sweeps=1)
    key = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))
    for field, value in (("root_hash", "ab" * 32), ("tx_hash", "0x" + "cd" * 32), ("block", 1)):
      with self.subTest(field=field):
        kept = self.mem.fields[key]
        self.mem.fields[key] = {**kept, field: value}
        self.assertEqual(self.row(10)[field], value)  # still a valid row: the conflict is the comparison, not validation
        with self.assertRaises(cstore_audit.AuditConflict):
          self.store.check_folded_audit_checkpoints(NAMESPACE, self.records()[:1])
        self.mem.fields[key] = kept

  def test_a_checkpoint_row_that_is_not_the_folded_copy_is_never_deleted(self):
    self.compact(sweeps=1)
    key = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))
    changed = {**self.row(10), "status": "failed", "reason": "confirmation_lost"}
    self.mem.fields[key] = changed
    self.compact(sweeps=3)
    self.assertEqual(self.mem.fields[key], changed)
    self.assertEqual(self.row(10), changed)

  def test_a_checkpoint_row_written_between_the_read_and_the_delete_is_not_deleted(self):
    self.compact(sweeps=1)
    key = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))
    changed = {**self.row(10), "status": "failed", "reason": "confirmation_lost"}
    real = self.mem.chainstore_hget
    state = {"reads": 0}

    def hget(*, hkey, key):  # the peer's write lands after the listing, before the row is read again for the delete
      value = real(hkey=hkey, key=key)
      if (hkey, key) == self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}")):
        state["reads"] += 1
        if state["reads"] == 2:
          self.mem.fields[(hkey, key)] = changed
      return value
    self.host.chainstore_hget = hget
    self.store._owner.chainstore_hget = hget
    self.compact(sweeps=2)
    self.assertEqual(self.mem.fields[key], changed)

  # verify
  def test_a_warm_verify_result_is_not_returned_while_a_segment_cannot_be_read(self):
    self.compact()
    first = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertTrue(first["ok"])
    self.r1fs.down = True  # same head, same records: only R1FS changed
    second = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertEqual((second["ok"], second["status"]), (False, "partial"))

  def test_the_cache_key_covers_every_field_of_every_record(self):
    self.compact()
    self.assertTrue(acv.verify_chain(self.host, self.store, self.fresh())["ok"])
    record = self.records()[1]
    with patch.object(acv, "_walk", wraps=acv._walk) as walk:
      acv.verify_chain(self.host, self.store, self.fresh())
      self.assertEqual(walk.call_count, 0)  # the same records: a cache hit
      self.put_record({**record, "compacted_at": "2030-01-01T00:00:00+00:00"})  # a field nothing reads
      acv.verify_chain(self.host, self.store, self.fresh())
      self.assertEqual(walk.call_count, 1)  # still another key
    self.put_record({**record, "prev_hash": "ab" * 32})  # only the link changes
    second = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertFalse(second["ok"])

  def test_an_outage_with_a_revoked_interior_receipt_is_not_ok_and_covers_nothing_through_the_segment(self):
    self.compact()
    self.r1fs.down = True
    verified = {row["seq_to"]: "verified" for row in self.rows()}
    with patch.object(acv, "read_chain_checks", return_value=(verified, "checked", 0)):
      result = self.verify()
    self.assertEqual((result["ok"], result["status"]), (False, "partial"))
    self.assertEqual(result["anchored_through"], 0)  # coverage stops before the first segment it could not read
    revoked = {**verified, 10: "reverted"}  # a receipt inside the unread segment 1-20
    with patch.object(acv, "read_chain_checks", return_value=(revoked, "checked", 0)):
      result = self.verify()
    self.assertEqual(result["break"], {"kind": "checkpoint", "seq_to": 10, "reason": "reverted"})

  def test_a_forged_record_with_a_matching_rewritten_document_over_an_outage_is_not_ok(self):
    self.compact()
    self.rewrite_segment(1, "ab" * 32)  # 21-40 re-linked to a hash that is not entry 20's, the document matches the record
    self.r1fs.docs.pop(self.records()[2]["cid"])  # the next segment cannot be read; no receipt is read either
    with patch.object(acv, "read_chain_checks", return_value=({}, "not_checked", 0)):
      result = self.verify()
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"]["reason"], "link")  # the forged segment's first entry does not link to entry 20

  def test_a_valid_record_whose_link_into_an_unread_segment_is_wrong_is_a_break_in_the_gap_traversal(self):
    self.compact()
    forged_end = self.rewrite_segment(1, self.records()[0]["last_entry_hash"], change=True)  # a valid segment 21-40, another last hash
    self.assertNotEqual(forged_end, self.snapshot[39]["entry_hash"])
    self.r1fs.docs.pop(self.records()[2]["cid"])  # 41-60 unread: its record's prev_hash is no longer the hash carried in
    with patch.object(acv, "read_chain_checks", return_value=({}, "not_checked", 0)):
      result = self.verify()
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"], {"kind": "segment", "seq_from": 41, "seq_to": 60, "reason": "segment_link"})

  def test_a_record_whose_end_hash_is_not_the_next_live_entrys_link_is_a_break(self):
    self.compact()
    self.r1fs.down = True
    record = self.records()[2]
    checkpoints = copy.deepcopy(record["checkpoints"])
    checkpoints[-1]["root_hash"] = "cd" * 32
    self.put_record({**record, "last_entry_hash": "cd" * 32, "checkpoints": checkpoints})  # a valid record, another end
    result = self.verify()
    self.assertFalse(result["ok"])
    self.assertIsNotNone(result["break"])

  # replay and failure resolution read indexes only
  def replay_body(self, seq):
    entry = self.audit.raw_entry(seq)
    return {key: entry[key] for key in ("tenant_id", "actor", "action", "object", "outcome", "request_id", "payload_hash", "occurred_at")}

  def test_a_replay_of_a_compacted_request_reads_no_entry_body_and_fails_closed(self):
    body = self.replay_body(5)
    self.compact()
    reads = self.r1fs.reads
    with self.assertRaises(AuditStoreError):
      self.fresh().append(body)  # never a second entry for the same request, never an R1FS read
    with self.assertRaises(AuditStoreError):
      self.fresh().lookup_decision(body)
    self.assertEqual((self.r1fs.reads, self.audit.head()[0]), (reads, 70))
    self.add(1)  # another request is not held up
    self.assertEqual(self.audit.head()[0], 71)

  def test_a_failure_entry_whose_index_was_not_written_is_recovered_though_its_parent_is_compacted(self):
    parent = self.audit.raw_entry(5)
    failure = new_body(tenant_id=parent["tenant_id"], actor=parent["actor"], action=parent["action"] + "_failed",
                       object_kind=parent["object"]["kind"], object_id=parent["object"]["id"], outcome="failed",
                       reason="boom", occurred_at=parent["occurred_at"] + 1) | {"ref_seq": 5}
    self.audit.append(failure)
    self.assertEqual(self.audit.head()[0], 71)
    ref = (self.audit.request_key, "ref:5")
    self.assertEqual(self.mem.fields[ref], 71)
    self.mem.fields[ref] = None  # the crash: the slot is written, the reference index and the head are not
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 70, "entry_hash": self.snapshot[69]["entry_hash"]}
    self.compact()
    self.assertFalse(self.in_cstore(5))
    reads = self.r1fs.reads
    self.add(1)  # an unrelated append: the orphan is committed as the failure it is, and its index rebuilt
    self.assertEqual(self.mem.fields[ref], 71)
    self.assertEqual(self.audit.head()[0], 72)
    self.assertEqual(self.r1fs.reads, reads)

  # budget
  def test_the_budget_is_checked_before_the_enumeration_and_before_the_cleanup(self):
    with patch.object(self.store, "list_audit_checkpoints", wraps=self.store.list_audit_checkpoints) as listing, \
         patch.object(self.audit, "segments", wraps=self.audit.segments) as records:
      self.compact(sweeps=1, spent=lambda: True)
    listing.assert_not_called()
    records.assert_not_called()  # not even the enumeration of the records starts
    self.assertEqual(self.r1fs.adds, 0)
    self.compact(sweeps=1)  # the record is written
    spent = self.stop_after_removals(20)
    with patch.object(self.store, "drop_folded_audit_checkpoints", wraps=self.store.drop_folded_audit_checkpoints) as fold:
      self.compact(sweeps=1, spent=spent)  # settled; the 20 removals end the budget
    fold.assert_not_called()
    self.assertEqual(len(self.row_keys()), 7)

  def stop_after_removals(self, count):
    removed = []
    real = self.mem.chainstore_hset

    def hset(*, hkey, key, value):
      if hkey == self.audit.chain_key and value is None:
        removed.append(key)
      return real(hkey=hkey, key=key, value=value)
    self.host.chainstore_hset = hset
    return lambda: len(removed) >= count

  def test_r1fs_reads_get_the_remaining_budget_as_their_timeout(self):
    self.compact(sweeps=2, left=lambda: 7.5)
    self.assertEqual(set(self.r1fs.timeouts), {7.5})
    self.assertGreater(len(self.r1fs.timeouts), 0)

  def test_one_segment_is_uploaded_per_sweep(self):
    self.compact(sweeps=1)
    self.assertEqual(self.r1fs.adds, 1)

  # reads
  def test_a_segment_is_read_without_get_file_and_unparseable_content_reads_unavailable(self):
    self.compact()
    self.r1fs.get_file = lambda *args, **kwargs: self.fail("the SDK file read must not be used")
    audit = self.fresh()
    self.assertEqual([audit.segment_entries(record)[0] for record in audit.segments()], ["ok"] * 3)
    with patch.object(self.r1fs, "get_json", return_value=None):  # what the SDK returns for bytes that are not JSON
      self.assertEqual(self.fresh().segment_entries(self.records()[0])[0], "unavailable")

  def test_unavailable_slots_count_against_the_page_scan_and_only_removed_slots_are_reported(self):
    self.compact(spent=self.stop_after_removals(5))  # 1-5 removed, 6-20 live
    self.r1fs.down = True
    page = self.fresh().list(limit=500)
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in page["unavailable"]][:1], [(1, 5)])
    self.r1fs.down = False
    self.compact(sweeps=3)  # the rest of the segments go
    self.r1fs.down = True
    with patch.object(type(self.audit), "PAGE_SCAN", 10):
      page = self.fresh().list(limit=500)
    self.assertEqual(page["next_cursor"], 10)  # ten removed slots ended the page
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in page["unavailable"]], [(1, 10)])

  # export
  def test_an_export_from_above_the_chain_top_is_refused_and_moves_nothing(self):
    head = self.audit.head()
    with self.assertRaises(ExportRefused) as refused:
      export_chain(self.host, self.store, self.audit, seq_from=71)
    self.assertEqual((refused.exception.status_code, refused.exception.error), (400, "invalid_range"))
    self.assertEqual(self.audit.head(), head)

  def test_two_uploads_of_one_range_leave_one_record_and_one_removal(self):
    winner = self.fresh()
    losing = {}

    def lose():
      self.r1fs.on_add = None
      with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
        compaction.compact_due(self.host, self.store, winner, spent=lambda: False)  # the other node writes its record first
      losing["cids"] = [r["cid"] for r in winner.segments()]
    self.r1fs.on_add = lose
    self.compact(audit=self.fresh())
    records = self.records()
    self.assertEqual(records[0]["cid"], losing["cids"][0])  # the record in force, not the loser's CID
    self.assertGreater(self.r1fs.adds, 3)  # the loser did upload its copy
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 61)))


class TestFixRound3(CompactionCase):
  """RM-291 phase 5 fix round 3: no orphan uploads, bounded reads, uploader publication, cheap scans."""

  def clear_caches(self):
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)

  def blocking_r1fs(self, seconds):
    """R1FS reads that each take `seconds` of the store's clock; returns the clock."""
    wall = [0.0]
    real = self.r1fs.get_json

    def get_json(cid, secret=None, timeout=None):
      wall[0] += seconds
      return real(cid, secret=secret, timeout=timeout)
    self.r1fs.get_json = get_json
    return wall

  def test_no_upload_while_removal_is_stopped(self):
    self.compact(sweeps=2)
    first = self.records()[0]
    self.mem.fields[(self.audit.segment_key, audit_segments.segment_field(25))] = {**first, "seq_from": 5, "seq_to": 25, "checkpoint_key": f"{25:012d}"}
    adds = self.r1fs.adds
    self.compact(sweeps=4)  # an overlapping record: no sweep uploads a document it could only orphan
    self.assertEqual(self.r1fs.adds, adds)

  def test_verify_list_and_export_read_segments_within_a_budget(self):
    self.compact()
    wall = self.blocking_r1fs(6.0)
    with patch.object(cstore_audit, "_monotonic", lambda: wall[0]):
      self.r1fs.reads, self.r1fs.timeouts = 0, []
      self.clear_caches()
      self.r1fs.down = True  # nothing is cached, and every read blocks
      for name, call in (("verify", lambda audit: acv.verify_chain(self.host, self.store, audit)),
                         ("list", lambda audit: audit.list(limit=500)),
                         ("export", lambda audit: export_chain(self.host, self.store, audit, seq_from=1, seq_to=60))):
        wall[0], self.r1fs.reads, self.r1fs.timeouts = 0.0, 0, []
        self.clear_caches()
        try:
          result = call(self.fresh())
        except ExportRefused as refused:
          result = refused
        self.assertEqual(self.r1fs.reads, 2, name)  # 3 segments, 6 s each, a 10 s budget: the third is not read
        self.assertEqual(self.r1fs.timeouts, [10.0, 4.0], name)
        if name == "verify":
          self.assertEqual((result["ok"], result["status"]), (False, "partial"))
        if name == "export":
          self.assertEqual(result.error, "segment_unavailable")

  def test_with_the_relay_down_exactly_one_segment_is_uploaded(self):
    self.r1fs.relay = False  # every upload stays queued in the SDK
    self.compact(sweeps=6)  # three closed ranges are due; each sweep could upload the next
    self.assertEqual(self.r1fs.adds, 1)
    self.assertEqual(len(self.records()), 1)
    self.r1fs.relay = True  # published: the next one may go
    self.compact(sweeps=1)
    self.assertEqual(self.r1fs.adds, 2)

  def test_a_failing_read_back_is_retried_every_sweep_on_one_upload_and_recovers(self):
    broken = [True]
    real = self.r1fs.get_json

    def get_json(cid, **kw):
      if broken[0]:
        raise ConnectionError("r1fs down")
      return real(cid, **kw)

    with patch.object(self.r1fs, "get_json", side_effect=get_json) as read:
      self.compact(sweeps=5)  # well past the old three-failure stop
      self.assertEqual(read.call_count, 5)  # one read-back per sweep, for as long as it is pending
      self.assertEqual(self.r1fs.adds, 1)  # never uploaded again
      self.assertEqual(self.records(), [])
      broken[0] = False
      self.compact(sweeps=1)
    self.assertEqual(self.r1fs.adds, 1)
    self.assertEqual(len(self.records()), 1)

  def test_the_upload_stands_until_its_record_is_written(self):
    with patch.object(CstoreAuditStore, "put_segment", side_effect=AuditStoreError("cstore down")):
      self.compact(sweeps=2)
    self.assertEqual((self.r1fs.adds, self.records()), (1, []))  # a good read-back, a failed write, no second upload
    self.compact(sweeps=1)
    self.assertEqual(self.r1fs.adds, 1)
    self.assertEqual(len(self.records()), 1)
    self.assertEqual(self.host._audit_segment_pending, {})  # cleared by the write

  def test_the_budget_spent_after_a_good_read_back_uploads_nothing_the_next_sweep(self):
    calls = [0]

    def spent():
      calls[0] += 1
      return self.r1fs.reads > 0  # the read-back has happened: the budget is gone before the record write

    self.compact(sweeps=1, spent=spent)
    self.assertEqual((self.r1fs.adds, self.records()), (1, []))
    self.compact(sweeps=1)
    self.assertEqual(self.r1fs.adds, 1)
    self.assertEqual(len(self.records()), 1)

  def test_the_built_in_plugin_key_writes_nothing(self):
    self.host.cfg_redmesh_secret_store_key = ""
    with patch.dict("os.environ", {"REDMESH_SECRET_STORE_KEY": ""}):
      self.assertEqual(self.compact(sweeps=2), 0)
    self.assertEqual((self.r1fs.adds, self.records()), (0, []))

  def test_a_sweep_without_a_dedicated_key_reads_no_entries(self):
    self.host.cfg_redmesh_secret_store_key = ""
    with patch.dict("os.environ", {"REDMESH_SECRET_STORE_KEY": ""}), \
        patch.object(compaction, "_read_entries", side_effect=AssertionError("entries read")) as read:
      self.compact(sweeps=2)
    read.assert_not_called()

  def test_a_pending_upload_under_a_rotated_out_key_is_uploaded_afresh_under_the_key_in_force(self):
    with patch.object(self.r1fs, "get_json", side_effect=ConnectionError("r1fs down")):
      self.compact(sweeps=1)  # uploaded under key A, the read-back failed
    self.assertEqual((self.r1fs.adds, self.records()), (1, []))
    self.host.cfg_redmesh_secret_store_key = "segment-key-0002"  # rotated to B
    self.host.cfg_redmesh_secret_store_key_version = "v2"
    self.compact(sweeps=1)
    self.assertEqual(self.r1fs.adds, 2)
    record = self.records()[0]
    self.assertEqual((record["key_version"], self.r1fs.secrets[record["cid"]]), ("v2", "segment-key-0002"))

  def test_segments_are_written_and_read_with_the_deployment_key_and_the_record_names_it(self):
    self.compact(sweeps=1)
    record = self.records()[0]
    self.assertEqual(self.r1fs.secrets[record["cid"]], "segment-key-0001")
    self.assertEqual((record["key_id"], record["key_version"]), ("config:cfg_redmesh_secret_store_key", "v1"))
    self.assertNotIn("segment-key-0001", json.dumps(record))
    self.assertEqual(self.fresh().segment_entries(record)[0], "ok")
    with patch.object(self.r1fs, "get_json", wraps=self.r1fs.get_json) as read:
      self.fresh().segment_entries(record)
    self.assertEqual(read.call_args.kwargs["secret"], "segment-key-0001")

  def test_a_key_version_or_id_other_than_the_records_reads_unavailable(self):
    self.compact(sweeps=1)
    record = self.records()[0]
    self.host.cfg_redmesh_secret_store_key_version = "v2"  # rotated: the key is the same bytes, the version is not
    self.assertEqual(self.fresh().segment_entries(record)[0], "unavailable")
    self.host.cfg_redmesh_secret_store_key_version = "v1"
    self.host.cfg_redmesh_secret_store_key_id = "config:other"
    self.assertEqual(self.fresh().segment_entries(record)[0], "unavailable")

  def test_an_uploader_removes_only_what_the_relay_has_published(self):
    self.r1fs.relay = False
    self.compact()
    self.assertEqual(len(self.records()), 1)  # one unpublished upload at a time
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 61)))  # 24 h and more later, nothing is removed
    self.r1fs.relay = True
    self.compact(sweeps=1)
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 21)))

  def test_a_node_that_did_not_upload_the_cid_goes_by_the_read_back(self):
    self.r1fs.relay = False
    self.compact(sweeps=1)
    self.host.__dict__.pop("_audit_segment_uploads")  # another node: not this process's upload
    self.host.ee_addr = "node-2"  # and not the node the record names as its uploader
    self.compact(sweeps=2)
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 21)))

  def test_a_restarted_uploader_with_only_its_local_pin_removes_nothing(self):
    # RM-291 final repair C2: after a restart the uploader's read-back can be served by its own local pin, so it is no
    # proof of a copy elsewhere. The record names the uploader; that node waits for another node to clean up.
    self.r1fs.relay = False
    self.compact(sweeps=1)
    self.assertEqual(self.records()[0]["uploader"], self.host.ee_addr)
    self.host.__dict__.pop("_audit_segment_uploads")  # restarted: the in-process upload set and relay status are gone
    self.compact(sweeps=2)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 21)))

  def test_a_mismatched_segment_gives_no_coverage(self):
    self.compact()
    record = self.records()[1]
    self.r1fs.docs[record["cid"]]["entries"][3]["object"] = {"kind": "tenant", "id": "forged"}
    verified = {row["seq_to"]: "verified" for row in self.rows()}
    self.clear_caches()
    with patch.object(acv, "read_chain_checks", return_value=(verified, "checked", 0)):
      result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertFalse(result["ok"])
    self.assertEqual(result["anchored_through"], 20)  # the first segment is read and verified; nothing after the mismatch

  def test_only_a_field_a_fold_removed_is_hidden_from_the_invalid_rows(self):
    self.compact()
    self.assertEqual(self.store.list_audit_checkpoints(NAMESPACE)[1], [])  # the folded fields read nothing
    self.mem.fields[self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))] = "not a row"
    self.assertEqual(self.store.list_audit_checkpoints(NAMESPACE)[1], [(NAMESPACE, f"{10:012d}")])

  def test_a_fully_compacted_segment_costs_one_chain_read_per_check(self):
    self.compact()
    record = self.records()[0]
    audit = self.fresh()
    reads = []
    real = self.mem.chainstore_hget
    self.host.chainstore_hget = lambda *, hkey, key: reads.append(hkey) or real(hkey=hkey, key=key)
    listings, real_keys = [], self.mem.chainstore_hkeys
    self.host.chainstore_hkeys = lambda *, hkey: listings.append(hkey) or real_keys(hkey=hkey)
    audit.segments()  # the records are read once; not counted below
    reads.clear()
    listings.clear()
    self.assertFalse(audit.diverged(record))
    self.assertIsNone(audit.live_start(record))
    self.assertEqual(audit.removed_runs(record), [(1, 20)])
    self.assertEqual(reads, [])  # no slot read: not the 20 slots
    self.assertEqual(listings, [audit.chain_key])  # one field listing of the chain for all three calls


class TestFixRound7(CompactionCase):
  """Codex final review: the cases a peer's late write, an out-of-order deletion or a warm cache could hide."""

  def clear_caches(self):
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)

  def verified(self):
    return {row["seq_to"]: "verified" for row in self.rows()}

  def restore(self, seqs, **change):
    for seq in seqs:
      self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = {**self.snapshot[seq - 1], **change}

  def test_c2_a_checkpoint_row_that_changes_after_the_read_back_aborts_the_record(self):
    real = self.r1fs.get_json
    key = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))

    def get_json(cid, **kw):
      read = real(cid, **kw)
      self.mem.fields[key] = {**self.row(10), "status": "failed", "reason": "confirmation_lost"}  # lost after the upload
      return read

    with patch.object(self.r1fs, "get_json", side_effect=get_json):
      self.compact(sweeps=1)
    self.assertEqual(self.records(), [])

  def test_c3_a_replica_that_sees_the_entries_gone_folds_nothing_while_the_archive_cannot_be_read(self):
    row = lambda seq: self.mem.fields.get(self.store._location("audit_checkpoint", (NAMESPACE, f"{seq:012d}")))
    self.compact(sweeps=1)
    for seq in range(1, 21):
      self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = None  # another node's removal reached this replica
    self.r1fs.down = True
    self.compact(sweeps=2)
    self.assertTrue(row(10) and row(20))  # the rows stay: the archive cannot be checked
    self.r1fs.down, self.r1fs.relay = False, False  # readable, but the uploader's relay publish is not confirmed
    self.compact(sweeps=1)
    self.assertTrue(row(10) and row(20))
    self.r1fs.relay = True
    self.compact(sweeps=1)
    self.assertFalse(row(10) or row(20))

  def test_c4_a_segment_after_a_missing_first_one_is_invalid_and_never_removed(self):
    self.compact(sweeps=2)
    del self.mem.fields[(self.audit.segment_key, audit_segments.segment_field(20))]  # a replica holds 21-40 first
    self.assertEqual(self.fresh().invalid_segments(), ["000000000040"])
    self.restore(range(21, 41))
    self.compact(sweeps=3)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(21, 41)))

  def test_c5_a_live_slot_changed_under_a_warm_cache_is_a_break(self):
    self.compact(sweeps=1)
    with patch.object(acv, "read_chain_checks", return_value=(self.verified(), "checked", 0)):
      self.clear_caches()
      first = acv.verify_chain(self.host, self.store, self.fresh())
      self.assertIsNone(first["break"])
      self.restore([5], object={"kind": "tenant", "id": "forged"})  # head and records unchanged
      second = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertEqual(second["break"], {"kind": "segment", "seq_from": 1, "seq_to": 20, "seq": 5, "reason": "segment_mismatch"})

  def test_c6_a_live_slot_in_a_range_whose_last_slot_is_gone_is_checked_during_an_outage(self):
    self.compact(sweeps=2)
    self.restore([5], object={"kind": "tenant", "id": "forged"})  # the last slot's deletion arrived before slot 5's
    self.r1fs.down = True
    self.clear_caches()
    with patch.object(acv, "read_chain_checks", return_value=(self.verified(), "checked", 0)):
      result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertFalse(result["ok"])
    self.assertEqual((result["break"] or {}).get("seq"), 5)  # the live slot is walked, never skipped with its range
    self.assertTrue(result["unavailable_segments"])

  def test_c7_the_budget_is_checked_before_each_checkpoint_row_deletion(self):
    self.compact(sweeps=1)
    self.clock[0] += audit_segments.SEGMENT_SETTLE_SECONDS + 1
    calls, real = [], self.store.delete

    def delete(*args):
      calls.append(args)
      return real(*args)

    with patch.object(self.store, "delete", side_effect=delete):
      self.compact(sweeps=1, spent=lambda: len(calls) >= 1)  # settled; the first row deletion ends the budget
    self.assertEqual(len(calls), 1)

  def test_c8_a_failure_for_a_compacted_decision_is_accepted_when_the_archive_reads(self):
    self.compact()
    self.assertFalse(self.in_cstore(5))
    parent = self.snapshot[4]
    failure = new_body(tenant_id=parent["tenant_id"], actor=parent["actor"], action=parent["action"] + "_failed",
                       object_kind=parent["object"]["kind"], object_id=parent["object"]["id"], outcome="failed",
                       reason="boom", occurred_at=parent["occurred_at"] + 1) | {"ref_seq": 5}
    locked, real = [], self.r1fs.get_json
    self.r1fs.get_json = lambda cid, **kw: (locked.append(AUDIT_LOCK._is_owned()), real(cid, **kw))[1]
    written = self.audit.append(failure)
    self.assertEqual(written["seq"], 71)
    self.assertEqual(self.mem.fields[(self.audit.request_key, "ref:5")], 71)
    self.assertTrue(locked and not any(locked))  # the archive was read outside AUDIT_LOCK
    self.r1fs.down = True
    other = new_body(tenant_id=parent["tenant_id"], actor=parent["actor"], action=self.snapshot[6]["action"] + "_failed",
                     object_kind=self.snapshot[6]["object"]["kind"], object_id=self.snapshot[6]["object"]["id"],
                     outcome="failed", reason="boom", occurred_at=parent["occurred_at"] + 2) | {"ref_seq": 7}
    with self.assertRaises(AuditStoreError):  # the archive cannot be read: refused as before
      self.audit.append(other)

  def test_i9_a_checkpoint_in_an_unread_segment_is_not_verified_by_its_live_suffix(self):
    self.compact(sweeps=2)
    self.restore(range(6, 21))  # slots 1-5 are gone, 6-20 are live and valid
    self.r1fs.down = True
    self.clear_caches()
    with patch.object(acv, "read_chain_checks", return_value=(self.verified(), "checked", 0)):
      result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertEqual(result["anchored_through"], 0)
    status = {item["seq_to"]: item["status"] for item in result["checkpoints"]}
    self.assertNotEqual(status[10], "verified")
    self.assertNotIn("verified", status.values())  # none is verified past the first unread range


class TestFixRound8(CompactionCase):
  """Codex re-review: malformed live slots, the budget before the write, the compaction race, cleaned history, credit."""

  def clear_caches(self):
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)

  def verified(self):
    return {row["seq_to"]: "verified" for row in self.rows()}

  def verify(self):
    self.clear_caches()
    with patch.object(acv, "read_chain_checks", return_value=(self.verified(), "checked", 0)):
      return acv.verify_chain(self.host, self.store, self.fresh())

  def test_c1_a_malformed_or_retyped_live_slot_is_a_segment_mismatch_naming_its_slot_and_is_never_deleted(self):
    self.compact(sweeps=1)
    slot = (self.audit.chain_key, f"{5:012d}")
    named = {"kind": "segment", "seq_from": 5, "seq_to": 5, "reason": "segment_mismatch"}
    for bad in ({**self.snapshot[4], "seq": 5.0}, {"nonsense": 1}, "not json{", {**self.snapshot[4], "entry_hash": 1.5},
                {**self.snapshot[4], "prev_hash": 7}, {**self.snapshot[4], "node": 7}):
      self.mem.fields[slot] = bad
      for down in (False, True):
        self.r1fs.down = down
        for warm in (False, True):  # cold, then under the cache the first result left
          if not warm:
            self.clear_caches()
          with patch.object(acv, "read_chain_checks", return_value=(self.verified(), "checked", 0)):
            result = acv.verify_chain(self.host, self.store, self.fresh())
          self.assertEqual(result["break"], named)
      self.r1fs.down = False
      self.compact(sweeps=2)  # settled: the range is removed up to the slot, which stays
      self.assertTrue(self.in_cstore(5))
      self.assertEqual(self.mem.fields[slot], bad)

  def test_c2_the_budget_is_checked_after_the_row_rereads_and_before_the_record_write(self):
    gets, real = [0], self.store.get

    def get(*args):
      gets[0] += 1
      return real(*args)

    with patch.object(self.store, "get", side_effect=get):
      self.compact(sweeps=1, spent=lambda: gets[0] >= 4)  # two rows read for the entries, two reread: then spent
    self.assertEqual(self.records(), [])
    self.assertIsNone(self.fresh().put_segment({"seq_from": 1, "seq_to": 20}, spent=lambda: True))  # nor in the lookup

  def test_c3_a_parent_compacted_between_the_probe_and_the_lock_is_read_from_its_segment(self):
    self.compact(sweeps=1)  # the record exists, the slots are still live: the probe finds slot 5 in CStore
    parent = self.snapshot[4]
    failure = new_body(tenant_id=parent["tenant_id"], actor=parent["actor"], action=parent["action"] + "_failed",
                       object_kind=parent["object"]["kind"], object_id=parent["object"]["id"], outcome="failed",
                       reason="boom", occurred_at=parent["occurred_at"] + 1) | {"ref_seq": 5}
    real = self.audit._recover_head
    fired = []

    def recover():
      if not fired:
        fired.append(1)
        for seq in range(1, 21):
          self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = None  # the compactor removed the range just now
      return real()

    with patch.object(self.audit, "_recover_head", side_effect=recover):
      written = self.audit.append(failure)
    self.assertEqual(written["seq"], 71)
    self.assertEqual(self.mem.fields[(self.audit.request_key, "ref:5")], 71)

  def test_c3_the_race_with_an_unreadable_archive_refuses_the_failure(self):
    self.compact(sweeps=1)
    parent = self.snapshot[4]
    failure = new_body(tenant_id=parent["tenant_id"], actor=parent["actor"], action=parent["action"] + "_failed",
                       object_kind=parent["object"]["kind"], object_id=parent["object"]["id"], outcome="failed",
                       reason="boom", occurred_at=parent["occurred_at"] + 1) | {"ref_seq": 5}
    real = self.audit._recover_head

    def recover():
      for seq in range(1, 21):
        self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = None
      self.r1fs.down = True
      return real()

    with patch.object(self.audit, "_recover_head", side_effect=recover), self.assertRaises(AuditStoreError):
      self.audit.append(failure)

  def test_c4_a_cleaned_history_costs_no_archive_read_and_a_new_segment_still_gets_written(self):
    self.compact(sweeps=5)
    self.assertEqual(len(self.records()), 3)
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 61)))
    self.r1fs.reads = 0
    self.compact(sweeps=2)
    self.assertEqual(self.r1fs.reads, 0)  # three settled segments, entries and rows gone: nothing is fetched
    self.add(30)
    for minute in range(4, 9):
      self.sweep(minutes=minute)
    self.compact(sweeps=1)
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()][-1], (61, 80))

  def test_i5_credit_stops_at_the_start_of_an_unread_segment_not_its_first_missing_slot(self):
    self.compact(sweeps=2)
    self.mem.fields[(self.audit.chain_key, f"{20:012d}")] = None  # only slot 20 of 1-20 is gone ...
    for seq in range(1, 20):
      self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = self.snapshot[seq - 1]  # ... 1-19 are live and valid
    self.r1fs.down = True
    result = self.verify()
    self.assertEqual(result["anchored_through"], 0)
    self.assertNotIn("verified", {item["status"] for item in result["checkpoints"]})


class TestFixRound9(CompactionCase):
  """Codex r3: strict equality, a bounded sweep over a long cleaned history, a targeted record read under the lock."""

  def clear_caches(self):
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)

  def put_record(self, record):
    self.mem.fields[(self.audit.segment_key, audit_segments.segment_field(record["seq_to"]))] = record

  def budget(self, units):
    """A deterministic budget: spent once `units` calls to `spent()` have been made."""
    calls = [0]

    def spent():
      calls[0] += 1
      return calls[0] > units

    return spent

  def test_c2_a_long_cleaned_history_does_not_starve_the_next_segment(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=16)  # 1-60 written and cleaned, one segment per ten entries
    cleaned = len(self.records())
    self.assertGreaterEqual(cleaned, 5)
    self.assertFalse(any(self.in_cstore(seq) for seq in range(1, 11)))
    self.add(40)
    for minute in range(4, 12):
      self.sweep(minutes=minute)
    before = len(self.records())
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      for _ in range(3):  # a budget too small to look at every record again, each sweep
        compaction.compact_due(self.host, self.store, self.fresh(), spent=self.budget(cleaned + 2))
    self.assertGreater(len(self.records()), before)

  def test_c2_the_sweep_reads_only_the_records_after_the_cleaned_ones(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=16)
    cleaned = len(self.records())
    reads, real = [], self.mem.chainstore_hget
    self.host.chainstore_hget = lambda *, hkey, key: reads.append((hkey, key)) or real(hkey=hkey, key=key)
    self.compact(sweeps=1)
    self.assertLessEqual(len([1 for hkey, _ in reads if hkey == self.audit.segment_key]), 2)  # not one per record
    self.assertGreaterEqual(cleaned, 5)

  def test_c3_the_locked_retry_reads_at_most_the_one_record_it_needs(self):
    self.compact(sweeps=3, settle=False)  # three records, every slot still live
    parent = self.snapshot[4]
    failure = new_body(tenant_id=parent["tenant_id"], actor=parent["actor"], action=parent["action"] + "_failed",
                       object_kind=parent["object"]["kind"], object_id=parent["object"]["id"], outcome="failed",
                       reason="boom", occurred_at=parent["occurred_at"] + 1) | {"ref_seq": 5}
    real, locked = self.audit._recover_head, []

    def recover():
      for seq in range(1, 21):
        self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = None
      real_get = self.mem.chainstore_hget
      self.host.chainstore_hget = lambda *, hkey, key: (locked.append(hkey) if AUDIT_LOCK._is_owned() else None) or real_get(hkey=hkey, key=key)
      return real()

    with patch.object(self.audit, "_recover_head", side_effect=recover):
      written = self.audit.append(failure)
    self.assertEqual(written["seq"], 71)
    # the segment hkey is read under the lock for the one record that covers the parent: not for every record
    self.assertLessEqual(locked.count(self.audit.segment_key), 1)

  def test_c2_the_checkpoint_listing_reuses_the_cleaned_prefix_too(self):
    # the host's bulk read goes through its single-field read, one per field
    self.host.chainstore_hgetall = lambda *, hkey: {key: self.host.chainstore_hget(hkey=hkey, key=key)
                                                    for key in self.mem.chainstore_hkeys(hkey=hkey)}
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=16)
    cleaned = len(self.records())
    self.assertGreaterEqual(cleaned, 5)
    self.add(40)
    for minute in range(4, 12):
      self.sweep(minutes=minute)
    before, reads, real = len(self.records()), [0], self.mem.chainstore_hget

    def hget(*, hkey, key):
      reads[0] += hkey == self.audit.segment_key
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      for _ in range(2):
        reads[0] = 0  # a budget of `cleaned` record reads per sweep
        compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: reads[0] >= cleaned)
    self.assertGreater(len(self.records()), before)

  def test_c3_a_cleaned_record_overwritten_in_place_is_caught_at_the_next_full_revalidation(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=16)
    count = len(self.records())
    first = self.records()[0]
    self.put_record({**first, "cid": ""})  # overwritten at its key, behind the cached prefix
    self.add(40)
    for minute in range(4, 12):
      self.sweep(minutes=minute)
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: False)  # the cached prefix: not read again
      self.clock[0] += audit_segments.SEGMENT_SETTLE_SECONDS + 1  # a settle window later: every record is read and validated
      written = compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: False)
    self.assertTrue(self.fresh().invalid_segments())
    self.assertEqual(written, 0)  # removal and new segments stop, as for any invalid record
    self.assertLessEqual(len(self.records()), count + 1)


class TestFixRound11(CompactionCase):
  """Codex r5: revalidation that keeps its progress, and a conflict that stops every removal."""

  def history(self, size=10):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", size):
      self.compact(size=size, sweeps=16)
    self.assertGreaterEqual(len(self.records()), 5)

  def put_record(self, record):
    self.mem.fields[(self.audit.segment_key, audit_segments.segment_field(record["seq_to"]))] = record

  def test_c1_an_expired_revalidation_keeps_its_progress_and_the_next_segment_is_then_written(self):
    self.history()
    cleaned = len(self.records())
    self.add(40)
    for minute in range(4, 12):
      self.sweep(minutes=minute)
    self.clock[0] += audit_segments.SEGMENT_SETTLE_SECONDS + 1  # the window of the cleaned prefix is over
    before, reads, real = len(self.records()), [0], self.mem.chainstore_hget

    def hget(*, hkey, key):
      reads[0] += hkey == self.audit.segment_key
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      for _ in range(5):
        reads[0] = 0  # a budget of four record reads per sweep, fewer than the cleaned records
        compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: reads[0] >= 4)
        if len(self.records()) > before:
          break
    self.assertGreater(len(self.records()), before)
    self.assertGreater(cleaned, 4)

  def test_c2_a_replaced_record_stops_the_removal_of_every_later_range(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=2, settle=False)  # 1-10 and 11-20 written, nothing settled, nothing removed
      self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()], [(1, 10), (11, 20)])
      self.put_record({**self.records()[0], "cid": "QmReplaced"})  # a different, non-empty CID at the key
      self.clock[0] += audit_segments.SEGMENT_SETTLE_SECONDS + 1
      self.compact(size=10, sweeps=3)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 21)))  # not one field of either range is removed


class TestFixRound12(CompactionCase):
  """Codex r6: strict comparison of every stored value, and a prefix refresh a backlog cannot starve."""

  def hour(self, hours):
    self.clock[0] += hours * 3600

  def test_c1_a_retyped_cleaned_record_is_a_conflict_at_refresh_and_nothing_later_is_removed(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=1)  # 1-10 written
      self.hour(25)
      self.compact(size=10, sweeps=1)  # 1-10 removed and folded, 11-20 written (first seen now)
      self.hour(1)
      self.compact(size=10, sweeps=1)  # 1-10 is cleaned and cached; 11-20 has not settled yet
      self.assertEqual(self.held()["cleaned"][0], 10)
      first = self.records()[0]
      self.mem.fields[(self.audit.segment_key, audit_segments.segment_field(10))] = {**first, "seq_to": 10.0}  # == the cached one
      self.hour(25)  # 11-20 has settled, and the window of the cleaned prefix is over
      self.compact(size=10, sweeps=1)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(11, 21)))  # not one field of 11-20 is removed

  def test_c1_the_other_comparisons_of_stored_values_are_type_strict(self):
    same = audit_segments.same
    self.assertFalse(same({"block": 50}, {"block": 50.0}))
    self.assertFalse(same({"flag": True}, {"flag": 1}))
    self.assertTrue(same({"a": [1, "x"], "b": None}, {"b": None, "a": [1, "x"]}))
    self.assertFalse(same(float("nan"), float("nan")))
    record = self.records()  # none yet: a document whose header is retyped is not the record's segment
    self.compact(sweeps=1)
    record = self.records()[0]
    doc = copy.deepcopy(self.r1fs.docs[record["cid"]])
    self.assertTrue(audit_segments.matches(doc, record))
    for field, value in (("seq_from", 1.0), ("seq_to", float(record["seq_to"])), ("version", 1.0)):
      self.assertFalse(audit_segments.matches({**doc, field: value}, record), field)

  def test_c2_a_backlog_of_uncleaned_records_does_not_starve_the_prefix_refresh(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=16)
    records = self.records()
    self.assertGreaterEqual(len(records), 6)
    ns = self.audit.namespace
    # two cleaned records are cached; the other four are the backlog the sweep reads after them
    self.held()["cleaned"] = (records[1]["seq_to"], records[:2], self.clock[0] - 25 * 3600, 0)
    reads, real = [0], self.mem.chainstore_hget

    def hget(*, hkey, key):
      reads[0] += hkey == self.audit.segment_key
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    for sweep in range(3):
      reads[0] = 0  # four record reads per sweep: the backlog alone uses them up
      compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: reads[0] >= 4)
      if self.held()["cleaned"][2] == self.clock[0]:
        break
    self.assertEqual(self.held()["cleaned"][2], self.clock[0])  # the refresh completed: a new window
    self.assertLessEqual(sweep, 1)


class TestFixRound13(CompactionCase):
  """Codex r7: every sweep makes progress under a budget of a few reads; write confirmations are type-strict; one cleaned list."""

  def staged(self):
    """Six unsettled records of 10; the entries of the first two are gone and cached as cleaned; the clock is a day on."""
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=6, settle=False)
    records = self.records()
    self.assertEqual(len(records), 6)
    for record in records[:2]:
      self.audit.remove_entries(record)
    self.clock[0] += 25 * 3600
    ns = self.audit.namespace
    self.held()["cleaned"] = (records[1]["seq_to"], records[:2], self.clock[0] - 25 * 3600, 0)
    return records

  def counted(self):
    reads, real = [0], self.mem.chainstore_hget

    def hget(*, hkey, key):
      reads[0] += hkey == self.audit.segment_key
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    return reads

  def test_c1_a_suffix_longer_than_the_budget_is_read_across_sweeps_and_the_settled_range_is_cleaned(self):
    self.staged()
    reads = self.counted()
    for sweep in range(8):
      reads[0] = 0
      with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
        compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: reads[0] >= 4)
      self.assertLessEqual(reads[0], 4, f"sweep {sweep} read more than its budget")
      if not any(self.in_cstore(seq) for seq in range(21, 61)):
        break
    self.assertFalse(any(self.in_cstore(seq) for seq in range(21, 61)))  # the settled range is removed, not only refreshed
    self.assertLessEqual(sweep, 5)

  def test_every_sweep_makes_progress_under_a_budget_of_one_read(self):
    self.staged()
    reads = self.counted()
    for sweep in range(40):
      reads[0] = 0
      with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
        compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: reads[0] >= 1)
      if not any(self.in_cstore(seq) for seq in range(21, 61)) and not [seq for seq in self.row_keys() if seq > 20]:
        break
    self.assertFalse(any(self.in_cstore(seq) for seq in range(21, 61)))
    self.assertEqual([seq for seq in self.row_keys() if seq > 20], [])  # and every checkpoint row of the settled segments is folded

  def row_keys(self):
    return [seq for seq in (int(json.loads(key)[-1]) for (hkey, key), value in self.mem.fields.items()
                            if "audit-checkpoints" in hkey and value is not None) if seq <= 60]

  def test_r8_c1_a_persisted_float_pointer_is_not_pointed_and_its_entry_stays_in_every_later_sweep(self):
    real, corrupted = self.mem.chainstore_hset, []

    def hset(*, hkey, key, value):
      if isinstance(value, dict) and set(value) == {"segment"} and not corrupted:
        corrupted.append(key)
        value = {"segment": float(value["segment"])}  # one write only: the first pointer
      return real(hkey=hkey, key=key, value=value)

    self.host.chainstore_hset = hset
    self.compact(size=20, sweeps=5)
    self.assertEqual(len(corrupted), 1)
    self.assertTrue(self.in_cstore(int(corrupted[0])))  # the entry of the malformed pointer is never removed

  def test_r8_c2_a_confirmed_archive_is_remembered_so_a_cut_short_sweep_goes_on_to_the_next(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=2, settle=False)
    first, second = self.records()[:2]
    for record in (first, second):
      self.audit.remove_entries(record)
    self.clock[0] += 25 * 3600
    elapsed, real = [0], self.r1fs.get_json

    def get_json(cid, secret=None, timeout=None):  # a read takes six seconds; one that would end past ten seconds times out
      if elapsed[0] + 6 > 10:
        elapsed[0] = 10
        return None
      elapsed[0] += 6
      return real(cid, secret=secret, timeout=timeout)

    self.r1fs.get_json = get_json
    for sweep in range(4):
      elapsed[0] = 0
      with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
        compaction.compact_due(self.host, self.store, self.fresh(), spent=lambda: elapsed[0] >= 10)
      if not [seq for seq in self.row_keys() if seq <= 20]:
        break
    self.assertEqual([seq for seq in self.row_keys() if seq <= 20], [])
    self.assertLessEqual(sweep, 2)

  def indexed(self, low, high):
    """(hkey, field, seq) of the first tenant-index row of an entry in low..high."""
    for seq in range(low, high + 1):
      tenant = self.audit.raw_entry(seq)["tenant_id"]
      if tenant is not None and (self.audit._tenant_key(tenant), f"{seq:012d}") in self.mem.fields:
        return self.audit._tenant_key(tenant), f"{seq:012d}", seq
    self.fail("no indexed entry")

  def test_r9_c1_a_pointer_stored_as_the_string_null_is_present_and_malformed(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=1)
    hkey, field, seq = self.indexed(1, 20)
    self.mem.fields[(hkey, field)] = "null"  # decodes to None, but the field is there
    self.compact(size=20, sweeps=4)
    self.assertTrue(self.in_cstore(seq))

  def test_r9_c2_a_malformed_pointer_stops_every_later_segment_in_that_sweep_and_after(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=2, settle=False)  # 1-20 and 21-40, both written
    hkey, field, seq = self.indexed(1, 20)
    self.mem.fields[(hkey, field)] = {"segment": 20.0}
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=5, settle=False)
    self.assertTrue(self.in_cstore(seq))
    self.assertTrue(all(self.in_cstore(n) for n in range(21, 41)))  # nothing of 21-40 is removed
    self.assertIn(40, self.row_keys())  # and its checkpoint rows are not folded
    self.assertIn(30, self.row_keys())

  def test_r10_an_entry_that_differs_from_its_archive_stops_every_later_segment(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=2, settle=False)  # 1-20 and 21-40 written
    key = (self.audit.chain_key, f"{5:012d}")
    self.mem.fields[key] = {**self.mem.fields[key], "action": "tampered"}  # 1-20 holds an entry the archive does not
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=5, settle=False)
    self.assertTrue(all(self.in_cstore(n) for n in range(21, 41)))
    self.assertIn(30, self.row_keys())
    self.assertIn(40, self.row_keys())

  def test_r10_an_archive_that_is_unavailable_for_one_segment_only_skips_it(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=2, settle=False)
    first = self.records()[0]
    real = self.r1fs.get_json
    self.r1fs.get_json = lambda cid, secret=None, timeout=None: None if cid == first["cid"] else real(cid, secret=secret, timeout=timeout)
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=3, settle=False)
    self.assertTrue(all(self.in_cstore(n) for n in range(1, 21)))  # 1-20 is kept: its archive cannot be read
    self.assertFalse(any(self.in_cstore(n) for n in range(21, 41)))  # 21-40 goes on
    self.assertNotIn(40, self.row_keys())

  def two_segments(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=2, settle=False)  # 1-20 and 21-40 written
    return self.records()[:2]

  def untouched_after(self, sweeps=4):
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=sweeps, settle=False)
    self.assertTrue(all(self.in_cstore(n) for n in range(21, 41)))
    self.assertIn(30, self.row_keys())
    self.assertIn(40, self.row_keys())

  def test_r10_c1_a_pointer_write_that_times_out_is_unavailable_not_a_conflict(self):
    first, second = self.two_segments()
    hkey, field, seq = self.indexed(1, 20)
    real, failed = self.mem.chainstore_hset, []

    def hset(*, hkey, key, value):
      if isinstance(value, dict) and set(value) == {"segment"} and not failed:
        failed.append(key)
        return False  # the host's answer to a timeout: nothing stored
      return real(hkey=hkey, key=key, value=value)

    self.host.chainstore_hset = hset
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=1, settle=False)
    self.assertEqual(len(failed), 1)
    self.assertFalse(any(self.in_cstore(n) for n in range(21, 41)))  # 21-40 went on
    self.assertTrue(self.in_cstore(seq))

  def test_r10_c2_a_listed_pointer_that_reads_none_is_unavailable_and_its_entry_stays(self):
    self.two_segments()
    pointer_key, field, seq = self.indexed(1, 20)
    self.mem.fields[(pointer_key, field)] = "null"  # listed, and malformed
    real, reads = self.mem.chainstore_hget, []

    def hget(*, hkey, key):
      if (hkey, key) == (pointer_key, field) and not reads:
        reads.append(1)
        return None  # a backend failure: the host logs it and returns None
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=3, settle=False)
    self.assertEqual(reads, [1])
    self.assertTrue(self.in_cstore(seq))

  def test_r10_c4_an_invalid_live_head_entry_is_a_conflict_that_stops_later_segments(self):
    first, second = self.two_segments()
    self.audit.remove_entries(second)
    key = (self.audit.chain_key, f"{70:012d}")
    self.mem.fields[key] = {**self.mem.fields[key], "entry_hash": "0" * 64}
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=4, settle=False)
    self.assertIn(30, self.row_keys())
    self.assertIn(40, self.row_keys())
    self.assertTrue(all(self.in_cstore(n) for n in range(1, 21)))

  def test_r10_c5_a_live_checkpoint_row_that_is_not_its_folded_copy_stops_later_segments(self):
    first, second = self.two_segments()
    key = next(k for k, v in self.mem.fields.items() if "audit-checkpoints" in k[0] and v is not None
               and json.loads(k[1])[-1] == f"{10:012d}")
    self.mem.fields[key] = {**self.mem.fields[key], "status": "confirmation_lost"}
    self.clock[0] += 25 * 3600
    self.compact(size=20, sweeps=4, settle=False)
    self.assertIn(40, self.row_keys())
    self.assertTrue(all(self.in_cstore(n) for n in range(21, 41)))  # its entries are not removed either

  def test_c2_a_pointer_that_reads_back_as_a_float_is_not_confirmed_and_nothing_is_removed(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=1)
    real = self.mem.chainstore_hset

    def hset(*, hkey, key, value):
      if isinstance(value, dict) and set(value) == {"segment"}:
        value = {"segment": float(value["segment"])}  # the store hands back `20.0` for `20`
      return real(hkey=hkey, key=key, value=value)

    self.host.chainstore_hset = hset
    self.compact(size=20, sweeps=3)
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 21)))

  def test_i3_the_cleaned_prefix_is_one_list_that_grows(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 10):
      self.compact(size=10, sweeps=6, settle=False)
      self.clock[0] += 25 * 3600
      self.compact(size=10, sweeps=1)
      self.clock[0] += 25 * 3600
      seen = []

      class Cache(dict):
        def __setitem__(self, key, value):
          if key == "cleaned":
            seen.append(id(value[1]))
          super().__setitem__(key, value)

      self.host._audit_segment_held = {NAMESPACE: Cache(partial={}, cleaned=None, confirmed={})}
      self.compact(size=10, sweeps=1)
    self.assertGreaterEqual(len(seen), 3)
    self.assertEqual(len(set(seen)), 1)  # appended to, never sliced into a new list per advance


class TestFixRound18(CompactionCase):
  """Codex r11: conflict cleanup at the moment of the conflict, `null` is not absence, one listing per sweep, per-record folds."""

  def two_segments(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=2, settle=False)  # 1-20 and 21-40 written
    return self.records()[:2]

  def row_keys(self):
    return [int(json.loads(key)[-1]) for (hkey, key), value in self.mem.fields.items() if "audit-checkpoints" in hkey and value is not None]

  def row_key(self, seq):
    return next(k for k, v in self.mem.fields.items() if "audit-checkpoints" in k[0] and v is not None and json.loads(k[1])[-1] == f"{seq:012d}")

  def go(self, **kwargs):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      return compaction.compact_due(self.host, self.store, self.fresh(), **kwargs)

  def test_c2_a_replaced_record_at_a_seen_key_writes_no_segment_in_that_sweep(self):
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      self.compact(size=20, sweeps=1, settle=False)
    hkey, field = self.audit.segment_key, audit_segments.segment_field(20)
    self.mem.fields[(hkey, field)] = {**self.mem.fields[(hkey, field)], "compacted_at": "2000-01-01T00:00:00+00:00"}
    adds = self.r1fs.adds
    self.assertEqual(self.go(), 0)
    self.assertEqual(self.r1fs.adds, adds)
    self.assertEqual(len(self.records()), 1)

  def test_c3_a_listed_segment_that_reads_none_is_unavailable_and_a_stored_null_is_a_conflict(self):
    self.two_segments()
    hkey, field = self.audit.segment_key, audit_segments.segment_field(40)
    real = self.mem.chainstore_hget
    self.host.chainstore_hget = lambda *, hkey, key: None if (hkey, key) == (self.audit.segment_key, field) else real(hkey=hkey, key=key)
    with self.assertRaises(cstore_audit.AuditReadUnavailable):
      self.fresh().segments()
    with self.assertRaises(cstore_audit.AuditReadUnavailable):
      self.fresh().record_unchanged(self.records()[1])
    self.host.chainstore_hget = real
    for where in ((hkey, field), (self.audit.chain_key, f"{30:012d}"), (self.audit.chain_key, "head")):
      kept = self.mem.fields[where]
      self.mem.fields[where] = "null"
      with self.assertRaises(cstore_audit.AuditConflict, msg=str(where)):
        audit = self.fresh()
        audit.segments() if where[0] == hkey else audit.head() if where[1] == "head" else audit.entry(30, segments=False)
      self.mem.fields[where] = kept

  def test_c5_a_delete_that_fails_for_one_record_does_not_hold_up_the_next(self):
    first, second = self.two_segments()
    for record in (first, second):
      self.audit.remove_entries(record)
    real, failed = self.store.delete, []

    def delete(kind, *ids):
      if not failed:
        failed.append(ids)
        raise TenantStoreError("Tenant storage delete could not be verified")
      return real(kind, *ids)

    self.store.delete = delete
    self.clock[0] += 25 * 3600
    self.go()
    self.assertEqual(len(failed), 1)
    self.assertIn(20, self.row_keys())  # the failing fold stays
    self.assertNotIn(40, self.row_keys())  # the later one ran

class TestSweepInvariants(CompactionCase):
  """Codex r12 (fix-19): the sweep's invariants, each over the cases that broke it. 1-20 and 21-40 are written; 41-60 is the
  next segment the tail allows."""

  two_segments, row_keys, row_key, go = (TestFixRound18.two_segments, TestFixRound18.row_keys, TestFixRound18.row_key,
                                         TestFixRound18.go)

  def chain_fields(self):
    return {key for (hkey, key), value in self.mem.fields.items() if hkey == self.audit.chain_key and value is not None}

  def test_i1_no_decision_after_a_conflict_or_a_failed_listing_rests_on_a_record_read_before_it(self):
    for event in ("conflict", "conflict, then the budget", "failed listing"):
      with self.subTest(event=event):
        self.setUp()
        first, second = self.two_segments()
        self.clock[0] += 25 * 3600  # both have settled
        tampered = (self.audit.chain_key, f"{25:012d}")
        good = self.mem.fields[tampered]
        if event == "failed listing":
          real = self.mem.chainstore_hkeys

          def hkeys(*, hkey):
            if "audit-checkpoints" in hkey:
              self.host.chainstore_hkeys = real  # once
              raise ConnectionError("one-off")
            return real(hkey=hkey)

          self.host.chainstore_hkeys = hkeys
          with self.assertRaises(TenantStoreError):
            self.go()
        else:
          self.mem.fields[tampered] = {**good, "action": "tampered"}  # 21-40 conflicts
          budget = (lambda: "differs" in (self.host.__dict__.get("_audit_compaction_note") or "")) if "budget" in event else None
          self.go(spent=budget)
          self.mem.fields[tampered] = good  # repaired
        hkey, field = self.audit.segment_key, audit_segments.segment_field(40)
        self.mem.fields[(hkey, field)] = {**second, "compacted_at": "2000-01-01T00:00:00+00:00"}  # replaced at the same key
        fields = self.chain_fields()
        self.go()
        self.assertEqual(self.chain_fields(), fields)  # the replaced record is read, never the old one: no entry is removed
        self.assertEqual(len(self.records()), 2)  # and 41-60 is not written

  def test_i2_a_live_row_that_is_not_its_folded_copy_blocks_every_delete_and_write_whatever_the_record_status(self):
    for status in ("settling", "settled", "cleaned"):
      for when in ("first sweep", "retry after a failed listing", "changed mid-sweep"):
        with self.subTest(status=status, when=when):
          self.setUp()
          first, second = self.two_segments()
          key = self.row_key(10)
          lost = {**self.mem.fields[key], "status": "confirmation_lost"}
          if status == "cleaned":
            self.audit.remove_entries(first)
            self.store.drop_folded_audit_checkpoints(self.audit.namespace, [first])
            self.held()["cleaned"] = (20, [first], self.clock[0], 0)
          if status != "settling":
            self.clock[0] += 25 * 3600
          real_hkeys, real_hget = self.mem.chainstore_hkeys, self.mem.chainstore_hget
          if when == "changed mid-sweep":  # once the records are read, before the checkpoint listing

            def hget(*, hkey, key, row=key):
              if hkey == self.audit.segment_key:
                self.mem.fields[row] = lost
              return real_hget(hkey=hkey, key=key)

            self.host.chainstore_hget = hget
          else:
            self.mem.fields[key] = lost
          fields, rows = self.chain_fields(), sorted(self.row_keys())
          if when == "retry after a failed listing":

            def hkeys(*, hkey):
              if "audit-checkpoints" in hkey:
                self.host.chainstore_hkeys = real_hkeys
                raise ConnectionError("one-off")
              return real_hkeys(hkey=hkey)

            self.host.chainstore_hkeys = hkeys
            with self.assertRaises(TenantStoreError):
              self.go()
          self.go()
          self.host.chainstore_hget = real_hget
          self.assertEqual(self.chain_fields(), fields)
          self.assertLessEqual(set(rows), set(self.row_keys()))
          self.assertEqual(len(self.records()), 2)

  def test_i3_one_raw_none_on_a_listed_entry_during_removal_is_no_mismatch_and_skips_no_healthy_fold(self):
    for seq in (5, 69, 70):  # in the range removed first, the head's predecessor, the head
      with self.subTest(seq=seq):
        self.setUp()
        self.two_segments()
        self.clock[0] += 25 * 3600
        real, missed = self.mem.chainstore_hget, []

        def hget(*, hkey, key):
          if (hkey, key) == (self.audit.chain_key, f"{seq:012d}") and not missed:
            missed.append(key)
            return None  # the host's failed read
          return real(hkey=hkey, key=key)

        self.host.chainstore_hget = hget
        self.go()
        self.assertEqual(len(missed), 1)
        self.assertNotIn("mismatch", self.host.__dict__.get("_audit_compaction_note") or "")
        self.assertFalse(any(self.in_cstore(n) for n in range(21, 41)))  # the healthy 21-40 is removed
        self.assertNotIn(40, self.row_keys())  # and folded

  def test_i4_a_healthy_sweep_lists_the_checkpoint_hkey_once(self):
    self.two_segments()
    self.clock[0] += 25 * 3600
    listings = []

    def counted(real):
      def listing(*, hkey):
        if "audit-checkpoints" in hkey:
          listings.append(hkey)
        return real(hkey=hkey)
      return listing

    self.host.chainstore_hkeys, self.host.chainstore_hgetall = counted(self.mem.chainstore_hkeys), counted(self.mem.chainstore_hgetall)
    self.assertEqual(self.go(), 1)  # 41-60 is written
    self.assertFalse(any(self.in_cstore(n) for n in range(1, 41)))  # 1-40 removed and folded in the same sweep
    self.assertNotIn(40, self.row_keys())
    self.assertEqual(len(listings), 1)


class TestFixRound20(CompactionCase):
  """Codex r13: a checkpoint backlog or one unreadable folded row stalls only the records it concerns; a stored `null` read during
  removal is a conflict, never retried away."""

  two_segments, row_keys, row_key, go = (TestFixRound18.two_segments, TestFixRound18.row_keys, TestFixRound18.row_key,
                                         TestFixRound18.go)

  def hget_where(self, where, value, times=None):
    """`chainstore_hget` that returns `value` at the field `where`, `times` times (always when None)."""
    real, hits = self.mem.chainstore_hget, []

    def hget(*, hkey, key):
      if (hkey, key) == where and (times is None or len(hits) < times):
        hits.append(key)
        return value
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    return hits

  def test_a_checkpoint_read_that_spends_the_budget_does_not_hold_up_the_records_compared_before_it(self):
    self.two_segments()
    self.clock[0] += 25 * 3600
    real, slow = self.mem.chainstore_hget, self.row_key(30)
    spent = [False]

    def hget(*, hkey, key):
      if (hkey, key) == slow:
        spent[0] = True  # this read uses up what is left of the budget
      return real(hkey=hkey, key=key)

    self.host.chainstore_hget = hget
    for _ in range(3):
      spent[0] = False
      self.go(spent=lambda: spent[0])
    self.assertFalse(any(self.in_cstore(n) for n in range(1, 21)))  # 1-20, whose rows were compared, is removed
    self.assertNotIn(20, self.row_keys())  # and folded
    self.assertTrue(all(self.in_cstore(n) for n in range(21, 41)))  # 21-40, whose comparison never ends, stays

  def test_a_listed_folded_row_that_reads_none_holds_up_only_the_record_that_folds_it(self):
    for status in ("tracked", "cleaned"):
      with self.subTest(status=status):
        self.setUp()
        first, _ = self.two_segments()
        key = self.row_key(10)
        if status == "cleaned":  # 1-20 is gone and held as cleaned; a peer still lists its row 10
          row = self.mem.fields[key]
          self.audit.remove_entries(first)
          self.store.drop_folded_audit_checkpoints(self.audit.namespace, [first])
          self.held()["cleaned"] = (20, [first], self.clock[0], 0)
          self.mem.fields[key] = row
        self.clock[0] += 25 * 3600
        hits = self.hget_where(key, None)  # listed, and every read of it fails
        self.assertEqual(self.go(), 1)  # 41-60 is written
        self.assertTrue(hits)
        if status == "tracked":
          self.assertTrue(all(self.in_cstore(n) for n in range(1, 21)))  # 1-20, whose comparison is incomplete, stays
          self.assertIn(20, self.row_keys())
        self.assertFalse(any(self.in_cstore(n) for n in range(21, 41)))  # the healthy 21-40 is removed
        self.assertNotIn(40, self.row_keys())  # and folded

  def test_a_cleaned_row_that_reads_none_does_not_hide_a_later_cleaned_row_that_disagrees(self):
    first, second = self.two_segments()  # 1-20 and 21-40, both held as cleaned; a peer still lists their rows
    self.held()["cleaned"] = (40, [first, second], self.clock[0], 0)
    key = self.row_key(30)
    self.mem.fields[key] = {**self.mem.fields[key], "status": "confirmation_lost"}  # in 21-40: not its folded copy
    self.hget_where(self.row_key(10), None)  # in 1-20: listed, reads nothing
    live = self.store.audit_checkpoint_fields(self.audit.namespace)
    with self.assertRaises(cstore_audit.AuditConflict):  # the conflict beats the unavailable row before it
      self.store.check_folded_audit_checkpoints(self.audit.namespace, [first, second], live)
    self.assertEqual(self.go(), 0)
    self.assertIsNone(self.host.__dict__.get("_audit_segment_held", {}).get(NAMESPACE))  # held state dropped
    self.assertEqual(len(self.records()), 2)  # 41-60 is not written

  def test_a_stored_null_at_the_head_predecessor_during_removal_is_a_conflict_even_when_the_next_read_is_good(self):
    self.two_segments()
    self.clock[0] += 25 * 3600
    hits = self.hget_where((self.audit.chain_key, f"{69:012d}"), "null", times=1)  # then a peer repairs it
    self.assertEqual(self.go(), 0)
    self.assertEqual(hits, [f"{69:012d}"])
    self.assertIn("holds null", self.host.__dict__.get("_audit_compaction_note") or "")
    self.assertTrue(all(self.in_cstore(n) for n in range(1, 41)))  # no entry is removed
    self.assertEqual(len(self.records()), 2)  # and 41-60 is not written


class TestFinalRepair1(CompactionCase):
  """RM-291 final Codex peer: a head read of None after compaction, and two different slot faults in one segment."""

  hget_where = TestFixRound20.hget_where

  def test_c1_a_head_that_reads_none_after_compaction_refuses_the_append_and_writes_nothing(self):
    self.compact()  # 1-60 left CStore; the head is 70
    head = self.mem.fields[(self.audit.chain_key, "head")]
    self.hget_where((self.audit.chain_key, "head"), None)  # the host's failed read: None on every try
    with self.assertRaises(cstore_audit.AuditReadUnavailable):
      self.add(1)
    self.assertEqual(self.mem.fields[(self.audit.chain_key, "head")], head)  # not reset to 1
    self.assertFalse(self.in_cstore(1))  # no new genesis
    self.assertFalse(self.in_cstore(71))

  def test_c1_one_none_head_read_after_compaction_is_retried_and_appends_after_the_head(self):
    self.compact()
    self.hget_where((self.audit.chain_key, "head"), None, times=2)  # the helper's own head read, then the first attempt
    self.add(1)
    self.assertEqual(self.mem.fields[(self.audit.chain_key, "head")]["seq"], 71)
    self.assertFalse(self.in_cstore(1))

  def test_i3_the_first_break_is_the_lower_of_a_malformed_and_an_edited_slot(self):
    self.compact(sweeps=1)  # 1-20 has its record; its slots are still live
    self.mem.fields[(self.audit.chain_key, f"{7:012d}")] = "not json{"
    self.mem.fields[(self.audit.chain_key, f"{9:012d}")] = {**self.snapshot[8], "object": {"kind": "tenant", "id": "forged"}}
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    verified = {row["seq_to"]: "verified" for row in self.rows()}
    with patch.object(acv, "read_chain_checks", return_value=(verified, "checked", 0)):
      result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"]["seq"], 7)


class TestLegacyRecordWithoutUploader(CompactionCase):
  """RM-291 final repair round 2: a record written before `uploader` existed stays valid for every read; cleanup treats its
  uploader as unknown and removes nothing for it."""

  hget_where = TestFixRound20.hget_where

  def strip_uploader(self):
    for (hkey, field), value in list(self.mem.fields.items()):
      if hkey == self.audit.segment_key and isinstance(value, dict):
        self.mem.fields[(hkey, field)] = {key: item for key, item in value.items() if key != "uploader"}

  def as_other_node(self):
    """Another node, which sees the legacy records as written (no memory of them, of uploads or of sweeps)."""
    for name in [name for name in self.host.__dict__ if name.startswith("_audit_segment")]:
      self.host.__dict__.pop(name)
    self.host.ee_addr = "node-2"

  def test_reads_export_and_verify_see_the_legacy_range(self):
    self.compact()  # 1-60 left CStore
    self.strip_uploader()
    self.assertEqual([(r["seq_from"], r["seq_to"]) for r in self.records()], [(1, 20), (21, 40), (41, 60)])
    self.assertEqual(self.fresh().list(limit=500)["entries"][0], self.snapshot[0])
    self.assertEqual(export_chain(self.host, self.store, self.fresh(), seq_from=1, seq_to=40)["entries"], self.snapshot[:40])
    for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
      self.host.__dict__.pop(name, None)
    verified = {row["seq_to"]: "verified" for row in self.rows()}
    with patch.object(acv, "read_chain_checks", return_value=(verified, "checked", 0)):
      result = acv.verify_chain(self.host, self.store, self.fresh())
    self.assertEqual((result["ok"], result["break"]), (True, None))

  def test_the_c1_guard_still_refuses_over_a_legacy_record(self):
    self.compact()
    self.strip_uploader()
    head = self.mem.fields[(self.audit.chain_key, "head")]
    self.hget_where((self.audit.chain_key, "head"), None)
    with self.assertRaises(cstore_audit.AuditReadUnavailable):
      self.add(1)
    self.assertEqual(self.mem.fields[(self.audit.chain_key, "head")], head)
    self.assertFalse(self.in_cstore(1))

  def test_cleanup_removes_no_entries_for_a_legacy_record(self):
    self.compact(sweeps=1)  # the record of 1-20 is written; nothing removed yet
    self.strip_uploader()
    self.as_other_node()  # read-back only, on a node that is not the uploader
    self.compact(sweeps=3)
    self.assertEqual(len(self.records()), 3)  # the records validate: the sweep goes on
    self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 21)))  # the legacy segment keeps its entries

  def test_cleanup_keeps_the_rows_of_a_legacy_record_whose_entries_are_gone(self):
    with patch.object(self.store, "drop_folded_audit_checkpoints", lambda *args, **kwargs: None):
      self.compact()  # entries 1-60 removed, their rows still live
    self.strip_uploader()
    self.as_other_node()
    self.compact(sweeps=2)
    row = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))
    self.assertIsNotNone(self.mem.fields.get(row))


class TestPluginReads(PluginCase):
  def test_list_audit_events_reads_the_same_page_after_compaction(self):
    r1fs = FakeR1fs()
    self.host.r1fs = self.plugin.r1fs = r1fs
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.add(45)
    for minute in range(3):
      self.sweep(minutes=minute)
    before = self.plugin.list_audit_events(self.admin, limit=100)["data"]
    tenant_before = self.plugin.list_audit_events(self.alice, tenant_id="tenant-x", limit=100)["data"]
    with patch.object(audit_segments, "SEGMENT_ENTRIES", 20):
      for _ in range(2):
        compaction.compact_due(self.host, self.store, CstoreAuditStore(self.host, NAMESPACE), spent=lambda: False)
    self.assertEqual(self.plugin.list_audit_events(self.admin, limit=100)["data"], before)
    self.assertEqual(self.plugin.list_audit_events(self.alice, tenant_id="tenant-x", limit=100)["data"], tenant_before)

class TestRepair5(CompactionCase):
  """RM-291 repair 5 (direct Codex review of 8559c193): C1 with an invalid first record, C2 with a reprovisioned uploader."""

  hget_where = TestFixRound20.hget_where

  def test_c1_an_empty_key_version_in_the_first_record_still_refuses_a_head_that_reads_none(self):
    self.compact()
    field = audit_segments.segment_field(20)
    self.mem.fields[(self.audit.segment_key, field)] = {**self.mem.fields[(self.audit.segment_key, field)], "key_version": ""}
    head = self.mem.fields[(self.audit.chain_key, "head")]
    self.hget_where((self.audit.chain_key, "head"), None)
    with self.assertRaises(cstore_audit.AuditReadUnavailable):
      self.add(1)
    self.assertEqual(self.mem.fields[(self.audit.chain_key, "head")], head)
    self.assertFalse(self.in_cstore(1))

  def test_c2_a_reprovisioned_uploader_with_its_pin_and_volume_removes_nothing(self):
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
      self.host.get_data_folder = lambda: tmp
      self.host._get_instance_data_subfolder = lambda: "inst"
      self.r1fs.relay = False
      self.compact(sweeps=1)
      for name in [name for name in self.host.__dict__ if name.startswith("_audit_segment")]:
        self.host.__dict__.pop(name)  # restarted
      self.host.ee_addr = "node-reprovisioned"  # and a new address, the same volume
      self.compact(sweeps=2)
      self.assertTrue(all(self.in_cstore(seq) for seq in range(1, 21)))



if __name__ == "__main__":
  unittest.main()
