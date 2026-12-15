"""One definition of a verify reply (`schemas/audit_verify_reply.schema.json`, design/tenancy/audit-trail.md): the schema
rejects what it should (version 2), the walk stops at the first missing slot and says where, one function sets the status, and every
verifier reply in the audit and Demo tests validates (the autouse fixture in `conftest.py`)."""
import copy
import json
import re
import os
import unittest
from types import SimpleNamespace

from extensions.business.cybersec.red_mesh.services import audit_chain_verify as acv
from extensions.business.cybersec.red_mesh.tenancy import audit_verify as av

from . import audit_reply_schema as schema
from .test_audit_checkpoint import NAMESPACE, Memory, append, stored
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore

SERVICES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "services")


def reply(**changes):
  base = {"schema_version": 2, "ok": True, "status": "ok", "mode": "full", "entries": 3, "invalid_checkpoints": 0, "break": None,
          "checkpoints": [], "anchored_through": 0, "not_anchored": 3, "chain_id": "c", "anchors": "not_checked", "unchecked": 0,
          "factory_check": "skipped", "checked_at": "2026-12-11T00:00:00+00:00"}
  return {**base, **changes}


class TestSchema(unittest.TestCase):
  def test_the_schema_accepts_each_status_and_rejects_a_contradiction(self):
    entry = {"kind": "entry", "seq": 2, "reason": "link"}
    segment = [{"seq_from": 1, "seq_to": 5, "reason": "segment_unavailable"}]
    good = [reply(), reply(ok=False, status="broken", **{"break": entry}),
            reply(ok=False, status="replica_incomplete", first_missing_seq=2),
            reply(mode="tenant", not_anchored_own=1, ok=False, status="replica_incomplete"),
            reply(ok=False, status="partial", unavailable_segments=segment),
            reply(ok=False, status="partial", unwalked_ranges=[{"seq_from": 9, "seq_to": 20, "reason": "walk_cap"}]),
            reply(ok=False, status="replica_incomplete", unavailable_segments=segment, first_missing_seq=4),
            reply(ok=False, status="partial", not_recomputed=[2, 5]),
            reply(mode="tenant", not_anchored_own=1)]
    for document in good:
      self.assertEqual(schema.errors(document), [], document)
    bad = {"ok with a status that is not ok": reply(ok=True, status="partial", unwalked_ranges=segment),
           "ok status with a gap listed": reply(first_missing_seq=2),
           "ok status with a break": reply(**{"break": entry}),
           "broken without a break": reply(ok=False, status="broken"),
           "broken with an empty kind": reply(ok=False, status="broken", **{"break": {"kind": "", "seq": 1, "reason": "link"}}),
           "broken with an unknown kind": reply(ok=False, status="broken", **{"break": {"kind": "other", "seq": 1, "reason": "link"}}),
           "full replica_incomplete without the first missing slot": reply(ok=False, status="replica_incomplete"),
           "version 1": reply(schema_version=1),
           "a full range without its bounds": reply(ok=False, status="partial", unwalked_ranges=[{"reason": "walk_cap"}]),
           "an empty anchor status": reply(checkpoints=[{"seq_from": 1, "seq_to": 2, "status": "local_only", "anchor_status": ""}]),
           "a checkpoint break at seq 0": reply(ok=False, status="broken", **{"break": {"kind": "checkpoint", "seq_to": 0, "reason": "anchor_root_unproven"}}),
           "partial without a range": reply(ok=False, status="partial"),
           "partial that also names a missing slot": reply(ok=False, status="partial", unwalked_ranges=segment, first_missing_seq=1),
           "tenant with a deployment seq": reply(mode="tenant", not_anchored_own=1, ok=False, status="replica_incomplete",
                                                 first_missing_seq=1),
           "tenant range with a seq": reply(mode="tenant", not_anchored_own=1, ok=False, status="partial", unavailable_segments=segment),
           "ok status with a skipped entry": reply(not_recomputed=[2]),
           "partial with an empty not_recomputed": reply(ok=False, status="partial", not_recomputed=[]),
           "not_recomputed with a seq 0": reply(ok=False, status="partial", not_recomputed=[0]),
           "an unknown field": reply(extra=1)}
    for name, document in bad.items():
      self.assertNotEqual(schema.errors(document), [], name)

  def test_the_status_is_set_by_one_function_only(self):
    for name in sorted(os.listdir(SERVICES)) + ["../tenancy/audit_verify.py"]:
      path = os.path.join(SERVICES, name)
      if not path.endswith(".py"):
        continue
      source = open(path, encoding="utf-8").read()
      if "verify_entries" not in source and "audit_verify" not in source:
        continue
      setters = re.findall(r"""\[["'](?:status|ok)["']\]\s*=[^=]|\.update\(.*["']status["']""", source)
      self.assertEqual(setters if name != "demo_audit.py" else [], [], name)  # a verifier's reply is never patched after the fact
    source = open(os.path.join(SERVICES, "..", "tenancy", "audit_verify.py"), encoding="utf-8").read()
    self.assertEqual(len(re.findall(r"derive_status\(", source)), 2)  # the definition and its one use
    self.assertEqual(derive(True, True, True), "broken")
    self.assertEqual(derive(False, True, True), "replica_incomplete")
    self.assertEqual(derive(False, False, True), "partial")
    self.assertEqual(derive(False, False, False), "ok")


def derive(broken, missing, partial):
  return av.derive_status(broken=broken, missing=missing, partial=partial)


class TestCoverage(unittest.TestCase):
  def setUp(self):
    self.audit = append(CstoreAuditStore(Memory(), NAMESPACE), 8)
    self.items = stored(self.audit)

  def verify(self, items, **kwargs):
    return av.verify_entries(items, chain_id=NAMESPACE, checkpoints=[], **kwargs)

  def conforms(self, result, **extra):
    """The reply a verifier's caller returns: the pure result plus the fields it adds; it validates against the schema."""
    full = {**result, "chain_id": NAMESPACE, "anchors": "not_checked", "unchecked": 0, "factory_check": "skipped",
            "checked_at": "2026-12-11T00:00:00+00:00", **extra}
    for row in full["checkpoints"]:
      row.setdefault("anchor_status", "submitted")
    self.assertEqual(schema.errors(full), [], full)
    return result

  def test_the_walk_stops_at_the_first_missing_slot_and_names_it(self):
    result = self.conforms(self.verify(self.items[:2], top=8))
    self.assertEqual((result["status"], result["first_missing_seq"], result["entries"], result["break"]), ("replica_incomplete", 3, 2, None))
    self.assertNotIn("unwalked_ranges", result)

  def test_a_checkpoint_over_a_range_with_a_hole_is_not_checked_never_a_root_mismatch(self):
    # Codex gate 3 r1 C3: checkpoint 1-3, slot 2 absent, slot 3 present with another hash
    row = {"seq_from": 1, "seq_to": 3, "root_hash": "ab" * 32}
    result = self.conforms(av.verify_entries([self.items[0], self.items[2]], chain_id=NAMESPACE, checkpoints=[row], slots=[1, 3], top=3))
    self.assertEqual((result["status"], result["checkpoints"][0]["status"], result["first_missing_seq"]), ("replica_incomplete", "not_checked", 2))

  def test_a_hole_ahead_of_an_unavailable_segment_hides_it(self):
    # Codex gate 3 r1 C2: slot 1 absent, compacted range 2-3 unavailable, slot 4 present
    gaps = {2: (3, "cd" * 32, "unavailable", self.items[0]["entry_hash"], 2)}
    result = self.conforms(self.verify([self.items[3]], slots=[4], top=4, gaps=gaps))
    self.assertEqual((result["status"], result["first_missing_seq"]), ("replica_incomplete", 1))
    self.assertNotIn("unavailable_segments", result)

  def test_a_walk_that_stopped_is_partial_over_the_unwalked_range_and_never_ok(self):
    result = self.conforms(self.verify(self.items, top=500, walked_to=len(self.items)))
    self.assertEqual((result["ok"], result["status"], result["unwalked_ranges"]),
                     (False, "partial", [{"seq_from": 9, "seq_to": 500, "reason": "walk_cap"}]))
    self.assertNotIn("first_missing_seq", result)

  def test_a_tenant_reader_is_told_a_range_was_not_covered_never_where(self):
    result = self.conforms(self.verify([{"seq": item["seq"], "body_hash": av.body_hash(item), "entry_hash": item["entry_hash"]}
                                        for item in self.items], mode="tenant", top=500, walked_to=8))
    self.assertEqual((result["status"], result["unwalked_ranges"]), ("partial", [{"reason": "walk_cap"}]))
    self.assertNotIn("500", json.dumps(result))

  def test_an_anchor_problem_is_a_break_in_the_status_not_added_after_it(self):
    anchor = {"seq": 1, "entry_hash": "0" * 64}
    result = self.conforms(av.verify_entries([], chain_id=NAMESPACE, anchor_root=anchor, checkpoints=[], anchor_problem="anchor_root_unproven"))
    self.assertEqual((result["ok"], result["status"], result["break"]), (False, "broken", {"kind": "checkpoint", "seq_to": 1, "reason": "anchor_root_unproven"}))


TX = "0x" + "ab" * 32


def submitted(items, seq_to, **change):
  return {"seq_from": 1, "seq_to": seq_to, "root_hash": items[seq_to - 1]["entry_hash"], "status": "submitted", "tx_hash": TX, **change}


class TestChainProof(unittest.TestCase):
  """Codex gate 3 r2: one tri-state reading of the registry's answer. Only a proven mismatch is a break, only a proven match
  is `verified` or `anchored`; an unavailable proof is `partial` or `not_checked`, never `broken` and never `ok`."""

  def setUp(self):
    self.items = stored(append(CstoreAuditStore(Memory(), NAMESPACE), 8))

  def verify(self, items=None, **kwargs):
    return av.verify_entries(self.items if items is None else items, chain_id=NAMESPACE, **kwargs)

  def test_the_reading_is_a_tri_state(self):
    self.assertEqual(av.chain_proof("verified"), av.MATCH)
    for unread in (None, "not_final", "unavailable", "confirmation_lost", "receipt_unavailable"):  # non-final data proves nothing
      self.assertEqual(av.chain_proof(unread), av.UNAVAILABLE, unread)
    for failed in ("no_receipt", "reverted", "wrong_root", "registry_not_created_by_factory"):
      self.assertEqual(av.chain_proof(failed), av.MISMATCH, failed)

  def test_only_a_proven_mismatch_is_a_break_and_only_a_proven_match_is_verified(self):
    for check, expected in (("verified", ("ok", "verified", 8)), ("no_receipt", ("broken", "mismatched", 0)),
                            (None, ("partial", "not_checked", 0)), ("unavailable", ("partial", "not_checked", 0)),
                            ("not_final", ("partial", "not_checked", 0)), ("confirmation_lost", ("partial", "not_checked", 0))):
      with self.subTest(check):
        result = self.verify(checkpoints=[submitted(self.items, 8)], chain_checks={} if check is None else {8: check})
        self.assertEqual((result["status"], result["checkpoints"][0]["status"], result["anchored_through"]), expected)
        self.assertEqual(result["break"] is not None, expected[0] == "broken")
        if check is None:  # Codex gate 3 r2 C5: the receipt read timed out on an intact range: never ok, and the range is named
          self.assertEqual((result["ok"], result["unavailable_segments"]), (False, [{"seq_from": 1, "seq_to": 8, "reason": "segment_unavailable"}]))
          local = self.verify(checkpoints=[submitted(self.items, 8)])  # a caller that read no registry at all: a local re-walk
          self.assertEqual((local["status"], local["checkpoints"][0]["status"]), ("ok", "local_only"))

  def test_a_hole_hides_every_judgement_of_a_checkpoint_at_or_past_it(self):
    # Codex gate 3 r2 C1: slot 2 absent; checkpoint 1-3 has a missing receipt, a stored mismatch and a gap before it
    rows = [submitted(self.items, 3, seq_from=1, status="mismatched", reason="x")]
    result = self.verify(self.items[:1], top=3, checkpoints=rows, chain_checks={3: "no_receipt"})
    self.assertEqual((result["status"], result["break"], result["first_missing_seq"], result["checkpoints"]),
                     ("replica_incomplete", None, 2, [{"seq_from": 1, "seq_to": 3, "status": "not_checked"}]))
    self.assertEqual(self.verify(self.items[:1], top=3, checkpoints=[submitted(self.items, 3, seq_from=2)])["break"], None)

  def test_a_root_is_never_compared_with_a_hash_the_walk_did_not_recompute(self):
    # Codex gate 3 r2 C4: slots 2-3 are an unreadable segment; the record claims its end hash, the checkpoint says another
    gaps = {2: (3, self.items[2]["entry_hash"], "unavailable", self.items[0]["entry_hash"], 2)}
    rows = [{"seq_from": 1, "seq_to": 3, "root_hash": "ab" * 32}]
    result = self.verify([self.items[0]] + self.items[3:], slots=[1, 4, 5, 6, 7, 8], top=8, checkpoints=rows, gaps=gaps)
    self.assertEqual((result["status"], result["break"], result["checkpoints"][0]["status"]), ("partial", None, "not_checked"))
    # nor is the head: it names the last slot of the unreadable range, and the record's claim is not a recomputed hash
    head = {"seq": 3, "entry_hash": "cd" * 32}
    result = self.verify([self.items[0]], top=3, gaps=gaps, head=head)
    self.assertEqual((result["status"], result["break"]), ("partial", None))

  def test_an_anchor_whose_proof_is_unavailable_credits_nothing_after_it(self):
    more = stored(append(CstoreAuditStore(Memory(), NAMESPACE), 12))
    anchor = {"seq": 8, "entry_hash": more[7]["entry_hash"]}
    rows = [{"seq_from": 9, "seq_to": 12, "root_hash": more[11]["entry_hash"], "status": "submitted", "tx_hash": TX}]
    result = av.verify_entries(more[8:], chain_id=NAMESPACE, anchor_root=anchor, checkpoints=rows, chain_checks={12: "verified"},
                               top=12, anchor_unproven=True)
    self.assertEqual((result["status"], result["anchored_through"], result["checkpoints"][0]["status"]), ("partial", 0, "not_checked"))


class TestWalk(unittest.TestCase):
  def test_a_compacted_segment_after_the_first_missing_slot_is_never_read(self):
    # Codex gate 3 r2 C3: slot 1 absent, a segment starts at 3: its archive is not fetched
    reads = []
    record = {"seq_from": 3, "seq_to": 4}
    audit = SimpleNamespace(namespace=NAMESPACE, raw_entry=lambda seq: None, segments=lambda: [record],
                            segment_entries=lambda rec: reads.append(rec) or ("ok", {}), differs=lambda rec: reads.append(rec),
                            malformed_slots=lambda rec: reads.append(rec) or [], removed_runs=lambda rec: reads.append(rec) or [])
    gaps = {}
    self.assertEqual(acv._walk(audit, 4, None, gaps), ([], []))
    self.assertEqual((reads, gaps), ([], {}))

  def audit(self, present):
    def raw_entry(seq):
      return {"seq": seq, "tenant_id": "tenant-x", "chain_id": NAMESPACE} if seq in present else None
    return SimpleNamespace(namespace=NAMESPACE, raw_entry=raw_entry)

  def test_a_walk_stops_at_the_first_empty_slot_and_reads_nothing_after_it(self):
    items, slots = acv._walk(self.audit({1, 2, 4}), 4, None)
    self.assertEqual(slots, [1, 2])
