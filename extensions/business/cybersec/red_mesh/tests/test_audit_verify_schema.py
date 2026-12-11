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

  def test_a_break_after_the_hole_is_not_read_the_hole_wins(self):
    # Codex gate 3 r1 C1: slots 1-2 absent, slot 3 malformed
    result = self.conforms(self.verify([{**self.items[2], "body": "x"}], slots=[3], top=4))
    self.assertEqual((result["status"], result["first_missing_seq"], result["break"]), ("replica_incomplete", 1, None))

  def test_a_break_before_the_hole_is_broken(self):
    result = self.conforms(self.verify([{**self.items[0], "entry_hash": "00" * 32}, self.items[2]], slots=[1, 3], top=3))
    self.assertEqual((result["status"], result["break"]["seq"]), ("broken", 1))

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

  def test_a_tenant_reader_is_never_told_which_slot_is_missing(self):
    redacted = [{"seq": item["seq"], "body_hash": av.body_hash(item), "entry_hash": item["entry_hash"]} for item in self.items[:2]]
    result = self.conforms(self.verify(redacted, mode="tenant", top=8))
    self.assertEqual(result["status"], "replica_incomplete")
    self.assertNotIn("first_missing_seq", result)

  def test_an_anchor_problem_is_a_break_in_the_status_not_added_after_it(self):
    anchor = {"seq": 1, "entry_hash": "0" * 64}
    result = self.conforms(av.verify_entries([], chain_id=NAMESPACE, anchor_root=anchor, checkpoints=[], anchor_problem="anchor_root_unproven"))
    self.assertEqual((result["ok"], result["status"], result["break"]), (False, "broken", {"kind": "checkpoint", "seq_to": 1, "reason": "anchor_root_unproven"}))


class TestWalk(unittest.TestCase):
  def audit(self, present):
    def raw_entry(seq):
      return {"seq": seq, "tenant_id": "tenant-x", "chain_id": NAMESPACE} if seq in present else None
    return SimpleNamespace(namespace=NAMESPACE, raw_entry=raw_entry)

  def test_a_walk_stops_at_the_first_empty_slot_and_reads_nothing_after_it(self):
    items, slots = acv._walk(self.audit({1, 2, 4}), 4, None)
    self.assertEqual(slots, [1, 2])
