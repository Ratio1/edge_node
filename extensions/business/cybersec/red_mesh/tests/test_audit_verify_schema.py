"""One definition of a verify reply (`schemas/audit_verify_reply.schema.json`, design/tenancy/audit-trail.md): the schema
rejects what it should, the walk cap and the missing listing say what they cover, one function sets the status, and every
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
  base = {"schema_version": 1, "ok": True, "status": "ok", "mode": "full", "entries": 3, "invalid_checkpoints": 0, "break": None,
          "checkpoints": [], "anchored_through": 0, "not_anchored": 3, "chain_id": "c", "anchors": "not_checked", "unchecked": 0,
          "factory_check": "skipped", "checked_at": "2026-12-11T00:00:00+00:00"}
  return {**base, **changes}


class TestSchema(unittest.TestCase):
  def test_the_schema_accepts_each_status_and_rejects_a_contradiction(self):
    entry = {"kind": "entry", "seq": 2, "reason": "link"}
    segment = [{"seq_from": 1, "seq_to": 5, "reason": "segment_unavailable"}]
    good = [reply(), reply(ok=False, status="broken", **{"break": entry}),
            reply(ok=False, status="replica_incomplete", missing_count=2, missing_seqs=[2, 3], missing_seqs_truncated=False),
            reply(ok=False, status="partial", unavailable_segments=segment),
            reply(ok=False, status="partial", unwalked_ranges=[{"seq_from": 9, "seq_to": 20, "reason": "walk_cap"}]),
            reply(ok=False, status="replica_incomplete", unavailable_segments=segment, missing_count=1, missing_seqs=[4], missing_seqs_truncated=False),
            reply(mode="tenant", not_anchored_own=1)]
    for document in good:
      self.assertEqual(schema.errors(document), [], document)
    bad = {"ok with a status that is not ok": reply(ok=True, status="partial", unwalked_ranges=segment),
           "ok status with a gap listed": reply(missing_count=1, missing_seqs=[2], missing_seqs_truncated=False),
           "ok status with a break": reply(**{"break": entry}),
           "broken without a break": reply(ok=False, status="broken"),
           "broken with an empty kind": reply(ok=False, status="broken", **{"break": {"kind": "", "seq": 1, "reason": "link"}}),
           "broken with an unknown kind": reply(ok=False, status="broken", **{"break": {"kind": "other", "seq": 1, "reason": "link"}}),
           "replica_incomplete without a count": reply(ok=False, status="replica_incomplete"),
           "full replica_incomplete without the listing": reply(ok=False, status="replica_incomplete", missing_count=1),
           "partial without a range": reply(ok=False, status="partial"),
           "partial that also counts missing": reply(ok=False, status="partial", unwalked_ranges=segment, missing_count=1,
                                                      missing_seqs=[1], missing_seqs_truncated=False),
           "tenant with deployment seqs": reply(mode="tenant", not_anchored_own=1, ok=False, status="replica_incomplete",
                                                missing_count=1, missing_seqs=[1]),
           "tenant range with a seq": reply(mode="tenant", not_anchored_own=1, ok=False, status="partial", unavailable_segments=segment),
           "more than 100 listed": reply(ok=False, status="replica_incomplete", missing_count=101, missing_seqs=list(range(1, 102)),
                                         missing_seqs_truncated=False),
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

  def test_the_replies_in_these_tests_are_validated(self):
    self.assertIn("checked", acv.verify_chain.__qualname__)  # the autouse fixture wraps every verifier


def derive(broken, missing, partial):
  return av.derive_status(broken=broken, missing=missing, partial=partial)


class TestCoverage(unittest.TestCase):
  def setUp(self):
    self.audit = append(CstoreAuditStore(Memory(), NAMESPACE), 8)
    self.items = stored(self.audit)

  def verify(self, items, **kwargs):
    return av.verify_entries(items, chain_id=NAMESPACE, checkpoints=[], **kwargs)

  def test_missing_listing_is_capped_at_100_and_says_so_while_the_count_is_exact(self):
    result = self.verify(self.items[:2], top=2 + 101)
    self.assertEqual((result["status"], result["missing_count"], len(result["missing_seqs"]), result["missing_seqs_truncated"]),
                     ("replica_incomplete", 101, 100, True))
    self.assertEqual(self.verify(self.items[:2], top=4)["missing_seqs_truncated"], False)

  def test_a_walk_that_stopped_is_partial_over_the_unwalked_range_and_never_ok(self):
    result = self.verify(self.items, top=500, walked_to=len(self.items))
    self.assertEqual((result["ok"], result["status"], result["unwalked_ranges"]),
                     (False, "partial", [{"seq_from": 9, "seq_to": 500, "reason": "walk_cap"}]))
    self.assertNotIn("missing_count", result)

  def test_missing_slots_in_the_walked_range_win_and_the_unwalked_range_is_still_listed(self):
    result = self.verify(self.items[:3], top=500, walked_to=10)
    self.assertEqual((result["status"], result["missing_seqs"], result["unwalked_ranges"][0]["seq_from"]),
                     ("replica_incomplete", [4, 5, 6, 7, 8, 9, 10], 11))

  def test_a_tenant_reader_is_told_a_range_was_not_covered_never_where(self):
    result = self.verify([{"seq": item["seq"], "body_hash": av.body_hash(item), "entry_hash": item["entry_hash"]}
                          for item in self.items], mode="tenant", top=500, walked_to=8)
    self.assertEqual((result["status"], result["unwalked_ranges"]), ("partial", [{"reason": "walk_cap"}]))
    self.assertNotIn("500", json.dumps(result))

  def test_an_anchor_problem_is_a_break_in_the_status_not_added_after_it(self):
    anchor = {"seq": 0, "entry_hash": "0" * 64}
    result = av.verify_entries([], chain_id=NAMESPACE, anchor_root=anchor, checkpoints=[], anchor_problem="anchor_root_unproven")
    self.assertEqual((result["ok"], result["status"], result["break"]), (False, "broken", {"kind": "checkpoint", "seq_to": 0, "reason": "anchor_root_unproven"}))


class TestWalk(unittest.TestCase):
  def audit(self, present, malformed=()):
    def raw_entry(seq):
      return {"seq": seq, "tenant_id": "tenant-x", "chain_id": NAMESPACE} if seq in present else None
    return SimpleNamespace(namespace=NAMESPACE, own_seqs=lambda tenant: [], raw_entry=raw_entry)

  def test_a_full_walk_stops_after_the_empty_run_cap_and_names_where(self):
    items, slots, walked_to = acv._walk(self.audit({400}), 500, None)
    self.assertEqual((items, slots, walked_to), ([], [], acv.MAX_EMPTY_RUN + 1))  # the entry at 400 is past the cap: partial, not read

  def test_a_tenant_walk_with_no_later_own_entry_reads_on_slot_by_slot(self):
    items, slots, walked_to = acv._walk(self.audit({3}), 3, "tenant-x")
    self.assertEqual((slots, walked_to), ([3], 3))  # slots 1 and 2 are absent, slot 3 is read though the index does not list it
