"""RM-291 phase 2: audit checkpoints, their anchoring through the RM-105 sweep, the anchor on `list_audit_events`
and `verify_audit_chain`. The chain is a fake `w3`; no call reaches a real RPC and no transaction is sent. Keys are
public test keys."""
import copy
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from eth_account.messages import encode_typed_data
from eth_utils import to_checksum_address

from extensions.business.cybersec.red_mesh.services import audit_chain_verify as acv
from extensions.business.cybersec.red_mesh.services import audit_checkpoint as ac
from extensions.business.cybersec.red_mesh.services import engagement_anchor as ea
from extensions.business.cybersec.red_mesh.services import redmesh_registry as rr
from extensions.business.cybersec.red_mesh.tenancy import audit_verify as av
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import new_body
from extensions.business.cybersec.red_mesh.tenancy.audit_checkpoints import MAX_CHECKPOINT_RANGE
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError, TenantStoreError

from .test_engagement_anchor import Chain, TransactionNotFound, chain_host  # noqa: F401
from .test_redmesh_registry import KEY, KEY_ADDRESS, REGISTRY, decoded_call, fake_block_hash, revert_with

T0 = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
MS0 = int(T0.timestamp() * 1000)
NAMESPACE = "namespace-1"


class TestRegistryHelpers(unittest.TestCase):
  def test_the_chain_id_hash_is_the_tag_then_the_chain_id_with_no_separator(self):
    self.assertEqual(rr.audit_chain_id_hash(NAMESPACE), rr.keccak(b"redmesh.audit-chain/1" + NAMESPACE.encode()))
    self.assertNotEqual(rr.audit_chain_id_hash("a"), rr.audit_chain_id_hash("b"))

  def test_the_checkpoint_key_is_the_contract_key(self):
    chain_hash = rr.audit_chain_id_hash(NAMESPACE)
    expected = rr.keccak(rr.abi_encode(["string", "bytes32", "uint64"], ["redmesh.audit-checkpoint/1", chain_hash, 100]))
    self.assertEqual(rr.audit_checkpoint_key(chain_hash, 100), expected)

  def test_the_node_signature_digest_is_the_eip712_typed_data_of_the_contract(self):
    message = {"chainIdHash": rr.audit_chain_id_hash(NAMESPACE), "seqFrom": 1, "seqTo": 100, "rootHash": b"\x07" * 32}
    typed = encode_typed_data(full_message={
      "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                 {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                "AuditCheckpoint": [{"name": "chainIdHash", "type": "bytes32"}, {"name": "seqFrom", "type": "uint64"},
                                    {"name": "seqTo", "type": "uint64"}, {"name": "rootHash", "type": "bytes32"}]},
      "primaryType": "AuditCheckpoint",
      "domain": {"name": "RedMeshRegistry", "version": "1", "chainId": 84532, "verifyingContract": REGISTRY},
      "message": message})
    independent = rr.keccak(b"\x19\x01" + typed.header + typed.body)
    self.assertEqual(rr.eip712_digest(84532, REGISTRY, "AuditCheckpoint", message), independent)
    args = rr.audit_checkpoint_args(KEY, 84532, REGISTRY, message)
    self.assertEqual(args[:4], [message["chainIdHash"], 1, 100, message["rootHash"]])
    from eth_account import Account
    from eth_account.messages import encode_defunct
    signer = Account.recover_message(encode_defunct(primitive=rr.keccak(rr.NODE_SIGNATURE_DOMAIN + independent)),
                                     signature=args[4])
    self.assertEqual(signer, KEY_ADDRESS)


class Memory:
  """The CStore methods the audit store and the administration store call, over one dict."""

  cfg_instance_id = "test"
  ee_addr = "node-1"

  def __init__(self):
    self.fields = {}

  def chainstore_hget(self, *, hkey, key):
    return self.fields.get((hkey, key))

  def chainstore_hset(self, *, hkey, key, value):
    self.fields[(hkey, key)] = value
    return True

  def chainstore_hkeys(self, *, hkey):
    return [key for store, key in self.fields if store == hkey and self.fields[(store, key)] is not None]

  def chainstore_hgetall(self, *, hkey):
    return {key: value for (store, key), value in self.fields.items() if store == hkey}


def append(store, count, *, tenant="tenant-x", start_ms=MS0, step_ms=1000):
  """`count` entries; the tenant of every third one is another (`tenant-y`), every fifth is deployment-level."""
  last = store._head()[0]
  for index in range(count):
    seq = last + index + 1
    owner = None if seq % 5 == 0 else ("tenant-y" if seq % 3 == 0 else tenant)
    store.append(new_body(tenant_id=owner, actor={"account_id": "alice", "role": "tenant_admin", "source": "api"},
                          action="settings_changed", object_kind="tenant", object_id=owner or "deployment",
                          occurred_at=start_ms + seq * step_ms))
  return store


def stored(store, count=None):
  head = store._head()[0] if count is None else count
  return [store.raw_entry(seq) for seq in range(1, head + 1)]


def checkpoint_of(items, seq_from, seq_to):
  return {"seq_from": seq_from, "seq_to": seq_to, "root_hash": items[seq_to - 1]["entry_hash"]}


def rechain_items(items):
  """The chain with entry 3 edited and the links after it recomputed."""
  items = copy.deepcopy(items)
  items[2]["object"] = {"kind": "tenant", "id": "forged"}
  return rechain(items, 3)


def rechain(items, start):
  """Rewrite entries from `start` on with consistent links, as a careful forger who edits entry `start` would."""
  items = copy.deepcopy(items)
  prev = items[start - 2]["entry_hash"] if start > 1 else None
  for item in items[start - 1:]:
    item["prev_hash"] = prev
    item["entry_hash"] = av.link_hash(prev, av.body_hash(item))
    prev = item["entry_hash"]
  return items


class TestVerifier(unittest.TestCase):
  def setUp(self):
    self.owner = Memory()
    self.audit = append(CstoreAuditStore(self.owner, NAMESPACE), 12)
    self.items = stored(self.audit)
    self.checkpoints = [checkpoint_of(self.items, 1, 5), checkpoint_of(self.items, 6, 10)]

  def verify(self, items=None, **kwargs):
    return av.verify_entries(self.items if items is None else items, chain_id=NAMESPACE,
                             checkpoints=kwargs.pop("checkpoints", self.checkpoints), **kwargs)

  def test_entry_1_without_a_prev_hash_key_is_a_break_in_full_mode(self):
    items = copy.deepcopy(self.items)
    del items[0]["prev_hash"]  # every hash intact: a missing key is not None
    result = self.verify(items)
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "entry", "seq": 1, "reason": "malformed"}))

  def test_an_intact_chain_verifies_and_entries_after_the_last_checkpoint_are_not_anchored(self):
    result = self.verify(chain_checks={5: "verified", 10: "verified"})
    self.assertEqual((result["ok"], result["break"], result["entries"], result["not_anchored"]), (True, None, 12, 2))
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["verified", "verified"])

  def test_the_result_says_through_which_seq_every_entry_is_covered(self):
    self.assertEqual(self.verify(chain_checks={5: "verified", 10: "verified"})["anchored_through"], 10)
    self.assertEqual(self.verify(chain_checks={5: "verified", 10: "not_final"})["anchored_through"], 5)
    self.assertEqual(self.verify()["anchored_through"], 0)  # local only: nothing is anchored
    self.assertNotIn("not_anchored_own", self.verify())

  def test_without_chain_values_the_checkpoints_are_only_locally_matched(self):
    result = self.verify()
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["local_only", "local_only"])
    self.assertEqual(result["not_anchored"], 12)

  def test_an_edited_entry_is_named(self):
    items = copy.deepcopy(self.items)
    items[2]["object"] = {"kind": "tenant", "id": "forged"}
    result = self.verify(items)
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"], {"kind": "entry", "seq": 3, "reason": "entry_hash"})

  def test_a_removed_entry_is_named(self):
    items = self.items[:3] + self.items[4:]
    self.assertEqual(self.verify(items)["break"], {"kind": "entry", "seq": 4, "reason": "sequence"})

  def test_a_missing_interior_slot_is_an_incomplete_replica_not_a_break(self):
    items = self.items[:3] + self.items[4:]
    slots = [seq for seq in range(1, 13) if seq != 4]
    result = self.verify(items, slots=slots, checkpoints=[])
    self.assertEqual((result["ok"], result["break"], result["status"], result["first_missing_seq"]), (False, None, "replica_incomplete", 4))
    self.assertEqual(result["entries"], 3)  # the walk stopped at the hole

  def test_nothing_after_a_missing_slot_is_read_and_no_checkpoint_past_the_hole_is_credited(self):
    items = copy.deepcopy(self.items[:3] + self.items[4:])
    items[6]["object"] = {"kind": "tenant", "id": "forged"}  # entry 8: after the hole, not read
    slots = [seq for seq in range(1, 13) if seq != 4]
    result = self.verify(items, slots=slots, chain_checks={5: "verified", 10: "verified"})
    self.assertEqual((result["status"], result["break"], result["first_missing_seq"]), ("replica_incomplete", None, 4))
    self.assertEqual((result["anchored_through"], [c["status"] for c in result["checkpoints"]]), (0, ["not_checked", "not_checked"]))

  def test_a_break_before_the_hole_is_still_found(self):
    items = copy.deepcopy(self.items[:3] + self.items[4:])
    items[1]["object"] = {"kind": "tenant", "id": "forged"}  # entry 2
    result = self.verify(items, slots=[seq for seq in range(1, 13) if seq != 4])
    self.assertEqual((result["status"], result["break"]["seq"]), ("broken", 2))

  def test_a_tenant_view_of_a_missing_slot_is_told_it_is_incomplete_never_which_slot(self):
    items = self.items[:3] + self.items[4:]
    result = self.verify(items, slots=[seq for seq in range(1, 13) if seq != 4], mode="tenant", checkpoints=[])
    self.assertEqual(result["status"], "replica_incomplete")
    self.assertNotIn("first_missing_seq", result)

  def test_an_inserted_entry_is_named(self):
    extra = copy.deepcopy(self.items[2])
    items = self.items[:3] + [extra] + self.items[3:]
    self.assertEqual(self.verify(items)["break"], {"kind": "entry", "seq": 4, "reason": "sequence"})

  def test_a_forger_who_rechains_the_tail_is_caught_by_the_checkpoint_root(self):
    items = copy.deepcopy(self.items)
    items[2]["object"] = {"kind": "tenant", "id": "forged"}
    result = self.verify(rechain(items, 3))
    self.assertEqual(result["break"], {"kind": "checkpoint", "seq_to": 5, "reason": "root_mismatch"})
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["mismatched", "mismatched"])

  def test_a_failed_chain_check_is_a_mismatch_even_when_the_local_chain_is_intact(self):
    result = self.verify(chain_checks={5: "wrong_root", 10: "verified"})
    self.assertEqual(result["break"], {"kind": "checkpoint", "seq_to": 5, "reason": "wrong_root"})
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["mismatched", "verified"])

  def test_a_checkpoint_beyond_the_walked_chain_is_an_incomplete_replica_naming_the_first_missing_slot(self):
    result = self.verify(self.items[:8], top=10)  # the tail 9..10 is absent, and checkpoint 6-10 claims it
    self.assertEqual((result["ok"], result["break"], result["status"], result["first_missing_seq"]), (False, None, "replica_incomplete", 9))
    self.assertEqual(result["checkpoints"][1]["status"], "not_checked")
    self.assertEqual(self.verify(self.items[:8], top=10, checkpoints=[])["status"], "replica_incomplete")

  def test_the_precedence_is_break_then_incomplete_then_ok(self):
    slots = [seq for seq in range(1, 13) if seq not in (4, 5)]
    result = self.verify(self.items[:3] + self.items[5:], slots=slots, checkpoints=[])  # slots 4 and 5 absent: the first is named
    self.assertEqual((result["status"], result["first_missing_seq"], result["ok"]), ("replica_incomplete", 4, False))
    # slot 3 malformed and slot 4 absent: the break before the hole wins
    items = copy.deepcopy(self.items[:2]) + [{"seq": 3, "junk": True}] + copy.deepcopy(self.items[4:])
    result = self.verify(items, slots=[seq for seq in range(1, 13) if seq != 4], checkpoints=[])
    self.assertEqual((result["status"], result["ok"], result["break"]), ("broken", False, {"kind": "entry", "seq": 3, "reason": "malformed"}))
    # slot 4 absent and slot 5 malformed: the hole stops the walk first (Codex gate 3 r1 C1)
    items = copy.deepcopy(self.items[:3] + self.items[4:])
    items[3] = {"seq": 5, "junk": True}
    result = self.verify(items, slots=[seq for seq in range(1, 13) if seq != 4], checkpoints=[])
    self.assertEqual((result["status"], result["break"], result["first_missing_seq"]), ("replica_incomplete", None, 4))
    self.assertEqual(self.verify()["status"], "ok")

  def test_checkpoint_ranges_that_overlap_or_leave_a_gap_are_a_break_in_continuity(self):
    items = self.items
    overlap = [checkpoint_of(items, 1, 5), checkpoint_of(items, 4, 10)]
    self.assertEqual(self.verify(checkpoints=overlap)["break"],
                     {"kind": "continuity", "seq_to": 10, "reason": "overlap", "expected_from": 6, "seq_from": 4})
    gap = [checkpoint_of(items, 1, 5), checkpoint_of(items, 8, 10)]
    self.assertEqual(self.verify(checkpoints=gap)["break"]["reason"], "gap")
    self.assertEqual(self.verify(checkpoints=[checkpoint_of(items, 3, 5)])["break"]["reason"], "gap")  # must start at 1

  def test_rows_anchored_mismatched_or_failed_make_the_result_not_ok_and_are_listed(self):
    for status in ("mismatched", "failed"):
      rows = [{**self.checkpoints[0], "status": status, "reason": "reverted", "final": True, "block_hash": "cd" * 32}, self.checkpoints[1]]
      result = self.verify(checkpoints=rows)
      self.assertEqual((result["ok"], result["break"]),
                       (False, {"kind": "checkpoint", "seq_to": 5, "reason": "anchor_" + status, "detail": "reverted"}))
      self.assertEqual(result["checkpoints"][0]["reason"], "reverted")

  def test_rows_that_did_not_validate_are_counted_and_make_the_result_not_ok(self):
    result = self.verify(invalid=2)
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "checkpoint_rows", "reason": "invalid", "count": 2}))

  def test_a_head_that_is_missing_invalid_wrong_or_behind_a_checkpoint_is_a_break(self):
    good = {"seq": 12, "entry_hash": self.items[11]["entry_hash"]}
    self.assertTrue(self.verify(head=good, top=12)["ok"])
    for head, reason in ((None, "head_missing"), ({"seq": "x"}, "head_invalid"),
                         ({"seq": 12, "entry_hash": "ab" * 32}, "head_mismatch"),
                         ({"seq": 8, "entry_hash": self.items[7]["entry_hash"]}, "head_behind")):
      self.assertEqual(self.verify(head=head, top=12)["break"], {"kind": "head", "reason": reason}, head)

  def test_a_head_at_seq_0_is_the_empty_chain_only_in_its_own_form(self):
    for head, ok in ((None, True), ({"seq": 0, "entry_hash": ""}, True), ({"seq": 0, "entry_hash": "00" * 32}, True),
                     ({"seq": 0, "entry_hash": "garbage"}, False), ({"seq": 0, "entry_hash": 7}, False),
                     ({"seq": -1, "entry_hash": ""}, False)):
      result = av.verify_entries([], chain_id=NAMESPACE, head=head, top=0)
      self.assertEqual((result["ok"], result["break"]),
                       (True, None) if ok else (False, {"kind": "head", "reason": "head_invalid"}), head)

  def test_every_mismatched_checkpoint_carries_its_own_reason(self):
    result = self.verify(chain_checks={5: "wrong_attestor", 10: "wrong_range"})
    self.assertEqual([(c["status"], c["reason"]) for c in result["checkpoints"]],
                     [("mismatched", "wrong_attestor"), ("mismatched", "wrong_range")])
    forged = self.verify(rechain_items(self.items), chain_checks={5: "verified", 10: "verified"})
    self.assertEqual([c["reason"] for c in forged["checkpoints"]], ["root_mismatch", "root_mismatch"])

  def test_the_invalid_row_count_is_in_the_result_even_when_an_entry_break_comes_first(self):
    items = self.items[:3] + self.items[4:]
    result = self.verify(items, invalid=2)
    self.assertEqual((result["break"]["kind"], result["invalid_checkpoints"]), ("entry", 2))
    self.assertEqual(self.verify()["invalid_checkpoints"], 0)

  def test_checkpoints_beyond_a_break_are_not_checked(self):
    items = self.items[:7] + self.items[8:]
    result = self.verify(items)
    self.assertEqual(result["break"]["seq"], 8)
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["local_only", "not_checked"])

  def test_a_range_after_an_earlier_checkpoint_starts_from_its_anchor_root(self):
    tail = self.items[5:]
    anchor = {"seq": 5, "entry_hash": self.items[4]["entry_hash"]}
    result = av.verify_entries(tail, chain_id=NAMESPACE, checkpoints=[self.checkpoints[1]], anchor_root=anchor)
    self.assertEqual((result["ok"], result["entries"]), (True, 7))
    wrong = av.verify_entries(tail, chain_id=NAMESPACE, anchor_root={"seq": 5, "entry_hash": "cd" * 32})
    self.assertEqual(wrong["break"], {"kind": "entry", "seq": 6, "reason": "link"})

  def test_an_entry_of_another_chain_is_refused(self):
    items = copy.deepcopy(self.items)
    items[0]["chain_id"] = "other"
    self.assertEqual(self.verify(items)["break"]["reason"], "malformed")


class TestTenantMode(unittest.TestCase):
  """A tenant export: its own entries in full, every other entry as `(seq, body_hash, entry_hash)`."""

  def setUp(self):
    self.audit = append(CstoreAuditStore(Memory(), NAMESPACE), 12)
    self.items = stored(self.audit)
    self.own = {item["seq"] for item in self.items if item["tenant_id"] == "tenant-x"}

  def export(self, items=None):
    return [item if item["seq"] in self.own else
            {"seq": item["seq"], "body_hash": av.body_hash(item), "entry_hash": item["entry_hash"]}
            for item in (self.items if items is None else items)]

  def verify(self, items, **kwargs):
    return av.verify_entries(items, chain_id=NAMESPACE, mode="tenant", **kwargs)

  def test_an_untouched_tenant_export_verifies(self):
    result = self.verify(self.export(), checkpoints=[checkpoint_of(self.items, 1, 8)])
    self.assertEqual((result["ok"], result["checkpoints"][0]["status"]), (True, "local_only"))

  def test_an_edit_of_the_tenants_own_entry_names_its_seq(self):
    items = copy.deepcopy(self.items)
    items[0]["object"] = {"kind": "tenant", "id": "forged"}
    result = self.verify(self.export(items))
    self.assertEqual(result["break"], {"kind": "entry", "seq": 1, "reason": "entry_hash"})

  def test_an_edit_of_a_foreign_entry_is_reported_without_its_seq_or_content(self):
    foreign = next(item["seq"] for item in self.items if item["seq"] not in self.own and item["seq"] > 4)
    items = copy.deepcopy(self.items)
    items[foreign - 1]["object"] = {"kind": "tenant", "id": "secret-forged-content"}
    result = self.verify(self.export(items))
    self.assertFalse(result["ok"])
    following = min(seq for seq in self.own if seq > foreign)  # the caller's next own entry
    self.assertEqual(result["break"], {"kind": "foreign", "message": f"chain break before your entry seq {following}"})
    text = json.dumps(result)
    self.assertNotIn(f'"seq": {foreign}', text)
    self.assertNotIn("secret-forged-content", text)

  def test_a_tenant_with_entries_on_both_sides_of_the_last_verified_checkpoint_gets_the_split(self):
    result = self.verify(self.export(), checkpoints=[checkpoint_of(self.items, 1, 8)], chain_checks={8: "verified"})
    above = len([seq for seq in self.own if seq > 8])
    self.assertEqual((result["anchored_through"], result["not_anchored"], result["not_anchored_own"]), (8, above, above))
    self.assertTrue(any(seq <= 8 for seq in self.own) and above)  # the tenant has entries on both sides

  def test_a_damaged_own_row_naming_a_foreign_seq_is_worded_by_its_slot(self):
    items = self.export()
    items[1] = {**items[1], "seq": 3}  # the own row in slot 2 claims seq 3, which is another tenant's slot
    result = self.verify(items)
    self.assertEqual(result["break"], {"kind": "entry", "seq": 2, "reason": "sequence"})
    self.assertNotIn("3", json.dumps(result["break"]))

  def test_a_break_nearer_to_a_later_own_entry_says_before(self):
    self.assertEqual(sorted(self.own), [1, 2, 4, 7, 8, 11])  # 6 is foreign, and 7 is the own entry next to it
    items = self.export()
    items[5] = {**items[5], "entry_hash": "ef" * 32}
    self.assertEqual(self.verify(items)["break"], {"kind": "foreign", "message": "chain break before your entry seq 7"})

  def test_a_range_with_no_own_entry_gives_no_position(self):
    items = [{"seq": 1, "body_hash": "aa" * 32, "entry_hash": "bb" * 32}]
    self.assertEqual(self.verify(items)["break"], {"kind": "foreign", "message": "chain break in the exported range"})

  def test_a_redacted_item_is_refused_in_full_mode(self):
    result = av.verify_entries(self.export(), chain_id=NAMESPACE, mode="full")
    self.assertEqual(result["break"]["reason"], "malformed")


def audit_log(message, *, attestor, address, tx_hash, block, node=KEY_ADDRESS):
  entry = next(e for e in rr.REGISTRY_ABI if e["type"] == "event" and e["name"] == "AuditCheckpointAnchored")
  plain = [i for i in entry["inputs"] if not i["indexed"]]
  extra = {"attestor": attestor, "node": node, "occurredAt": 1234}
  from eth_abi import encode
  data = encode([i["type"] for i in plain], [{**message, **extra}[i["name"]] for i in plain])
  return {"address": address, "transactionHash": tx_hash, "data": data, "blockNumber": block, "blockHash": fake_block_hash(block),
          "topics": [rr.event_topic("AuditCheckpointAnchored"), message["chainIdHash"],
                     rr.audit_checkpoint_key(message["chainIdHash"], message["seqTo"])]}


class AuditChain(Chain):
  """The RM-105 fake chain, with `anchorAuditCheckpoint` mined and logged as the registry does."""

  wrong_root = False  # the mined event names another root than the call

  def _mine(self, text, name, args):
    if name != "anchorAuditCheckpoint":
      return super()._mine(text, name, args)
    block, self.next_block = self.next_block, self.next_block + 1
    message = dict(zip(("chainIdHash", "seqFrom", "seqTo", "rootHash"), args))
    key = rr.anchor_key(name, message["chainIdHash"], rr.audit_checkpoint_key(message["chainIdHash"], message["seqTo"]))
    ok = self.status == 1 and key not in self.anchored
    receipt = {"status": 1 if ok else 0, "blockNumber": block, "blockHash": self.block_hash(block), "logs": []}
    if ok:
      if self.wrong_root:
        message["rootHash"] = b"\x01" * 32
      log = audit_log(message, attestor=self.attestor, address=self.event_registry,
                      tx_hash=bytes.fromhex(text[2:]), block=block)
      receipt["logs"] = [log]
      self.logs.append(log)
      self.anchored[key] = block
    self.mined[text] = receipt


_real_open = acv._open


def use_fake_chain(case):
  """The fake chain (`owner._attestation_web3`) in place of the verifier's RPC client, under the same budget check."""
  patcher = patch.object(acv, "_open", lambda owner, check, timeout: ea._BudgetedWeb3(owner._attestation_web3(timeout=timeout), check))
  patcher.start()
  case.addCleanup(patcher.stop)


class CheckpointCase(unittest.TestCase):
  def setUp(self):
    use_fake_chain(self)
    self.mem = Memory()
    self.host, self.chain = chain_host(AuditChain())
    for name in ("cfg_instance_id", "ee_addr", "chainstore_hget", "chainstore_hset", "chainstore_hkeys", "chainstore_hgetall"):
      setattr(self.host, name, getattr(self.mem, name))
    self.audit = CstoreAuditStore(self.host, NAMESPACE)
    self.store = CstoreTenantAdministrationStore(self.host, NAMESPACE)
    self.hash = rr.audit_chain_id_hash(NAMESPACE).hex()

  def add(self, count, **kwargs):
    append(self.audit, count, **kwargs)

  def sweep(self, minutes=0, hours=0, host=None, audit=True):
    return ea.sweep(host or self.host, self.store, now=T0 + timedelta(minutes=minutes, hours=hours),
                    audit=self.audit if audit else None)

  def rows(self):
    return list(self.store.list_audit_checkpoints(NAMESPACE)[0].values())

  def row(self, seq_to):
    return self.store.get("audit_checkpoint", NAMESPACE, f"{seq_to:012d}")


class TestCadence(CheckpointCase):
  def cut(self, **kwargs):
    return ac.cut_due(self.host, self.store, self.audit, now=T0 + timedelta(**kwargs))

  def put_invalid(self, seq_to):
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{seq_to:012d}"))
    self.mem.fields[(hkey, key)] = {"garbage": True}

  def skipped_lines(self):
    return [line for line in self.host.logs if "do not validate" in line]

  def test_the_rows_the_cutter_skips_are_logged_once_per_change_and_the_cutter_goes_on_after_the_valid_one(self):
    self.add(100)
    self.assertEqual(self.cut(), [100])
    for seq_to in (10, 20):
      self.put_invalid(seq_to)
    for minutes, expected in ((1, [200]), (2, [300])):
      self.add(100)
      self.assertEqual(self.cut(minutes=minutes), expected)  # it starts after the valid row at 100, not at the corrupt ones
    lines = self.skipped_lines()
    self.assertEqual(len(lines), 1)  # once over the sweeps
    self.assertIn(f"{10:012d}", lines[0])
    self.assertIn(f"{20:012d}", lines[0])  # every skipped row is named

  def test_a_corrupt_row_at_the_next_cut_key_is_logged_once_over_three_sweeps(self):
    self.add(200)
    self.put_invalid(100)
    for minutes in range(3):
      self.cut(minutes=minutes)
    self.assertEqual(len(self.skipped_lines()), 1)

  def test_a_corrupt_row_at_the_next_cut_key_stops_the_cutter_until_it_is_repaired(self):
    self.add(200)
    self.put_invalid(100)
    self.assertEqual(self.cut(), [])
    self.assertEqual(self.rows(), [])  # nothing is cut past the bad row: it could never be signed

  def test_an_enumerated_key_that_reads_as_none_is_invalid_and_the_cutter_writes_nothing_over_it(self):
    self.add(200)
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    self.mem.fields[(hkey, key)] = None  # production hgetall keeps a key whose value reads as None
    rows, invalid = self.store.list_audit_checkpoints(NAMESPACE)
    self.assertEqual((rows, invalid), ({}, [(NAMESPACE, f"{100:012d}")]))
    with patch.object(self.store, "put") as put:
      self.assertEqual(self.cut(), [])
    put.assert_not_called()

  def test_the_listing_verdict_wins_when_the_point_read_of_the_next_cut_key_returns_none(self):
    self.add(200)
    invalid = [(NAMESPACE, f"{100:012d}")]
    with patch.object(self.store, "list_audit_checkpoints", return_value=({}, invalid)), \
         patch.object(self.store, "get", return_value=None), patch.object(self.store, "put") as put:
      self.assertEqual(self.cut(), [])  # production chainstore_get turns a read error into None
    put.assert_not_called()

  def test_a_read_error_at_the_next_cut_key_cuts_nothing_and_the_ranges_follow_in_order_after_recovery(self):
    self.add(200)
    real_get, fail = self.store.get, [True]

    def get(kind, *ids):
      if fail[0] and ids[-1] == f"{100:012d}":
        raise TenantStoreError("Tenant storage cannot be read")
      return real_get(kind, *ids)

    with patch.object(self.store, "get", side_effect=get):
      self.assertEqual(self.cut(), [])
      self.assertEqual(self.rows(), [])
      fail[0] = False
      self.assertEqual(self.cut(), [100, 200])
    self.assertEqual([(row["seq_from"], row["seq_to"]) for row in self.rows()], [(1, 100), (101, 200)])

  def test_the_skipped_id_is_logged_before_a_failing_write(self):
    self.add(100)
    self.put_invalid(50)
    with patch.object(self.store, "put", side_effect=TenantStoreError("write failed")):
      with self.assertRaises(TenantStoreError):
        self.cut()
    self.assertIn(f"{50:012d}", self.skipped_lines()[0])

  def test_a_key_without_a_sequence_part_in_the_invalid_list_never_stops_the_cutter(self):
    self.add(100)
    with patch.object(self.store, "list_audit_checkpoints", return_value=({}, [(NAMESPACE,), ("x",), ()])):
      self.assertEqual(self.cut(), [100])
    self.assertEqual(len(self.skipped_lines()), 1)

  def test_the_skipped_row_line_names_at_most_ten_ids_and_counts_the_rest(self):
    self.add(100)
    invalid = [(NAMESPACE, f"{seq:012d}") for seq in range(1, 14)]
    with patch.object(self.store, "list_audit_checkpoints", return_value=({}, invalid)):
      self.cut()
    line = self.skipped_lines()[0]
    self.assertIn(f"{10:012d}", line)
    self.assertNotIn(f"{11:012d}", line)
    self.assertIn("and 3 more", line)

  def test_the_head_is_read_before_the_rows_are_listed(self):
    self.add(100)
    order = []
    real_head, real_list = self.audit.head, self.store.list_audit_checkpoints
    with patch.object(self.audit, "head", side_effect=lambda: order.append("head") or real_head()), \
         patch.object(self.store, "list_audit_checkpoints", side_effect=lambda *a, **k: order.append("list") or real_list(*a, **k)):
      self.cut()
    self.assertEqual(order[:2], ["head", "list"])

  def test_nothing_is_cut_below_100_entries_inside_24_hours(self):
    self.add(99)
    self.assertEqual((self.cut(hours=23), self.rows()), ([], []))

  def test_100_entries_cut_one_pending_checkpoint_with_the_root_of_entry_100(self):
    self.add(100)
    self.assertEqual(self.cut(), [100])
    (row,) = self.rows()
    self.assertEqual((row["status"], row["seq_from"], row["seq_to"], row["attempts"]), ("pending", 1, 100, 0))
    self.assertEqual(row["root_hash"], self.audit.entry(100)["entry_hash"])
    self.assertEqual((row["chain_id"], row["chain_id_hash"]), (NAMESPACE, self.hash))
    self.assertEqual((row["cut_at"], row["registry"], row["attester"], row["chain_id_evm"], row["network"]),
                     (T0.isoformat(), REGISTRY, KEY_ADDRESS, 84532, "testnet"))
    self.assertNotIn("tx_hash", row)

  def test_24_hours_after_entry_1_cut_the_checkpoint_at_the_head(self):
    self.add(5)  # entry 1 is at MS0 + 1 s
    self.assertEqual(self.cut(hours=24), [])  # 24 h minus one second since entry 1
    self.assertEqual(self.cut(hours=24, seconds=2), [5])
    self.assertEqual((self.rows()[0]["seq_from"], self.rows()[0]["seq_to"]), (1, 5))

  def test_an_idle_chain_gets_no_checkpoint(self):
    self.add(100)
    self.cut()
    self.assertEqual((self.cut(hours=72), len(self.rows())), ([], 1))

  def test_the_time_boundaries_are_a_grid_from_entry_1_kept_in_the_rows_across_a_restart(self):
    self.add(5)  # entry 1 is at MS0 + 1 s: the first boundary is MS0 + 1 s + 24 h
    self.assertEqual(self.cut(hours=30), [5])  # cut late, at hour 30: it still ends at the boundary
    first = MS0 + 1000 + 24 * 3600_000
    self.assertEqual(self.rows()[0]["boundary"], first)
    self.add(1, start_ms=MS0 + 31 * 3600_000)  # exactly one new entry, seq 6
    fresh = CstoreTenantAdministrationStore(self.host, NAMESPACE)  # a restart: nothing but the stored rows
    again = lambda **kwargs: ac.cut_due(self.host, fresh, CstoreAuditStore(self.host, NAMESPACE), now=T0 + timedelta(**kwargs))
    self.assertEqual(again(hours=48), [])  # the next boundary is the first one plus 24 h, not 24 h after the cut
    self.assertEqual(again(hours=48, seconds=2), [6])
    self.assertEqual([(row["seq_from"], row["seq_to"], row["boundary"]) for row in self.rows()],
                     [(1, 5, first), (6, 6, first + 24 * 3600_000)])

  def test_a_time_cut_ends_at_the_boundary_not_at_the_head(self):
    self.add(5)
    self.add(3, start_ms=MS0 + 25 * 3600_000)  # entries 6-8 are after the first boundary
    self.assertEqual(self.cut(hours=26), [5])

  def test_nodes_that_read_different_heads_cut_the_same_range(self):
    self.add(5)
    self.add(3, start_ms=MS0 + 25 * 3600_000)
    now_ms = int((T0 + timedelta(hours=26)).timestamp() * 1000)
    every = 24 * 3600_000
    origin = MS0 + 1000
    cut = lambda head: ac._next_cut(self.audit, 1, head, origin, now_ms, 100, every)
    self.assertEqual(cut(5), cut(8))
    self.assertEqual(cut(8), (5, origin + every))

  def test_nodes_with_clocks_on_either_side_of_a_boundary_cut_the_same_range(self):
    self.add(100, step_ms=3600_000)  # one entry an hour: the first boundary, 24 h after entry 1, is entry 25's time
    every, origin = 24 * 3600_000, MS0 + 3600_000
    before = ac._next_cut(self.audit, 1, 100, origin, origin + every - 1, 100, every)  # a clock a millisecond early
    after = ac._next_cut(self.audit, 1, 100, origin, origin + 99 * every, 100, every)  # a clock days late
    self.assertEqual((before, after), ((25, origin + every), (25, origin + every)))

  def test_a_full_count_range_followed_by_an_entry_past_the_boundary_uses_the_boundary_up_whatever_the_clock(self):
    self.add(100, step_ms=1000)  # entries 1-100 are inside the first boundary, 24 h after entry 1
    self.add(1, start_ms=MS0 + 25 * 3600_000)  # entry 101 is past it
    every, origin = 24 * 3600_000, MS0 + 1000
    for now_ms in (origin, origin + 3 * every):
      self.assertEqual(ac._next_cut(self.audit, 1, 101, origin, now_ms, 100, every), (100, origin + every))

  def test_a_time_cut_stops_at_the_first_entry_past_the_boundary_when_timestamps_are_out_of_order(self):
    audit = append(CstoreAuditStore(Memory(), NAMESPACE), 0)
    for offset in (0, 25, 23):  # entry 3 is older than entry 2
      audit.append(new_body(tenant_id=None, actor={"account_id": "a", "role": "r", "source": "api"}, action="settings_changed",
                            object_kind="deployment", object_id="deployment", occurred_at=MS0 + offset))
    for now_ms in (MS0, MS0 + 1000):
      self.assertEqual(ac._next_cut(audit, 1, 3, MS0 - 1, now_ms, 100, 25), (1, MS0 + 24))  # the prefix rule: 1, not 1-3

  def test_a_boundary_with_no_entry_before_it_is_skipped_by_the_same_arithmetic(self):
    self.add(2)
    self.add(1, start_ms=MS0 + 80 * 3600_000)  # entry 3 comes after the boundaries at 25 h, 49 h and 73 h
    self.assertEqual(self.cut(hours=100), [2, 3])
    self.assertEqual(self.rows()[1]["boundary"], MS0 + 1000 + 96 * 3600_000)

  def test_a_backlog_is_cut_in_ranges_of_100_and_the_rest_waits(self):
    self.add(250)
    self.assertEqual(self.cut(), [100, 200])
    self.assertEqual(self.cut(minutes=1), [])
    self.assertEqual(self.cut(hours=24, minutes=1), [250])

  def test_one_run_cuts_at_most_5_ranges_and_stops_when_the_budget_says_so(self):
    self.add(700)
    self.assertEqual(self.cut(), [100, 200, 300, 400, 500])
    self.assertEqual(ac.cut_due(self.host, self.store, self.audit, now=T0, spent=lambda cut: cut >= 1), [600])

  def test_two_cutters_on_one_store_write_one_set_of_rows(self):
    self.add(100)
    self.cut()
    first = copy.deepcopy(self.rows())
    other = CstoreTenantAdministrationStore(self.host, NAMESPACE)
    self.assertEqual(ac.cut_due(self.host, other, CstoreAuditStore(self.host, NAMESPACE), now=T0 + timedelta(minutes=3)), [])
    self.assertEqual(self.rows(), first)

  def test_the_next_cut_does_not_depend_on_the_clock_of_the_cut_before(self):
    self.add(100)  # entries 1-100 are all well before the first boundary, 24 h after entry 1
    self.assertEqual(self.cut(), [100])  # the node's clock was before the boundary
    origin = MS0 + 1000
    late = new_body(tenant_id=None, actor={"account_id": "a", "role": "r", "source": "api"}, action="settings_changed",
                    object_kind="deployment", object_id="deployment", occurred_at=origin + 23 * 3600_000)  # before the boundary
    self.audit.append(late)
    results = []
    for stored in (origin, origin + 24 * 3600_000):
      row = {key: value for key, value in self.row_at(100).items() if key not in ("schemaVersion", "namespace", "kind", "ids")}
      self.store.put("audit_checkpoint", NAMESPACE, f"{100:012d}", record={**row, "boundary": stored})
      results.append(self.cut(hours=25))
      del self.mem.fields[self.store._location("audit_checkpoint", (NAMESPACE, f"{101:012d}"))]  # no tombstone: a None value reads as unreadable
    self.assertEqual(results, [[101], [101]])

  def forged_row_case(self, **forged):
    self.add(100)
    self.assertEqual(self.cut(), [100])
    self.add(100)
    self.store.put("audit_checkpoint", NAMESPACE, f"{forged['seq_to']:012d}",
                   record=plain(self.row_at(100), root_hash="ab" * 32, seq_from=max(101, forged["seq_to"] - 99), **forged))
    self.assertEqual(self.cut(), [200])  # the cutter carries on from the last row in range
    self.assertEqual(self.cut(minutes=1), [])
    self.assertEqual(sum("lie beyond the audit chain" in line for line in self.host.logs), 1)  # logged once

  def test_fifty_newer_forged_verified_rows_do_not_hide_the_last_valid_row(self):
    self.add(100)
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.row_at(100)["status"], "verified")
    self.add(100)
    template = {key: value for key, value in self.row_at(100).items() if key not in ("schemaVersion", "namespace", "kind", "ids")}
    for index in range(60):
      seq = 10 ** 6 + index
      self.store.put("audit_checkpoint", NAMESPACE, f"{seq:012d}", record={**template, "seq_from": seq, "seq_to": seq})
    with patch.object(ac, "_next_cut", wraps=ac._next_cut) as step:
      self.assertEqual(self.cut(minutes=2), [200])
    self.assertEqual(step.call_args_list[0].args[1], 101)  # it resumed after the last valid row, not at entry 1

  def test_the_cutter_looks_no_row_up_in_a_list(self):
    class Rows(list):
      def __contains__(self, item):
        raise AssertionError("the rows are scanned as a list")
    self.add(100)
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    rows = Rows(self.rows())
    ac._last_in_range(self.host, rows, 100)

  def test_a_forged_row_beyond_the_head_is_ignored_and_logged_once(self):
    self.forged_row_case(seq_to=10 ** 9)

  def test_a_forged_boundary_costs_nothing(self):
    self.add(100)
    self.assertEqual(self.cut(), [100])
    self.add(100)
    self.store.put("audit_checkpoint", NAMESPACE, f"{100:012d}", record={
      **{key: value for key, value in self.row_at(100).items() if key not in ("schemaVersion", "namespace", "kind", "ids")},
      "boundary": 10 ** 15})
    self.assertEqual(self.cut(minutes=1), [200])  # no log, no restart: the boundary is not read
    self.assertFalse(any("lie beyond" in line for line in self.host.logs))

  def test_a_row_cut_by_a_fast_clock_is_not_discarded_by_a_slow_one(self):
    self.add(40, step_ms=1000)
    self.assertEqual(self.cut(hours=25), [40])  # a fast node cuts 1-40 at the boundary, 24 h after entry 1
    self.add(60)  # entries 41-100, dated before that boundary, arrive late
    with patch.object(ac, "_next_cut", wraps=ac._next_cut) as step:
      self.assertEqual(self.cut(hours=1), [])  # a slow node: 60 entries, boundary not yet passed for it
    self.assertEqual(step.call_args_list[0].args[1], 41)  # it resumes after the visible row
    self.assertEqual(self.cut(hours=25), [100])
    self.assertEqual([(row["seq_from"], row["seq_to"]) for row in self.rows()], [(1, 40), (41, 100)])

  def test_a_row_cut_on_an_idle_chain_with_a_boundary_past_its_last_entry_is_not_taken_for_forged(self):
    self.add(5)
    self.assertEqual(self.cut(hours=30), [5])  # the boundary, 24 h after entry 1, is far past entry 5
    self.assertEqual(self.cut(hours=31), [])
    self.assertFalse(any("lie beyond" in line for line in self.host.logs))
    self.add(1, start_ms=MS0 + 31 * 3600_000)
    self.assertEqual(self.cut(hours=49), [6])
    self.assertFalse(any("lie beyond" in line for line in self.host.logs))

  def row_at(self, seq_to):
    return self.store.get("audit_checkpoint", NAMESPACE, f"{seq_to:012d}")

  def test_the_cadence_comes_from_the_configuration(self):
    host, _ = chain_host(AuditChain(), AUDIT_CHECKPOINT_ENTRIES=10, AUDIT_CHECKPOINT_SECONDS=60)
    for name in ("cfg_instance_id", "ee_addr", "chainstore_hget", "chainstore_hset", "chainstore_hkeys", "chainstore_hgetall"):
      setattr(host, name, getattr(self.mem, name))
    self.add(25)
    self.assertEqual(ac.cut_due(host, self.store, self.audit, now=T0), [10, 20])
    self.assertEqual(ac.cut_due(host, self.store, self.audit, now=T0 + timedelta(seconds=61)), [25])

  def test_proof_disabled_cuts_nothing(self):
    host, _ = chain_host(AuditChain(), PROOF="disabled")
    self.add(100)
    self.assertEqual(ac.cut_due(host, self.store, self.audit, now=T0), [])
    self.assertEqual(self.rows(), [])

  def test_a_node_without_a_registry_address_cuts_nothing(self):
    host, _ = chain_host(AuditChain(), REGISTRY_ADDRESS="")
    self.add(100)
    self.assertEqual(ac.cut_due(host, self.store, self.audit, now=T0), [])

  def test_a_cut_that_another_node_wrote_first_is_not_rewritten(self):
    self.add(100)
    self.cut()
    first = copy.deepcopy(self.rows()[0])
    # a second node with an empty view of the rows cuts the same range at a later time
    with patch.object(self.store, "list_audit_checkpoints", return_value=({}, [])):
      self.assertEqual(self.cut(minutes=5), [])
    self.assertEqual(self.rows(), [first])


class TestImportOrder(unittest.TestCase):
  def test_the_administration_adapter_imports_first_in_a_fresh_interpreter(self):
    root = Path(__file__).resolve().parents[5]  # the edge_node checkout
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}  # the suite's own import paths
    done = subprocess.run([sys.executable, "-c", "import extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration"],
                          cwd=root, env=env, capture_output=True, text=True, timeout=120)
    self.assertEqual(done.returncode, 0, done.stderr[-600:])  # no cycle through the services package


class TestCheckpointRecord(CheckpointCase):
  def good(self):
    self.add(100)
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    return {key: value for key, value in self.rows()[0].items() if key not in ("schemaVersion", "namespace", "kind", "ids")}

  def put(self, record, seq_to=100):
    self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record=record)

  def test_a_row_the_cutter_and_sweep_could_not_have_written_is_refused(self):
    good = self.good()
    for change in ({"seq_from": 0}, {"seq_from": 101}, {"seq_to": 99}, {"status": "anchored"}, {"root_hash": "zz"},
                   {"chain_id_hash": "ab"}, {"cut_at": "2026-12-08T09:00:00"}, {"function": "anchorEngagement"},
                   {"chain_id": "other"}, {"status": "submitted"}, {"status": "verified", "tx_hash": "0x" + "ab" * 32},
                   {"chain_id_hash": "ab" * 32}, {"boundary": -1}, {"boundary": "x"}):
      with self.assertRaises(TenantStoreError, msg=str(change)):
        self.put({**good, **change})

  def test_a_row_longer_than_the_range_ceiling_is_refused_and_one_at_the_ceiling_is_not(self):
    good = self.good()
    self.put({**good, "seq_from": 1, "seq_to": MAX_CHECKPOINT_RANGE}, seq_to=MAX_CHECKPOINT_RANGE)
    with self.assertRaises(TenantStoreError):
      self.put({**good, "seq_from": 1, "seq_to": MAX_CHECKPOINT_RANGE + 1}, seq_to=MAX_CHECKPOINT_RANGE + 1)

  def test_rows_cut_at_100_stay_valid_after_the_cadence_is_set_to_50(self):
    self.good()
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 50
    self.assertEqual(self.store.list_audit_checkpoints(NAMESPACE)[1], [])  # the 100-entry row still validates
    self.add(50)
    self.assertEqual(ac.cut_due(self.host, self.store, self.audit, now=T0), [150])  # and the cutter resumes after it

  def test_a_cadence_above_the_ceiling_is_refused(self):
    from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = MAX_CHECKPOINT_RANGE + 1
    self.assertEqual(get_attestation_config(self.host)["AUDIT_CHECKPOINT_ENTRIES"], 100)

  def test_a_row_for_another_chain_id_is_refused_even_when_its_hash_and_key_agree(self):
    good = self.good()
    other = {**good, "chain_id": "other-chain", "chain_id_hash": rr.audit_chain_id_hash("other-chain").hex()}
    with self.assertRaises(TenantStoreError):
      self.store.put("audit_checkpoint", "other-chain", f"{100:012d}", record=other)

  def test_a_row_that_does_not_validate_is_left_out_of_the_listing_and_counted(self):
    self.good()
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    bad = {**self.mem.fields[(hkey, key)], "status": "anchored"}
    self.mem.fields[(hkey, key)] = bad
    self.assertEqual((self.rows(), self.store.list_audit_checkpoints(NAMESPACE)[1]), ([], [(NAMESPACE, f"{100:012d}")]))


class TestCheckpointStore(CheckpointCase):
  """The checkpoint rows have their own hkey: their number never reaches the tenancy enumeration."""

  def test_the_rows_live_in_their_own_hkey(self):
    tenancy, _ = self.store._location("engagement", ("t", "e"))
    audit, _ = self.store._location("audit_checkpoint", (NAMESPACE, "x"))
    self.assertNotEqual(tenancy, audit)
    self.assertIn("audit-checkpoints", audit)

  def test_a_large_checkpoint_count_leaves_the_tenancy_enumeration_working(self):
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import MAX_ENUMERATED_RECORDS
    hkey, _ = self.store._location("audit_checkpoint", (NAMESPACE, "x"))
    for seq in range(1, MAX_ENUMERATED_RECORDS + 2):
      self.mem.fields[(hkey, f"junk-{seq}")] = {}
    self.assertEqual(self.store.list_all_engagements(), ([], []))
    self.assertEqual(self.store.list_tenant_records(), ([], []))
    with self.assertRaises(TenantStoreError):  # only the checkpoint listing is past its own limit
      self.store.list_audit_checkpoints(NAMESPACE)

  def test_a_checkpoint_store_past_8000_rows_warns_once_per_change_of_state(self):
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CHECKPOINT_ROWS_WARNING
    self.add(100)
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    template = self.row(100)
    warned = lambda: sum("audit checkpoint store holds more than" in line for line in self.host.logs)
    self.store.list_audit_checkpoints(NAMESPACE)
    self.assertEqual(warned(), 0)
    hkey, _ = self.store._location("audit_checkpoint", (NAMESPACE, "x"))
    for seq in range(101, CHECKPOINT_ROWS_WARNING + 102):  # one past the warning with the cut row
      key = self.store._location("audit_checkpoint", (NAMESPACE, f"{seq:012d}"))[1]
      self.mem.fields[(hkey, key)] = {**{k: v for k, v in template.items() if k not in ("ids",)},
                                      "seq_from": seq, "seq_to": seq, "ids": [NAMESPACE, f"{seq:012d}"]}
    self.store.list_audit_checkpoints(NAMESPACE)
    self.store.list_audit_checkpoints(NAMESPACE, recent=50)
    self.assertEqual(warned(), 1)  # twice listed, once logged
    for key in [key for (store, key) in self.mem.fields if store == hkey][1:]:
      del self.mem.fields[(hkey, key)]
    self.store.list_audit_checkpoints(NAMESPACE)
    self.store.list_audit_checkpoints(NAMESPACE)
    self.assertEqual(warned(), 1)  # back under: no line
    self.assertFalse(self.host.__dict__["_audit_checkpoint_rows_over"])

  def test_the_sweep_listing_keeps_the_rows_not_yet_verified_and_the_newest_ones(self):
    self.add(60)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)
    self.sweep(minutes=2)
    self.assertEqual([row["status"] for row in self.rows()], ["verified"] * 6)
    old = {key: value for key, value in self.row(10).items() if key not in ("schemaVersion", "namespace", "kind", "ids", "tx_hash", "nonce", "submitted_at", "verified_at", "block")}
    self.store.put("audit_checkpoint", NAMESPACE, f"{10:012d}", record={**old, "status": "pending"})
    kept, _ = self.store.list_audit_checkpoints(NAMESPACE, recent=2)
    self.assertEqual([ids[1] for ids in kept], [f"{seq:012d}" for seq in (10, 50, 60)])
    self.assertEqual(list(self.store.list_audit_checkpoints(NAMESPACE, recent=0)[0]), [(NAMESPACE, f"{10:012d}")])


class TestCheckpointSweep(CheckpointCase):
  def setUp(self):
    super().setUp()
    self.add(100)

  def test_pending_then_submitted_then_verified_with_the_signed_call(self):
    self.sweep()
    pending = self.row(100)
    self.assertEqual(pending["status"], "submitted")
    function, args = decoded_call(self.chain.estimates[-1])
    self.assertEqual(function, "anchorAuditCheckpoint")
    self.assertEqual(args[:4], (bytes.fromhex(self.hash), 1, 100, bytes.fromhex(self.audit.entry(100)["entry_hash"])))
    from eth_account import Account
    from eth_account.messages import encode_defunct
    digest = rr.eip712_digest(84532, REGISTRY, "AuditCheckpoint", dict(zip(("chainIdHash", "seqFrom", "seqTo", "rootHash"), args)))
    self.assertEqual(Account.recover_message(encode_defunct(primitive=rr.keccak(rr.NODE_SIGNATURE_DOMAIN + digest)),
                                             signature=args[4]), KEY_ADDRESS)
    self.assertEqual((pending["attempts"], pending["nonce"], pending["submitted_at"]), (1, 7, T0.isoformat()))
    self.assertEqual(pending["cut_at"], T0.isoformat())
    self.sweep(minutes=2)
    verified = self.row(100)
    self.assertEqual((verified["status"], verified["tx_hash"], verified["block"]), ("verified", pending["tx_hash"], 50))
    self.assertEqual(verified["verified_at"], (T0 + timedelta(minutes=2)).isoformat())
    self.assertEqual((verified["registry"], verified["attester"], verified["chain_id_evm"]), (REGISTRY, KEY_ADDRESS, 84532))
    self.assertEqual(len(self.chain.sent), 1)

  def test_an_unreachable_chain_keeps_the_checkpoint_pending_and_never_blocks_an_append(self):
    self.chain.down = True
    self.sweep()
    self.sweep(minutes=5)
    self.assertEqual([(row["status"], "tx_hash" in row) for row in self.rows()], [("pending", False)])
    last = self.audit.append(new_body(tenant_id="tenant-x", actor={"account_id": "a", "role": "r", "source": "api"},
                                      action="settings_changed", object_kind="tenant", object_id="tenant-x"))
    self.assertEqual(last["seq"], 101)
    self.chain.down = False
    self.sweep(minutes=6)
    self.assertEqual(self.row(100)["status"], "submitted")
    self.sweep(minutes=7)
    self.assertEqual(self.row(100)["status"], "verified")

  def test_the_cutter_failing_never_stops_an_append_or_the_engagement_sweep(self):
    with patch.object(ea, "cut_due", side_effect=RuntimeError("boom")):
      self.sweep()
    self.assertTrue(any("Audit checkpoint cut failed" in line for line in self.host.logs))
    self.assertEqual(self.audit.append(new_body(tenant_id=None, actor={"account_id": "a", "role": "r", "source": "api"},
                                                action="settings_changed", object_kind="deployment",
                                                object_id="deployment"))["seq"], 101)

  def test_a_checkpoint_anchored_by_another_node_is_adopted_and_not_sent_twice(self):
    self.sweep()
    first = self.row(100)
    stale = {key: value for key, value in first.items()
             if key not in ("schemaVersion", "namespace", "kind", "ids", "tx_hash", "nonce", "submitted_at")}
    self.store.put("audit_checkpoint", NAMESPACE, f"{100:012d}", record={**stale, "status": "pending", "attempts": 0})
    self.sweep(minutes=1)
    adopted = self.row(100)
    self.assertEqual((adopted["status"], adopted["tx_hash"]), ("submitted", first["tx_hash"]))
    self.assertEqual((len(self.chain.sent), len(self.chain.estimates)), (1, 1))
    self.sweep(minutes=2)
    self.assertEqual(self.row(100)["status"], "verified")

  def test_an_event_with_another_root_is_a_mismatch_never_verified(self):
    self.chain.wrong_root = True
    self.sweep()
    self.sweep(minutes=1)
    row = self.row(100)
    self.assertEqual(row["status"], "mismatched")
    self.assertIn("event", row["reason"])

  def test_a_rejected_checkpoint_is_failed_with_the_contract_error(self):
    self.chain.estimate_error = revert_with("NodeNotListed", KEY_ADDRESS)
    self.sweep()
    self.assertEqual((self.row(100)["status"], self.row(100)["reason"]), ("failed", "NodeNotListed"))
    self.sweep(minutes=1)  # failed is sent again only after an explicit resubmit
    self.assertEqual(len(self.chain.estimates), 1)

  def test_a_local_chain_that_no_longer_holds_the_cut_root_is_never_signed(self):
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    entry = self.audit.raw_entry(100)
    self.mem.fields[(self.audit.chain_key, f"{100:012d}")] = {**entry, "entry_hash": "ab" * 32}
    self.sweep()
    self.assertEqual((self.row(100)["status"], self.row(100)["reason"]), ("mismatched", "root_mismatch"))
    self.assertEqual(self.chain.estimates, [])

  def test_an_edited_terminal_entry_that_keeps_its_stored_hash_is_never_signed(self):
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    entry = self.audit.raw_entry(100)
    self.mem.fields[(self.audit.chain_key, f"{100:012d}")] = {**entry, "object": {"kind": "tenant", "id": "forged"}}
    self.assertEqual(self.row(100)["root_hash"], entry["entry_hash"])  # the stored hash still equals the row's root
    self.sweep()
    self.assertEqual((self.row(100)["status"], self.row(100)["reason"], self.chain.estimates), ("mismatched", "root_mismatch", []))

  def test_a_range_with_a_missing_slot_is_never_signed_though_its_last_entry_is_intact(self):
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    self.slot99 = self.mem.fields[(self.audit.chain_key, f"{99:012d}")]
    del self.mem.fields[(self.audit.chain_key, f"{99:012d}")]
    self.audit.entry(100)  # entry 100 alone still validates
    self.sweep()
    # not decidable here (a replica gap), so it waits unsigned and is never a root mismatch
    self.assertEqual((self.row(100)["status"], "reason" in self.row(100), self.chain.estimates), ("pending", False, []))
    self.mem.fields[(self.audit.chain_key, f"{99:012d}")] = self.slot99
    self.sweep(minutes=1)
    self.assertEqual(self.row(100)["status"], "submitted")

  def test_a_predecessor_re_chained_together_with_the_next_range_is_never_signed(self):
    self.forged_continuation()
    self.sweep()
    self.assertEqual((self.row(200)["status"], self.row(200)["reason"]), ("mismatched", "root_mismatch"))  # not the local entry 100
    self.assertEqual(self.chain.estimates, [])

  def test_a_range_longer_than_the_ceiling_is_refused_before_anything_is_read(self):
    chain = ea._Chain.__new__(ea._Chain)
    chain.audit, chain.store = self.audit, None
    reads = []
    with patch.object(CstoreAuditStore, "raw_entry", lambda store, seq: reads.append(seq)):
      self.assertIsNone(chain.audit_root(1, MAX_CHECKPOINT_RANGE + 1))
    self.assertEqual(reads, [])

  def forged_continuation(self):
    """Entry 100 is edited and re-chained with 101-200 after the checkpoint at 100 was cut."""
    self.assertEqual(ac.cut_due(self.host, self.store, self.audit, now=T0), [100])
    items = stored(self.audit)
    items[99]["object"] = {"kind": "tenant", "id": "forged"}
    item = rechain(items, 100)[99]
    self.mem.fields[(self.audit.chain_key, f"{100:012d}")] = item
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 100, "entry_hash": item["entry_hash"]}
    self.add(100)
    self.assertEqual(ac.cut_due(self.host, self.store, self.audit, now=T0), [200])

  def test_an_unreadable_predecessor_row_leaves_the_range_pending_and_unsigned(self):
    self.forged_continuation()
    real = self.store.get
    def get(kind, *ids):
      if ids[1] == f"{100:012d}":
        raise TenantStoreError("Tenant storage cannot be read")
      return real(kind, *ids)
    with patch.object(self.store, "get", side_effect=get):
      self.sweep()
    self.assertEqual((self.row(200)["status"], self.chain.estimates), ("pending", []))

  def test_a_predecessor_row_the_adapter_reads_as_absent_leaves_the_range_pending_and_unsigned(self):
    self.forged_continuation()  # the production read turns an error into None: absent and unreadable look alike
    real = self.store.get
    def get(kind, *ids):
      return None if ids[1] == f"{100:012d}" else real(kind, *ids)
    with patch.object(self.store, "get", side_effect=get):
      self.sweep()
      self.sweep(minutes=1)
    self.assertEqual((self.row(200)["status"], self.chain.estimates), ("pending", []))
    lines = [line for line in self.host.logs if "predecessor_missing" in line]
    self.assertEqual(len(lines), 1)  # logged once per change of state, with the range
    self.assertIn("101-200", lines[0])

  def test_a_malformed_predecessor_row_is_logged_and_leaves_the_range_pending_and_unsigned(self):
    self.forged_continuation()
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    self.mem.fields[(hkey, key)] = "{not json"
    self.sweep()
    self.assertEqual(len([line for line in self.host.logs if "predecessor_invalid" in line]), 1)
    self.assertEqual((self.row(200)["status"], self.chain.estimates), ("pending", []))

  def test_a_predecessor_row_that_does_not_validate_leaves_the_range_pending_and_unsigned(self):
    self.forged_continuation()
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    self.mem.fields[(hkey, key)] = {**self.mem.fields[(hkey, key)], "status": "anchored"}
    self.sweep()
    self.assertEqual((self.row(200)["status"], self.chain.estimates), ("pending", []))

  def test_a_checkpoint_naming_another_chain_commitment_is_never_signed(self):
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    row = self.row(100)
    subject = ea._SUBJECTS[ea.AUDIT_CHECKPOINT_KIND]
    chain = SimpleNamespace(owner=SimpleNamespace(), audit_root=lambda seq_from, seq_to: row["root_hash"])
    self.assertIsNone(subject.presign(chain, row))
    other = {**row, "chain_id_hash": rr.audit_chain_id_hash("other").hex()}
    self.assertEqual(subject.presign(chain, other), {"mismatched": "chain_id_hash_mismatch"})

  def test_an_audit_key_the_registry_already_holds_with_another_root_is_a_mismatch_and_nothing_is_signed(self):
    chain_hash = bytes.fromhex(self.hash)
    key = rr.anchor_key("anchorAuditCheckpoint", chain_hash, rr.audit_checkpoint_key(chain_hash, 100))
    other = audit_log({"chainIdHash": chain_hash, "seqFrom": 1, "seqTo": 100, "rootHash": b"\x09" * 32},
                      attestor=KEY_ADDRESS, address=REGISTRY, tx_hash=b"\xaa" * 32, block=77)
    self.chain.logs.append(other)
    self.chain.anchored[key] = 77
    self.sweep()
    self.assertEqual((self.row(100)["status"], self.row(100)["reason"], self.chain.estimates),
                     ("mismatched", "anchored_with_other_digest", []))

  def test_another_root_anchored_in_a_block_that_is_not_final_is_no_terminal_state_yet(self):
    chain_hash = bytes.fromhex(self.hash)
    key = rr.anchor_key("anchorAuditCheckpoint", chain_hash, rr.audit_checkpoint_key(chain_hash, 100))
    self.chain.logs.append(audit_log({"chainIdHash": chain_hash, "seqFrom": 1, "seqTo": 100, "rootHash": b"\x09" * 32},
                                     attestor=KEY_ADDRESS, address=REGISTRY, tx_hash=b"\xaa" * 32, block=77))
    self.chain.anchored[key] = 77
    self.chain.finalized = 76
    self.sweep()
    self.assertNotIn(self.row(100).get("status") if self.row(100) else None, ("mismatched", "failed"))
    self.chain.finalized = 77
    self.sweep(minutes=1)
    self.assertEqual((self.row(100)["status"], self.row(100)["final"]), ("mismatched", True))

  def test_a_verified_checkpoint_whose_local_root_changes_is_found_at_the_slow_reread(self):
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.row(100)["status"], "verified")
    entry = self.audit.raw_entry(100)
    self.mem.fields[(self.audit.chain_key, f"{100:012d}")] = {**entry, "entry_hash": "ab" * 32}
    self.sweep(hours=7)
    self.assertEqual((self.row(100)["status"], self.row(100)["reason"]), ("mismatched", "mismatch: digest"))

  def test_a_verified_checkpoint_with_an_unreadable_slot_in_its_range_stays_verified_and_heals_a_false_mismatch(self):
    self.sweep()
    self.sweep(minutes=1)
    key = (self.audit.chain_key, f"{50:012d}")
    slot = self.mem.fields.pop(key)  # a replica gap in the range
    self.sweep(hours=7)
    self.assertEqual((self.row(100)["status"], "reason" in self.row(100)), ("verified", False))
    # the row today's replica wrote: mismatched on the digest alone, with the slot still missing it is not re-judged as failed
    row = self.row(100)
    self.store.put("audit_checkpoint", NAMESPACE, f"{100:012d}",
                   record={**{k: v for k, v in row.items() if k not in ("schemaVersion", "namespace", "kind", "ids", "verified_at")},
                           "status": "mismatched", "reason": "mismatch: digest", "checked_at": (T0 + timedelta(hours=7)).isoformat()})
    self.sweep(hours=14)
    self.assertEqual((self.row(100)["status"], self.row(100)["reason"]), ("mismatched", "mismatch: digest"))  # not decidable: left alone
    self.mem.fields[key] = slot  # the replica is complete
    self.sweep(hours=21)
    self.assertEqual((self.row(100)["status"], "reason" in self.row(100)), ("verified", False))

  def test_a_hash_invalid_entry_after_a_hole_is_not_read_the_checkpoint_is_not_judged(self):
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.row(100)["status"], "verified")
    self.mem.fields.pop((self.audit.chain_key, f"{50:012d}"))  # a hole ...
    entry = self.audit.raw_entry(80)
    self.mem.fields[(self.audit.chain_key, f"{80:012d}")] = {**entry, "object": {"kind": "tenant", "id": "forged"}}  # ... and a forgery after it
    self.sweep(hours=7)
    self.assertEqual((self.row(100)["status"], "reason" in self.row(100)), ("verified", False))  # the walk stopped at the hole: undecided

  def test_a_submitted_checkpoint_with_a_missing_slot_defers_without_stamping_the_replicated_row(self):
    self.sweep()  # Codex gate 3 r1 I7
    before = self.row(100)
    key = (self.audit.chain_key, f"{50:012d}")
    slot = self.mem.fields.pop(key)
    self.sweep(minutes=1)
    self.assertEqual((self.row(100)["status"], self.row(100).get("checked_at")), (before["status"], before.get("checked_at")))
    self.mem.fields[key] = slot
    self.sweep(minutes=2)
    self.assertEqual(self.row(100)["status"], "verified")

  def test_an_undecided_digest_read_never_stamps_the_replicated_row_so_a_complete_peer_is_not_held_back(self):
    self.sweep()
    self.sweep(minutes=1)
    key = (self.audit.chain_key, f"{50:012d}")
    slot = self.mem.fields.pop(key)
    row = self.row(100)
    stored = {**{k: v for k, v in row.items() if k not in ("schemaVersion", "namespace", "kind", "ids", "verified_at")},
              "status": "mismatched", "reason": "mismatch: digest", "checked_at": (T0 + timedelta(hours=7)).isoformat()}
    self.store.put("audit_checkpoint", NAMESPACE, f"{100:012d}", record=stored)
    self.sweep(hours=14)  # this node's replica is incomplete: nothing decided
    self.assertEqual(self.row(100)["checked_at"], stored["checked_at"])  # the shared row is untouched
    self.sweep(hours=15)
    self.assertEqual(self.row(100)["status"], "mismatched")  # this node's own visit time throttles it
    self.mem.fields[key] = slot  # a peer with a complete replica, never having visited the row
    self.host.__dict__.pop("_engagement_anchor_visit_times", None)
    self.sweep(hours=14, minutes=1)
    self.assertEqual(self.row(100)["status"], "verified")

  def verified_pair_without_the_first_row(self):
    self.add(100)
    self.sweep()
    self.sweep(minutes=1)
    self.sweep(minutes=2)
    self.assertEqual((self.row(100)["status"], self.row(200)["status"]), ("verified", "verified"))
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    self.first_row = self.mem.fields.pop((hkey, key))  # the predecessor row of 101-200 is gone

  def test_a_verified_row_whose_predecessor_is_missing_that_is_no_longer_final_stays_verified(self):
    self.verified_pair_without_the_first_row()
    self.chain.finalized = 5
    self.sweep(hours=7)
    self.assertEqual(self.row(200)["status"], "verified")  # a lost confirmation is never persisted as a terminal state

  def test_a_hash_invalid_entry_inside_a_range_whose_predecessor_row_is_missing_is_a_mismatch_not_a_deferral(self):
    self.verified_pair_without_the_first_row()
    entry = self.audit.raw_entry(150)
    self.mem.fields[(self.audit.chain_key, f"{150:012d}")] = {**entry, "object": {"kind": "tenant", "id": "forged"}}
    self.sweep(hours=7)
    self.assertEqual((self.row(200)["status"], self.row(200)["reason"]), ("mismatched", "mismatch: digest"))

  def test_a_verified_row_whose_predecessor_is_missing_is_left_as_it_is_when_nothing_was_lost(self):
    self.verified_pair_without_the_first_row()
    before = self.row(200)
    self.sweep(hours=7)
    self.assertEqual(self.row(200), before)
    self.assertEqual(len([line for line in self.host.logs if "predecessor_missing" in line]), 1)

  def test_a_second_predecessor_outage_is_logged_again_after_a_read_that_decided_the_root(self):
    self.verified_pair_without_the_first_row()
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    saved = {k: v for k, v in self.mem.fields.items()}
    self.sweep(hours=7)  # outage one: logged
    self.assertEqual(len([line for line in self.host.logs if "predecessor_missing" in line]), 1)
    self.mem.fields[(hkey, key)] = self.first_row  # recovery: the read decides the root
    self.sweep(hours=14)
    del self.mem.fields[(hkey, key)]  # outage two
    self.sweep(hours=21)
    self.assertEqual(len([line for line in self.host.logs if "predecessor_missing" in line]), 2)

  def test_a_second_predecessor_outage_is_logged_again_after_a_read_that_waits_for_finality(self):
    self.chain.finalized = 10  # receipts are fine but not final: the rows stay submitted
    self.add(100)
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual((self.row(100)["status"], self.row(200)["status"]), ("submitted", "submitted"))
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{100:012d}"))
    first = self.mem.fields.pop((hkey, key))
    self.sweep(minutes=2)  # outage one
    self.mem.fields[(hkey, key)] = first
    self.sweep(minutes=3)  # recovery: the root is decided while the receipt waits for finality
    del self.mem.fields[(hkey, key)]
    self.sweep(minutes=4)  # outage two
    self.assertEqual(len([line for line in self.host.logs if "predecessor_missing" in line]), 2)

  def test_a_receipt_below_the_finalized_block_is_needed_for_verified(self):
    self.chain.finalized = 10
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.row(100)["status"], "submitted")
    self.chain.finalized = 1000
    self.sweep(minutes=2)
    self.assertEqual(self.row(100)["status"], "verified")

  def test_without_an_audit_store_the_sweep_leaves_checkpoints_alone(self):
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    self.sweep(audit=False)
    self.assertEqual((self.row(100)["status"], self.chain.estimates), ("pending", []))

  def test_a_cut_costs_no_attempt_so_one_range_per_sweep_never_starves_the_submissions(self):
    host, chain = chain_host(AuditChain(), ANCHOR_BATCH=1)
    for name in ("cfg_instance_id", "ee_addr", "chainstore_hget", "chainstore_hset", "chainstore_hkeys", "chainstore_hgetall"):
      setattr(host, name, getattr(self.mem, name))
    self.sweep(host=host)  # the setUp range is cut and, the batch being one, submitted in the same sweep
    self.assertEqual((len(chain.sent), self.row(100)["status"]), (1, "submitted"))
    for minute in (1, 2):
      self.add(100)  # one new count range per interval
      self.sweep(host=host, minutes=minute)
    self.assertEqual(len(self.rows()), 3)
    self.assertGreaterEqual(len(chain.sent), 3 - 1)  # sweeps 2 and 3 each still made their one attempt after the cut


def plain(row, **changes):
  """A checkpoint row as a `pending` record: no transaction, no read-back."""
  gone = ("schemaVersion", "namespace", "kind", "ids", "tx_hash", "nonce", "submitted_at", "verified_at", "block", "reason")
  return {**{key: value for key, value in row.items() if key not in gone}, "status": "pending", **changes}


FACTORY = to_checksum_address("0x" + "fa" * 20)
OTHER_REGISTRY = to_checksum_address("0x" + "cd" * 20)
ID_HASH = "0x" + "5d" * 32


def pin_factory(case, named=REGISTRY, **extra):
  """Pin the factory and its deployment hash; the fake factory emitted `RegistryCreated` for `named` (None: nothing)."""
  case.host.cfg_attestation.update({"FACTORY_ADDRESS": FACTORY, "DEPLOYMENT_ID_HASH": ID_HASH, **extra})
  if named is not None:
    case.chain.logs.append({"address": FACTORY, "blockNumber": 40, "data": b"",
                            "topics": [rr.REGISTRY_CREATED_TOPIC, bytes.fromhex(ID_HASH[2:]), bytes.fromhex(named[2:]).rjust(32, b"\0")]})


class TestFactoryCheck(CheckpointCase):
  """RM-291 phase 6: the pinned factory must name the registry, in the sweep and in verify."""

  def test_a_registry_the_factory_names_anchors_and_verifies(self):
    pin_factory(self)
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.row(10)["status"], "verified")
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["ok"], result["anchors"], result["anchored_through"]), (True, "checked", 10))

  def test_a_registry_the_factory_does_not_name_is_refused_by_the_sweep_and_by_verify(self):
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()  # unpinned: anchors and verifies as before
    self.sweep(minutes=1)
    pin_factory(self, named=OTHER_REGISTRY)  # a look-alike: the factory named another address
    self.add(10)
    sent = len(self.chain.sent)
    self.sweep(minutes=2)
    self.assertEqual(len(self.chain.sent), sent)  # nothing was sent
    self.assertTrue(any("not named by the pinned factory" in line for line in self.host.logs))
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "checkpoint", "seq_to": 10, "reason": "registry_not_created_by_factory"}))

  def anchored_then(self):
    """Anchor 1-10 unpinned, then apply the pins and add 10 more entries."""
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)
    self.add(10)

  def test_a_half_set_pin_is_refused(self):
    self.anchored_then()
    self.host.cfg_attestation["FACTORY_ADDRESS"] = FACTORY
    sent = len(self.chain.sent)
    self.sweep(minutes=2)
    self.assertEqual(len(self.chain.sent), sent)
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["ok"], result["break"]["reason"], result["factory_check"]), (False, "factory_pin_invalid", "invalid"))

  def test_a_wrong_deployment_hash_is_refused(self):
    self.anchored_then()
    pin_factory(self, DEPLOYMENT_ID_HASH="0x" + "5e" * 32)  # the factory's log carries ID_HASH
    sent = len(self.chain.sent)
    self.sweep(minutes=2)
    self.assertEqual(len(self.chain.sent), sent)
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual(result["break"]["reason"], "registry_not_created_by_factory")

  def test_a_node_that_ignores_the_filter_cannot_vouch_for_another_registry(self):
    self.anchored_then()
    pin_factory(self, named=OTHER_REGISTRY)
    self.chain.lying_rpc = True  # get_logs returns every log, the wrong-topic one included
    sent = len(self.chain.sent)
    self.sweep(minutes=2)
    self.assertEqual(len(self.chain.sent), sent)
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    self.assertEqual(acv.verify_chain(self.host, self.store, self.audit)["break"]["reason"], "registry_not_created_by_factory")

  def test_the_factory_check_pages_so_an_rpc_that_caps_the_range_still_answers(self):
    from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
    pin_factory(self)
    self.chain.block_number = rr.AUDIT_EVENT_PAGE_BLOCKS * 3 + 7
    spans, get_logs = [], self.chain.get_logs

    def capped(query):
      spans.append(query["toBlock"] - query["fromBlock"])
      if query["toBlock"] - query["fromBlock"] >= rr.AUDIT_EVENT_PAGE_BLOCKS:
        raise ValueError("query exceeds max block range")
      return get_logs(query)
    self.chain.get_logs = capped
    self.assertEqual(rr.check_factory(SimpleNamespace(eth=self.chain), get_attestation_config(self.host)), (True, "ok"))
    self.assertTrue(spans)

  def test_the_factory_check_scan_is_bounded_and_an_unanswered_scan_is_an_error_never_a_no(self):
    from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
    pin_factory(self, named=OTHER_REGISTRY)
    self.chain.block_number = rr.AUDIT_EVENT_PAGE_BLOCKS * (rr.FACTORY_MAX_PAGES + 30)
    queries, get_logs = [], self.chain.get_logs
    self.chain.get_logs = lambda query: (queries.append(query), get_logs(query))[1]
    with self.assertRaises(rr.RegistryError) as raised:
      rr.check_factory(SimpleNamespace(eth=self.chain), get_attestation_config(self.host))
    self.assertEqual(raised.exception.name, "factory_scan_incomplete")
    self.assertEqual(len(queries), rr.FACTORY_MAX_PAGES)

  def test_an_rpc_error_reading_the_factory_fails_closed(self):
    pin_factory(self)
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)  # anchored and verified, then the RPC breaks
    self.chain.get_logs = lambda query: (_ for _ in ()).throw(ConnectionError("rpc down"))
    self.add(10)
    sent = len(self.chain.sent)
    self.sweep(minutes=2)
    self.assertEqual(len(self.chain.sent), sent)
    self.assertTrue(any("rpc_unavailable" in line for line in self.host.logs))
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["anchors"], result["factory_check"]), ("not_checked", "skipped"))

  def test_a_malformed_pin_is_invalid_even_when_the_rpc_was_not_read(self):
    self.anchored_then()
    self.host.cfg_attestation["FACTORY_ADDRESS"] = FACTORY  # half set: no deployment hash
    self.chain.down = True
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["anchors"], result["factory_check"]), ("not_checked", "invalid"))

  def test_an_unpinned_node_says_the_factory_check_was_skipped_and_a_pinned_one_that_it_ran(self):
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(acv.verify_chain(self.host, self.store, self.audit)["factory_check"], "skipped")
    pin_factory(self, named=REGISTRY)
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["ok"], result["factory_check"]), (True, "checked"))

  def test_the_pin_state_takes_lowercase_and_refuses_a_bad_checksum(self):
    from extensions.business.cybersec.red_mesh.services.config import _factory_pin_state
    self.assertEqual(_factory_pin_state(FACTORY.lower(), ID_HASH.upper().replace("0X", "0x")), (FACTORY, ID_HASH, "ok"))
    # mixed case whose checksum is wrong whatever FACTORY is: the checksum casing of the lowercase address, with one letter flipped
    right = to_checksum_address(FACTORY.lower())
    at = next(i for i, ch in enumerate(right) if i > 1 and ch.isalpha())
    wrong = right[:at] + right[at].swapcase() + right[at + 1:]
    self.assertNotEqual(wrong, right)
    self.assertNotEqual(wrong, wrong.lower())
    self.assertNotEqual(wrong, wrong.upper())
    self.assertEqual(_factory_pin_state(wrong, ID_HASH)[2], "invalid")
    self.assertEqual(_factory_pin_state(FACTORY, "0x12")[2], "invalid")
    self.assertEqual(_factory_pin_state("", "")[2], "unpinned")


class TestOnchainEnumeration(CheckpointCase):
  """RM-291 phase 8: `AuditCheckpointAnchored` events of the chain with no local row are a finding, not a failure."""

  def setUp(self):
    super().setUp()
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)

  def foreign(self, seq_from, seq_to, *, block=60, root=b"\x07" * 32, chain_hash=None, address=None):
    message = {"chainIdHash": chain_hash or bytes.fromhex(self.hash), "seqFrom": seq_from, "seqTo": seq_to, "rootHash": root}
    log = audit_log(message, attestor=OTHER_REGISTRY, address=address or REGISTRY, tx_hash=bytes([seq_to]) * 32, block=block)
    self.chain.logs.append(log)
    return log

  def verify(self):
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    self.host.__dict__.pop("_audit_onchain_cache", None)
    return acv.verify_chain(self.host, self.store, self.audit)

  def test_a_chain_with_only_our_checkpoints_reports_none(self):
    result = self.verify()
    self.assertEqual((result["ok"], result["onchain_scan"], result["onchain_unknown"]), (True, "checked", 0))
    self.assertNotIn("onchain_extra", result)

  def test_an_event_with_no_local_row_is_a_finding_and_the_result_stays_ok(self):
    self.foreign(11, 20)
    result = self.verify()
    self.assertTrue(result["ok"])
    self.assertEqual(result["onchain_unknown"], 1)
    self.assertEqual(result["onchain_extra"], [{
      "seq_from": 11, "seq_to": 20, "root_hash": "0x" + "07" * 32, "attestor": OTHER_REGISTRY.lower(),
      "tx_hash": "0x" + "14" * 32, "block": 60, "reason": "no_local_record"}])

  def test_an_event_at_a_known_seq_with_another_root_differs_from_local(self):
    self.foreign(1, 10, root=b"\x08" * 32, block=61)
    result = self.verify()
    self.assertEqual([item["reason"] for item in result["onchain_extra"]], ["differs_from_local"])

  def test_events_of_another_chain_or_another_contract_are_not_ours(self):
    self.foreign(11, 20, chain_hash=b"\x09" * 32)
    self.foreign(21, 30, address=OTHER_REGISTRY)
    self.chain.lying_rpc = True  # the node ignores every filter
    self.assertEqual(self.verify()["onchain_unknown"], 0)

  def test_the_scan_pages_through_the_blocks_and_finds_an_event_on_a_late_page(self):
    self.chain.block_number = rr.AUDIT_EVENT_PAGE_BLOCKS * 2 + 7
    self.foreign(11, 20, block=rr.AUDIT_EVENT_PAGE_BLOCKS * 2 + 3)
    queries = []
    get_logs = self.chain.get_logs
    self.chain.get_logs = lambda query: (queries.append(query), get_logs(query))[1]
    result = self.verify()
    self.assertEqual(result["onchain_unknown"], 1)
    self.assertTrue(all(q["toBlock"] - q["fromBlock"] < rr.AUDIT_EVENT_PAGE_BLOCKS for q in queries))
    self.assertEqual(queries[0]["fromBlock"], self.host.cfg_attestation.get("REGISTRY_DEPLOY_BLOCK", 0))  # starts at the deploy block, as the factory check
    self.assertTrue(any(q["toBlock"] == self.chain.block_number for q in queries))

  def test_the_page_cap_makes_the_scan_partial_and_never_clean(self):
    self.chain.block_number = rr.AUDIT_EVENT_PAGE_BLOCKS * 5
    self.foreign(11, 20, block=60)
    with patch.object(rr, "AUDIT_EVENT_MAX_PAGES", 2):
      result = self.verify()
    self.assertEqual((result["onchain_scan"], result["onchain_unknown"]), ("partial", 1))

  def test_an_rpc_error_fails_closed_to_not_checked(self):
    get_logs = self.chain.get_logs
    self.chain.get_logs = lambda query: (_ for _ in ()).throw(ConnectionError("rpc down"))
    result = self.verify()
    self.assertEqual((result["onchain_scan"], result["onchain_unknown"]), ("not_checked", 0))
    self.chain.get_logs = get_logs

  def test_a_malformed_log_from_the_registry_fails_closed(self):
    log = self.foreign(11, 20)
    log["data"] = b"\x01"
    self.assertEqual(self.verify()["onchain_scan"], "not_checked")

  def test_a_log_without_its_indexed_checkpoint_key_fails_closed(self):
    log = self.foreign(11, 20)
    log["topics"] = log["topics"][:2]  # event and chain topics only: `decode_event` would drop `checkpointKey` silently
    self.assertEqual(self.verify()["onchain_scan"], "not_checked")

  def test_a_registry_the_pinned_factory_does_not_name_is_not_read_for_events(self):
    pin_factory(self, named=OTHER_REGISTRY)
    self.foreign(11, 20)
    result = self.verify()
    self.assertEqual((result["onchain_scan"], result["onchain_unknown"]), ("not_checked", 0))

  def test_a_tenant_reader_gets_the_count_and_no_range(self):
    self.foreign(11, 20)
    self.host.__dict__.pop("_audit_chain_check_cache", None)
    self.host.__dict__.pop("_audit_onchain_cache", None)
    result = acv.verify_chain(self.host, self.store, self.audit, tenant_id="t-none")
    self.assertEqual(result["onchain_unknown"], 1)
    self.assertNotIn("onchain_extra", result)


class TestVerifyChain(CheckpointCase):
  """`verify_chain` on the stored chain, with the fake registry as the chain value."""

  def setUp(self):
    super().setUp()
    self.add(30, step_ms=1000)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()           # cut 1-10, 11-20, 21-30 and submit all three
    self.sweep(minutes=1)  # read all three back

  def verify(self, cached=False, host=None, **kwargs):
    if not cached:
      for name in ("_audit_verify_cache", "_audit_chain_check_cache"):
        (host or self.host).__dict__.pop(name, None)
    return acv.verify_chain(host or self.host, self.store, self.audit, **kwargs)

  def tamper(self, seq, **changes):
    entry = self.audit.raw_entry(seq)
    self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = {**entry, **changes}

  def drop(self, *seqs):
    for seq in seqs:
      del self.mem.fields[(self.audit.chain_key, f"{seq:012d}")]

  def set_head(self, value):
    self.mem.fields[(self.audit.chain_key, "head")] = value

  def test_a_result_from_a_missing_head_is_never_cached(self):
    with patch.object(self.store, "list_audit_checkpoints", return_value=({}, [])), \
         patch.object(self.audit, "raw_head", return_value=None):
      entry = self.audit.raw_entry(1)
      self.drop(1)
      self.assertTrue(self.verify()["ok"])  # nothing readable: looks empty
      self.mem.fields[(self.audit.chain_key, f"{1:012d}")] = entry
      second = self.verify(cached=True)  # within the TTL, the same caches
    self.assertEqual((second["ok"], second["break"]), (False, {"kind": "head", "reason": "head_missing"}))

  def test_a_head_read_that_gives_none_on_a_nonempty_chain_with_no_checkpoint_is_not_ok(self):
    with patch.object(self.store, "list_audit_checkpoints", return_value=({}, [])), \
         patch.object(self.audit, "raw_head", return_value=None):
      result = self.verify()
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "head", "reason": "head_missing"}))
    self.assertGreaterEqual(result["entries"], 1)

  def forge(self, seq_to, address=REGISTRY, attestor=KEY_ADDRESS, **message):
    """Replace the log of the checkpoint's transaction with one that differs in what the arguments say."""
    row = self.row(seq_to)
    receipt = self.chain.mined[row["tx_hash"]]
    signed = {"chainIdHash": bytes.fromhex(row["chain_id_hash"]), "seqFrom": row["seq_from"], "seqTo": row["seq_to"],
              "rootHash": bytes.fromhex(row["root_hash"]), **message}
    receipt["logs"] = [audit_log(signed, attestor=attestor, address=address, tx_hash=bytes.fromhex(row["tx_hash"][2:]),
                                 block=receipt["blockNumber"])]

  def test_anchors_are_not_checked_when_no_receipt_was_read(self):
    for seq_to in (10, 20, 30):  # with proof disabled and no submitted row, nothing is read
      row = {k: v for k, v in self.row(seq_to).items() if k not in ("schemaVersion", "namespace", "kind", "ids")}
      for name in ("tx_hash", "nonce", "submitted_at", "block", "verified_at"):
        row.pop(name, None)
      self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record={**row, "status": "pending", "attempts": 0})
    result = self.verify()
    self.assertEqual((result["anchors"], result["anchored_through"], result["anchors_note"]),
                     ("not_checked", 0, "no checkpoint has been submitted to the registry yet"))
    self.host.cfg_attestation["PROOF"] = "disabled"
    result = self.verify()
    self.assertEqual((result["anchors"], result["anchored_through"]), ("not_checked", 0))

  def test_anchors_are_not_checked_when_proof_is_disabled_even_with_submitted_rows(self):
    self.host.cfg_attestation["PROOF"] = "disabled"
    result = self.verify()
    self.assertEqual((result["anchors"], result["anchored_through"], result["anchors_note"]), ("not_checked", 0, "anchors not checked"))

  def test_stored_rows_without_final_or_block_hash_are_proven_fresh_from_the_chain(self):
    """Live shape (RM-308 smoke): `verified` rows stored before the finality model carry no `final` and no `block_hash`."""
    for seq_to in (10, 20, 30):
      row = {key: value for key, value in self.row(seq_to).items()
             if key not in ("schemaVersion", "namespace", "kind", "ids", "final", "block_hash")}
      self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record=row)
    result = self.verify()
    self.assertEqual((result["ok"], result["status"], result["anchors"], result["anchored_through"]), (True, "ok", "checked", 30))
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["verified"] * 3)

  def test_a_node_with_no_chain_access_says_so_instead_of_anchors_not_checked(self):
    """A VPN-mode node (`EE_VPN_IMPL`, network `VPN`) has no RPC: its anchored rows cannot be proven, and the note says why."""
    self.host.bc.get_evm_network.return_value = "VPN"
    result = self.verify()
    self.assertEqual((result["status"], result["anchors"]), ("partial", "not_checked"))
    self.assertIn("no chain access", result["anchors_note"])
    # a listed range may be an unproven receipt or a real archive gap (both carry `segment_unavailable`): the text claims neither
    self.assertIn("may be anchored checkpoints that cannot be proven here", result["anchors_note"])
    self.assertNotIn("not archived segments", result["anchors_note"])
    self.assertNotIn("retrying will not help", result["anchors_note"])
    self.assertTrue(result["unavailable_segments"])
    self.assertEqual({item["reason"] for item in result["unavailable_segments"]}, {"segment_unavailable"})  # the schema's enum, unchanged

  def test_a_missing_final_slot_is_reported_without_a_read_above_the_top(self):
    reads = []
    real = self.audit.raw_entry
    def raw_entry(seq):
      reads.append(seq)
      if seq == 2:
        raise AuditStoreError("Audit entry unavailable")
      return None if seq == 1 else real(seq)
    audit = SimpleNamespace(namespace=NAMESPACE, own_seqs=lambda tenant: [], raw_entry=raw_entry)
    items, slots = acv._walk(audit, 1, None)
    self.assertEqual((items, slots, reads), ([], [], [1]))

  def test_an_anchored_chain_verifies_against_the_values_read_from_the_chain(self):
    self.assertEqual([row["status"] for row in self.rows()], ["verified"] * 3)
    result = self.verify()
    self.assertEqual((result["ok"], result["anchors"], result["unchecked"], result["not_anchored"], result["head_seq"]),
                     (True, "checked", 0, 0, 30))
    self.assertEqual([(c["seq_to"], c["status"], c["anchor_status"]) for c in result["checkpoints"]],
                     [(10, "verified", "verified"), (20, "verified", "verified"), (30, "verified", "verified")])

  def test_a_tampered_head_entry_is_named_where_the_audit_store_itself_refuses(self):
    self.tamper(30, object={"kind": "tenant", "id": "forged"})
    with self.assertRaises(AuditStoreError):
      self.audit.head()
    self.assertEqual(self.verify()["break"], {"kind": "entry", "seq": 30, "reason": "entry_hash"})

  def test_a_removed_predecessor_of_the_head_is_named_not_a_503(self):
    self.drop(29)
    with self.assertRaises(AuditStoreError):
      self.audit.head()
    result = self.verify()
    self.assertEqual((result["ok"], result["break"], result["status"], result["first_missing_seq"]), (False, None, "replica_incomplete", 29))

  def test_an_append_over_an_interior_hole_is_allowed_and_the_hole_is_still_reported(self):
    self.drop(4, 5)  # ruling RM-308: availability first; verify reports the hole, backfill is I-372
    self.add(1)
    self.assertEqual(self.audit.raw_head()["seq"], 31)
    result = self.verify()
    self.assertEqual((result["status"], result["first_missing_seq"], result["break"]), ("replica_incomplete", 4, None))

  def test_a_head_or_an_entry_that_does_not_decode_is_named_not_a_503(self):
    key = (self.audit.chain_key, "head")
    self.mem.fields[key] = "{not json"
    self.assertEqual(self.verify()["break"], {"kind": "head", "reason": "head_invalid"})
    self.mem.fields[key] = {"seq": 30, "entry_hash": self.audit.raw_entry(30)["entry_hash"]}
    for text in ("{not json", "[" * 200_000):  # bad JSON; nesting deep enough for a RecursionError
      self.mem.fields[(self.audit.chain_key, f"{15:012d}")] = text
      self.assertEqual(self.verify()["break"], {"kind": "entry", "seq": 15, "reason": "malformed"})
    self.mem.fields[key] = "[" * 200_000
    self.assertEqual(self.audit.raw_head(), "[" * 200_000)

  def test_only_a_failing_read_of_the_store_is_an_error(self):
    with patch.object(self.host, "chainstore_hget", side_effect=RuntimeError("down")):
      with self.assertRaises(AuditStoreError):
        self.audit.raw_entry(3)
      with self.assertRaises(AuditStoreError):
        self.audit.raw_head()

  def restate(self, seq_to, **changes):
    row = {key: value for key, value in self.row(seq_to).items() if key not in ("schemaVersion", "namespace", "kind", "ids")}
    self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record={**row, **changes})

  def test_a_verified_receipt_that_moved_to_another_block_is_mismatched_as_the_sweep_reads_it(self):
    block = self.row(20)["block"]
    self.restate(20, block=block - 1)
    result = self.verify()
    self.assertEqual(result["break"], {"kind": "checkpoint", "seq_to": 20, "reason": "block_changed"})
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["verified", "mismatched", "verified"])

  def test_a_row_anchored_on_another_evm_chain_is_named(self):
    self.restate(20, chain_id_evm=1)
    self.assertEqual(self.verify()["break"], {"kind": "checkpoint", "seq_to": 20, "reason": "wrong_chain"})

  def test_an_rpc_on_another_chain_checks_no_anchor(self):
    self.chain.chain_id = 1
    result = self.verify()
    self.assertEqual((result["ok"], result["status"], result["anchors"]), (False, "partial", "not_checked"))  # submitted rows, receipts unread: unproven

  def test_anchored_through_is_the_computed_coverage_in_both_modes(self):
    full, tenant = self.verify(), self.verify(tenant_id="tenant-x")
    self.assertEqual((full["anchored_through"], tenant["anchored_through"]), (30, 30))
    self.assertEqual((full["not_anchored"], tenant["not_anchored_own"]), (0, 0))
    self.add(5)  # entries 31-35 are above the last verified checkpoint
    full, tenant = self.verify(), self.verify(tenant_id="tenant-x")
    self.assertEqual((full["anchored_through"], full["not_anchored"], tenant["anchored_through"]), (30, 5, 30))

  def test_proof_turned_off_between_two_calls_changes_the_result(self):
    self.assertEqual(self.verify(cached=True)["anchors"], "checked")
    self.host.cfg_attestation["PROOF"] = "disabled"
    self.assertEqual(self.verify(cached=True)["anchors"], "not_checked")

  def test_a_changed_checkpoint_field_changes_the_result_even_when_the_listing_looks_alike(self):
    self.assertTrue(self.verify(cached=True)["ok"])
    self.restate(20, seq_from=12)  # same seq_to, root, status, transaction and block
    self.assertFalse(self.verify(cached=True)["ok"])

  def test_a_tenant_verify_reads_the_registry_too(self):
    with patch.object(acv, "read_chain_checks", wraps=acv.read_chain_checks) as read:
      self.verify(tenant_id="tenant-x")
      self.assertEqual(read.call_count, 1)

  def test_the_setup_calls_of_the_registry_read_run_under_the_budget(self):
    ticks = iter([0.0] + [1000.0] * 100)  # the budget is gone as soon as the first RPC would run
    with patch.object(acv, "_monotonic", lambda: next(ticks)):
      result = self.verify()
    self.assertEqual((result["ok"], result["anchors"], result["unchecked"]), (False, "not_checked", 3))  # unread receipts: partial

  def test_a_node_without_a_signing_key_still_reads_the_registry(self):
    self.host._attestation_get_tenant_private_key = lambda: None
    result = self.verify()
    self.assertEqual((result["ok"], result["anchors"], [c["status"] for c in result["checkpoints"]]),
                     (True, "checked", ["verified"] * 3))

  def test_a_forged_far_checkpoint_costs_no_walk(self):
    self.store.put("audit_checkpoint", NAMESPACE, f"{10 ** 9:012d}", record=plain(
      self.row(30), seq_from=10 ** 9 - 9, seq_to=10 ** 9, root_hash="ab" * 32))
    reads = []

    def counted(store, seq):
      reads.append(seq)
      if len(reads) > 1000:
        raise AssertionError("the walk follows the forged checkpoint")
      return real(store, seq)
    real = CstoreAuditStore.raw_entry
    with patch.object(CstoreAuditStore, "raw_entry", counted):
      result = self.verify()
    # the forged row lies past the hole, so nothing of it is judged (not continuity, not the head); the first absent slot is named
    self.assertEqual((result["status"], result["break"], result["first_missing_seq"]), ("replica_incomplete", None, 31))
    self.assertEqual(result["checkpoints"][-1]["status"], "not_checked")

  def test_each_check_of_the_registry_record_names_itself_when_it_fails(self):
    cases = {"wrong_attestor": {"attestor": "0x" + "11" * 20}, "no_event": {"address": "0x" + "22" * 20},
             "wrong_range": {"seqFrom": 2}, "wrong_chain_id_hash": {"chainIdHash": b"\x05" * 32},
             "wrong_root": {"rootHash": b"\x09" * 32}}
    for reason, change in cases.items():
      with self.subTest(reason):
        original = self.chain.mined[self.row(20)["tx_hash"]]["logs"]
        self.forge(20, **change)
        result = self.verify()
        self.assertEqual((result["ok"], result["break"]), (False, {"kind": "checkpoint", "seq_to": 20, "reason": reason}))
        self.assertEqual([c["status"] for c in result["checkpoints"]], ["verified", "mismatched", "verified"])
        self.chain.mined[self.row(20)["tx_hash"]]["logs"] = original

  def test_a_reverted_or_missing_receipt_is_named(self):
    self.chain.mined[self.row(20)["tx_hash"]]["status"] = 0
    self.assertEqual(self.verify()["break"], {"kind": "checkpoint", "seq_to": 20, "reason": "reverted"})
    self.chain.mined[self.row(20)["tx_hash"]]["status"] = 1
    self.chain.hide_receipts = True
    self.assertIsNone(self.verify()["break"])  # the row never claimed final inclusion: an absent receipt is not checked
    first = {key: value for key, value in self.row(10).items() if key not in ("schemaVersion", "namespace", "kind", "ids")}
    self.store.put("audit_checkpoint", NAMESPACE, f"{10:012d}", record={**first, "final": True, "block_hash": "cd" * 32})  # a final claim the canonical block contradicts
    self.assertEqual(self.verify()["break"], {"kind": "checkpoint", "seq_to": 10, "reason": "no_receipt"})

  def test_a_canonical_block_without_a_hash_is_unproven_not_a_missing_receipt(self):
    self.chain.hide_receipts = True
    first = {key: value for key, value in self.row(10).items() if key not in ("schemaVersion", "namespace", "kind", "ids")}
    self.store.put("audit_checkpoint", NAMESPACE, f"{10:012d}", record={**first, "final": True, "block_hash": "cd" * 32})
    real = self.chain.get_block
    self.chain.get_block = lambda number: {**real(number), "hash": None} if isinstance(number, int) else real(number)
    result = self.verify()
    self.assertIsNone(result["break"])
    self.assertEqual(result["status"], "partial")

  def test_a_row_for_another_registry_is_named_before_any_read(self):
    chain = SimpleNamespace(config={"REGISTRY_ADDRESS": "0x" + "33" * 20}, w3=None)
    self.assertEqual(acv._check_row(chain, self.row(10)), "wrong_registry")

  def test_a_receipt_in_a_block_that_is_not_final_is_not_final_for_a_row_never_verified(self):
    for seq_to in (10, 20, 30):
      row = {key: value for key, value in self.row(seq_to).items()
             if key not in ("schemaVersion", "namespace", "kind", "ids", "verified_at", "block")}
      self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record={**row, "status": "submitted"})
    self.chain.finalized = 5
    result = self.verify()
    self.assertEqual((result["ok"], result["anchors"], result["unchecked"], [c["status"] for c in result["checkpoints"]]),
                     (False, "partial", 3, ["not_checked"] * 3))
    self.assertEqual((result["not_anchored"], result["anchored_through"]), (30, 0))

  def test_a_revert_in_a_block_that_is_not_final_is_not_a_break(self):
    for seq_to in (20, 30):  # never verified, so a lost finality is no confirmation lost
      row = {key: value for key, value in self.row(seq_to).items() if key not in ("schemaVersion", "namespace", "kind", "ids", "verified_at", "block")}
      self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record={**row, "status": "submitted"})
      self.chain.mined[row["tx_hash"]]["status"] = 0 if seq_to == 20 else 1
    self.chain.finalized = self.row(10)["block"]  # a reorg may still replace the receipt of 20: nothing is judged against it
    result = self.verify()
    self.assertEqual((result["status"], result["break"], result["checkpoints"][1]["status"]), ("partial", None, "not_checked"))
    self.chain.finalized = 1000  # final: the revert stands
    self.assertEqual(self.verify()["break"], {"kind": "checkpoint", "seq_to": 20, "reason": "reverted"})

  def test_a_verified_row_whose_receipt_moved_into_a_block_that_is_not_final_is_not_checked_never_broken(self):
    # Codex gate 5 r1 finding 1: moved 118 -> 120 and reverted, finalized 119: nothing final says it broke, before or after the sweep
    self.chain.mined[self.row(20)["tx_hash"]]["status"] = 0
    self.chain.mined[self.row(20)["tx_hash"]]["blockNumber"] = self.row(20)["block"] + 2
    self.chain.finalized = self.row(20)["block"] + 1
    for step in ("before the sweep", "after the sweep"):
      with self.subTest(step):
        result = self.verify()
        self.assertEqual((result["status"], result["break"], result["checkpoints"][1]["status"]), ("partial", None, "not_checked"))
        self.sweep(hours=7)
        self.assertEqual(self.row(20)["status"], "verified")

  def test_a_receipt_in_an_orphaned_block_is_not_final_even_below_the_finalized_height(self):
    # the receipt sits at a height the finalized block covers, but the canonical block there is another one (a reorg): not final
    self.chain.mined[self.row(20)["tx_hash"]]["status"] = 0
    self.chain.reorged[self.row(20)["block"]] = b"\x07" * 32
    result = self.verify()
    self.assertEqual((result["status"], result["break"], result["checkpoints"][1]["status"]), ("partial", None, "not_checked"))

  def test_a_stored_revert_without_finality_is_not_proven_and_one_with_it_is_a_break(self):
    row = {key: value for key, value in self.row(20).items() if key not in ("schemaVersion", "namespace", "kind", "ids", "verified_at", "block", "final", "block_hash")}
    failed = {**row, "status": "failed", "reason": "reverted"}
    self.store.put("audit_checkpoint", NAMESPACE, f"{20:012d}", record=failed)  # an old row, or one written without finality
    result = self.verify()
    self.assertNotEqual((result["break"] or {}).get("reason"), "anchor_failed")
    self.assertEqual(result["checkpoints"][1]["status"], "not_checked")
    self.store.put("audit_checkpoint", NAMESPACE, f"{20:012d}", record={**failed, "final": True})  # final but no block hash: still an old row
    self.assertNotEqual((self.verify()["break"] or {}).get("reason"), "anchor_failed")
    self.store.put("audit_checkpoint", NAMESPACE, f"{20:012d}", record={**failed, "final": True, "block_hash": "cd" * 32})
    self.assertEqual(self.verify()["break"], {"kind": "checkpoint", "seq_to": 20, "reason": "anchor_failed", "detail": "reverted"})

  def test_a_missing_receipt_is_a_break_only_after_the_drop_window_of_a_submitted_row(self):
    # Codex gate 3 r2: a transaction sent a moment ago may not be mined yet; that is unproven, not tampering
    self.chain.hide_receipts = True
    for submitted_at, claim, expected in ((datetime.now(timezone.utc).isoformat(), True, ("partial", None)),
                                          ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), False, ("partial", None)),
                                          ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), True,
                                           ("broken", {"kind": "checkpoint", "seq_to": 10, "reason": "no_receipt"}))):
      with self.subTest(submitted_at, claim=claim):
        for seq_to in (10, 20, 30):
          row = {key: value for key, value in self.row(seq_to).items()
                 if key not in ("schemaVersion", "namespace", "kind", "ids", "verified_at", "block")}
          final = {"final": True, "block_hash": "cd" * 32, "block": 50} if claim else {}  # only a row claiming final inclusion is contradicted
          self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record={**row, "status": "submitted", "submitted_at": submitted_at, **final})
        self.host.__dict__.pop("_audit_chain_check_cache", None)
        result = self.verify()
        self.assertEqual((result["status"], result["break"]), expected)

  def test_a_row_the_sweep_verified_that_lost_its_finality_is_not_checked_never_broken(self):
    self.chain.finalized = 5
    result = self.verify()
    self.assertEqual((result["ok"], result["status"], result["break"], [c["status"] for c in result["checkpoints"]]),
                     (False, "partial", None, ["not_checked"] * 3))

  def test_the_chain_is_read_newest_first_inside_the_time_budget_and_the_rest_is_counted(self):
    clock = {"now": 0.0}
    original = self.chain.get_block

    def get_block(number):
      value = original(number)
      if number != "finalized":
        clock["now"] = 100.0  # the canonical-hash read is the last of a row: the budget is spent once the first row is done
      return value
    self.chain.get_block = get_block
    with patch.object(acv, "_monotonic", lambda: clock["now"]):
      result = self.verify()
    self.assertEqual((result["ok"], result["anchors"], result["unchecked"]), (False, "partial", 2))
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["not_checked", "not_checked", "verified"])

  def test_an_unreachable_chain_still_re_walks_the_local_chain_and_says_anchors_not_checked(self):
    self.chain.down = True
    result = self.verify()
    self.assertEqual((result["ok"], result["status"], result["anchors"], result["anchors_note"]), (False, "partial", "not_checked", "anchors not checked"))
    self.assertEqual([c["status"] for c in result["checkpoints"]], ["not_checked"] * 3)
    self.tamper(7, object={"kind": "tenant", "id": "forged"})
    self.assertEqual(self.verify()["break"]["seq"], 7)

  def test_proof_disabled_still_re_walks_the_local_chain(self):
    host, _ = chain_host(AuditChain(), PROOF="disabled")
    result = self.verify(host=host)
    self.assertEqual((result["ok"], result["status"], result["anchors"]), (False, "partial", "not_checked"))

  def test_the_tenant_view_recomputes_only_its_entries_names_no_foreign_seq_and_counts_only_its_own(self):
    own = [seq for seq in range(1, 31) if self.audit.raw_entry(seq)["tenant_id"] == "tenant-x"]
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["entries"], result["not_anchored"]), (True, len(own), 0))
    self.assertNotIn("head_seq", result)
    foreign = next(seq for seq in range(11, 21) if seq not in own)
    self.tamper(foreign, object={"kind": "tenant", "id": "secret-forged-content"})
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["mode"], result["break"]["kind"]), (False, "tenant", "foreign"))
    self.assertNotIn("secret-forged-content", json.dumps(result))
    self.assertNotIn(f'"seq": {foreign}', json.dumps(result))
    self.assertIn("your entry seq", result["break"]["message"])
    full = self.verify()
    self.assertEqual(full["break"], {"kind": "entry", "seq": foreign, "reason": "entry_hash"})

  def test_a_foreign_entry_whose_prev_hash_alone_was_edited_is_a_break_in_the_tenant_view(self):
    own = [seq for seq in range(1, 31) if self.audit.raw_entry(seq)["tenant_id"] == "tenant-x"]
    foreign = next(seq for seq in range(11, 21) if seq not in own)
    self.tamper(foreign, prev_hash="cd" * 32)
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))
    self.assertNotIn(f'"seq": {foreign}', json.dumps(result))
    self.assertNotIn("cd" * 32, json.dumps(result))

  def forge_last_foreign(self, **changes):
    """Entry 30 (deployment-level, foreign to the tenant) edited and re-chained, so every hash is consistent."""
    items = stored(self.audit)
    items[29].update(changes)
    item = rechain(items, 30)[29]
    self.mem.fields[(self.audit.chain_key, f"{30:012d}")] = item
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 30, "entry_hash": item["entry_hash"]}

  def test_a_hash_consistent_foreign_entry_with_the_wrong_seq_is_a_break_in_the_tenant_view(self):
    self.forge_last_foreign(seq=31)
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))
    self.assertNotIn('"seq": 30', json.dumps(result))

  def test_a_hash_consistent_foreign_entry_with_a_boolean_seq_at_slot_1_is_a_break_in_the_tenant_view(self):
    items = stored(self.audit)
    items[0].update(seq=True, tenant_id="tenant-y")  # True == 1, so only the type check refuses it
    for item in rechain(items, 1):
      self.mem.fields[(self.audit.chain_key, f"{item['seq'] if item['seq'] is not True else 1:012d}")] = item
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 30, "entry_hash": item["entry_hash"]}
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))

  def test_a_hash_consistent_foreign_entry_with_the_wrong_chain_id_is_a_break_in_the_tenant_view(self):
    self.forge_last_foreign(chain_id="other-chain")
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))
    self.assertNotIn("other-chain", json.dumps(result))

  def test_entry_1_without_a_prev_hash_key_is_a_break_in_the_tenant_view_of_its_owner(self):
    entry = {key: value for key, value in self.audit.raw_entry(1).items() if key != "prev_hash"}  # hashes intact
    self.mem.fields[(self.audit.chain_key, f"{1:012d}")] = entry
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "entry", "seq": 1, "reason": "malformed"}))

  def test_an_entry_without_an_action_is_a_break_in_full_mode_and_in_the_owners_tenant_view(self):
    own = next(seq for seq in range(1, 31) if self.audit.raw_entry(seq)["tenant_id"] == "tenant-x")
    items = stored(self.audit)
    del items[own - 1]["action"]
    for item in rechain(items, own)[own - 1:]:  # hash-consistent: only the shape check can refuse it
      self.mem.fields[(self.audit.chain_key, f"{item['seq']:012d}")] = item
    for tenant in (None, "tenant-x"):
      result = self.verify(tenant_id=tenant)
      self.assertEqual((result["ok"], result["break"]["seq"], result["break"]["reason"]), (False, own, "malformed"), tenant)

  def test_two_missing_slots_before_an_own_entry_are_an_incomplete_replica_not_named(self):
    own = [seq for seq in range(1, 31) if self.audit.raw_entry(seq)["tenant_id"] == "tenant-x"]
    self.drop(5, 6)  # two foreign slots in a row, an own entry (4) before them and the next own entry (7) after
    first_own_after = next(seq for seq in own if seq > 6)
    self.assertEqual((4 in own, first_own_after), (True, 7))
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["break"], result["status"]), (None, "replica_incomplete"))
    self.assertNotIn("first_missing_seq", result)

  def test_a_hash_consistent_foreign_entry_without_an_action_in_an_unanchored_tail_is_a_break_in_the_tenant_view(self):
    items = stored(self.audit)
    del items[29]["action"]
    item = rechain(items, 30)[29]
    self.mem.fields[(self.audit.chain_key, f"{30:012d}")] = item
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 30, "entry_hash": item["entry_hash"]}
    for seq_to in (10, 20, 30):  # no checkpoint covers the tail: only the shape check can refuse entry 30
      self.mem.fields.pop(self.store._location("audit_checkpoint", (NAMESPACE, f"{seq_to:012d}")), None)
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))
    self.assertNotIn("action", json.dumps(result["break"]))
    self.assertNotIn('"seq": 30', json.dumps(result))

  def test_a_malformed_stored_checkpoint_row_reaches_the_verify_result(self):
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{20:012d}"))
    self.mem.fields[(hkey, key)] = {**self.mem.fields[(hkey, key)], "status": "anchored"}
    result = self.verify()
    self.assertEqual(result["invalid_checkpoints"], 1)
    self.assertFalse(result["ok"])

  def test_a_removed_foreign_tail_is_named_without_its_seq_in_the_tenant_view(self):
    own = [seq for seq in range(1, 31) if self.audit.raw_entry(seq)["tenant_id"] == "tenant-x"]
    self.drop(*range(25, 31))
    result = self.verify(tenant_id="tenant-x")
    self.assertEqual((result["status"], result["break"]), ("replica_incomplete", None))
    self.assertNotIn("first_missing_seq", result)  # never which: the slot may be another tenant's
    self.assertTrue(own)


class PluginCase(CheckpointCase):
  """The plugin endpoints over the same memory CStore and the fake chain; accounts as in test_audit_trail."""

  def setUp(self):
    super().setUp()
    from collections import deque
    from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
    from extensions.business.cybersec.red_mesh.tests.conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    self.Plugin = PentesterApi01Plugin
    plugin = object.__new__(PentesterApi01Plugin)
    plugin._stream_id = NAMESPACE
    plugin.cfg_instance_id, plugin.ee_addr, plugin.ee_id = "test", "node-1", "node-one"
    plugin._audit_log = deque(maxlen=100)
    plugin.time = lambda: 1.0
    plugin.json_dumps = json.dumps
    plugin.P = lambda *_args, **_kwargs: None
    for name in ("chainstore_hget", "chainstore_hset", "chainstore_hkeys", "chainstore_hgetall"):
      setattr(plugin, name, getattr(self.mem, name))
    self.plugin = plugin
    self.audit = CstoreAuditStore(plugin, NAMESPACE)
    accounts = {
      "alice": AccountView("alice", True, tenant_memberships=(TenantMembership("tenant_admin", "tenant-x"),)),
      "admin": AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)),
      "gone": AccountView("gone", False, tenant_memberships=(TenantMembership("super_tenant_admin", None),)),
    }

    class Service:
      pass

    service = Service()
    service.accounts = type("Accounts", (), {"get_account": lambda self, account: accounts.get(account)})()

    def authorize(account, tenant_id, operation):
      from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
      if tenant_id != "tenant-x" or operation != "audit:view":
        raise AdministrationDenied(404, "not_found")
    service.authorize_tenant_for_account = authorize
    patcher = patch.object(PentesterApi01Plugin, "_execution_service", return_value=service)
    patcher.start()
    self.addCleanup(patcher.stop)
    self.admin, self.alice = {"account_id": "admin"}, {"account_id": "alice"}

  def cut_and_anchor(self, count=10):
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = count
    self.sweep()
    self.sweep(minutes=1)


class TestListAuditEventsAnchor(PluginCase):
  def test_each_entry_carries_the_checkpoint_that_covers_it_and_the_rest_read_not_yet_anchored(self):
    self.add(15)
    self.cut_and_anchor()
    data = self.plugin.list_audit_events(self.admin)["data"]
    anchors = {entry["seq"]: entry["anchor"] for entry in data["entries"]}
    verified = self.row(10)
    self.assertEqual(anchors[1], {"seq_from": 1, "seq_to": 10, "status": "verified", "tx_hash": verified["tx_hash"],
                                  "network": "testnet", "chain_id_evm": 84532, "block": verified["block"],
                                  "verified_at": verified["verified_at"]})  # the wire shape, `reason` only when the row has one
    self.assertEqual(anchors[10]["seq_to"], 10)
    self.assertIsNone(anchors[11])
    self.assertIsNone(anchors[15])

  def test_a_checkpoint_that_is_only_pending_is_shown_pending_not_verified(self):
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    ac.cut_due(self.host, self.store, self.audit, now=T0)
    anchor = self.plugin.list_audit_events(self.admin)["data"]["entries"][0]["anchor"]
    self.assertEqual(anchor, {"seq_from": 1, "seq_to": 10, "status": "pending", "network": "testnet", "chain_id_evm": 84532})

  def test_the_tenant_reader_sees_the_same_fields_for_its_own_entries_only(self):
    self.add(12)
    self.cut_and_anchor()
    entries = self.plugin.list_audit_events(self.alice, tenant_id="tenant-x")["data"]["entries"]
    self.assertTrue(entries and all(entry["tenant_id"] == "tenant-x" for entry in entries))
    self.assertEqual({entry["anchor"]["seq_to"] for entry in entries if entry["seq"] <= 10}, {10})
    self.assertTrue(all(entry["anchor"] is None for entry in entries if entry["seq"] > 10))

  def test_the_response_says_whether_on_chain_proof_is_disabled(self):
    self.add(3)
    self.assertEqual(self.plugin.list_audit_events(self.admin)["data"]["proof"], "enabled")
    self.host.cfg_attestation["PROOF"] = "disabled"
    self.plugin.cfg_attestation = {"PROOF": "disabled"}
    data = self.plugin.list_audit_events(self.admin)["data"]
    self.assertEqual((data["proof"], [entry["anchor"] for entry in data["entries"]]), ("disabled", [None] * 3))

  def test_switching_an_anchored_deployment_to_proof_disabled_hides_every_anchor(self):
    self.add(15)
    self.cut_and_anchor()
    before = self.plugin.list_audit_events(self.admin)["data"]
    self.assertEqual(before["entries"][0]["anchor"]["status"], "verified")
    self.plugin.cfg_attestation = {"PROOF": "disabled"}
    data = self.plugin.list_audit_events(self.admin)["data"]
    self.assertEqual((data["proof"], {entry["anchor"] for entry in data["entries"]}), ("disabled", {None}))

  def test_a_checkpoint_listing_that_fails_degrades_the_page_to_unknown_and_never_fails_the_read(self):
    self.add(15)
    with patch.object(CstoreTenantAdministrationStore, "list_audit_checkpoints", side_effect=TenantStoreError("down")):
      result = self.plugin.list_audit_events(self.admin)
    self.assertTrue(result["success"])
    self.assertEqual({entry["anchor"] for entry in result["data"]["entries"]}, {"unknown"})
    self.assertEqual(len(result["data"]["entries"]), 15)

  def test_a_page_costs_one_checkpoint_listing(self):
    self.add(15)
    with patch.object(CstoreTenantAdministrationStore, "list_audit_checkpoints", autospec=True,
                      side_effect=CstoreTenantAdministrationStore.list_audit_checkpoints) as listing:
      self.plugin.list_audit_events(self.admin)
    self.assertEqual(listing.call_count, 1)


class TestVerifyAuditChainEndpoint(PluginCase):
  def setUp(self):
    super().setUp()
    self.add(30)
    self.cut_and_anchor()
    self.plugin._attestation_ready = lambda *args, **kwargs: self.host._attestation_ready(*args, **kwargs)
    for name in ("_attestation_web3", "_attestation_expected_chain_id", "get_attestation_status",
                 "_attestation_get_tenant_private_key"):
      setattr(self.plugin, name, getattr(self.host, name))
    self.plugin.cfg_attestation = self.host.cfg_attestation

  def test_the_deployment_administrator_gets_the_full_check(self):
    result = self.plugin.verify_audit_chain(self.admin)
    self.assertTrue(result["success"])
    self.assertEqual((result["data"]["mode"], result["data"]["ok"], result["data"]["chain_id"]), ("full", True, NAMESPACE))

  def test_the_verify_path_builds_no_web3_and_no_middleware(self):
    """The verify reads go through `_rpc_post` only (RM-308): a web3 provider or middleware on that path is a failure. The attempt is
    recorded, not raised: the verifier's own handlers would swallow an assertion."""
    built = []

    def no_web3(**options):
      built.append(options)
      raise AssertionError("web3 was constructed on the verify path")
    self.plugin._attestation_web3 = no_web3
    self.plugin._attestation_rpc_url = lambda: "http://rpc.invalid"
    with patch.object(acv, "_open", _real_open), patch.object(acv.requests, "post", side_effect=ConnectionError("down")) as post:
      result = self.plugin.verify_audit_chain(self.admin)["data"]
    self.assertEqual(built, [])
    self.assertTrue(post.called)
    self.assertEqual((result["anchors"], result["onchain_scan"]), ("not_checked", "not_checked"))


  def test_a_tenant_caller_is_not_told_the_node_has_no_chain_access(self):
    self.host.bc.get_evm_network.return_value = "VPN"
    result = self.plugin.verify_audit_chain(self.alice, tenant_id="tenant-x")["data"]
    self.assertEqual((result["mode"], result["anchors"], result["anchors_note"]), ("tenant", "not_checked", "anchors not checked"))
    self.assertIn("no chain access", self.plugin.verify_audit_chain(self.admin)["data"]["anchors_note"])

  def test_a_tenant_caller_runs_only_the_tenant_export_check(self):
    result = self.plugin.verify_audit_chain(self.alice, tenant_id="tenant-x")["data"]
    self.assertEqual((result["mode"], result["ok"]), ("tenant", True))

  def test_a_tenant_caller_without_a_tenant_or_of_another_tenant_is_not_found(self):
    self.assertEqual(self.plugin.verify_audit_chain(self.alice)["status_code"], 404)
    self.assertEqual(self.plugin.verify_audit_chain(self.alice, tenant_id="tenant-y")["status_code"], 404)
    self.assertEqual(self.plugin.verify_audit_chain(self.admin, chain_id="other")["status_code"], 404)

  def test_a_failing_store_is_unavailable(self):
    with patch.object(CstoreAuditStore, "raw_head", side_effect=AuditStoreError("down")):
      self.assertEqual(self.plugin.verify_audit_chain(self.admin)["status_code"], 503)


class TestResubmitAuditCheckpoint(PluginCase):
  """RM-291 phase 7: the operator marks a failed or mismatched checkpoint; the sweep sends it again."""

  def setUp(self):
    super().setUp()
    self.add(100)
    self.chain.estimate_error = revert_with("NodeNotListed", KEY_ADDRESS)
    self.sweep()
    self.chain.estimate_error = None

  def actions(self):
    return [entry["action"] for entry in self.audit.list(limit=500)["entries"]]

  def test_a_failed_checkpoint_is_marked_audited_and_sent_again_once(self):
    result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertTrue(result["success"], result)
    self.assertEqual((result["data"]["anchor"]["status"], result["data"]["replayed"]), ("failed", False))
    self.assertEqual(result["data"]["anchor"]["resubmit_requested_by"], "admin")
    self.assertEqual(self.actions().count("audit_checkpoint_resubmit_requested"), 1)
    self.sweep(minutes=1)
    self.sweep(minutes=2)
    row = self.row(100)
    self.assertEqual(row["status"], "verified")
    self.assertNotIn("resubmit_requested_at", row)
    self.assertEqual(len(self.chain.sent), 1)

  def test_a_replay_records_nothing_more(self):
    self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertEqual((result["success"], result["data"]["replayed"]), (True, True))
    self.assertEqual(self.actions().count("audit_checkpoint_resubmit_requested"), 1)

  def test_a_verified_checkpoint_is_never_resubmitted(self):
    self.chain.estimate_error = None
    self.row_put(100, {"status": "pending", "attempts": 0})
    self.sweep(minutes=1)
    self.sweep(minutes=2)
    self.assertEqual(self.row(100)["status"], "verified")
    before = self.actions()
    result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertEqual((result["status_code"], result["error"]), (409, "checkpoint_not_resubmittable"))
    self.assertEqual(self.actions(), before)

  def test_only_the_administrator_and_a_known_checkpoint_and_seq(self):
    self.assertEqual(self.plugin.resubmit_audit_checkpoint(self.alice, seq_to=100)["status_code"], 404)
    self.assertEqual(self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=200)["status_code"], 404)
    self.assertEqual(self.plugin.resubmit_audit_checkpoint(self.admin, chain_id="other", seq_to=100)["status_code"], 404)
    for bad in (None, True, "100", 0, 1.0):
      self.assertEqual(self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=bad)["status_code"], 400, bad)
    self.assertNotIn("resubmit_requested_at", self.row(100))
    self.assertNotIn("audit_checkpoint_resubmit_requested", self.actions())

  def test_a_row_the_sweep_moved_meanwhile_is_not_overwritten_and_the_refusal_is_linked(self):
    real = self.store.get
    moved = []

    def racing(kind, *ids):
      row = real(kind, *ids)
      if kind == "audit_checkpoint" and "audit_checkpoint_resubmit_requested" in self.actions() and not moved:
        moved.append(1)
        self.store.put(kind, *ids, record={**row, "checked_at": "2026-12-08T10:00:00+00:00"})
        return real(kind, *ids)
      return row
    with patch.object(CstoreTenantAdministrationStore, "get", lambda this, kind, *ids: racing(kind, *ids)):
      result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertEqual((result["status_code"], result["error"]), (409, "checkpoint_changed"))
    self.assertNotIn("resubmit_requested_at", self.row(100))
    self.assertIn("audit_checkpoint_resubmit_requested_failed", self.actions())

  def test_a_mismatched_checkpoint_is_resubmittable(self):
    self.row_put(100, {"status": "mismatched", "reason": "root_mismatch"})
    result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertEqual((result["success"], result["data"]["anchor"]["status"]), (True, "mismatched"))
    self.assertEqual(self.actions().count("audit_checkpoint_resubmit_requested"), 1)

  def test_a_pending_or_submitted_checkpoint_is_refused_and_records_nothing(self):
    states = {"pending": {"attempts": 0},
              "submitted": {"attempts": 1, "tx_hash": "0x" + "ab" * 32, "submitted_at": "2026-12-08T10:00:00+00:00"}}
    for status, fields in states.items():
      self.row_put(100, {"status": status, **fields})
      result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
      self.assertEqual((result["status_code"], result["error"]), (409, "checkpoint_not_resubmittable"), status)
    self.assertNotIn("audit_checkpoint_resubmit_requested", self.actions())

  def test_any_failure_after_the_decision_is_linked_and_answers_503(self):
    with patch("extensions.business.cybersec.red_mesh.pentester_api_01.audit_checkpoint_resubmit_view",
               side_effect=KeyError("resubmit_requested_at")):
      result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertEqual((result["status_code"], result["error"]), (503, "unavailable"))
    actions = self.actions()
    self.assertEqual(actions.count("audit_checkpoint_resubmit_requested"), 1)
    self.assertEqual(actions.count("audit_checkpoint_resubmit_requested_failed"), 1)

  def test_a_store_error_after_the_decision_is_linked_and_answers_503(self):
    with patch.object(CstoreTenantAdministrationStore, "put", side_effect=TenantStoreError("down")):
      result = self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=100)
    self.assertEqual(result["status_code"], 503)
    self.assertIn("audit_checkpoint_resubmit_requested_failed", self.actions())

  def test_a_missing_or_inactive_actor_and_a_non_administrator_get_the_same_404_body(self):
    bodies = [self.plugin.resubmit_audit_checkpoint(actor, seq_to=100)
              for actor in ({"account_id": "ghost"}, {"account_id": "gone"}, self.alice)]
    self.assertEqual({repr(body) for body in bodies}, {repr({"success": False, "error": "not_found", "status_code": 404})})
    self.assertEqual(repr(self.plugin.resubmit_audit_checkpoint(self.admin, seq_to=200)), repr(bodies[0]))

  def row_put(self, seq_to, fields):
    row = self.row(seq_to)
    keep = {k: v for k, v in row.items() if k not in ("schemaVersion", "namespace", "kind", "ids", "tx_hash", "nonce",
                                                       "submitted_at", "reason", "block", "verified_at")}
    self.store.put("audit_checkpoint", NAMESPACE, f"{seq_to:012d}", record={**keep, **fields})


class TestProductionWiring(PluginCase):
  def test_the_plugin_tick_cuts_and_anchors_the_checkpoints_of_its_own_audit_chain(self):
    for name in ("_attestation_ready", "_attestation_web3", "_attestation_expected_chain_id", "get_attestation_status",
                 "_attestation_get_tenant_private_key", "bc"):
      setattr(self.plugin, name, getattr(self.host, name))
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.plugin.cfg_attestation = self.host.cfg_attestation
    self.add(12, start_ms=int((datetime.now(timezone.utc) + timedelta(days=365)).timestamp() * 1000))
    self.Plugin._maybe_sweep_engagement_anchors(self.plugin)
    (row,) = self.rows()
    self.assertEqual((row["seq_from"], row["seq_to"], row["status"]), (1, 10, "submitted"))


class TestRpcTimeoutFitsTheBudget(unittest.TestCase):
  """Every budgeted call runs with a timeout of `min(provider timeout, seconds left)`, floored at 1 s."""

  def client(self, left):
    seen = []
    provider = SimpleNamespace(_request_kwargs={"timeout": 10})
    eth = SimpleNamespace(chain_id=7, ping=lambda: seen.append(provider._request_kwargs["timeout"]))
    clock = {"now": 100.0 - left}
    web3 = ea._BudgetedWeb3(SimpleNamespace(eth=eth, provider=provider), ea.budget_check(lambda: clock["now"], 0.0, 100.0))
    return web3, seen

  def test_a_call_started_close_to_the_deadline_gets_the_time_that_is_left(self):
    web3, seen = self.client(left=2.5)
    web3.eth.ping()
    self.assertEqual(seen, [2.5])

  def test_a_call_with_plenty_of_budget_keeps_the_provider_timeout(self):
    web3, seen = self.client(left=50)
    web3.eth.ping()
    self.assertEqual(seen, [10])

  def test_a_call_is_never_started_with_less_than_the_floor_left(self):
    web3, seen = self.client(left=0.9)
    with self.assertRaises(ea._BudgetSpent):
      web3.eth.ping()
    with self.assertRaises(ea._BudgetSpent):
      web3.eth.chain_id
    self.assertEqual(seen, [])

  def test_the_real_provider_keeps_its_timeout_in_the_dict_the_client_adjusts(self):
    from web3 import Web3
    provider = Web3.HTTPProvider("http://127.0.0.1:1", request_kwargs={"timeout": 4})
    self.assertEqual(provider._request_kwargs["timeout"], 4)


class TestMixedBatch(unittest.TestCase):
  """`ANCHOR_BATCH=1`, an engagement waiting, and a new count range in every sweep."""

  def test_the_engagement_row_is_submitted_within_a_few_sweeps(self):
    from .test_engagement_anchor import AnchorCase

    class Case(AnchorCase):
      def runTest(self):
        pass
    case = Case()
    case.setUp()
    self.addCleanup(case.doCleanups)  # setUp is called by hand: stop its patches (the administration clock) after this test
    host, chain = chain_host(AuditChain(), ANCHOR_BATCH=1, AUDIT_CHECKPOINT_ENTRIES=10)
    audit = CstoreAuditStore(Memory(), case.store.namespace)
    left_pending = None
    for sweep in range(3):
      append(audit, 10)  # a new count range every sweep
      ea.sweep(host, case.store, now=T0 + timedelta(minutes=sweep), audit=audit)
      if left_pending is None and case.anchor()["status"] != "pending":
        left_pending = sweep
    self.assertIn(left_pending, (0, 1, 2))
    self.assertIn(case.anchor()["status"], ("submitted", "verified"))
    self.assertGreaterEqual(len(list(case.store.list_audit_checkpoints(case.store.namespace)[0])), 3)


class TestInconclusiveResultsAreRetried(CheckpointCase):
  """RM-291 phase 8 fix 1: a failed or refused read is retried on the next call (nothing is cached)."""

  def setUp(self):
    super().setUp()
    self.add(10)
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.sweep()
    self.sweep(minutes=1)

  def test_an_unpinned_factory_still_scans_the_chain_for_events(self):
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["factory_check"], result["onchain_scan"]), ("skipped", "checked"))

  def test_an_rpc_failure_is_not_remembered_for_the_sweep_interval(self):
    get_logs = self.chain.get_logs
    self.chain.get_logs = lambda query: (_ for _ in ()).throw(ConnectionError("rpc down"))
    self.assertEqual(acv.verify_chain(self.host, self.store, self.audit)["onchain_scan"], "not_checked")
    self.chain.get_logs = get_logs  # the clock has not moved: a cached answer would still say not_checked
    result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual(result["onchain_scan"], "checked")
    self.assertEqual(result["anchors"], "checked")

  def test_a_result_after_the_budget_was_spent_is_unchecked(self):
    ticks = iter([0.0] + [1000.0] * 100)
    with patch.object(acv, "_monotonic", lambda: next(ticks)):
      result = acv.verify_chain(self.host, self.store, self.audit)
    self.assertEqual((result["anchors"], result["onchain_scan"]), ("not_checked", "not_checked"))


class TestRpcPost(unittest.TestCase):
  """`_rpc_post`: the one budgeted JSON-RPC POST of the verify and export paths."""

  def setUp(self):
    self.clock = [1000.0]
    self.slept = []
    self.requests = []
    self.script = []
    for target, value in (("_monotonic", lambda: self.clock[0]), ("_sleep", self._sleep), ("requests", SimpleNamespace(post=self._post))):
      patcher = patch.object(acv, target, value)
      patcher.start()
      self.addCleanup(patcher.stop)

  def _sleep(self, seconds):
    self.slept.append(seconds)
    self.clock[0] += seconds

  def _post(self, url, **kwargs):
    self.requests.append(kwargs)
    status, took = self.script.pop(0) if self.script else (200, 0.0)
    self.clock[0] += took
    return SimpleNamespace(status_code=status, close=lambda: None,
                           iter_content=lambda chunk_size: iter([json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).encode()]))

  def read(self, budget=10.0, timeout=5.0):
    check = ea.budget_check(lambda: self.clock[0], 1000.0, budget)
    return acv._rpc_post("http://rpc.invalid", "eth_chainId", [], check, timeout)

  def test_a_redirect_is_unavailable_after_one_request_that_does_not_follow_it(self):
    self.script = [(307, 0.1)]
    with self.assertRaises(acv.RpcUnavailable):
      self.read()
    self.assertEqual(len(self.requests), 1)
    self.assertIs(self.requests[0]["allow_redirects"], False)

  def test_the_request_timeout_is_the_smaller_of_the_timeout_and_the_time_left(self):
    self.clock[0] = 1000.0 + 7.5
    self.assertEqual(self.read(), "0x1")
    self.assertEqual(self.requests[0]["timeout"], 2.5)

  def test_retries_never_run_past_the_budget(self):
    self.script = [(429, 2.0)] * 10
    with self.assertRaises(ea._BudgetSpent):
      self.read(budget=6.0, timeout=5.0)
    self.assertLessEqual(self.clock[0] - 1000.0, 6.0)
    for call in self.requests:
      self.assertLessEqual(call["timeout"], 5.0)

  def test_an_answer_decoded_after_the_deadline_is_not_accepted(self):
    """A reply whose decoding ends past the deadline is unavailable, never a late result."""
    def late(content):
      self.clock[0] += 100.0
      return {"result": "0x1"}
    with patch.object(acv.json, "loads", late), self.assertRaises(acv.RpcUnavailable):
      self.read()

  def test_a_429_is_retried_and_then_answers(self):
    self.script = [(429, 0.0), (429, 0.0), (200, 0.0)]
    self.assertEqual(self.read(), "0x1")
    self.assertEqual((len(self.requests), self.slept), (3, [1, 2]))

  def test_a_429_is_given_up_after_the_tries(self):
    self.script = [(429, 0.0)] * 10
    with self.assertRaises(acv.RpcUnavailable):
      self.read(budget=100.0)
    self.assertEqual(len(self.requests), acv.RATE_LIMIT_TRIES)

  def test_any_other_non_2xx_is_unavailable_at_once(self):
    for status in (401, 403, 404, 500, 503):
      with self.subTest(status=status):
        self.requests.clear()
        self.slept.clear()
        self.script = [(status, 0.0)]
        with self.assertRaises(acv.RpcUnavailable):
          self.read()
        self.assertEqual((len(self.requests), self.slept), (1, []))


class TestRpcReaderShapes(unittest.TestCase):
  """`_Eth` answers what `registry` and `engagement_anchor` read from a web3 `eth`: quantities as ints, a null receipt as `TransactionNotFound`."""

  def eth(self, result):
    patcher = patch.object(acv, "_rpc_post", lambda url, method, params, check, timeout: result[method])
    patcher.start()
    self.addCleanup(patcher.stop)
    return acv._Eth("http://rpc.invalid", None, 1)

  def test_quantities_become_ints(self):
    eth = self.eth({"eth_getTransactionReceipt": {"blockNumber": "0x10", "status": "0x1", "logs": [{"blockNumber": "0x10"}]},
                    "eth_getBlockByNumber": {"number": "0x10", "hash": "0xab"}, "eth_chainId": "0x14a34"})
    receipt = eth.get_transaction_receipt("0x01")
    self.assertEqual((receipt["blockNumber"], receipt["status"], receipt["logs"][0]["blockNumber"]), (16, 1, 16))
    self.assertEqual((eth.get_block("finalized")["number"], eth.chain_id), (16, 84532))

  def test_a_null_receipt_is_a_transaction_not_found_and_a_null_block_a_block_not_found(self):
    eth = self.eth({"eth_getTransactionReceipt": None, "eth_getBlockByNumber": None})
    with self.assertRaises(acv.TransactionNotFound):
      eth.get_transaction_receipt("0x01")
    with self.assertRaises(acv.BlockNotFound):
      eth.get_block(5)


class TestRpcPostOverARealSocket(unittest.TestCase):
  """`_rpc_post` against a local HTTP server that stalls: `requests` alone bounds only each socket read."""

  def setUp(self):
    import http.server
    self.release = threading.Event()
    self.hits = []
    self.sent = 0
    case = self

    class Handler(http.server.BaseHTTPRequestHandler):
      protocol_version = "HTTP/1.1"

      def log_message(self, *args):
        pass

      def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        case.hits.append(self.path)
        status = int(self.path[1:4])
        if self.path.endswith(("/exact", "/over")):  # a complete JSON-RPC answer of exactly the cap, or one byte more
          head = b'{"jsonrpc":"2.0","id":1,"result":"'
          size = acv.MAX_RPC_BODY_BYTES + (1 if self.path.endswith("/over") else 0)
          payload = head + b"x" * (size - len(head) - 2) + b'"}'
          self.send_response(status)
          self.send_header("Content-Length", str(len(payload)))
          self.end_headers()
          try:
            self.wfile.write(payload)
            self.wfile.flush()
          except OSError:
            pass
          return
        self.send_response(status)
        self.send_header("Content-Length", str(200 * 1048576 if self.path.endswith("/huge") else 100))
        self.end_headers()
        if self.path.endswith("/drip"):
          self.wfile.write(b"x" * 10)
        if self.path.endswith("/huge"):
          try:
            for _ in range(200):  # 200 MiB announced below; the client must stop reading long before
              self.wfile.write(b"x" * 1048576)
              case.sent += 1048576
          except OSError:
            pass
        self.wfile.flush()
        case.release.wait(5)  # the rest of the body never comes
    self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.url = lambda path: f"http://127.0.0.1:{self.server.server_port}{path}"
    threading.Thread(target=self.server.serve_forever, daemon=True).start()
    self.addCleanup(self.server.server_close)
    self.addCleanup(self.server.shutdown)
    self.addCleanup(self.release.set)
    sleeper = patch.object(acv, "_sleep", lambda seconds: None)
    sleeper.start()
    self.addCleanup(sleeper.stop)

  def read(self, path, budget):
    check = ea.budget_check(time.monotonic, time.monotonic(), budget)
    started = time.monotonic()
    try:
      return acv._rpc_post(self.url(path), "eth_chainId", [], check, 5.0)
    finally:
      self.elapsed = time.monotonic() - started

  def workers(self):
    time.sleep(0.3)
    return [t for t in threading.enumerate() if t.name == "audit-rpc-exchange" and t.is_alive()]

  def test_a_stalled_ok_body_is_unavailable_at_the_deadline_and_the_worker_ends(self):
    with self.assertRaises(acv.RpcUnavailable):
      self.read("/200/drip", 1.2)
    self.assertLess(self.elapsed, 1.8)
    self.assertEqual(self.workers(), [])

  def test_an_oversized_body_is_unavailable_and_never_fully_read(self):
    with self.assertRaises(acv.RpcUnavailable) as refused:
      self.read("/200/huge", 5.0)
    self.assertEqual(str(refused.exception), "body too large")  # not the deadline, a status or an unreadable body
    self.assertLess(self.elapsed, 2.0)
    time.sleep(0.3)
    self.assertLess(self.sent, 200 * 1048576)
    self.assertEqual(self.workers(), [])

  def test_the_body_cap_is_one_mib_a_body_of_exactly_that_is_read_and_one_byte_more_is_not(self):
    self.assertEqual(acv.MAX_RPC_BODY_BYTES, 1024 * 1024)
    self.assertEqual(len(self.read("/200/exact", 5.0)), acv.MAX_RPC_BODY_BYTES - len('{"jsonrpc":"2.0","id":1,"result":"') - 2)  # the padded result
    with self.assertRaises(acv.RpcUnavailable) as refused:
      self.read("/200/over", 5.0)
    self.assertEqual(str(refused.exception), "body too large")

  def test_an_error_status_does_not_wait_for_its_body(self):
    with self.assertRaises(acv.RpcUnavailable):
      self.read("/503/stall", 5.0)
    self.assertLess(self.elapsed, 1.0)
    self.assertEqual(self.hits, ["/503/stall"])
    self.assertEqual(self.workers(), [])

  def test_a_429_with_a_stalled_body_is_retried_without_waiting_for_the_body(self):
    with self.assertRaises(acv.RpcUnavailable):
      self.read("/429/stall", 5.0)
    self.assertLess(self.elapsed, 2.0)
    self.assertEqual(len(self.hits), acv.RATE_LIMIT_TRIES)
