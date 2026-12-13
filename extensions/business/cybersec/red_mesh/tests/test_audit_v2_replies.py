"""Audit Trail v2 replies (design 3.15 D, C-11, C-15): the JSON Schema against the shared vectors, the `trail` precedence table
written out as data, and the pinned contract ABI. The reply cases themselves run in `test_audit_v2_formats.py` with every other
vector. Needs `eth_account` and `cryptography` through the vector operations."""
import hashlib
import itertools
import json
import os
import unittest

import pytest

pytest.importorskip("eth_account")
pytest.importorskip("cryptography")

from extensions.business.cybersec.red_mesh.tenancy import audit_v2_replies as r  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import AuditFormatError  # noqa: E402
from .audit_v2_vector_ops import SCHEMA, SCHEMA_OBJECTS, schema_errors  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RED_MESH = os.path.dirname(HERE)
with open(os.path.join(HERE, "fixtures", "audit_v2_vectors.json")) as handle:
  V = json.load(handle)

ABI_PINS = {"AuditRegistryV2.json": "eebe2f2da6eeb927054b7ba4b5af09606705f58e9e6e23e98f840ee875c9dc71",
            "AuditRegistryV2Factory.json": "132aac1c54cd7066465d1f31098340fa0c3d0836cfc1b10a728db0bbb9b6c389"}
# design 3.15 A (and C-12 for the factory): name(input types) -> output types
FROZEN_FUNCTIONS = {
  "AuditRegistryV2.json": {"anchor(uint64,bytes32)", "anchors(uint64)->bytes32,address,uint64", "genesisEntry()->bytes32", "initialize(address,bytes32)",
                           "lastSeq()->uint64", "memberAt(uint256)->bytes32", "memberCount()->uint256", "members(bytes32)->uint64,uint64", "owner()->address",
                           "removeMember(bytes32)", "senders(address)->bool", "setMember(bytes32)", "setSender(address,bool)"},
  "AuditRegistryV2Factory.json": {"acceptOwnership()", "createRegistry(bytes32,address,bytes32)->address", "implementation()->address", "owner()->address",
                                  "pendingOwner()->address", "predictRegistry(bytes32)->address", "transferOwnership(address)"}}
FROZEN_ERRORS = {"AlreadyInitialized", "ZeroOwner", "ZeroGenesis", "NotOwner", "ZeroMember", "MemberExists", "NotActiveMember", "ZeroSender", "NotSender",
                 "BadSeq", "ZeroRoot"}


class TestJsonSchema(unittest.TestCase):
  def test_every_accepted_object_satisfies_the_schema(self):
    checked = 0
    for item in V["cases"]:
      errors = schema_errors(item)
      if item["expect"] == "ok" and errors is not None:
        checked += 1
        self.assertEqual(errors, [], item["name"])
    self.assertGreater(checked, 60)

  def test_a_rejection_flagged_schema_rejects_fails_the_schema_and_no_other_does_so_by_accident(self):
    """A flagged rejection is a shape violation: the schema must refuse it. An unflagged one breaks a rule only code can check."""
    flagged = {}
    for item in V["cases"]:
      errors = schema_errors(item)
      if item["expect"] == "ok" or errors is None:
        continue
      self.assertEqual(bool(errors), item.get("schema_rejects", False), item["name"])
      flagged[item["op"]] = flagged.get(item["op"], 0) + bool(errors)
    for op in SCHEMA_OBJECTS:
      self.assertGreaterEqual(flagged.get(op, 0), 2, op)  # the schema of every object is exercised by shape-level negatives

  def test_every_schema_object_is_named_by_an_operation_and_has_a_closed_key_set(self):
    used = {definition for _, definition in SCHEMA_OBJECTS.values()}
    for name in ("header", "receipt", "stored_entry", "batch", "anchor_record", "marker", "inventory", "drain", "inclusion_proof", "write_reply", "verifier_reply"):
      self.assertIn(name, SCHEMA["definitions"])
    self.assertTrue(used <= set(SCHEMA["definitions"]))
    for name in ("header", "receipt", "batch", "anchor_record", "marker", "inventory", "drain", "inclusion_proof", "write_reply", "verifier_reply"):
      self.assertIs(SCHEMA["definitions"][name]["additionalProperties"], False, name)


class TestListAndDetailReply(unittest.TestCase):
  """The list and detail replies of D (C-27). The cases themselves run in `test_audit_v2_formats.py`; here the facts a vector file cannot hold."""
  def accepted(self, name):
    return next(item["args"]["value"] for item in V["cases"] if item["name"] == name)

  def test_a_page_holds_at_most_200_rows(self):
    page = self.accepted("list_full_page_with_cursor")
    rows = [{**page["entries"][0], "entry_hash": "0x%064x" % i, "entry_id": "%032x" % i} for i in range(201)]
    self.assertEqual(r.parse_list_reply({**page, "entries": rows[:200], "next_cursor": rows[199]["entry_hash"]}, "admin")["next_cursor"], rows[199]["entry_hash"])
    with self.assertRaises(AuditFormatError) as caught:
      r.parse_list_reply({**page, "entries": rows, "next_cursor": rows[200]["entry_hash"]}, "admin")
    self.assertEqual(caught.exception.code, "range")

  def test_the_vector_file_has_every_state_and_every_proof_state_as_an_accepted_case(self):
    lists = [c["args"]["value"] for c in V["cases"] if c["op"] == "parse_list_reply" and c["expect"] == "ok"]
    details = [c["args"]["value"] for c in V["cases"] if c["op"] == "parse_detail_reply" and c["expect"] == "ok"]
    self.assertEqual({row["state"] for page in lists for row in page["entries"]}, set(r.ROW_STATES))
    self.assertEqual({row["proof"] for page in lists for row in page["entries"]}, set(r.PROOFS))
    self.assertEqual({d["entry"]["proof"] for d in details}, set(r.PROOFS))
    self.assertTrue(any(page["entries"] == [] for page in lists))
    self.assertTrue(any(row["duplicate_request"] for page in lists for row in page["entries"]))
    self.assertTrue(any(row["wallet_signed"] for page in lists for row in page["entries"]))


# The `trail` table of D, as data and in the order of the document: (row, applies, result). The first row that applies is the answer.
TABLE = [
  ("not_checked", lambda f: (f["anchoring"] == "configured" and not f["chain_read"]) or f["membership_check"] == "not_checked", "not_checked"),
  ("rejected", lambda f: f["disputed"], "rejected"),
  ("empty chain, genesis unread (C-15)", lambda f: f["anchoring"] == "configured" and f["last_seq"] == "0" and f["genesis_state"] in ("missing", "not_checked"), "unavailable"),
  ("empty chain or no anchoring", lambda f: f["last_seq"] == "0" or f["anchoring"] == "not_configured", "partial"),
  ("anchor gap or genesis unread", lambda f: f["anchor_gap"] or f["genesis_state"] in ("missing", "not_checked"), "unavailable"),
  ("settled conflict or member mismatch", lambda f: f["settled_conflict"] or f["genesis_state"] == "member_mismatch", "partial"),
  ("none of the above", lambda f: True, "verified"),
]


class TestTrailTable(unittest.TestCase):
  def test_trail_verdict_gives_the_first_row_of_the_table_for_every_consistent_combination(self):
    reached = set()
    for anchoring, read, membership, disputed, last, genesis, gap, settled in itertools.product(
        ("configured", "not_configured"), (True, False), ("complete", "not_checked"), (False, True), ("0", "5"),
        ("ok", "missing", "member_mismatch", "not_checked"), (False, True), (False, True)):
      if read and anchoring != "configured":
        continue  # the chain is read only with anchoring configured
      facts = {"anchoring": anchoring, "chain_read": read, "membership_check": membership, "disputed": disputed, "last_seq": last if read else None,
               "genesis_state": genesis, "anchor_gap": gap, "settled_conflict": settled}
      row, _, want = next(item for item in TABLE if item[1](facts))
      reached.add(row)
      self.assertEqual(r.trail_verdict(facts), want, facts)
    self.assertEqual(reached, {row for row, _, _ in TABLE})  # no row of the table is dead

  def test_every_trail_value_is_reachable_and_the_c15_rows_are_in_the_vector_file(self):
    names = {item["name"] for item in V["cases"] if item["op"] == "trail_verdict"}
    self.assertEqual({item["result"]["trail"] for item in V["cases"] if item["op"] == "trail_verdict" and item["expect"] == "ok"}, set(r.TRAILS))
    self.assertTrue({"verdict_c15_empty_chain_genesis_missing_unavailable", "verdict_unavailable_above_settled_conflict"} <= names)


class TestContractAbi(unittest.TestCase):
  def load(self, name):
    with open(os.path.join(RED_MESH, "abi", name), "rb") as handle:
      raw = handle.read()
    return raw, json.loads(raw)

  def test_the_copies_are_the_pinned_bytes_of_the_contract_repository(self):
    for name, sha in ABI_PINS.items():
      raw, _ = self.load(name)
      self.assertEqual(hashlib.sha256(raw).hexdigest(), sha, name)

  def test_the_abi_holds_exactly_the_functions_and_errors_of_design_3_15_a(self):
    for name, functions in FROZEN_FUNCTIONS.items():
      _, abi = self.load(name)
      seen = {f"{i['name']}({','.join(x['type'] for x in i['inputs'])})" + ("->" + ",".join(x["type"] for x in i["outputs"]) if i["outputs"] else "")
              for i in abi if i["type"] == "function"}
      self.assertEqual(seen, functions, name)
    _, registry = self.load("AuditRegistryV2.json")
    self.assertEqual({i["name"] for i in registry if i["type"] == "error"}, FROZEN_ERRORS)


if __name__ == "__main__":
  unittest.main()
