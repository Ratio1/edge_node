"""RM-291 phase 3b: `export_audit_chain` and `verify_audit_chain` with `export`, over the same memory CStore and fake
chain as `test_audit_checkpoint`."""
import copy
import json
import unittest
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.services import audit_chain_verify, audit_export
from extensions.business.cybersec.red_mesh.services.engagement_anchor import _BudgetSpent
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError

from .test_audit_checkpoint import FACTORY, NAMESPACE, OTHER_REGISTRY, PluginCase, pin_factory
from .test_redmesh_registry import KEY_ADDRESS


class ExportCase(PluginCase):
  def setUp(self):
    super().setUp()
    self.add(30)
    self.cut_and_anchor()
    self.plugin._attestation_ready = lambda *args, **kwargs: self.host._attestation_ready(*args, **kwargs)
    for name in ("_attestation_web3", "_attestation_expected_chain_id", "get_attestation_status",
                 "_attestation_get_tenant_private_key", "bc"):
      setattr(self.plugin, name, getattr(self.host, name))
    self.plugin.cfg_attestation = self.host.cfg_attestation
    for name, value in (("EXPORT_CALLS_PER_MINUTE", 1000), ("UNCACHED_SPACING_FACTOR", 0)):  # each has its own test
      patcher = patch.object(audit_export, name, value)
      patcher.start()
      self.addCleanup(patcher.stop)

  def export(self, caller=None, **kwargs):
    result = self.plugin.export_audit_chain(caller or self.admin, **kwargs)
    self.assertTrue(result["success"], result)
    return result["data"]

  def verify(self, document, caller=None, **kwargs):
    return self.plugin.verify_audit_chain(caller or self.admin, export=document, **kwargs)

  def doc(self, caller=None, **kwargs):
    return json.loads(json.dumps(self.export(caller, **kwargs)))

  def actions(self):
    return [self.audit.entry(seq)["action"] for seq in range(1, self.audit.head()[0] + 1)]


class TestExport(ExportCase):
  def test_a_full_export_holds_every_entry_as_stored_and_its_checkpoints_and_verifies(self):
    document = self.export()
    self.assertEqual((document["format"], document["version"], document["mode"]), ("redmesh.audit-export", 1, "full"))
    self.assertEqual((document["chain_id"], document["seq_from"], document["seq_to"]), (NAMESPACE, 1, 30))
    self.assertNotIn("anchor_root", document)
    self.assertEqual([entry["seq"] for entry in document["entries"]], list(range(1, 31)))
    self.assertEqual(document["entries"][4], self.audit.raw_entry(5))
    self.assertEqual([(row["seq_from"], row["seq_to"]) for row in document["checkpoints"]], [(1, 10), (11, 20), (21, 30)])
    result = self.verify(json.loads(json.dumps(document)))["data"]
    self.assertEqual((result["ok"], result["mode"], result["anchors"], result["anchored_through"], result["entries"]),
                     (True, "full", "checked", 30, 30))

  def test_a_tenant_export_holds_foreign_and_deployment_entries_as_three_hashes_only(self):
    document = self.export(self.alice, tenant_id="tenant-x")
    self.assertEqual((document["mode"], document["tenant_id"]), ("tenant", "tenant-x"))
    own = [entry for entry in document["entries"] if "tenant_id" in entry]
    other = [entry for entry in document["entries"] if "tenant_id" not in entry]
    self.assertTrue(own and other and all(entry["tenant_id"] == "tenant-x" for entry in own))
    self.assertTrue(all(entry.keys() == {"seq", "body_hash", "entry_hash"} for entry in other))
    result = self.verify(json.loads(json.dumps(document)), self.alice)["data"]
    self.assertEqual((result["ok"], result["mode"]), (True, "tenant"))

  def test_a_range_over_the_cap_and_a_start_not_after_a_checkpoint_are_refused(self):
    with patch.object(audit_export, "MAX_EXPORT_ENTRIES", 5):  # no checkpoint ends within 5 entries of entry 1
      self.assertEqual(self.plugin.export_audit_chain(self.admin)["error"], "range_too_large")
      self.assertEqual(self.plugin.export_audit_chain(self.admin, seq_to=20)["status_code"], 400)
    refused = self.plugin.export_audit_chain(self.admin, seq_from=5)
    self.assertEqual((refused["status_code"], refused["error"]), (400, "range_not_aligned"))
    self.assertEqual(self.plugin.export_audit_chain(self.admin, seq_from=11, seq_to=999)["error"], "invalid_range")

  def test_a_range_after_a_checkpoint_carries_its_anchor_root_and_verifies(self):
    document = self.export(seq_from=11)
    self.assertEqual(document["head_seq"], 30)
    self.assertEqual(document["anchor_root"], {"seq": 10, "entry_hash": self.audit.raw_entry(10)["entry_hash"]})
    self.assertEqual((document["entries"][0]["seq"], document["seq_to"]), (11, 30))
    result = self.verify(json.loads(json.dumps(document)))["data"]
    self.assertEqual((result["ok"], result["entries"], result["anchored_through"]), (True, 20, 30))

  def test_a_caller_without_the_right_gets_not_found_and_a_failing_store_is_unavailable(self):
    self.assertEqual(self.plugin.export_audit_chain(self.alice)["status_code"], 404)
    self.assertEqual(self.plugin.export_audit_chain(self.alice, tenant_id="tenant-y")["status_code"], 404)
    self.assertEqual(self.plugin.export_audit_chain(self.admin, chain_id="other")["status_code"], 404)
    with patch.object(CstoreAuditStore, "raw_head", side_effect=AuditStoreError("down")):
      self.assertEqual(self.plugin.export_audit_chain(self.admin)["status_code"], 503)

  def test_proof_disabled_gives_a_header_stamp_and_no_checkpoints(self):
    self.plugin.cfg_attestation = {"PROOF": "disabled"}
    document = self.export()
    self.assertEqual((document["proof"], document["checkpoints"]), ("disabled", []))
    result = self.verify(json.loads(json.dumps(document)))["data"]
    self.assertEqual((result["ok"], result["anchors"]), (True, "not_checked"))
    self.assertEqual(self.plugin.export_audit_chain(self.admin, seq_from=11)["error"], "range_not_aligned")

  def test_a_successful_export_appends_one_audit_entry_naming_mode_range_and_tenant(self):
    before = self.audit.head()[0]
    self.export(self.alice, tenant_id="tenant-x", seq_from=11, seq_to=20)
    self.plugin.export_audit_chain(self.alice, seq_from=5)  # refused: no entry
    self.assertEqual(self.audit.head()[0], before + 1)
    entry = self.audit.entry(before + 1)
    self.assertEqual((entry["action"], entry["tenant_id"], entry["object"]["id"]), ("audit_exported", "tenant-x", "tenant:11-20"))
    self.assertEqual(entry["actor"]["account_id"], "alice")


class TestVerifyExport(ExportCase):
  def full(self):
    return json.loads(json.dumps(self.export()))

  def test_an_edited_entry_is_a_break_at_that_entry(self):
    document = self.full()
    document["entries"][6]["object"]["id"] = "edited"
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["break"]["kind"], result["break"]["seq"]), (False, "entry", 7))

  def test_an_edited_redacted_tuple_is_a_foreign_break_that_names_no_foreign_seq(self):
    document = json.loads(json.dumps(self.export(self.alice, tenant_id="tenant-x")))
    index = next(i for i, entry in enumerate(document["entries"]) if "tenant_id" not in entry)
    document["entries"][index]["body_hash"] = "ab" * 32
    result = self.verify(document, self.alice)["data"]
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))
    self.assertEqual(result["break"].keys(), {"kind", "message"})  # a message only, no foreign seq or content

  def test_a_bad_anchor_root_is_a_checkpoint_break(self):
    document = json.loads(json.dumps(self.export(seq_from=11)))
    document["anchor_root"]["entry_hash"] = "cd" * 32
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "checkpoint"))
    document = json.loads(json.dumps(self.export(seq_from=11)))
    document["checkpoints"] = [row for row in document["checkpoints"] if row["seq_to"] != 10]
    self.assertEqual(self.verify(document)["data"]["break"], {"kind": "checkpoint", "seq_to": 10, "reason": "anchor_root_unproven"})

  def test_an_unknown_format_or_version_and_an_oversized_document_are_refused(self):
    for change in ({"version": 2}, {"format": "other"}, {"version": True}):
      refused = self.verify({**self.full(), **change})
      self.assertEqual((refused["status_code"], refused["error"]), (400, "export_unsupported"), change)
    document = self.full()  # built within the limit; the verifier's limit is lowered after
    with patch.object(audit_export, "MAX_EXPORT_BYTES", 100):
      self.assertEqual(self.verify(document)["error"], "export_too_large")
      self.assertEqual(self.verify(document)["status_code"], 413)

  def test_the_exports_own_status_is_never_trusted_and_a_registry_that_is_not_the_pinned_one_is_invalid(self):
    document = self.full()
    for row in document["checkpoints"]:
      row["status"] = "verified"
    self.assertTrue(self.verify(copy.deepcopy(document))["data"]["ok"])
    document["checkpoints"][0]["registry"] = "0x" + "11" * 20
    self.assertEqual(self.verify(document)["error"], "export_invalid")  # a registry that is not the pinned one

  def test_the_caller_needs_the_right_for_the_exports_mode_and_tenant(self):
    self.assertEqual(self.verify(self.full(), self.alice)["status_code"], 404)  # a full export needs the platform role
    other = json.loads(json.dumps(self.export(tenant_id="tenant-x")))
    other["tenant_id"] = "tenant-y"
    self.assertEqual(self.verify(other, self.alice)["status_code"], 404)

  def test_integers_above_2_to_the_53_stay_exact_and_a_rounded_one_is_a_break(self):
    big = 2 ** 53 + 1
    self.add(1, start_ms=big - 31_000)  # the new entry's occurred_at is above 2^53
    self.assertGreater(self.audit.raw_entry(31)["occurred_at"], 2 ** 53)
    document = json.loads(json.dumps(self.export(seq_from=1)))
    self.assertEqual(document["entries"][30]["occurred_at"], self.audit.raw_entry(31)["occurred_at"])
    self.assertTrue(self.verify(copy.deepcopy(document))["data"]["ok"])
    document["entries"][30]["occurred_at"] = float(document["entries"][30]["occurred_at"])  # what a binary64 reader keeps
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["break"]["seq"]), (False, 31))


KEY2 = "0x" + "11" * 32


class TestAnchorRoot(ExportCase):
  """Ruling 1: the anchor counts only when its receipt is verified."""

  def test_an_anchor_whose_checkpoint_has_no_tx_hash_is_unverified_and_not_ok(self):
    document = self.doc(seq_from=11)
    document["checkpoints"][0].pop("tx_hash")  # a forged row for the range that ends at the anchor
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "checkpoint", "seq_to": 10, "reason": "anchor_root_unverified"}))

  def test_an_anchor_that_is_not_final_is_unverified_and_not_ok(self):
    self.chain.finalized = 0
    result = self.verify(self.doc(seq_from=11))["data"]
    self.assertEqual((result["ok"], result["status"], result["break"], result["anchored_through"]), (False, "partial", None, 0))  # not final yet is unproven, not a break
    self.assertEqual(result["checkpoints"][0]["status"], "not_checked")

  def test_with_the_chain_unreachable_the_anchor_root_is_unproven_not_broken(self):
    # Codex gate 3 r1 C4 + ruling: the predecessor row carries a transaction hash that cannot be read. Unproven is
    # partial (never ok), not tampering.
    document = self.doc(seq_from=11)
    with patch.object(self.plugin, "get_attestation_status", return_value={"state": "disabled"}):
      result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["status"], result["break"], result["anchors"], result["anchored_through"]),
                     (False, "partial", None, "not_checked", 0))
    self.assertEqual(result["unavailable_segments"], [{"seq_from": 10, "seq_to": 10, "reason": "segment_unavailable"}])

  def test_a_receipt_still_being_indexed_is_unproven_not_a_missing_receipt(self):
    class TransactionIndexingInProgress(Exception):
      pass
    document = self.doc(seq_from=11)
    with patch.object(self.chain, "get_transaction_receipt", side_effect=TransactionIndexingInProgress("0x")):
      result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["status"], result["break"]), (False, "partial", None))

  def test_an_unreadable_predecessor_receipt_credits_nothing_even_when_later_receipts_verify(self):
    # Codex gate 3 r2 C2: the predecessor's read times out, the later checkpoints' receipts read fine
    document = self.doc(seq_from=11)
    real = self.chain.get_transaction_receipt
    predecessor = next(row["tx_hash"] for row in document["checkpoints"] if row["seq_to"] == 10)

    def reading(tx_hash):
      if tx_hash == predecessor:
        raise TimeoutError("rpc")
      return real(tx_hash)
    with patch.object(self.chain, "get_transaction_receipt", side_effect=reading):
      result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["status"], result["break"], result["anchored_through"]), (False, "partial", None, 0))
    self.assertEqual(result["checkpoints"][0]["status"], "not_checked")
    self.assertNotIn("verified", {row["status"] for row in result["checkpoints"]})

  def test_a_receipt_the_chain_does_not_know_is_still_a_break(self):
    self.chain.hide_receipts = True  # the chain answered: no such transaction
    result = self.verify(self.doc(seq_from=11))["data"]
    self.assertEqual((result["status"], result["break"]), ("broken", {"kind": "checkpoint", "seq_to": 10, "reason": "no_receipt"}))


class TestOneRowPerRange(ExportCase):
  """Ruling 2: duplicate, overlapping, padding rows and entries beyond `seq_to` are refused."""

  def test_a_document_with_duplicate_overlapping_or_padding_rows_or_extra_entries_is_invalid(self):
    def change(edit):
      document = self.doc(seq_from=11)
      edit(document)
      return document

    row = lambda document, index: document["checkpoints"][index]
    cases = {
      "duplicate seq_to": lambda d: d["checkpoints"].insert(0, dict(row(d, 0))),
      "overlap": lambda d: d["checkpoints"].append({**row(d, 1), "seq_from": 15, "seq_to": 25}),
      "beyond seq_to": lambda d: d["checkpoints"].append({**row(d, 1), "seq_from": 100, "seq_to": 130}),
      "below the anchor": lambda d: d["checkpoints"].append({**row(d, 0), "seq_from": 1, "seq_to": 5}),
      "entries beyond seq_to": lambda d: d.update(seq_to=25),
    }
    for name, edit in cases.items():
      with self.subTest(name):
        self.assertEqual(self.verify(change(edit))["error"], "export_invalid")


class TestPinnedAttester(ExportCase):
  """Ruling 3: the expected attester is the node's own signer, never the document's."""

  def test_a_receipt_from_an_attester_the_node_does_not_pin_is_wrong_even_when_the_document_names_it(self):
    self.plugin._attestation_get_tenant_private_key = lambda: KEY2  # the node's pinned signer is another address
    document = self.doc()
    self.assertEqual({row["attester"] for row in document["checkpoints"]}, {KEY_ADDRESS})  # the document names the receipt's
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["break"]["reason"]), (False, "wrong_attestor"))

  def test_a_receipt_whose_attestor_holds_the_registry_role_is_accepted(self):
    self.plugin._attestation_get_tenant_private_key = lambda: KEY2
    self.chain.attestors = {KEY_ADDRESS.lower(): True}
    result = self.verify(self.doc())["data"]
    self.assertEqual((result["ok"], result["anchors"]), (True, "checked"))


class TestFactoryPin(ExportCase):
  """RM-291 phase 6: the factory check in the export verifier."""

  def test_an_unpinned_node_says_skipped_and_a_pinned_one_checked(self):
    document = self.doc()
    self.assertEqual(self.verify(document)["data"]["factory_check"], "skipped")
    pin_factory(self)
    self.assertEqual(self.verify(document)["data"]["factory_check"], "checked")

  def test_a_registry_the_factory_does_not_name_fails_the_anchor_root(self):
    document = self.doc()
    pin_factory(self, named=OTHER_REGISTRY)
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["factory_check"]), (False, "checked"))
    self.assertIn("registry_not_created_by_factory", {row.get("reason") for row in result["checkpoints"]})

  def test_a_half_set_pin_fails_as_factory_pin_invalid(self):
    document = self.doc()
    self.host.cfg_attestation["FACTORY_ADDRESS"] = FACTORY
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["factory_check"]), (False, "invalid"))
    self.assertIn("factory_pin_invalid", {row.get("reason") for row in result["checkpoints"]})


class TestTenantBinding(ExportCase):
  def test_a_tenant_document_with_another_tenants_full_entry_or_a_bad_one_is_invalid(self):
    document = self.doc(self.alice, tenant_id="tenant-x")
    foreign = next(i for i, entry in enumerate(document["entries"]) if "tenant_id" not in entry)
    other = next(seq for seq in range(1, 31) if self.audit.raw_entry(seq)["tenant_id"] == "tenant-y")
    own = next(i for i, entry in enumerate(document["entries"]) if "tenant_id" in entry)
    for name, index, entry in (("another tenant", other - 1, self.audit.raw_entry(other)),
                               ("not valid", own, {**document["entries"][own], "secret": "x"})):
      with self.subTest(name):
        changed = copy.deepcopy(document)
        changed["entries"][index] = entry
        self.assertEqual(self.verify(changed, self.alice)["error"], "export_invalid")

  def test_a_tenant_export_sends_a_row_that_does_not_validate_as_a_redacted_tuple_never_raw(self):
    raw = self.audit.raw_entry(4)
    self.assertEqual(raw["tenant_id"], "tenant-x")
    self.mem.fields[(self.audit.chain_key, f"{4:012d}")] = {**raw, "secret": "leak"}
    self.mem.fields[(self.audit.chain_key, f"{7:012d}")] = {**self.audit.raw_entry(7), "entry_hash": "not-a-hash"}
    document = self.export(self.alice, tenant_id="tenant-x")
    self.assertNotIn("leak", json.dumps(document))
    by_seq = {entry["seq"]: entry for entry in document["entries"]}
    self.assertEqual(by_seq[4], {"seq": 4, "body_hash": "", "entry_hash": ""})  # redacted malformed: verify reports it
    self.assertEqual(by_seq[7], {"seq": 7, "body_hash": "", "entry_hash": ""})  # a non-digest hash is never copied
    result = self.verify(json.loads(json.dumps(document)), self.alice)["data"]
    self.assertEqual((result["ok"], result["break"]["kind"]), (False, "foreign"))


class TestCheckpointMetadata(ExportCase):
  def test_a_checkpoint_whose_network_chain_or_chain_id_hash_disagrees_is_invalid(self):
    for name, value in (("network", "mainnet"), ("chain_id_evm", 1), ("chain_id_hash", "00" * 32)):
      with self.subTest(name):
        document = self.doc()
        document["checkpoints"][1][name] = value
        self.assertEqual(self.verify(document)["error"], "export_invalid")


class TestRangeEnds(ExportCase):
  def test_an_end_below_the_head_must_be_a_checkpoint_end(self):
    self.assertEqual(self.plugin.export_audit_chain(self.admin, seq_to=15)["error"], "range_not_aligned")
    self.assertEqual(self.export(seq_to=20)["seq_to"], 20)
    self.assertEqual(self.export(seq_to=30)["seq_to"], 30)  # the head
    self.plugin.cfg_attestation = {"PROOF": "disabled"}
    self.assertEqual(self.plugin.export_audit_chain(self.admin, seq_to=20)["error"], "range_not_aligned")

  def test_a_range_bound_that_is_not_an_integer_is_refused_and_the_field_is_not_coerced(self):
    import inspect
    parameters = inspect.signature(self.Plugin.export_audit_chain).parameters
    self.assertIs(parameters["seq_from"].annotation, object)  # a coercing `int` field turns True into 1 before the check
    self.assertIs(parameters["seq_to"].annotation, object)
    for bound in (True, 1.0, "1"):
      self.assertEqual(self.plugin.export_audit_chain(self.admin, seq_from=bound)["error"], "invalid_range", bound)

  def test_without_a_seq_to_the_export_pages_to_the_head_in_aligned_ranges(self):
    pages, seq_from = [], 1
    with patch.object(audit_export, "MAX_EXPORT_ENTRIES", 12):
      while True:
        document = self.export(seq_from=seq_from)
        pages.append((document["seq_from"], document["seq_to"]))
        self.assertTrue(self.verify(json.loads(json.dumps(document)))["data"]["ok"])
        if document["seq_to"] >= document["head_seq"]:
          break
        seq_from = document["seq_to"] + 1
    self.assertEqual(pages[:2], [(1, 10), (11, 20)])  # ends at checkpoint ends, as the head does not fit the cap
    self.assertEqual(len(pages), 3)
    self.assertTrue(all(second[0] == first[1] + 1 for first, second in zip(pages, pages[1:])))
    self.assertEqual(pages[-1][1], document["head_seq"])


class TestVerifyCost(ExportCase):
  def test_the_right_is_checked_before_the_document_is_looked_at(self):
    self.assertEqual(self.verify({"mode": "full", "format": "junk"}, self.alice)["error"], "not_found")
    self.assertEqual(self.verify({"mode": "tenant", "tenant_id": "tenant-y", "format": "junk"}, self.alice)["error"], "not_found")

  def test_one_document_is_checked_against_the_chain_once_per_sweep_interval(self):
    document = self.doc()
    with patch.object(audit_export, "read_chain_checks", wraps=audit_export.read_chain_checks) as read:
      first, second = self.verify(document), self.verify(copy.deepcopy(document))
    self.assertEqual(read.call_count, 1)
    self.assertEqual(first["data"]["checked_at"], second["data"]["checked_at"])

  def test_export_and_verify_calls_of_one_account_share_a_limit_of_six_a_minute(self):
    document = self.doc()  # the first of the admin's six calls
    with patch.object(audit_export, "EXPORT_CALLS_PER_MINUTE", 6):
      for call in range(4):
        self.assertTrue(self.verify(document)["success"], call)
      self.assertTrue(self.plugin.export_audit_chain(self.alice, tenant_id="tenant-x")["success"])  # another account
      self.assertTrue(self.plugin.export_audit_chain(self.admin)["success"])
      limited = self.plugin.export_audit_chain(self.admin)
      self.assertEqual((limited["status_code"], limited["error"]), (429, "rate_limited"))
      self.assertEqual(self.verify(document)["error"], "rate_limited")
      self.plugin.time = lambda: 62.0
      self.assertTrue(self.plugin.export_audit_chain(self.admin)["success"])


class TestNoAnchorReferences(ExportCase):
  def test_an_export_with_no_tx_hash_says_it_carries_no_anchor_references(self):
    document = self.doc()
    for row in document["checkpoints"]:
      row.pop("tx_hash", None)
    result = self.verify(document)["data"]
    self.assertEqual((result["ok"], result["anchors"], result["anchors_note"]),
                     (True, "not_checked", "the export carries no anchor references"))


class TestEntriesAsSent(ExportCase):
  """Rulings 1, 2, 3 and 4: what the builder sends."""

  def restore(self, seq, **changes):
    entry = self.audit.raw_entry(seq)
    self.mem.fields[(self.audit.chain_key, f"{seq:012d}")] = {**entry, **changes}

  def test_an_entry_goes_out_in_full_only_when_its_hash_recomputes_and_its_link_holds(self):
    from extensions.business.cybersec.red_mesh.tenancy.audit import entry_hash
    edited = self.audit.raw_entry(4)
    self.restore(4, object={**edited["object"], "id": "edited"})  # the stored entry_hash no longer fits the body
    own = self.audit.raw_entry(7)
    body = {key: value for key, value in own.items() if key not in ("prev_hash", "entry_hash")}
    self.restore(7, prev_hash="ab" * 32, entry_hash=entry_hash(body, "ab" * 32))  # a valid hash over a link that is not
    by_seq = {entry["seq"]: entry for entry in self.export(self.alice, tenant_id="tenant-x")["entries"]}
    for seq in (4, 7):
      self.assertEqual(by_seq[seq].keys(), {"seq", "body_hash", "entry_hash"}, seq)
    self.assertEqual(by_seq[1].keys() >= {"object", "prev_hash"}, True)  # an intact own entry stays in full

  def test_an_anchor_entry_hash_that_is_not_a_digest_is_unavailable(self):
    self.restore(10, entry_hash="not-a-digest")
    refused = self.plugin.export_audit_chain(self.admin, seq_from=11)
    self.assertEqual((refused["status_code"], refused["error"]), (503, "unavailable"))

  def test_a_checkpoint_field_is_copied_only_when_it_has_its_type(self):
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
    rows, _ = self.store.list_audit_checkpoints(NAMESPACE)
    first = copy.deepcopy(next(iter(rows.values())))
    first.update(node="<script>", attester="0x12", block="7", network=5)
    with patch.object(CstoreTenantAdministrationStore, "list_audit_checkpoints", return_value=({("a", "b"): first}, [])):
      (row,) = self.export(seq_to=10)["checkpoints"]
    for name in ("node", "attester", "block", "network"):
      self.assertNotIn(name, row)
    self.assertEqual((row["seq_to"], row["tx_hash"]), (10, first["tx_hash"]))

  def test_a_missing_or_unreadable_slot_goes_out_as_empty_hashes_and_ownership_does_not_shift(self):
    del self.mem.fields[(self.audit.chain_key, f"{6:012d}")]  # right before the own entry 7
    document = self.export(self.alice, tenant_id="tenant-x")
    self.assertEqual([entry["seq"] for entry in document["entries"]], list(range(1, 31)))
    self.assertEqual(document["entries"][5], {"seq": 6, "body_hash": "", "entry_hash": ""})
    self.assertEqual(document["entries"][6]["tenant_id"], "tenant-x")  # entry 7 is still in its slot, in full
    result = self.verify(json.loads(json.dumps(document)), self.alice)["data"]
    self.assertEqual((result["ok"], result["break"]), (False, {"kind": "foreign", "message": "chain break before your entry seq 7"}))
    full = self.export()
    self.assertEqual(full["entries"][5], {"seq": 6, "body_hash": "", "entry_hash": ""})


  def test_a_broken_foreign_row_never_hides_behind_its_projection(self):
    seq = next(seq for seq in range(2, 10) if self.audit.raw_entry(seq)["tenant_id"] != "tenant-x")
    self.restore(seq, prev_hash="ab" * 32)  # only the stored link of an interior foreign row
    document = self.export(self.alice, tenant_id="tenant-x")
    self.assertEqual(document["entries"][seq - 1], {"seq": seq, "body_hash": "", "entry_hash": ""})
    result = self.verify(json.loads(json.dumps(document)), self.alice)["data"]
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"]["kind"], "foreign")
    self.assertNotEqual(result["checkpoints"][0]["status"], "verified")  # no credit over the broken row

  def test_the_tenant_view_of_the_live_verify_sees_a_foreign_row_with_only_its_link_changed(self):
    seq = next(seq for seq in range(2, 10) if self.audit.raw_entry(seq)["tenant_id"] != "tenant-x")
    self.restore(seq, prev_hash="ab" * 32)
    result = self.plugin.verify_audit_chain(self.alice, tenant_id="tenant-x")["data"]
    self.assertFalse(result["ok"])

  def test_a_foreign_row_after_an_unjudged_slot_is_projected_not_emptied(self):
    del self.mem.fields[(self.audit.chain_key, f"{2:012d}")]
    document = self.export(self.alice, tenant_id="tenant-x")
    foreign = next(s for s in range(3, 10) if self.audit.raw_entry(s)["tenant_id"] != "tenant-x")
    self.assertTrue(document["entries"][foreign - 1]["body_hash"])  # intact, only its predecessor is unreadable


class TestDocumentShape(ExportCase):
  """Rulings 5, 7 and 8."""

  def test_entry_seqs_must_run_from_seq_from_to_seq_to_without_a_gap(self):
    for name, edit in (("a seq changed", lambda d: d["entries"][3].update(seq=99)),
                       ("an entry dropped", lambda d: d["entries"].pop(3)),
                       ("two swapped", lambda d: d["entries"].insert(3, d["entries"].pop(4)))):
      with self.subTest(name):
        document = self.doc()
        edit(document)
        self.assertEqual(self.verify(document)["error"], "export_invalid")

  def test_a_checkpoint_of_another_registry_is_invalid_even_without_a_tx_hash(self):
    document = self.doc()
    document["checkpoints"][0].pop("tx_hash")
    document["checkpoints"][0]["registry"] = "0x" + "11" * 20
    self.assertEqual(self.verify(document)["error"], "export_invalid")

  def test_a_redacted_tuple_has_exactly_seq_body_hash_and_entry_hash(self):
    for extra in ({"prev_hash": "ab" * 32}, {"x": 1}):
      with self.subTest(extra):
        document = self.doc(self.alice, tenant_id="tenant-x")
        index = next(i for i, entry in enumerate(document["entries"]) if "tenant_id" not in entry)
        document["entries"][index].update(extra)
        self.assertEqual(self.verify(document, self.alice)["error"], "export_invalid")


class TestPinnedRole(ExportCase):
  def test_a_failing_attestors_call_leaves_the_row_unchecked_even_for_a_decode_failure(self):
    self.plugin._attestation_get_tenant_private_key = lambda: KEY2
    self.chain.attestors = None  # the fake raises web3's BadFunctionCallOutput: no error shape tells a missing view
    result = self.verify(self.doc())["data"]
    self.assertEqual(result["anchors"], "partial")
    self.assertNotEqual((result.get("break") or {}).get("reason"), "wrong_attestor")

  def test_a_timeout_inside_the_attestors_call_leaves_the_row_unchecked_and_caches_nothing_wrong(self):
    from web3.exceptions import RequestTimedOut
    self.plugin._attestation_get_tenant_private_key = lambda: KEY2
    real = audit_chain_verify.registry._call

    def call(w3, address, name, args):
      if name == "attestors":
        raise RequestTimedOut("the RPC did not answer")
      return real(w3, address, name, args)

    document = self.doc()
    with patch.object(audit_chain_verify.registry, "_call", call):
      result = self.verify(document)["data"]
    self.assertEqual(result["anchors"], "partial")
    self.assertNotEqual((result.get("break") or {}).get("reason"), "wrong_attestor")  # what is cached is the honest partial
    self.chain.attestors = {KEY_ADDRESS.lower(): True}  # the RPC is back and the cached answer has aged out
    self.plugin.time = lambda: 100000.0
    self.assertEqual(self.verify(copy.deepcopy(document))["data"]["anchors"], "checked")

  def test_a_budget_spent_inside_the_attestors_call_leaves_the_row_unchecked_not_wrong(self):
    self.plugin._attestation_get_tenant_private_key = lambda: KEY2
    real = audit_chain_verify.registry._call

    def call(w3, address, name, args):
      if name == "attestors":
        raise _BudgetSpent()
      return real(w3, address, name, args)

    with patch.object(audit_chain_verify.registry, "_call", call):
      result = self.verify(self.doc())["data"]
    self.assertEqual(result["anchors"], "partial")
    self.assertNotEqual((result.get("break") or {}).get("reason"), "wrong_attestor")
    self.assertGreater(result["unchecked"], 0)


class TestReceiptKeyedByRow(ExportCase):
  def checks(self, swap=False):
    rows = [{**row, "status": "submitted", "attester": KEY_ADDRESS, "index": index}
            for index, row in enumerate(sorted(self.rows(), key=lambda item: item["seq_to"])[:2])]
    if swap:
      rows[0]["tx_hash"], rows[1]["tx_hash"] = rows[1]["tx_hash"], rows[0]["tx_hash"]
    return audit_chain_verify.read_chain_checks(self.plugin, rows, attestor_role=True, key=lambda row: row["index"])[0]

  def test_swapping_two_receipts_swaps_their_results_between_the_rows(self):
    first = sorted(self.rows(), key=lambda item: item["seq_to"])[0]
    self.chain.mined[first["tx_hash"]]["status"] = 0  # the first row's receipt is a revert, the second's is fine
    self.assertEqual(self.checks(), {0: "reverted", 1: "verified"})
    self.assertEqual(self.checks(swap=True), {0: "wrong_range", 1: "reverted"})  # each receipt judged for its own row


class TestNodeWideBound(ExportCase):
  def test_uncached_verifies_are_spaced_across_accounts_and_a_cached_repeat_is_free(self):
    mine, hers = self.doc(), self.doc(self.alice, tenant_id="tenant-x")
    with patch.object(audit_export, "UNCACHED_SPACING_FACTOR", 3):
      self.assertTrue(self.verify(mine)["success"])
      limited = self.verify(hers, self.alice)
      self.assertEqual((limited["status_code"], limited["error"]), (429, "rate_limited"))
      self.assertTrue(self.verify(copy.deepcopy(mine))["success"])  # cached: no work, no slot
      self.plugin.time = lambda: 1000.0
      self.assertTrue(self.verify(hers, self.alice)["success"])

  def test_a_verify_inside_a_running_verify_is_refused(self):
    other, inner = self.doc(), []

    def reading(owner, rows, started=None, **kwargs):
      inner.append(self.verify(self.doc(self.alice, tenant_id="tenant-x"), self.alice))
      return {}, "not_checked", 0

    with patch.object(audit_export, "read_chain_checks", reading):
      self.assertTrue(self.verify(other)["success"])
    self.assertEqual(inner[0]["error"], "rate_limited")


class TestOversizedExport(ExportCase):
  def test_an_export_over_the_byte_limit_is_refused_before_it_is_logged(self):
    before = self.audit.head()[0]
    with patch.object(audit_export, "MAX_EXPORT_BYTES", 2000):
      refused = self.plugin.export_audit_chain(self.admin)
    self.assertEqual((refused["status_code"], refused["error"]), (413, "export_too_large"))
    self.assertEqual(self.audit.head()[0], before)  # no `audit_exported` entry
    self.assertNotIn("audit_exported", self.actions())


class TestExportNeverHidesBrokenState(ExportCase):
  def refused(self, status, error):
    before = self.audit.raw_head()
    result = self.plugin.export_audit_chain(self.admin)
    self.assertEqual((result.get("status_code"), result.get("error")), (status, error))
    self.assertEqual(self.audit.raw_head(), before)  # nothing logged: the head did not move
    self.assertFalse(any(isinstance(entry, dict) and entry.get("action") == "audit_exported"
                       for entry in map(self.audit.raw_entry, range(1, 33))))

  def test_a_missing_head_over_stored_entries_is_inconsistent(self):
    del self.mem.fields[(self.audit.chain_key, "head")]
    self.refused(409, "head_inconsistent")

  def test_a_missing_head_and_entry_one_with_a_valid_checkpoint_is_inconsistent(self):
    del self.mem.fields[(self.audit.chain_key, "head")]
    del self.mem.fields[(self.audit.chain_key, f"{1:012d}")]
    self.refused(409, "head_inconsistent")

  def test_the_head_is_read_once_and_a_second_read_never_decides_the_document(self):
    from unittest.mock import Mock
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
    second = Mock(return_value=(30, "b" * 64))  # a second read of the same head with another digest
    with patch.object(CstoreAuditStore, "head", second):
      result = self.plugin.export_audit_chain(self.admin)
    second.assert_not_called()
    self.assertEqual(result["data"]["seq_to"], 30)
    self.assertEqual(result["data"]["checkpoints"][-1]["seq_to"], 30)

  def test_a_head_entry_that_reads_but_fails_validation_is_inconsistent_not_unavailable(self):
    self.mem.fields[(self.audit.chain_key, f"{30:012d}")] = {**self.audit.raw_entry(30), "request_id": "not-a-uuid"}
    self.refused(409, "head_inconsistent")

  def test_a_head_entry_or_its_predecessor_stored_as_malformed_json_is_inconsistent(self):
    for seq in (30, 29):
      with self.subTest(seq):
        slot = (self.audit.chain_key, f"{seq:012d}")
        good = self.mem.fields[slot]
        self.mem.fields[slot] = "{not json"  # the read returns; the value does not decode
        try:
          self.refused(409, "head_inconsistent")
        finally:
          self.mem.fields[slot] = good

  def test_a_failing_read_of_the_head_entry_is_unavailable(self):
    owner = self.plugin
    real = owner.chainstore_hget

    def hget(hkey, key):
      if key == f"{30:012d}":
        raise RuntimeError("cstore down")
      return real(hkey=hkey, key=key)

    owner.chainstore_hget = hget
    result = self.plugin.export_audit_chain(self.admin)
    self.assertEqual((result.get("status_code"), result.get("error")), (503, "unavailable"))

  def test_a_head_pointer_that_does_not_validate_is_inconsistent(self):
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 30, "entry_hash": "b" * 64}  # not entry 30's hash
    self.refused(409, "head_inconsistent")

  def test_a_malformed_full_mode_row_keeps_its_slot_and_the_upload_reports_the_break(self):
    self.mem.fields[(self.audit.chain_key, f"{6:012d}")] = {**self.audit.raw_entry(6), "seq": 99}
    document = self.doc()
    self.assertEqual(document["entries"][5], {"seq": 6, "body_hash": "", "entry_hash": ""})
    result = self.verify(document)["data"]
    self.assertFalse(result["ok"])
    self.assertEqual(result["break"]["seq"], 6)

  def test_a_head_behind_a_valid_checkpoint_is_inconsistent(self):
    self.mem.fields[(self.audit.chain_key, "head")] = {"seq": 29, "entry_hash": self.audit.entry(29)["entry_hash"]}
    self.refused(409, "head_inconsistent")

  def test_an_invalid_checkpoint_row_refuses_the_export(self):
    hkey, key = self.store._location("audit_checkpoint", (NAMESPACE, f"{10:012d}"))
    self.mem.fields[(hkey, key)] = {"garbage": True}
    self.refused(409, "checkpoint_invalid")

  def test_an_upload_without_its_header_fields_or_a_disabled_stamp_over_checkpoints_is_invalid(self):
    cases = {
      "no head_seq": lambda d: d.pop("head_seq"),
      "head_seq a float": lambda d: d.update(head_seq=30.0),
      "head_seq below seq_to": lambda d: d.update(head_seq=29),
      "no exported_at": lambda d: d.pop("exported_at"),
      "exported_at not a string": lambda d: d.update(exported_at=5),
      "disabled stamp with checkpoints": lambda d: d.update(proof="disabled"),
      "an unknown proof value": lambda d: d.update(proof="off"),
      "a chain_id that cannot be encoded": lambda d: d.update(chain_id="\ud800"),
      "a checkpoint without a status": lambda d: d["checkpoints"][0].pop("status"),
      "seq_to neither the head nor a checkpoint end": lambda d: d.update(
        seq_to=15, entries=d["entries"][:15], checkpoints=[c for c in d["checkpoints"] if c["seq_to"] <= 15]),
    }
    for name, edit in cases.items():
      with self.subTest(name):
        document = self.doc()
        edit(document)
        self.assertEqual(self.verify(document)["error"], "export_invalid")


class TestCacheKeyAndBinding(ExportCase):
  def test_the_cache_key_holds_the_pinned_attester(self):
    document = self.doc()
    self.assertTrue(self.verify(document)["data"]["ok"])
    self.plugin._attestation_get_tenant_private_key = lambda: KEY2
    self.assertFalse(self.verify(copy.deepcopy(document))["data"]["ok"])  # not the answer cached for the other pin

  def test_the_result_names_the_mode_and_the_tenant_of_the_document(self):
    tenant = self.verify(self.doc(self.alice, tenant_id="tenant-x"), self.alice)["data"]
    self.assertEqual((tenant["mode"], tenant["tenant_id"]), ("tenant", "tenant-x"))
    full = self.verify(self.doc())["data"]
    self.assertEqual(full["mode"], "full")
    self.assertNotIn("tenant_id", full)


if __name__ == "__main__":
  unittest.main()
