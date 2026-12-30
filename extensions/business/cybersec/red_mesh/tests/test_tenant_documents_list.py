"""RM-116 phase 2: the one list of every document bound to a tenant, and the signature status of one document.
Real plugin endpoints, administration service and CStore adapter."""
import json
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.attestation_v2.body import activation_key, document_key
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import document_content_check
from extensions.business.cybersec.red_mesh.tenancy import document_checks
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import (
  CstoreTenantAdministrationStore,
)
from extensions.business.cybersec.red_mesh.tenancy.engagement_drafts import SIGNED_PACK_TITLE
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
from extensions.business.cybersec.red_mesh.tenancy.tenant_contracts import contract_no

from .test_agreement_anchors import _AnchorCase
from .test_supporting_documents import PNG_A, PNG_B
from .test_tenant_contracts import SHARED_C
from .test_tenant_drafts import ok, refused

PRIVATE_KEYS = {"ref", "store", "cid", "signer", "subject", "fingerprint"}
ROW_KEYS = {"source", "document_id", "owner_id", "kind", "title", "sha256", "uploaded_at", "can_download", "proof",
            "content_check"}
OPTIONAL_KEYS = {"comment", "filename", "mime", "size_bytes", "uploaded_by", "withdrawn", "engagement", "contract"}


def keys_of(value):
  if isinstance(value, dict):
    return set(value).union(*(keys_of(item) for item in value.values()))
  return set().union(*(keys_of(item) for item in value)) if isinstance(value, list) else set()


class _ListCase(_AnchorCase):
  def setUp(self):
    super().setUp()
    self.tenant_id, self.engagement_id = self.scenario()

  def documents_of(self, actor=None, tenant_id=None):
    return ok(self, self.plugin.list_tenant_documents(actor or self.actor, tenant_id or self.tenant_id))["documents"]

  def row(self, document_id, owner_id=None, actor=None):
    row, = [row for row in self.documents_of(actor) if row["document_id"] == document_id
            and row["owner_id"] == (owner_id or self.engagement_id)]
    return row

  def signature(self, owner_id, document_id, actor=None, tenant_id=None):
    return self.plugin.get_tenant_document_signature(actor or self.actor, tenant_id or self.tenant_id, owner_id,
                                                     document_id)

  def activated(self):
    """An engagement activated from a signed pack on `c_1`, so it holds documents: its id."""
    draft_id = self.signed_draft(self.tenant_id, [PNG_B])
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    return "en_" + draft_id[4:]

  def supporting(self, owner_id, **kwargs):
    return ok(self, self.add(self.tenant_id, owner_id, **kwargs))["document"]["documentId"]

  def anchor_sent(self, key):
    """The anchor row of `key` as the sender leaves it, with a tx hash of its own; the proof a row must then read."""
    repository, tx_hash = JobStateRepository(self.plugin), "0x" + key
    repository.put_attest(self.tenant_id, key,
                          {**repository.get_attest(self.tenant_id, key), "status": "sent", "tx_hash": tx_hash})
    return {"status": "sent", "tx_hash": tx_hash}


class TestRows(_ListCase):
  def test_the_platform_admin_reads_contract_engagement_and_supporting_documents_newest_first(self):
    engagement_id = self.activated()
    on_engagement = self.supporting(engagement_id)
    on_contract = self.supporting("c_1", raw=PNG_B)
    rows = self.documents_of()
    named = {(row["source"], row["owner_id"], row["document_id"]) for row in rows}
    self.assertLessEqual({("tenant_contract", "c_1", "c_1"), ("engagement_document", engagement_id, "ed_1"),
                          ("engagement_document", engagement_id, "ed_2"),
                          ("supporting_document", engagement_id, on_engagement),
                          ("supporting_document", "c_1", on_contract)}, named)
    self.assertEqual([row["uploaded_at"] for row in rows], sorted((row["uploaded_at"] for row in rows), reverse=True))
    for row in rows:
      self.assertLessEqual(ROW_KEYS, set(row), row)
      self.assertLessEqual(set(row), ROW_KEYS | OPTIONAL_KEYS, row)
      self.assertEqual(set(row["content_check"]), {"status"})
      self.assertTrue(row["can_download"])
      self.assertIn("uploaded_by", row)
    self.assertFalse(keys_of(rows) & PRIVATE_KEYS)
    self.assertFalse([ref for ref in self.documents.envelopes if json.dumps(ref) in json.dumps(rows)])

  def test_the_list_reads_no_stored_file(self):
    self.supporting(self.activated())
    with patch.object(self.documents, "get", side_effect=AssertionError("an envelope was loaded")) as get:
      self.documents_of()
    get.assert_not_called()

  def test_the_tenancy_records_are_read_as_often_for_three_engagements_as_for_one(self):
    real = CstoreTenantAdministrationStore._records

    def reads():
      with patch.object(CstoreTenantAdministrationStore, "_records", autospec=True, side_effect=real) as records:
        self.documents_of()
      return records.call_count
    one = reads()
    first, second = self.activated(), ok(self, self.engagement(self.tenant_id))["engagementId"]
    added = {(first, self.supporting(first)), (second, self.supporting(second, raw=PNG_B))}
    self.assertEqual(reads(), one)
    self.assertEqual({(row["owner_id"], row["document_id"]) for row in self.documents_of()
                      if row["source"] == "supporting_document"}, added)

  def test_a_tenant_role_reads_its_engagement_rows_and_no_contract_row_or_uploader(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id)
    self.supporting("c_1", raw=PNG_B)
    member = self.member(self.tenant_id)
    rows = self.documents_of(member)
    self.assertEqual({row["owner_id"] for row in rows}, {engagement_id})
    self.assertFalse(keys_of(rows) & {"uploaded_by", "by"})
    self.assertEqual({row["can_download"] for row in rows}, {False})
    # RM-261: without `engagements:documents` a supporting row has no file facts or comment.
    row = self.row(supporting_id, engagement_id, member)
    self.assertFalse(set(row) & {"comment", "filename", "mime", "size_bytes"})
    admin_row = self.row(supporting_id, engagement_id)
    self.assertEqual((admin_row["comment"], admin_row["filename"], admin_row["uploaded_by"]),
                     ("from the client", "letter.png", "creator"))

  def test_another_tenant_and_an_outsider_are_refused_as_list_engagements_refuses_them(self):
    other_id, _ = self.scenario(nodes=(SHARED_C,))
    member = self.member(other_id, "outsider")
    expected = self.plugin.list_engagements(member, self.tenant_id)
    self.assertFalse(expected["success"])
    refused(self, self.plugin.list_tenant_documents(member, self.tenant_id), expected["status_code"], expected["error"])
    refused(self, self.signature("c_1", "c_1", actor=member), expected["status_code"], expected["error"])

  def test_revoked_superseded_and_withdrawn_documents_are_listed_and_marked(self):
    old_id = self.activated()
    supporting_id = self.supporting(old_id)
    ok(self, self.withdraw(self.tenant_id, old_id, supporting_id, "Wrong file"))
    ok(self, self.plugin.revoke_engagement(self.actor, self.tenant_id, old_id, "ended"))
    row = self.row(supporting_id, old_id)
    self.assertEqual((row["withdrawn"]["reason"], row["withdrawn"]["by"]), ("Wrong file", "creator"))
    self.assertEqual(row["engagement"]["active"], False)
    self.assertIn("revoked_at", row["engagement"])
    member_row = self.row(supporting_id, old_id, self.member(self.tenant_id))
    self.assertNotIn("by", member_row["withdrawn"])
    # A replacement that wrote only its `supersedes` link marks the old engagement too.
    real = CstoreTenantAdministrationStore.list_engagements

    def linked(store, tenant_id):
      return [{**row, "supersedes": old_id} if row["engagement_id"] == self.engagement_id else row
              for row in real(store, tenant_id)]
    with patch.object(CstoreTenantAdministrationStore, "list_engagements", linked):
      self.assertEqual(self.row(supporting_id, old_id)["engagement"]["superseded_by"], self.engagement_id)

  def test_a_replaced_contract_is_listed_and_marked(self):
    contract_id = self.ready_contract(self.tenant_id, [SHARED_C])
    ok(self, self.plugin.revoke_engagement(self.actor, self.tenant_id, self.engagement_id, "ended"))
    ok(self, self.activate_contract(self.tenant_id, contract_id))
    self.assertEqual(self.row("c_1", "c_1")["contract"], {"contract_id": "c_1", "superseded_by": contract_id})
    self.assertEqual(self.row(contract_id, contract_id)["contract"], {"contract_id": contract_id})


class TestProof(_ListCase):
  def test_the_proof_is_the_files_own_anchor_row(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id)
    self.assertEqual(self.row("ed_1", engagement_id)["title"], SIGNED_PACK_TITLE)
    expected = {
      (engagement_id, "ed_1"): self.anchor_sent(activation_key(self.tenant_id, engagement_id, 1)),
      (engagement_id, "ed_2"): self.anchor_sent(document_key(engagement_id, "ed_2", "activated")),
      (engagement_id, supporting_id): self.anchor_sent(document_key(engagement_id, supporting_id, "uploaded")),
      ("c_1", "c_1"): self.anchor_sent(activation_key(self.tenant_id, "c_1", contract_no("c_1")))}
    for (owner_id, document_id), proof in expected.items():
      self.assertEqual(self.row(document_id, owner_id)["proof"], proof, (owner_id, document_id))

  def test_the_first_contracts_framework_agreement_and_data_handling_schedule_are_listed_with_their_own_proof(self):
    self.tenant_id = self.slots_tenant()
    slots = ("c_1-framework_agreement", "c_1-data_handling")
    expected = {slot: self.anchor_sent(document_key("c_1", slot, "activated")) for slot in slots}
    expected["c_1"] = self.anchor_sent(activation_key(self.tenant_id, "c_1", contract_no("c_1")))
    rows = self.documents_of()
    self.assertEqual({(row["source"], row["document_id"], row["kind"]) for row in rows},
                     {("tenant_contract", "c_1", "contract"),
                      ("tenant_contract", "c_1-framework_agreement", "framework_agreement"),
                      ("tenant_contract", "c_1-data_handling", "data_handling")})
    self.assertEqual({row["document_id"]: row["proof"] for row in rows}, expected)
    for slot in slots:
      self.assertIn(self.status("c_1", slot)["status"], ("signed", "unsigned", "not_recorded"))

  def test_an_outbox_that_cannot_be_read_leaves_every_proof_unavailable(self):
    self.activated()
    with patch.object(JobStateRepository, "list_attest", side_effect=RuntimeError("cstore down")):
      rows = self.documents_of()
    self.assertTrue(rows)
    self.assertEqual([row["proof"] for row in rows], [{"status": "unavailable"}] * len(rows))

  def status(self, owner_id, document_id):
    return ok(self, self.signature(owner_id, document_id))["signature"]

  def test_an_anchor_that_names_another_file_reads_mismatch(self):
    engagement_id = self.activated()
    repository = JobStateRepository(self.plugin)
    key = document_key(engagement_id, "ed_2", "activated")
    repository.put_attest(self.tenant_id, key, {**repository.get_attest(self.tenant_id, key), "content_sha256": "0" * 64})
    self.assertEqual(self.row("ed_2", engagement_id)["proof"], {"status": "mismatch"})

  def test_a_deployment_without_a_key_shows_nothing_as_anchored(self):
    self.activated()
    self.plugin.cfg_attestation = {}
    reply = self.plugin.list_tenant_documents(self.actor, self.tenant_id)
    self.assertEqual(reply["anchorStatus"], "disabled")
    self.assertEqual({row["proof"]["status"] for row in ok(self, reply)["documents"]}, {"not_anchored"})


class TestContentCheck(_ListCase):
  def sha(self, owner_id, document_id):
    return self.row(document_id, owner_id)["sha256"]

  def record(self, owner_id, document_id, status, **result):
    """A stored check result of the file, as a run of the check leaves it."""
    sha256 = self.sha(owner_id, document_id)
    files = document_checks.owner_files(self.repo, self.tenant_id, owner_id,
                                        document_checks.owner_row(self.repo, self.tenant_id, owner_id))
    targets = document_checks.targets_of(document_checks.owner_row(self.repo, self.tenant_id, owner_id))
    result = {"status": status, "profile": "authorization", "found": [], "missing": [], "reason": None,
              "targets_found": targets, "targets_missing": [], **result}
    document_checks.record_result(self.repo, self.tenant_id, owner_id, sha256, files[sha256]["kind"], result)

  def checks(self, owner_id, actor=None):
    return {row["document_id"]: row["content_check"] for row in self.documents_of(actor) if row["owner_id"] == owner_id}

  def test_each_row_reads_the_readers_state_and_a_role_without_documents_gets_no_more(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id, raw=PNG_A)
    contract_supporting = self.supporting("c_1", raw=PNG_B)
    self.record(engagement_id, "ed_1", "checked", missing=["testing_window"])
    self.record(engagement_id, supporting_id, "not_checkable", reason="no_text")
    expected = {"ed_1": {"status": "warnings"}, supporting_id: {"status": "not_checkable"}}
    admin = self.checks(engagement_id)
    self.assertEqual({document_id: admin[document_id] for document_id in expected}, expected)
    self.assertEqual(self.checks(engagement_id, self.member(self.tenant_id)), admin)
    # A contract's files are not checked.
    self.assertEqual(set(map(json.dumps, self.checks("c_1").values())), {json.dumps({"status": "unchecked"})})
    self.assertIn(contract_supporting, self.checks("c_1"))

  def test_the_generated_pack_reads_unchecked_when_its_bytes_are_also_a_supporting_document(self):
    draft_id = self.signed_draft(self.tenant_id, [PNG_B])
    ok(self, self.update_child(draft_id, {"document": {"state": "missing"}}))
    self.generate_pack(draft_id, raw=b"%PDF-1.7\n%the generated pack\n%%EOF\n")
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    engagement_id = "en_" + draft_id[4:]
    generated, = [row for row in self.documents_of() if row["owner_id"] == engagement_id
                  and row["source"] == "engagement_document" and row["title"] == "Generated engagement pack (unsigned)"]
    supporting_id = self.supporting(engagement_id, raw=b"%PDF-1.7\n%the generated pack\n%%EOF\n")
    self.record(engagement_id, supporting_id, "not_checkable", reason="no_text")
    checks = self.checks(engagement_id)
    self.assertEqual((checks[supporting_id], checks[generated["document_id"]]),
                     ({"status": "not_checkable"}, {"status": "unchecked"}))

  def test_a_malformed_document_id_is_a_bad_request(self):
    engagement_id = self.activated()
    for document_id in ("ed_bad", "ed_0", "x"):
      with self.subTest(document_id):
        refused(self, self.signature(engagement_id, document_id), 400, "invalid_request")
    refused(self, self.signature(engagement_id, "ed_99"), 404, "not_found")
    for document_id in ("c_bad", "c_0", "c_1-other", "x"):
      with self.subTest(document_id):
        refused(self, self.signature("c_1", document_id), 400, "invalid_request")
    # Only the first contract has slot documents: on an amendment such an id is malformed, not merely absent.
    refused(self, self.signature("c_2", "c_2-framework_agreement"), 400, "invalid_request")
    refused(self, self.signature("c_1", "c_99"), 404, "not_found")

  def test_a_withdrawn_row_never_reads_the_result_of_the_same_bytes_added_again(self):
    engagement_id = self.activated()
    withdrawn_id = self.supporting(engagement_id, raw=PNG_A)
    ok(self, self.withdraw(self.tenant_id, engagement_id, withdrawn_id))
    live_id = self.supporting(engagement_id, raw=PNG_A)
    self.record(engagement_id, live_id, "not_checkable", reason="no_text")
    checks = self.checks(engagement_id)
    self.assertEqual((checks[live_id], checks[withdrawn_id]), ({"status": "not_checkable"}, {"status": "unchecked"}))

  def test_the_list_never_starts_a_check(self):
    engagement_id = self.activated()
    repository_writes = len(self.store.writes)
    with patch.object(document_content_check, "run_check", side_effect=AssertionError("a check ran")) as run:
      self.documents_of()
    run.assert_not_called()
    self.assertEqual(len(self.store.writes), repository_writes)
    self.assertTrue(self.checks(engagement_id))

  def test_an_unreadable_check_record_leaves_only_its_own_document_unavailable(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id, raw=PNG_A)
    self.record(engagement_id, "ed_1", "checked", missing=["testing_window"])
    self.record(engagement_id, supporting_id, "not_checkable", reason="no_text")
    before = self.checks(engagement_id)
    sha256 = self.sha(engagement_id, supporting_id)
    real = CstoreTenantAdministrationStore.get

    def get(store, kind, *ids):
      if kind == document_checks.CHECK and ids[1] == sha256:
        raise TenantStoreError("Invalid document check storage record")
      return real(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "get", get):
      self.assertEqual(self.checks(engagement_id), {**before, supporting_id: {"status": "unavailable"}})
      self.assertEqual(self.row(supporting_id, engagement_id)["proof"]["status"], "queued")


class TestSignature(_ListCase):
  def envelope_of(self, engagement_id, document_id):
    documents = self.repo.get("engagement", self.tenant_id, engagement_id)["documents"]
    ref, = [document["ref"] for document in documents if document["document_id"] == document_id]
    return self.documents.envelopes[ref]

  def sign(self, envelope, count):
    envelope["signer"] = [{"fingerprint": "ab" * 32, "subject": "CN=Jane Doe"}] * count

  def status(self, *named, **kwargs):
    return ok(self, self.signature(*named, **kwargs))["signature"]

  def test_the_signers_stored_at_upload_give_the_status_and_no_subject(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id)
    self.sign(self.envelope_of(engagement_id, "ed_1"), 2)
    self.envelope_of(engagement_id, "ed_2")["signer"] = []
    for document_id, expected in (("ed_1", {"status": "signed", "signatures": 2}), ("ed_2", {"status": "unsigned"}),
                                  (supporting_id, {"status": "not_recorded"})):
      reply = self.signature(engagement_id, document_id)
      self.assertEqual(ok(self, reply)["signature"], expected, document_id)
      self.assertNotIn("Jane Doe", json.dumps(reply))
      self.assertFalse(keys_of(reply) & PRIVATE_KEYS)

  def test_an_unreadable_file_is_unavailable_never_unsigned_and_is_read_again(self):
    engagement_id = self.activated()
    self.sign(self.envelope_of(engagement_id, "ed_2"), 1)
    self.documents.fail = True
    self.assertEqual(self.status(engagement_id, "ed_2"), {"status": "unavailable"})
    self.documents.fail = False
    self.assertEqual(self.status(engagement_id, "ed_2"), {"status": "signed", "signatures": 1})

  def test_a_file_already_read_is_not_loaded_again_and_access_is_still_checked(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id)
    first = [self.status(engagement_id, document_id) for document_id in ("ed_1", supporting_id)]
    with patch.object(self.documents, "get", side_effect=AssertionError("loaded again")):
      self.assertEqual([self.status(engagement_id, document_id) for document_id in ("ed_1", supporting_id)], first)
      refused(self, self.signature(engagement_id, supporting_id, actor=self.member(self.tenant_id)), 403, "forbidden")

  def test_the_signer_cache_is_bounded(self):
    engagement_id = self.activated()
    with patch("extensions.business.cybersec.red_mesh.pentester_api_01.DOCUMENT_SIGNER_CACHE_SIZE", 1), \
         patch.object(self.documents, "get", wraps=self.documents.get) as get:
      for document_id in ("ed_1", "ed_2", "ed_1"):
        self.status(engagement_id, document_id)
    self.assertEqual(get.call_count, 3)

  def test_each_kind_of_document_is_named_and_the_access_rules_hold(self):
    engagement_id = self.activated()
    supporting_id = self.supporting(engagement_id)
    contract_supporting = self.supporting("c_1", raw=PNG_B)
    contract_ref = self.repo.get("tenant", self.tenant_id)["contract"]["ref"]
    envelopes = {("c_1", "c_1"): self.documents.envelopes[contract_ref],
                 (engagement_id, "ed_1"): self.envelope_of(engagement_id, "ed_1"),
                 (engagement_id, supporting_id): self.documents.envelopes[
                   self.repo.get("supporting_document", self.tenant_id, engagement_id, supporting_id)["ref"]],
                 ("c_1", contract_supporting): self.documents.envelopes[
                   self.repo.get("supporting_document", self.tenant_id, "c_1", contract_supporting)["ref"]]}
    for count, envelope in enumerate(envelopes.values(), 1):
      self.sign(envelope, count)
    for count, named in enumerate(envelopes, 1):
      self.assertEqual(self.status(*named), {"status": "signed", "signatures": count}, named)
    member = self.member(self.tenant_id)
    self.assertEqual(self.status(engagement_id, "ed_1", actor=member), {"status": "signed", "signatures": 2})
    refused(self, self.signature(engagement_id, supporting_id, actor=member), 403, "forbidden")
    for document_id in ("c_1", contract_supporting):
      refused(self, self.signature("c_1", document_id, actor=member), 403, "forbidden")
    refused(self, self.signature(engagement_id, "ed_9"), 404, "not_found")
    refused(self, self.signature("c_9", "c_9"), 404, "not_found")
    refused(self, self.signature("c_1", "c_1-data_handling"), 404, "not_found")
    refused(self, self.signature("x", "ed_1"), 400, "invalid_request")
    refused(self, self.signature(engagement_id, None), 400, "invalid_request")

  def test_a_document_of_another_tenant_is_not_found(self):
    engagement_id = self.activated()
    other_id, _ = self.scenario(nodes=(SHARED_C,))
    refused(self, self.signature(engagement_id, "ed_1", tenant_id=other_id), 404, "not_found")


class TestNothingChanges(_ListCase):
  def test_neither_read_writes_a_record_or_a_file(self):
    engagement_id = self.activated()
    writes, puts, deleted = len(self.store.writes), len(self.documents.puts), list(self.documents.deleted)
    self.documents_of()
    ok(self, self.signature(engagement_id, "ed_1"))
    self.assertEqual((len(self.store.writes), len(self.documents.puts), self.documents.deleted), (writes, puts, deleted))
