"""RM-095 phase 1: contract-bound tenant creation (upload, binding, read)."""
import unittest
from unittest.mock import patch

from uuid import uuid4

from .contract_fixture import (CONTRACT_PDF, CONTRACT_SHA256, LEGAL, FakeDocumentStore, contract_b64,
                               contract_ref, contract_terms, envelope, install_contract, legal_dto)
from . import test_tenant_administration as administration_tests
from .test_tenant_administration import FakeAdministrationStore

PNG = b"\x89PNG\r\n\x1a\nnot a contract"


class _PluginCase(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.store = FakeAdministrationStore()
    self.documents = FakeDocumentStore()
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.store, name))
    self.plugin._document_store = lambda: self.documents
    self.actor = {"account_id": "creator"}


class TestUploadTenantContract(_PluginCase):
  def upload(self, actor=None, raw=CONTRACT_PDF, filename="Signed Contract.pdf"):
    return self.plugin.upload_tenant_contract(actor or self.actor, filename, contract_b64(raw))

  def test_wave8_document_decisions_follow_validation_and_cover_failures(self):
    from .audit_fixtures import AdministrativeAuditProbe
    probe = AdministrativeAuditProbe(self.plugin)
    for outage in (False, True):
      probe.reject = "document_uploaded" if outage else None
      self.assertEqual(self.upload(raw=PNG)["status_code"], 400)
      self.assertEqual(probe.entries(), [])
    self.assertTrue(self.upload()["success"])  # RM-308: a missed decision never refuses
    self.assertEqual(probe.entries(), [])
    probe.reject = None
    self.assertTrue(self.upload()["success"])
    self.assertTrue(self.upload(raw=CONTRACT_PDF + b"different")["success"])
    one, two = probe.entries()
    self.assertNotEqual(one["payload_hash"], two["payload_hash"])
    self.documents.fail = True
    self.assertEqual(self.upload()["status_code"], 503)
    allowed, failed = probe.entries()[-2:]
    self.assertEqual((failed["outcome"], failed["ref_seq"]), ("failed", allowed["seq"]))
    self.assertNotIn("Signed", repr(probe.entries()))

  def test_wave8_attachment_failure_links_to_stored_document_decision(self):
    from .audit_fixtures import AdministrativeAuditProbe
    probe = AdministrativeAuditProbe(self.plugin)
    grant = {"success": True, "data": {"accountId": "creator"}}
    refusal = {"success": False, "error": "conflict", "status_code": 409}
    with patch.object(self.plugin, "_call_tenant_administration", side_effect=[grant, refusal]):
      result = self.plugin.upload_tenant_draft_document(self.actor, "draft-id", "contract",
        "short.pdf", contract_b64())
    self.assertEqual(result, refusal)
    allowed, failed = probe.entries()
    self.assertEqual((failed["action"], failed["ref_seq"]), ("document_uploaded_failed", allowed["seq"]))

  def test_a_super_tenant_admin_uploads_a_pdf_and_gets_a_document_reference(self):
    result = self.upload()
    self.assertEqual(result["status_code"], 200, result)
    ref = result["data"]
    self.assertEqual(ref["store"], "fake")
    self.assertEqual(ref["ref"], "doc-1")
    self.assertEqual(ref["sha256"], CONTRACT_SHA256)
    self.assertEqual((ref["filename"], ref["mime"], ref["size_bytes"]),
                     ("Signed_Contract.pdf", "application/pdf", len(CONTRACT_PDF)))
    self.assertEqual(ref["uploaded_by"], "creator")
    self.assertTrue(ref["uploaded_at"].endswith("Z"))
    envelope = self.documents.puts[0]
    self.assertEqual(envelope["kind"], "redmesh_tenant_contract")
    self.assertEqual(envelope["uploaded_by"], "creator")
    self.assertEqual(envelope["content_b64"], contract_b64())
    self.assertNotIn("content_b64", ref)

  def test_only_a_platform_account_may_upload(self):
    result = self.upload(actor={"account_id": "initial"})
    self.assertEqual((result["status_code"], result["error"]), (403, "forbidden"))
    self.assertEqual(self.documents.puts, [])

  def test_a_contract_must_be_a_pdf(self):
    result = self.upload(raw=PNG)
    self.assertEqual((result["status_code"], result["error"]), (400, "bad_mime"))
    self.assertEqual(self.documents.puts, [])

  def test_malformed_content_is_refused_with_the_upload_code(self):
    result = self.plugin.upload_tenant_contract(self.actor, "c.pdf", "not base64!")
    self.assertEqual((result["status_code"], result["error"]), (400, "invalid_base64"))

  def test_a_store_failure_is_unavailable(self):
    self.documents.fail = True
    result = self.upload()
    self.assertEqual((result["status_code"], result["error"]), (503, "unavailable"))

  def test_non_text_content_is_a_typed_refusal(self):
    for content in (7, ["JVBERi0="], {"b64": "x"}):
      with self.subTest(content=content):
        result = self.plugin.upload_tenant_contract(self.actor, "c.pdf", content)
        self.assertEqual((result["status_code"], result["error"]), (400, "invalid_base64"))

  def test_an_uploaded_contract_binds_and_downloads_unchanged(self):
    # The whole path on one store: upload, bind the returned reference, read it back.
    ref = self.upload()["data"]
    request = str(uuid4())
    prepared = self.plugin.prepare_tenant(self.actor, request, "Tenant", "tenant", "initial",
                                          legal_name="A SRL", registration_id="RO1", signer_name="Ana",
                                          signer_role="Director", contract_ref=ref["ref"])
    self.assertEqual(prepared["status_code"], 200, prepared)
    tenant_id = prepared["data"]["tenantId"]
    self.store.grant("initial", tenant_id)
    self.assertTrue(self.plugin.activate_tenant(self.actor, request)["success"])
    self.assertEqual(self.plugin.get_tenant_contract(self.actor, tenant_id)["data"]["contract"], ref)
    downloaded = self.plugin.download_tenant_contract(self.actor, tenant_id)["data"]
    self.assertEqual((downloaded["sha256"], downloaded["content_b64"]), (CONTRACT_SHA256, contract_b64()))

  def test_no_namespace_means_no_upload(self):
    self.plugin._stream_id = None
    self.assertEqual(self.upload()["status_code"], 503)
    self.assertEqual(self.documents.puts, [])


class TestPrepareBindsTheContract(_PluginCase):
  def prepare(self, **changes):
    fields = install_contract(self.plugin)
    self.documents = self.plugin._document_store()
    fields.update(changes)
    return self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial", **fields)

  def test_the_tenant_record_carries_the_legal_details_and_the_contract(self):
    prepared = self.prepare()
    self.assertEqual(prepared["status_code"], 200, prepared)
    tenant_id = prepared["data"]["tenantId"]
    tenant = next(v for (h, k), v in self.store.data.items() if k.startswith('["tenant"') and tenant_id in k)
    self.assertEqual(tenant["legal"], LEGAL)
    self.assertEqual(tenant["contract"], contract_ref(store="fake"))

  def test_creation_without_a_contract_is_refused_before_anything_is_written(self):
    before = len(self.store.writes)
    result = self.prepare(contract_ref="")
    self.assertEqual((result["status_code"], result["error"]), (400, "contract_required"))
    self.assertEqual(len(self.store.writes), before)

  def test_creation_without_legal_details_is_refused(self):
    for field in ("legal_name", "registration_id", "signer_name", "signer_role"):
      with self.subTest(field=field):
        result = self.prepare(**{field: "  "})
        self.assertEqual((result["status_code"], result["error"]), (400, "legal_details_required"))

  def test_an_unreadable_foreign_or_tampered_contract_looks_the_same(self):
    cases = {"missing": None, "wrong kind": envelope(kind="redmesh_authorization_document"),
             "mime claim": envelope(mime="text/html"),
             "tampered": envelope(sha256="0" * 64), "not a pdf": envelope(raw=b"\x89PNG\r\n\x1a\nimg")}
    for label, stored in cases.items():
      with self.subTest(label):
        install_contract(self.plugin)
        documents = self.plugin._document_store()
        documents.envelopes.pop("doc-fixture")
        if stored is not None:
          documents.envelopes["doc-fixture"] = stored
        result = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", label.replace(" ", "-"),
                                            "initial", legal_name="A", registration_id="B",
                                            signer_name="C", signer_role="D", contract_ref="doc-fixture")
        self.assertEqual((result["status_code"], result["error"]), (400, "contract_invalid"))

  def test_a_contract_uploaded_by_another_super_tenant_admin_is_accepted(self):
    # RM-109 (owner, 2026-10-07): the uploader must hold the platform role, not be the creator.
    self.store.account("other-sta", memberships=[{"role": "super_tenant_admin", "tenant_id": None}])
    fields = install_contract(self.plugin, uploaded_by="other-sta")
    result = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial", **fields)
    self.assertEqual(result["status_code"], 200, result)

  def test_a_contract_whose_uploader_lacks_the_platform_role_is_refused(self):
    for uploader, memberships in (("pentester", [{"role": "super_pentester", "tenant_id": None}]),
                                  ("former-sta", []), ("gone", None)):
      with self.subTest(uploader=uploader):
        if memberships is not None:
          self.store.account(uploader, memberships=memberships)
        fields = install_contract(self.plugin, uploaded_by=uploader)
        before = len(self.store.writes)
        result = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial", **fields)
        self.assertEqual((result["status_code"], result["error"]), (400, "contract_invalid"))
        self.assertEqual(len(self.store.writes), before)

  def test_the_one_step_path_refuses_a_draft_envelope(self):
    for changes in ({"schema_version": "1.1", "document_kind": "contract", "draft_id": "td_" + str(uuid4())},
                    {"document_kind": "data_handling"}):
      with self.subTest(changes=changes):
        fields = install_contract(self.plugin)
        self.plugin._document_store().envelopes["doc-fixture"] = envelope(**changes)
        result = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial", **fields)
        self.assertEqual((result["status_code"], result["error"]), (400, "contract_invalid"))

  def test_a_file_bound_to_one_tenant_is_refused_for_a_second(self):
    fields = install_contract(self.plugin)
    first = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial", **fields)
    self.assertEqual(first["status_code"], 200, first)
    self.store.account("initial-2")
    before = len(self.store.writes)
    second = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Other", "other", "initial-2", **fields)
    self.assertEqual((second["status_code"], second["error"]), (409, "contract_in_use"))
    self.assertEqual(len(self.store.writes), before)

  def test_the_contract_in_use_scan_fails_closed_past_the_namespace_cap(self):
    from extensions.business.cybersec.red_mesh.tenancy.adapters import cstore_administration
    fields = install_contract(self.plugin)
    # One row in the namespace, over a cap of zero.
    self.store.data[('["redmesh","tenancy",1,"deployment"]', '["domain","deployment","elsewhere"]')] = {"x": 1}
    with patch.object(cstore_administration, "MAX_ENUMERATED_RECORDS", 0):
      result = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial", **fields)
    self.assertEqual((result["status_code"], result["error"]), (503, "unavailable"))

  def test_the_contract_is_not_read_for_an_unauthorized_caller(self):
    install_contract(self.plugin)
    documents = self.plugin._document_store()
    documents.fail = True  # any read would surface as 503
    result = self.plugin.prepare_tenant({"account_id": "initial"}, str(uuid4()), "Tenant", "tenant", "initial",
                                        contract_ref="doc-fixture")
    self.assertEqual((result["status_code"], result["error"]), (403, "forbidden"))

  def test_a_store_failure_is_unavailable(self):
    install_contract(self.plugin)
    self.plugin._document_store().fail = True
    result = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Tenant", "tenant", "initial",
                                        contract_ref="doc-fixture")
    self.assertEqual((result["status_code"], result["error"]), (503, "unavailable"))


class TestContractReplay(unittest.TestCase):
  setUp = administration_tests.TestTenantAdministration.setUp
  prepare = administration_tests.TestTenantAdministration.prepare

  def test_a_replay_with_the_same_contract_is_the_same_creation(self):
    first = self.prepare(**contract_terms())
    again = self.prepare(**contract_terms())
    self.assertEqual(again["data"]["tenantId"], first["data"]["tenantId"])

  def test_the_same_file_uploaded_again_replays_the_same_creation(self):
    # A second upload of the same bytes gets a new reference (the envelope carries its upload time);
    # a retry after a page reload, or a seeded rerun, must still be the same creation.
    terms = contract_terms()
    first = self.prepare(**terms)
    again = contract_terms()
    again["contract"] = {**contract_ref(ref="doc-reuploaded"), "uploaded_at": "2026-09-28T08:00:00Z"}
    replay = self.prepare(**again)
    self.assertEqual(replay["data"]["tenantId"], first["data"]["tenantId"])
    receipt = next(v for v in self.store.data.values() if isinstance(v, dict) and v.get("kind") == "receipt")
    self.assertEqual(receipt["contract"]["ref"], terms["contract"]["ref"])

  def test_a_replay_with_a_different_contract_or_legal_details_conflicts(self):
    self.prepare(**contract_terms())
    other = contract_terms()
    other["contract"] = {**contract_ref(ref="doc-other"), "sha256": "b" * 64}
    self.assertEqual(self.prepare(**other)["error"], "request_conflict")
    renamed = contract_terms()
    renamed["legal"]["name"] = "Someone Else SRL"
    self.assertEqual(self.prepare(**renamed)["error"], "request_conflict")

  def test_a_malformed_contact_is_refused_by_field_on_the_one_step_input(self):
    # RM-132: the contact formats apply to the party block as sent; a four-key block still passes
    # (the plugin endpoint sends four keys; a caller of the service may send the party fields).
    for field, code in (("contact_email", "contact_email_invalid"), ("contact_phone", "contact_phone_invalid")):
      with self.subTest(field=field):
        terms = contract_terms()
        terms["legal"][field] = "foo"
        result = self.prepare(**terms)
        self.assertEqual((result["status_code"], result["error"]), (400, code))
    self.assertFalse(any(isinstance(v, dict) and v.get("kind") == "receipt" for v in self.store.data.values()))
    terms = contract_terms()
    terms["legal"].update({"contact_email": "a@b.co", "contact_phone": ""})
    self.assertEqual(self.prepare(**terms)["status_code"], 200)

  def test_the_service_refuses_missing_terms_even_without_the_plugin(self):
    self.assertEqual(self.prepare(contract=None)["error"], "contract_required")
    self.assertEqual(self.prepare(legal=None)["error"], "legal_details_required")
    self.assertEqual(self.prepare(**contract_terms(uploaded_by="initial"))["error"], "contract_invalid")

  def _strip(self, tenant_id, keys):
    for (hkey, key), value in self.store.data.items():
      if isinstance(value, dict) and value.get("tenant_id") == tenant_id and value.get("kind") in ("tenant", "receipt"):
        for name in keys:
          value.pop(name, None)

  def test_a_tenant_created_before_contracts_still_reads_and_lists(self):
    tenant_id = self.prepare(**contract_terms())["data"]["tenantId"]
    self.store.grant("initial", tenant_id)
    self._strip(tenant_id, ("legal", "contract"))
    self.assertTrue(self.service.activate_tenant(self.actor, self.request)["success"])
    self.assertEqual(self.service.get_tenant(self.actor, tenant_id)["status_code"], 200)
    self.assertEqual(self.service.list_tenants(self.actor)["data"][0]["tenantId"], tenant_id)

  def test_a_malformed_stored_contract_fails_closed(self):
    tenant_id = self.prepare(**contract_terms())["data"]["tenantId"]
    for (hkey, key), value in self.store.data.items():
      if isinstance(value, dict) and value.get("kind") == "receipt":
        value["contract"] = {"store": "fake"}
    self.store.grant("initial", tenant_id)
    self.assertEqual(self.service.activate_tenant(self.actor, self.request)["status_code"], 503)


class TestReadTenantContract(_PluginCase):
  def setUp(self):
    super().setUp()
    fields = install_contract(self.plugin)
    self.documents = self.plugin._document_store()
    self.request = str(uuid4())
    prepared = self.plugin.prepare_tenant(self.actor, self.request, "Tenant", "tenant", "initial", **fields)
    self.tenant_id = prepared["data"]["tenantId"]
    self.store.grant("initial", self.tenant_id)
    self.assertTrue(self.plugin.activate_tenant(self.actor, self.request)["success"])

  def test_a_super_tenant_admin_reads_the_legal_details_and_contract_record(self):
    result = self.plugin.get_tenant_contract(self.actor, self.tenant_id)
    self.assertEqual(result["status_code"], 200, result)
    # RM-110: the stored four-key block answers the optional party fields empty; no baseline.
    # RM-133: the read names its contract (`c_1`) and the lineage keys, null until a revision exists.
    self.assertEqual(result["data"], {"legal": legal_dto(LEGAL), "contract": contract_ref(store="fake"),
                                      "compliance_types": None, "framework_agreement": None,
                                      "data_handling": None, "governance": None, "contract_generated": None,
                                      "contract_id": "c_1", "supersedes": None, "superseded_by": None})

  def test_the_tenant_admin_cannot_read_or_download_the_contract(self):
    initial = {"account_id": "initial"}
    for call in (self.plugin.get_tenant_contract, self.plugin.download_tenant_contract):
      with self.subTest(call.__name__):
        result = call(initial, self.tenant_id)
        self.assertEqual((result["status_code"], result["error"]), (403, "forbidden"))

  def test_download_returns_the_verified_file(self):
    result = self.plugin.download_tenant_contract(self.actor, self.tenant_id)
    self.assertEqual(result["status_code"], 200, result)
    self.assertEqual(result["data"], {"filename": "contract.pdf", "mime": "application/pdf",
                                      "size_bytes": len(CONTRACT_PDF), "sha256": CONTRACT_SHA256,
                                      "content_b64": contract_b64()})

  def test_a_file_that_no_longer_matches_the_tenant_record_is_not_served(self):
    # The stored envelope is rewritten consistently with itself; only the tenant record knows better.
    self.documents.envelopes["doc-fixture"] = envelope(raw=b"%PDF-1.7\n%a different contract\n%%EOF\n")
    result = self.plugin.download_tenant_contract(self.actor, self.tenant_id)
    self.assertEqual((result["status_code"], result["error"]), (409, "contract_integrity"))
    self.documents.envelopes.pop("doc-fixture")
    result = self.plugin.download_tenant_contract(self.actor, self.tenant_id)
    self.assertEqual((result["status_code"], result["error"]), (409, "contract_integrity"))

  def test_a_tenant_created_before_contracts_reads_as_not_recorded(self):
    for (hkey, key), value in self.store.data.items():
      if isinstance(value, dict) and value.get("tenant_id") == self.tenant_id:
        value.pop("legal", None)
        value.pop("contract", None)
    self.assertEqual(self.plugin.get_tenant_contract(self.actor, self.tenant_id)["data"],
                     {"legal": None, "contract": None, "compliance_types": None, "framework_agreement": None,
                      "data_handling": None, "governance": None, "contract_generated": None,
                      "contract_id": None, "supersedes": None, "superseded_by": None})
    result = self.plugin.download_tenant_contract(self.actor, self.tenant_id)
    self.assertEqual((result["status_code"], result["error"]), (404, "not_found"))

  def test_a_contract_the_receipt_never_bound_fails_closed(self):
    # A tenant record that gained a contract its creation receipt does not carry (only a CStore
    # writer can do that) is not served as the tenant's contract.
    for (hkey, key), value in self.store.data.items():
      if isinstance(value, dict) and value.get("tenant_id") == self.tenant_id:
        if value.get("kind") == "receipt":
          value.pop("contract"); value.pop("legal")
        elif value.get("kind") == "tenant":
          value["contract"] = {"store": "fake"}
          value.pop("legal")
    for call in (self.plugin.get_tenant_contract, self.plugin.download_tenant_contract):
      with self.subTest(call.__name__):
        self.assertEqual(call(self.actor, self.tenant_id)["status_code"], 503)

  def test_an_unknown_tenant_is_not_found(self):
    result = self.plugin.get_tenant_contract(self.actor, "tn_" + str(uuid4()))
    self.assertEqual(result["status_code"], 404)

  def test_a_store_failure_is_unavailable(self):
    self.documents.fail = True
    result = self.plugin.download_tenant_contract(self.actor, self.tenant_id)
    self.assertEqual((result["status_code"], result["error"]), (503, "unavailable"))


if __name__ == "__main__":
  unittest.main()


class TestAmbiguousDraftAttachment(_PluginCase):
  def test_wave9_attachment_readback_across_slots(self):
    from .audit_fixtures import AdministrativeAuditProbe
    probe = AdministrativeAuditProbe(self.plugin)
    draft, engagement, contract = {"draft_id": "draft"}, {"engagement_draft_id": "eng"}, {"tenant_id": "tenant", "contract_id": "c_2"}
    cases = [
      ("upload_tenant_draft_document", {**draft, "document_kind": "contract"}, "get_tenant_draft"),
      ("upload_tenant_contract_document", contract, "get_tenant_contract_draft"),
      ("upload_engagement_draft_document", engagement, "get_engagement_draft"),
    ]
    for ids, kind, reader in [(draft, "contract", "get_tenant_draft"), (contract, "contract", "get_tenant_contract_draft"),
                              (engagement, "engagement_pack", "get_engagement_draft")]:
      cases.append(("store_generated_document", {**ids, "document_kind": kind, "snapshot": "fixture"}, reader))
    for endpoint, ids, reader in cases:
      for state in ("bound", "absent", "unreadable", "refused"):
        with self.subTest(endpoint=endpoint, reader=reader, state=state):
          failed = {"success": False, "error": "unavailable", "status_code": 503}
          if state == "refused":
            failed = {"success": False, "error": "conflict", "status_code": 409}
          old_ref = self.documents.put({"kind": "previous"})
          seen = []
          def administration(op, actor, **kwargs):
            if op.startswith("authorize_"):
              return {"success": True, "data": {"accountId": "creator"}}
            if op.startswith("attach_"):
              seen.append(kwargs["document"]["ref"])
              return failed
            self.assertEqual(op, reader)
            if state == "unreadable":
              return failed
            block = {"ref": seen[-1] if state == "bound" else old_ref}
            slot = "generated" if endpoint == "store_generated_document" else "document"
            fields = {"document": None, "generated": None, slot: block}
            row = ({"items": {"contract": fields}} if reader == "get_tenant_draft" else
                   {"document": fields} if reader == "get_engagement_draft" else fields)
            return {"success": True, "data": row}
          with patch.object(self.plugin, "_call_tenant_administration", side_effect=administration):
            result = getattr(self.plugin, endpoint)(actor=self.actor, **ids, filename="signed.pdf", content_b64=contract_b64())
          self.assertEqual(result, failed)
          self.assertEqual(self.documents.envelopes[seen[-1]]["sha256"], CONTRACT_SHA256)
          self.assertEqual(self.documents.deleted, [])
          self.assertIn(old_ref, self.documents.envelopes)
          decision, failure = probe.entries()[-2:]
          self.assertEqual((failure["action"], failure["ref_seq"]), ("document_uploaded_failed", decision["seq"]))

  def test_wave9_decorated_attachment_preserves_committed_row_and_file(self):
    from .audit_fixtures import AdministrativeAuditProbe
    from .test_tenant_drafts import TestDraftDocuments
    case = TestDraftDocuments()
    case.setUpClass()
    case.setUp()
    draft = case.create(nodes=[])["draft_id"]
    probe = AdministrativeAuditProbe(case.plugin)
    old = case.upload(draft)["data"]["items"]["contract"]["document"]["ref"]
    case.store.fail_write = len(case.store.writes) + 1
    case.store.fail_after_write = True
    result = case.upload(draft, raw=CONTRACT_PDF + b"second revision")
    self.assertEqual((result["status_code"], result["error"]), (503, "unavailable"))
    ref = case.stored(draft)["items"]["contract"]["document"]["ref"]
    self.assertNotEqual(ref, old)
    self.assertTrue(all(k in case.documents.envelopes for k in (old, ref)))
    decision, failure = probe.entries()[-2:]
    self.assertEqual((failure["action"], failure["ref_seq"]), ("document_uploaded_failed", decision["seq"]))


class TestVerifiedPreparationReplay(_PluginCase):
  def setUp(self):
    super().setUp()
    from .audit_fixtures import AdministrativeAuditProbe
    self.probe = AdministrativeAuditProbe(self.plugin)
    self.arguments = dict(actor=self.actor, request_id=str(uuid4()), display_name="Tenant", domain_id="tenant",
      initial_admin_id="initial", **install_contract(self.plugin))

  def prepare(self, **changes):
    return self.plugin.prepare_tenant(**{**self.arguments, **changes})

  def test_wave10_concurrent_preparation_and_canonical_replay(self):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    start = Barrier(2)
    def deliver(_):
      start.wait(timeout=5)
      return self.prepare()
    with ThreadPoolExecutor(max_workers=2) as pool:
      first, second = list(pool.map(deliver, range(2)))
    self.assertTrue(first["success"], first)
    self.assertEqual(second, first)
    self.assertEqual(len(self.probe.entries()), 1)
    writes = len(self.store.writes)
    self.assertEqual(self.prepare(initial_admin_id=" Initial ", display_name=" Tenant "), first)
    for expected, changes in [
        ("not_found", {"display_name": "Different"}),
        ("domain_conflict", {"request_id": str(uuid4())}),
        ("contract_in_use", {"request_id": str(uuid4()), "domain_id": "unused"}),
        ("contract_invalid", {"contract_ref": "absent"})]:
      refusal = self.prepare(**changes)
      self.assertEqual((refusal["status_code"], refusal["error"]),
                       (404 if expected == "not_found" else 400 if expected == "contract_invalid" else 409, expected))
    self.assertEqual(len(self.store.writes), writes)
    tenant = next(v for v in self.store.data.values() if isinstance(v, dict) and v.get("kind") == "tenant")
    tenant["active"] = True  # A persisted completed fixture; no activation side effects.
    self.assertEqual(self.prepare(), {**first, "data": {**first["data"], "state": "active"}})
    self.assertEqual((len(self.store.writes), len(self.probe.entries())), (writes, 1))

  def test_wave11_refused_delivery_leaves_bounded_local_record_only(self):
    from collections import deque
    from contextlib import nullcontext
    from copy import deepcopy
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
    from extensions.business.cybersec.red_mesh.tenancy.ports import AuditRequestConflict
    request = self.arguments["request_id"]
    self.assertTrue(self.prepare()["success"])
    writes, chain = len(self.store.writes), deepcopy(self.probe.entries())
    injected = patch.object(CstoreAuditStore, "lookup_decision", side_effect=AuditRequestConflict("synthetic conflict"))
    for changes, context in (({"display_name": "Different"}, nullcontext()), ({}, injected)):
      self.plugin._audit_log = deque(maxlen=1000)
      with context:
        refusal = self.prepare(**changes)
      self.assertEqual((refusal["status_code"], refusal["error"]), (404, "not_found"))
      refused, = self.plugin._audit_log
      self.assertEqual((refused["event"], refused["audit_request_id"], refused["actor"], refused["outcome"]),
                       ("tenant_prepared_refused", request, "creator", "refused"))
      self.assertTrue(refused["reason"])
    self.assertEqual((len(self.store.writes), self.probe.entries()), (writes, chain))

  def test_wave10_partial_preparation_and_interrupted_failure(self):
    from copy import deepcopy
    from extensions.business.cybersec.red_mesh.tenancy.audit import new_body
    first = self.prepare()
    self.assertTrue(first["success"])
    key = next(k for k, v in self.store.data.items() if isinstance(v, dict) and v.get("kind") == "tenant")
    tenant = self.store.data.pop(key)
    writes = len(self.store.writes)
    self.assertEqual(self.prepare()["error"], "not_found")
    self.assertEqual(len(self.store.writes), writes)
    self.store.data[key] = tenant
    store = self.probe.store()
    original, = self.probe.entries()
    snapshots = []
    put = store.owner.chainstore_hset
    def capture(**kw):
      ok = put(**kw)
      if kw["hkey"] == store.chain_key and kw["key"] == "000000000002":
        snapshots.append(deepcopy(store.owner.chainstore_hget(hkey=store.chain_key, key="head")))
      return ok
    store.owner.chainstore_hset = capture
    child = new_body(tenant_id=None, actor=original["actor"], action="tenant_prepared_failed",
                     object_kind="tenant", object_id=self.arguments["request_id"], outcome="failed")
    store.append({**child, "ref_seq": original["seq"]})
    # Replay the stored-child checkpoint before either derived index or its head was committed.
    read = store.owner.chainstore_hget
    interrupted = {(store.chain_key, "head"): snapshots[0], (store.request_key, child["request_id"]): None,
                   (store.request_key, "ref:1"): None}
    store.owner.chainstore_hget = lambda *, hkey, key: interrupted.get((hkey, key), read(hkey=hkey, key=key))
    def recover(*, hkey, key, value):
      interrupted.pop((hkey, key), None)
      return put(hkey=hkey, key=key, value=value)
    with patch.object(store.owner, "chainstore_hset", return_value=False):
      # The decision lookup cannot recover the head: RM-308 reads that as "not decided", not a conflict or a 503.
      self.assertTrue(self.prepare()["success"])
    self.assertEqual(len(self.store.writes), writes)
    store.owner.chainstore_hset = recover
    self.assertEqual(self.prepare()["error"], "not_found")
    self.assertFalse(interrupted)
    self.assertEqual(self.prepare()["error"], "not_found")
    self.assertEqual((len(self.store.writes), len(self.probe.entries())), (writes, 2))

  def test_wave10_legacy_receipt_and_missing_write(self):
    with patch.object(self.plugin, "_log_audit_event", return_value={"seq": 1}):
      first = self.prepare()
    self.assertTrue(first["success"], first)
    writes = len(self.store.writes)
    self.assertEqual(self.prepare(), first)
    self.assertEqual(self.prepare(display_name="Changed")["error"], "request_conflict")
    self.assertEqual((len(self.store.writes), self.probe.entries()), (writes, []))
    key = next(k for k, v in self.store.data.items() if isinstance(v, dict) and v.get("kind") == "tenant")
    self.store.data.pop(key)
    self.probe.reject = "tenant_prepared"
    self.assertTrue(self.prepare()["success"])  # RM-308: a missed decision never refuses; the write is repaired
    self.assertEqual((len(self.store.writes), self.probe.entries()), (writes + 1, []))
    self.probe.reject = None
    self.assertEqual(self.prepare(), first)


def test_wave10_rebound_attachment_survives_replacement_and_refusal():
  from .audit_fixtures import AdministrativeAuditProbe
  from .test_tenant_drafts import TestDraftDocuments
  case = TestDraftDocuments()
  case.setUpClass()
  case.setUp()
  primary, other = (case.create(nodes=[])["draft_id"] for _ in range(2))
  probe = AdministrativeAuditProbe(case.plugin)
  old = case.upload(primary)["data"]["items"]["contract"]["document"]
  attach = case.plugin._call_tenant_administration
  def rebind(operation, actor, **kwargs):
    if operation != "attach_tenant_draft_document":
      return attach(operation, actor, **kwargs)
    if refuse:
      result = {"success": False, "error": "conflict", "status_code": 409}
      retained = kwargs["document"]
    else:
      result = attach(operation, actor, **kwargs)
      retained = old
    # Another writer binds the cleanup candidate after the authoritative result.
    rebound = attach(operation, actor, draft_id=other, document_kind="data_handling", document=retained)
    assert rebound["success"], rebound
    return result
  with patch.object(case.plugin, "_call_tenant_administration", side_effect=rebind), \
       patch.object(case.documents, "delete", wraps=case.documents.delete) as delete:
    for refuse in (False, True):
      reply = case.upload(primary, raw=CONTRACT_PDF + (b"refused" if refuse else b"accepted"))
      assert reply["status_code"] == (409 if refuse else 200)
      document = case.stored(other)["items"]["data_handling"]["document"]
      accepted = case.stored(primary)["items"]["contract"]["document"]
      for bound in (document, accepted, old):
        assert case.documents.envelopes[bound["ref"]]["sha256"] == bound["sha256"]
      delete.assert_not_called()
    original, failure = probe.entries()[-2:]
    assert failure["ref_seq"] == original["seq"] and failure["outcome"] == "failed"


def test_wave10_matching_draft_receipt_with_and_without_durable_history():
  from .audit_fixtures import AdministrativeAuditProbe
  from .test_tenant_drafts import TestDraftDocuments, ok
  for durable in (False, True):
    case = TestDraftDocuments()
    case.setUpClass()
    case.setUp()
    case.store.account("acme.admin")
    draft = case.create(nodes=[{"node_address": "Node-A", "mode": "shared"}])["draft_id"]
    case.complete_fields(draft)
    ok(case, case.upload(draft))
    probe = AdministrativeAuditProbe(case.plugin)
    request = str(uuid4())
    def prepare():
      return case.plugin.prepare_tenant(case.actor, request, draft_id=draft)
    if durable:
      first = prepare()
    else:
      with patch.object(case.plugin, "_log_audit_event", return_value={"seq": 1}):
        first = prepare()
    assert first["success"], first
    counts = len(case.store.writes), len(probe.entries())
    assert prepare() == first
    assert (len(case.store.writes), len(probe.entries())) == counts
    assert counts[1] == int(durable)


def test_wave10_preparation_durable_comparisons_precede_domain_outcomes():
  from .audit_fixtures import AdministrativeAuditProbe
  from extensions.business.cybersec.red_mesh.tenancy.audit import new_body
  for field in ("actor", "tenant_id", "action", "object", "payload_hash", "outcome"):
    case = TestVerifiedPreparationReplay()
    case.setUpClass()
    case.setUp()
    assert case.prepare()["success"]
    original, = case.probe.entries()
    # Build a separate immutable, valid chain with exactly one different comparable field.
    probe = AdministrativeAuditProbe(case.plugin)
    entry = new_body(tenant_id=original["tenant_id"], actor=original["actor"], action=original["action"],
      object_kind=original["object"]["kind"], object_id=original["object"]["id"], requested_id=original["request_id"])
    entry["payload_hash"] = original["payload_hash"]
    entry[field] = {"actor": {**original["actor"], "account_id": "another"},
                    "tenant_id": "foreign", "action": "metadata_read", "object": {"kind": "other", "id": "other"},
                    "payload_hash": "0"*64, "outcome": "refused"}[field]
    if field == "outcome":
      entry["reason"] = "forbidden"
    probe.store().append(entry)
    writes = len(case.store.writes)
    result = case.prepare()
    assert (result["status_code"], result["error"]) == (404, "not_found"), field
    assert (len(case.store.writes), len(probe.entries())) == (writes, 1)


def test_wave10_replacement_never_deletes_an_unproven_reference():
  from contextlib import ExitStack
  from .audit_fixtures import AdministrativeAuditProbe
  from extensions.business.cybersec.red_mesh.tenancy import drafts, engagement_drafts, tenant_contracts
  for kind, ids, dto, signed in (
      ("contract", {"draft_id": "draft"}, drafts, "upload_tenant_draft_document"),
      ("engagement_pack", {"engagement_draft_id": "eng"}, engagement_drafts, "upload_engagement_draft_document"),
      ("contract", {"tenant_id": "tenant", "contract_id": "c_2"}, tenant_contracts, "upload_tenant_contract_document")):
    for generating in (False, True):
      case = TestUploadTenantContract()
      case.setUpClass()
      case.setUp()
      probe = AdministrativeAuditProbe(case.plugin)
      endpoint = "store_generated_document" if generating else signed
      args = {**ids, "actor": case.actor, "filename": "copy.pdf", "content_b64": contract_b64()}
      if generating or "draft_id" in ids:
        args["document_kind"] = kind
      if generating:
        args["snapshot"] = "fixture"
      rows = {}
      def apply(op, actor, **kwargs):
        if op.startswith("authorize_"):
          return {"success": True, "data": {"accountId": "creator"}}
        assert op.startswith("attach_")
        rows["current"] = kwargs["document"]
        previous = rows["current"]["ref"] if prior == "alias" else prior
        return {"success": True, "status_code": 200, "data": {"draft": rows.copy(), "replaced": previous}}
      with ExitStack() as stack:
        stack.enter_context(patch.object(case.plugin, "_call_tenant_administration", side_effect=apply))
        stack.enter_context(patch.object(dto, "draft_dto", side_effect=lambda row: row))
        delete = stack.enter_context(patch.object(case.documents, "delete", wraps=case.documents.delete))
        old = case.documents.put({"kind": "previous"})
        for prior in (None, {}, "alias", old):
          response = getattr(case.plugin, endpoint)(**args)
          assert response["status_code"] == 200 and rows["current"] == response["data"]["current"]
          assert case.documents.envelopes[rows["current"]["ref"]]["sha256"] == CONTRACT_SHA256
          assert case.documents.envelopes[old]["kind"] == "previous"
          delete.assert_not_called()
        assert len(probe.entries()) == 4
