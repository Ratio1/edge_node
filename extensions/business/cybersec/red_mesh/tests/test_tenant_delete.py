"""RM-107: `delete_tenant` through the real plugin endpoint, administration service and CStore adapters."""
import base64
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

from .asset_fixture import pick, register_asset
from .test_tenant_administration import FakeAdministrationStore
from .contract_fixture import install_contract

PDF = b"%PDF-1.7\n%fixture engagement agreement\n%%EOF\n"
TENANCY_HKEY = '["redmesh","tenancy",1,"deployment"]'


class TestTenantDelete(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.storage = FakeAdministrationStore()
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.cfg_instance_id = "jobs"
    self.plugin.P = lambda *args, **kwargs: None
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hkeys", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.storage, name))
    self.plugin.ee_addr = "test-node"
    self.actor = {"account_id": "creator"}
    self.request = str(uuid4())
    prepared = self.plugin.prepare_tenant(self.actor, self.request, "Example", "example", "initial",
                                          **install_contract(self.plugin))
    self.assertTrue(prepared["success"], prepared)
    self.tenant = prepared["data"]["tenantId"]
    self.storage.grant("initial", self.tenant)
    self.assertTrue(self.plugin.activate_tenant(self.actor, self.request)["success"])
    self.documents = self.plugin._document_store()
    self.plugin.configured_peers_reader = None
    refs = [self.upload("Rules of engagement"), self.upload("Scope email", kind="other", raw=PDF + b"2")]
    asset_id = register_asset(self.plugin, self.actor, self.tenant, {"kind": "network", "address": "192.0.2.10"})
    created = self.plugin.create_engagement(
      self.actor, self.tenant, str(uuid4()), "Q4", "2026-10-01T00:00:00Z",
      "2027-10-01T00:00:00Z", {"client_name": "Example"}, [pick(asset_id)], refs)
    self.assertTrue(created["success"], created)
    self.engagement_refs = refs
    self.audit_cursor = self.plugin._audit_store().list()["entries"][-1]["seq"]

  def upload(self, title, kind="agreement", raw=PDF):
    uploaded = self.plugin.upload_engagement_document(self.actor, self.tenant, "doc.pdf",
                                                      base64.b64encode(raw).decode("ascii"), kind, title)
    self.assertTrue(uploaded["success"], uploaded)
    return uploaded["data"]["ref"]

  def remove_members(self):
    self.storage.account("initial", memberships=[])

  def put_job(self, job_id, tenant_id):
    self.storage.data[("jobs", job_id)] = {"job_id": job_id, "execution_binding": {
      "namespace": "deployment", "tenant_id": tenant_id}}

  def tenancy_rows(self):
    rows = {}
    for (hkey, key), value in self.storage.data.items():
      if hkey == TENANCY_HKEY and value is not None:
        rows.setdefault(json.loads(key)[0], []).append(value)
    return rows

  def refused(self, result, status, error):
    self.assertFalse(result["success"], result)
    self.assertEqual((result["status_code"], result["error"]), (status, error))

  def test_a_tenant_with_members_is_refused_and_left_untouched(self):
    writes = len(self.storage.writes)
    self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 409, "tenant_has_members")
    self.assertEqual(len(self.storage.writes), writes)
    self.assertEqual(self.documents.deleted, [])

  def test_delete_removes_records_and_documents_keeps_the_domain_and_is_audited(self):
    # RM-125: two assets (the engagement's and this one), the latter a row the current validator refuses; both go.
    for address in ("192.0.2.20",):
      registered = self.plugin.create_tenant_asset(self.actor, self.tenant, str(uuid4()), "Host " + address,
                                                   {"kind": "network", "address": address}, environment="dev")
      self.assertTrue(registered["success"], registered)
    field = json.dumps(["tenant_asset", "deployment", registered["data"]["asset_id"]], separators=(",", ":"))
    self.storage.data[(TENANCY_HKEY, field)]["target_digest"] = "0" * 64
    self.audit_cursor = self.plugin._audit_store().list()["entries"][-1]["seq"]
    self.remove_members()
    self.put_job("other-job", "tn_" + str(uuid4()))
    result = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(result["success"], result)
    # RM-133: the answer also counts the contract drafts that went with the tenant.
    self.assertEqual(result["data"], {"tenantId": self.tenant, "deleted": True, "engagements": 1,
                                      "integrations": 0, "assets": 2, "nodeAssignments": 0, "contractDrafts": 0,
                                      "assessments": 0,
                                      "documents": 3})
    self.assertEqual(sorted(self.documents.deleted), sorted(["doc-fixture", *self.engagement_refs]))
    rows = self.tenancy_rows()
    for kind in ("tenant", "receipt", "engagement", "asset", "tenant_asset"):
      self.assertNotIn(kind, rows)
    self.assertEqual(len(rows["domain"]), 1)
    self.refused(self.plugin.get_tenant(self.actor, self.tenant), 404, "not_found")
    self.assertEqual(self.plugin.list_tenants(self.actor)["data"], [])
    self.assertEqual(self.plugin.check_tenant_domain(self.actor, "example")["data"], {"available": False})
    # RM-115 writer step 3: a true hit "is returned as already decided ... to make a change that is missing, it
    # sends a new `request_id`". The deleted tenant's request is decided and has no receipt, so its retry is the
    # concealed refusal. A fresh request finds the domain still taken: the tenant cannot come back.
    self.refused(self.plugin.prepare_tenant(self.actor, self.request, "Example", "example", "initial",
                                            **install_contract(self.plugin)), 404, "not_found")
    self.refused(self.plugin.prepare_tenant(self.actor, str(uuid4()), "Example", "example", "initial",
                                            **install_contract(self.plugin)), 409, "domain_conflict")
    # The mark is the tenant's; the completed delete is deployment-level (contract §Chain): `tenant_id` null,
    # the tenant as its object, visible in the full-portfolio view and not in the tenant's own.
    self.assertEqual([e["action"] for e in self.plugin._audit_store().list(
      tenant_id=self.tenant, cursor=self.audit_cursor)["entries"]], ["tenant_delete_marked"])
    decisions = self.plugin._audit_store().list(cursor=self.audit_cursor)["entries"]
    self.assertEqual([entry["action"] for entry in decisions], ["tenant_delete_marked", "tenant_deleted"])
    self.assertEqual([entry["tenant_id"] for entry in decisions], [self.tenant, None])
    self.assertTrue(all(entry["actor"]["account_id"] == "creator" and
                        entry["object"] == {"kind": "tenant", "id": self.tenant} for entry in decisions))
    self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 404, "not_found")

  def test_a_retired_integration_row_is_left_to_the_start_up_cleanup_and_the_count_stays_zero(self):
    # RM-139: the kind is retired, so the delete never reads or counts it; the deployed Navigator
    # still requires `integrations` in the answer, so it stays, always 0.
    from .test_tenant_integration_records import integration_location, plant
    plant(self.storage, self.tenant, "misp")
    self.remove_members()
    result = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(result["success"], result)
    self.assertEqual((result["data"]["integrations"], result["data"]["engagements"]), (0, 1))
    self.assertIsNotNone(self.storage.data[integration_location(self.tenant, "misp")])
    self.Plugin._maybe_retire_tenant_integration_records(self.plugin)
    self.assertIsNone(self.storage.data[integration_location(self.tenant, "misp")])

  def test_a_tenant_with_jobs_is_refused_before_anything_changes(self):
    self.remove_members()
    self.put_job("job-1", self.tenant)
    self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 409, "tenant_has_jobs")
    self.assertTrue(self.plugin.get_tenant(self.actor, self.tenant)["success"])
    self.assertEqual(self.documents.deleted, [])
    self.storage.data[("jobs", "job-1")] = None  # purged
    retried = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(retried["success"])

  def test_a_job_written_after_the_mark_gives_the_tenant_back(self):
    self.remove_members()
    answers = iter([[], ["late-job"]])
    with patch.object(self.Plugin, "_tenant_job_ids", lambda plugin, tenant_id: next(answers)):
      self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 409, "tenant_has_jobs")
    self.assertTrue(self.plugin.get_tenant(self.actor, self.tenant)["success"])
    self.assertNotIn("deleting", self.tenancy_rows()["tenant"][0])
    decisions = self.plugin._audit_store().list(tenant_id=self.tenant, cursor=self.audit_cursor)["entries"]
    self.assertEqual([entry["action"] for entry in decisions], ["tenant_delete_marked"])
    self.assertEqual(self.documents.deleted, [])

  def test_missing_delete_decision_restores_new_marker_before_removing_documents(self):
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
    from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError
    self.remove_members()
    append = CstoreAuditStore.append
    def reject_delete(store, body):
      if body["action"] == "tenant_deleted":
        raise AuditStoreError("fixture failure")
      return append(store, body)
    with patch.object(CstoreAuditStore, "append", reject_delete):
      self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 404, "not_found")
    self.assertNotIn("deleting", self.tenancy_rows()["tenant"][0])
    self.assertEqual(self.documents.deleted, [])
    decisions = self.plugin._audit_store().list(tenant_id=self.tenant, cursor=self.audit_cursor)["entries"]
    self.assertEqual([entry["action"] for entry in decisions], ["tenant_delete_marked"])

  def test_a_failed_give_back_is_finished_by_a_retry(self):
    self.remove_members()
    answers = iter([[], ["late-job"]])
    real = self.Plugin._call_tenant_administration

    def abort_fails(plugin, operation, *args, **kwargs):
      if operation == "abort_tenant_delete":
        return {"success": False, "status": "error", "status_code": 503, "error": "unavailable"}
      return real(plugin, operation, *args, **kwargs)
    with patch.object(self.Plugin, "_tenant_job_ids", lambda plugin, tenant_id: next(answers)), \
         patch.object(self.Plugin, "_call_tenant_administration", abort_fails):
      self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 503, "unavailable")
    self.assertIn("deleting", self.tenancy_rows()["tenant"][0])
    # The job is still there: the retry refuses at the first check and gives the tenant back.
    self.put_job("late-job", self.tenant)
    self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 409, "tenant_has_jobs")
    self.assertNotIn("deleting", self.tenancy_rows()["tenant"][0])
    self.assertTrue(self.plugin.get_tenant(self.actor, self.tenant)["success"])
    self.assertEqual(self.documents.deleted, [])

  def test_unreadable_jobs_are_unavailable_not_none(self):
    self.remove_members()
    self.storage.data[("jobs", "broken")] = "not a record"
    with patch.object(self.Plugin, "_get_job_state_repository", side_effect=RuntimeError("down")):
      self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 503, "unavailable")
    self.assertTrue(self.plugin.get_tenant(self.actor, self.tenant)["success"])

  def test_a_failed_document_delete_is_finished_by_a_retry(self):
    self.remove_members()
    self.documents.fail_delete = {self.engagement_refs[1]}
    self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 503, "unavailable")
    # Marked: inactive to everything else, records kept so the retry still finds every document.
    self.refused(self.plugin.get_tenant(self.actor, self.tenant), 404, "not_found")
    self.assertIn("engagement", self.tenancy_rows())
    self.refused(self.plugin.activate_tenant(self.actor, self.request), 409, "tenant_deleting")
    first = list(self.documents.deleted)
    self.documents.fail_delete = set()
    retried = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(retried["success"])
    self.assertNotIn(self.engagement_refs[1], first)
    # Every document is deleted, none twice.
    self.assertEqual(sorted(self.documents.deleted), sorted(["doc-fixture", *self.engagement_refs]))
    self.assertEqual(self.documents.deleted[:len(first)], first)
    self.assertEqual(retried["data"]["documents"], 3)
    self.assertEqual(self.plugin._audit_store().list(action="tenant_deleted")["entries"][-1]["object"]["id"], self.tenant)

  def test_a_record_delete_that_stopped_after_the_receipt_is_finished_by_a_retry(self):
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import (
      CstoreTenantAdministrationStore)
    from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
    self.remove_members()
    original = CstoreTenantAdministrationStore.delete

    def failing(store, kind, *ids):
      if kind == "tenant":
        raise TenantStoreError("write not verified")
      return original(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "delete", failing):
      self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 503, "unavailable")
    rows = self.tenancy_rows()
    self.assertNotIn("receipt", rows)
    self.assertIn("deleting", rows["tenant"][0])
    result = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(result["success"], result)
    self.assertNotIn("tenant", self.tenancy_rows())

  def test_a_document_deleted_but_not_recorded_does_not_block_the_retry(self):
    self.remove_members()
    # An earlier attempt deleted this file and stopped before recording it: the backend no longer
    # confirms a delete for it, and it reads as absent.
    gone = self.engagement_refs[0]
    self.documents.envelopes.pop(gone)
    self.documents.fail_delete = {gone}
    result = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(result["success"], result)
    self.assertEqual(result["data"]["documents"], 3)
  def test_a_document_the_backend_still_holds_stops_the_delete(self):
    self.remove_members()
    self.documents.fail_delete = {"doc-fixture"}
    self.refused(self.plugin.delete_tenant(self.actor, self.tenant), 503, "unavailable")
    self.assertIn("doc-fixture", self.documents.envelopes)
    self.assertIn("tenant", self.tenancy_rows())

  def test_only_a_super_tenant_admin_deletes(self):
    self.storage.account("platform-pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.refused(self.plugin.delete_tenant({"account_id": "platform-pentester"}, self.tenant), 403, "forbidden")
    self.refused(self.plugin.delete_tenant({"account_id": "initial"}, self.tenant), 403, "forbidden")
    self.refused(self.plugin.delete_tenant({"account_id": "stranger"}, self.tenant), 404, "not_found")
    self.refused(self.plugin.delete_tenant(self.actor, "tn_" + str(uuid4())), 404, "not_found")
    self.assertTrue(self.plugin.get_tenant(self.actor, self.tenant)["success"])

  def test_the_contracts_generated_baseline_is_deleted_with_the_tenant(self):
    # RM-110: `contract_generated` (copied from a draft activation; given to this one-step tenant on
    # both rows, as the receipt binds it) is a tenant document, deleted with the others.
    self.remove_members()
    self.documents.envelopes["doc-generated"] = {"kind": "redmesh_tenant_contract", "role": "generated"}
    block = {"store": "fake", "ref": "doc-generated", "filename": "generated.pdf", "mime": "application/pdf",
             "size_bytes": 10, "sha256": "b" * 64, "uploaded_at": "2026-10-07T00:00:00Z", "uploaded_by": "creator",
             "snapshot_sha256": "c" * 64, "generated_at": "2026-10-07T10:00:00Z", "generated_by": "creator"}
    for (hkey, key), row in self.storage.data.items():
      if (hkey == TENANCY_HKEY and isinstance(row, dict) and row.get("tenant_id") == self.tenant
          and row.get("kind") in ("tenant", "receipt")):
        row["contract_generated"] = block
    begun = self.plugin._call_tenant_administration("begin_tenant_delete", self.actor, tenant_id=self.tenant)
    self.assertTrue(begun["success"], begun)
    self.assertIn("doc-generated", [ref["ref"] for ref in begun["data"]["documentRefs"]])
    result = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(result["success"], result)
    self.assertEqual(result["data"]["documents"], 4)
    self.assertEqual(sorted(self.documents.deleted), sorted(["doc-fixture", "doc-generated", *self.engagement_refs]))
    self.assertNotIn("doc-generated", self.documents.envelopes)
    self.assertNotIn("tenant", self.tenancy_rows())

  def test_a_tenant_created_before_contracts_deletes_and_a_v1_engagement_rows_document_is_left_alone(self):
    # RM-108 phase 5: storage holds no v1 engagement row any more, so the delete no longer reads
    # its legacy `roe_document` / `authorization_document` fields; such a document is neither
    # found nor deleted, and does not block the tenant delete.
    self.remove_members()
    for (hkey, key), row in list(self.storage.data.items()):
      if hkey == TENANCY_HKEY and isinstance(row, dict) and row.get("tenant_id") == self.tenant:
        if row.get("kind") in ("tenant", "receipt"):
          row.pop("legal", None), row.pop("contract", None)
        if row.get("kind") == "engagement":
          row.pop("documents"), row.update(roe_document={"store": "fake", "ref": "doc-roe-v1"})
    self.documents.envelopes["doc-roe-v1"] = {"kind": "redmesh_engagement_document"}
    result = self.plugin.delete_tenant(self.actor, self.tenant)
    self.assertTrue(result["success"], result)
    self.assertEqual(self.documents.deleted, [])
    self.assertIn("doc-roe-v1", self.documents.envelopes)
    self.assertNotIn("tenant", self.tenancy_rows())


if __name__ == "__main__":
  unittest.main()
