"""Signing policy, edge side (RM-292 phase 4a, contract §14.1, §14.2, §14.8): the record, the endpoints, the
receipt snapshot and Apply, through the real plugin, administration service and CStore adapters."""
import json
import re
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import (
  CstoreTenantAdministrationStore,
)
from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied, signing_mode, tenant_signing_policy
from extensions.business.cybersec.red_mesh.tenancy.audit import payload_digest
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError, TenantStoreError
from .contract_fixture import install_contract
from .test_tenant_administration import FakeAdministrationStore

TENANCY_HKEY = '["redmesh","tenancy",1,"deployment"]'
ACTION_TYPES = ("report_approval", "role_grant", "role_revoke", "membership_grant", "membership_revoke",
                "engagement_scope_change", "tenant_delete")
NODE = {name: "node" for name in ACTION_TYPES}
WALLET_DELETE = {**NODE, "tenant_delete": "user_wallet"}


class PolicyCase(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.storage = FakeAdministrationStore()
    self.storage.account("other-sta", memberships=[{"role": "super_tenant_admin", "tenant_id": None}])
    self.storage.account("outsider")
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.cfg_instance_id = "jobs"
    self.plugin.P = lambda *args, **kwargs: None
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hkeys", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.storage, name))
    self.plugin.ee_addr = "test-node"
    self.plugin.time = lambda: 1796000000
    self.sta = {"account_id": "creator"}
    self.tenant_admin = {"account_id": "initial"}
    self.tenant = self.prepare("example")
    self.storage.grant("initial", self.tenant)
    self.assertTrue(self.plugin.activate_tenant(self.sta, self.last_request)["success"])
    self.audit_cursor = self.last_seq()

  def prepare(self, domain, request=None):
    """Prepare a tenant (not activated). Each domain gets its own initial admin and contract file."""
    self.last_request = request or str(uuid4())
    admin = "initial" if domain == "example" else "admin-" + domain
    if domain != "example":
      self.storage.account(admin)
    prepared = self.prepare_call(domain, self.last_request)
    self.assertTrue(prepared["success"], prepared)
    return prepared["data"]["tenantId"]

  def prepare_call(self, domain, request):
    admin = "initial" if domain == "example" else "admin-" + domain
    return self.plugin.prepare_tenant(self.sta, request, domain.title(), domain, admin, **install_contract(
      self.plugin, ref="doc-fixture" if domain == "example" else "doc-" + domain))

  def last_seq(self):
    entries = self.plugin._audit_store().list()["entries"]
    return entries[-1]["seq"] if entries else 0

  def entries(self, **filters):
    return self.plugin._audit_store().list(cursor=self.audit_cursor, **filters)["entries"]

  def row(self, tenant_id):
    for (hkey, key), value in self.storage.data.items():
      if hkey == TENANCY_HKEY and value is not None and json.loads(key) == ["tenant", "deployment", tenant_id]:
        return value
    self.fail("no tenant row")

  def change_row(self, tenant_id, **changes):
    """Rewrite fields of the stored tenant row in place (a state the endpoints cannot reach)."""
    self.row(tenant_id).update(changes)

  def refused(self, result, status, error):
    self.assertFalse(result["success"], result)
    self.assertEqual((result["status_code"], result["error"]), (status, error))
    self.assertNotIn("error_code", result)

  def ok(self, result):
    self.assertTrue(result["success"], result)
    return result["data"]

  def set(self, policy, revision, tenant=None, actor=None):
    return self.plugin.set_signing_policy(actor or self.sta, tenant or self.tenant, policy, revision)

  def set_default(self, policy, revision):
    return self.plugin.set_signing_policy_default(self.sta, policy, revision)


class TestSigningPolicyRecord(PolicyCase):
  def test_a_tenant_with_no_policy_fields_reads_all_node_at_revision_zero(self):
    data = self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))
    self.assertEqual(data["tenant_id"], self.tenant)
    self.assertEqual((data["policy"], data["revision"]), (NODE, 0))
    for stored in ("signing_policy", "signing_policy_revision", "signing_policy_changed_by",
                   "signing_policy_changed_at", "signing_policy_changed_request_id"):
      self.row(self.tenant).pop(stored)  # a tenant row of an older edge
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))["policy"], NODE)

  def test_a_stored_map_missing_one_type_reads_node_for_it_and_a_bad_one_fails_closed(self):
    row = self.row(self.tenant)
    row["signing_policy"] = {"tenant_delete": "user_wallet"}
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))["policy"], WALLET_DELETE)
    for bad in ({"tenant_delete": "maybe"}, {"unknown_type": "node"}, "node", ["node"]):
      row["signing_policy"] = bad
      self.refused(self.plugin.get_signing_policy(self.sta, self.tenant), 503, "unavailable")

  def test_an_action_type_outside_the_closed_list_is_refused_by_the_reader(self):
    with self.assertRaises(AdministrationDenied) as caught:
      signing_mode({}, "report_delete")
    self.assertEqual((caught.exception.status_code, caught.exception.error), (400, "unknown_action_type"))

  def test_the_five_fields_are_one_unit(self):
    self.ok(self.set({"tenant_delete": "user_wallet"}, 0))
    row = self.row(self.tenant)
    for name in ("signing_policy", "signing_policy_revision", "signing_policy_changed_by",
                 "signing_policy_changed_at", "signing_policy_changed_request_id"):
      saved = row.pop(name)
      self.refused(self.plugin.get_signing_policy(self.sta, self.tenant), 503, "unavailable")
      # Not only this endpoint: the tenant itself no longer validates.
      self.refused(self.plugin.get_tenant(self.sta, self.tenant), 503, "unavailable")
      row[name] = saved
    row["signing_policy_revision"] = -1
    self.refused(self.plugin.get_signing_policy(self.sta, self.tenant), 503, "unavailable")

  def test_a_write_merges_bumps_the_revision_and_round_trips(self):
    first = self.ok(self.set({"tenant_delete": "user_wallet"}, 0))
    self.assertEqual((first["policy"], first["revision"], first["changed_by"]), (WALLET_DELETE, 1, "creator"))
    self.assertEqual(UUID(first["signing_policy_changed_request_id"]).version, 4)
    second = self.ok(self.set({"report_approval": "user_wallet"}, 1))
    self.assertEqual((second["policy"], second["revision"]), ({**WALLET_DELETE, "report_approval": "user_wallet"}, 2))
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant)), {
      "tenant_id": self.tenant, **{key: second[key] for key in second}})
    self.assertEqual(self.row(self.tenant)["signing_policy_revision"], 2)

  def test_an_unchanged_write_writes_and_audits_nothing(self):
    self.ok(self.set({"tenant_delete": "user_wallet"}, 0))
    writes, seq = len(self.storage.writes), self.last_seq()
    again = self.ok(self.set({"tenant_delete": "user_wallet"}, 1))
    self.assertEqual(again["revision"], 1)
    self.assertEqual((len(self.storage.writes), self.last_seq()), (writes, seq))

  def test_a_stale_revision_is_a_conflict_that_names_the_current_one(self):
    self.ok(self.set({"tenant_delete": "user_wallet"}, 0))
    conflict = self.set({"tenant_delete": "node"}, 0)
    self.refused(conflict, 409, "signing_policy_conflict")
    self.assertEqual(conflict["current_revision"], 1)
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))["policy"], WALLET_DELETE)

  def test_a_bad_request_is_invalid_and_writes_nothing(self):
    writes = len(self.storage.writes)
    for policy, revision in (({"nope": "node"}, 0), ({"tenant_delete": "maybe"}, 0), ("node", 0), (None, 0),
                             ({"tenant_delete": True}, 0), ({"tenant_delete": "node"}, -1), ({"tenant_delete": "node"}, "0"),
                             ({"tenant_delete": "node"}, True), ({"tenant_delete": "node"}, None)):
      with self.subTest(policy=policy, revision=revision):
        self.refused(self.set(policy, revision), 400, "invalid_request")
    self.assertEqual(len(self.storage.writes), writes)

  def test_a_tenant_admin_reads_its_own_active_tenant_and_cannot_write_it(self):
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.tenant_admin, self.tenant))["revision"], 0)
    self.refused(self.set({"tenant_delete": "user_wallet"}, 0, actor=self.tenant_admin), 403, "forbidden")
    self.assertEqual(self.last_seq(), self.audit_cursor)

  def test_a_foreign_or_unknown_tenant_is_not_found_shaped(self):
    other = self.prepare("other")
    self.refused(self.plugin.get_signing_policy(self.tenant_admin, other), 404, "not_found")
    self.refused(self.plugin.get_signing_policy(self.storage.account("x") or {"account_id": "outsider"}, self.tenant),
                 404, "not_found")
    self.refused(self.plugin.get_signing_policy(self.sta, "tn_" + str(uuid4())), 404, "not_found")

  def test_an_inactive_prepared_tenant_is_readable_and_writable_by_the_sta(self):
    prepared = self.prepare("pending")  # prepared, not yet activated
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, prepared))["revision"], 0)
    self.assertEqual(self.ok(self.set({"tenant_delete": "user_wallet"}, 0, tenant=prepared))["revision"], 1)

  def test_a_deleting_tenant_is_refused_by_every_policy_call(self):
    self.change_row(self.tenant, active=False, deleting={"by": "creator", "at": "t", "deleted_refs": []})
    self.refused(self.plugin.get_signing_policy(self.sta, self.tenant), 409, "tenant_deleting")
    self.refused(self.set({"tenant_delete": "node"}, 0), 409, "tenant_deleting")
    self.refused(self.plugin.get_signing_requirement(self.sta, "engagement_scope_change", self.tenant), 409, "tenant_deleting")

  def test_the_requirement_is_one_mode_for_a_caller_admitted_to_the_action(self):
    self.storage.account("initial", memberships=[])  # a tenant with members cannot be deleted at all
    self.ok(self.set({"tenant_delete": "user_wallet", "engagement_scope_change": "user_wallet"}, 0))
    self.assertEqual(self.ok(self.plugin.get_signing_requirement(self.sta, "tenant_delete", self.tenant)),
                     {"action_type": "tenant_delete", "mode": "user_wallet", "revision": 1})
    # Each type is admitted by its own authority: the Super-Tenant Admin holds no reviewer designation.
    self.assertFalse(self.plugin.get_signing_requirement(self.sta, "report_approval", self.tenant)["success"])
    self.assertEqual(self.ok(self.plugin.get_signing_requirement(self.sta, "engagement_scope_change", self.tenant))["mode"],
                     "user_wallet")
    self.refused(self.plugin.get_signing_requirement(self.sta, "engagement_approval", self.tenant), 400, "unknown_action_type")
    self.refused(self.plugin.get_signing_requirement(self.sta, 7, self.tenant), 400, "unknown_action_type")
    # `tenant_delete` is the Super-Tenant Admin's: another caller is refused by that authority.
    self.assertFalse(self.plugin.get_signing_requirement(self.tenant_admin, "tenant_delete", self.tenant)["success"])
    # `engagement_scope_change` is `engagements:create`: a Tenant Admin does not hold it.
    self.assertFalse(self.plugin.get_signing_requirement(self.tenant_admin, "engagement_scope_change", self.tenant)["success"])
    self.refused(self.plugin.get_signing_requirement(self.storage.account("o") or {"account_id": "outsider"},
                                                     "report_approval", self.tenant), 404, "not_found")

  def test_a_designated_reviewer_gets_the_report_approval_mode(self):
    from extensions.business.cybersec.red_mesh.tenancy import account_profile
    self.ok(self.set({"report_approval": "user_wallet"}, 0))
    self.storage.account("rita")
    self.storage.grant("rita", self.tenant, role="tenant_pentester")
    self.ok(self.plugin.update_tenant_allow_pentester(self.sta, self.tenant, True))
    created_at = self.storage.data[("deployment:auth", "rita")]["createdAt"]
    self.plugin._execution_service().store.put(account_profile.KIND, "rita", record={
      **account_profile.new_row(created_at), "full_name": "Rita Reader", "report_reviewer": True,
      "updated_by": "creator", "updated_at": "2026-11-03T00:00:00+00:00"})
    self.assertEqual(self.ok(self.plugin.get_signing_requirement({"account_id": "rita"}, "report_approval", self.tenant)),
                     {"action_type": "report_approval", "mode": "user_wallet", "revision": 1})

  def test_a_null_tenant_requirement_reads_the_defaults_mode_for_the_sta_only(self):
    self.ok(self.set_default({"report_approval": "user_wallet"}, 0))
    self.assertEqual(self.ok(self.plugin.get_signing_requirement(self.sta, "report_approval")),
                     {"action_type": "report_approval", "mode": "user_wallet", "revision": 1})
    self.refused(self.plugin.get_signing_requirement(self.tenant_admin, "report_approval"), 403, "forbidden")


class TestSigningPolicyAudit(PolicyCase):
  def test_the_change_is_one_write_ahead_decision_with_its_own_request_id(self):
    written = self.ok(self.set({"tenant_delete": "user_wallet"}, 0))
    entry, = self.entries(action="signing_policy_changed")
    self.assertEqual((entry["tenant_id"], entry["object"], entry["actor"]["account_id"], entry["actor"]["role"],
                      entry["outcome"]), (self.tenant, {"kind": "tenant", "id": self.tenant}, "creator",
                                          "super_tenant_admin", "allowed"))
    self.assertEqual(entry["request_id"], written["signing_policy_changed_request_id"])
    self.assertEqual(entry["payload_hash"], payload_digest(
      {"before": NODE, "after": WALLET_DELETE, "revision": 1}))
    # The next decision is another request.
    second = self.ok(self.set({"tenant_delete": "node"}, 1))
    self.assertNotEqual(second["signing_policy_changed_request_id"], written["signing_policy_changed_request_id"])

  def test_an_append_failure_writes_nothing_and_answers_not_found(self):
    real = self.plugin._log_audit_event

    def append(event, details, **kwargs):
      if event == "signing_policy_changed":
        raise AuditStoreError("down")
      return real(event, details, **kwargs)
    writes = len(self.storage.writes)
    with patch.object(self.plugin, "_log_audit_event", append):
      self.refused(self.set({"tenant_delete": "user_wallet"}, 0), 404, "not_found")
    self.assertEqual(len(self.storage.writes), writes)
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))["revision"], 0)

  def test_a_write_that_fails_after_its_decision_is_linked_by_a_failure_entry(self):
    with patch.object(CstoreTenantAdministrationStore, "put", side_effect=TenantStoreError("down")):
      self.refused(self.set({"tenant_delete": "user_wallet"}, 0), 503, "unavailable")
    decision, failed = self.entries()
    self.assertEqual((decision["action"], failed["action"], failed["ref_seq"], failed["outcome"]),
                     ("signing_policy_changed", "signing_policy_changed_failed", decision["seq"], "failed"))
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))["revision"], 0)

  def test_a_write_that_commits_and_fails_its_readback_is_not_failed_and_an_unreadable_one_is_unconfirmed(self):
    real_put = CstoreTenantAdministrationStore.put

    def commit_then_throw(store, kind, *ids, record):
      real_put(store, kind, *ids, record=record)
      raise TenantStoreError("read-back failed")
    cases = (("tenant", lambda: self.set({"tenant_delete": "user_wallet"}, 0),
              lambda: self.plugin.get_signing_policy(self.sta, self.tenant)),
             ("default", lambda: self.set_default({"tenant_delete": "user_wallet"}, 0),
              lambda: self.plugin.get_signing_policy_default(self.sta)))
    for label, write, read in cases:
      with self.subTest(label):
        with patch.object(CstoreTenantAdministrationStore, "put", commit_then_throw):
          written = self.ok(write())
        self.assertEqual((written["policy"], written["revision"]), (WALLET_DELETE, 1))
        self.assertEqual(self.ok(read())["policy"], WALLET_DELETE)
    self.assertEqual([entry["action"] for entry in self.entries()], ["signing_policy_changed"] * 2)
    # A write whose landing cannot be read back is neither applied nor failed: no failure entry.
    real_get = CstoreTenantAdministrationStore.get
    armed = []

    def put(store, kind, *ids, record):
      armed.append(1)
      raise TenantStoreError("down")

    def get(store, kind, *ids):
      if armed:
        raise TenantStoreError("unreadable")
      return real_get(store, kind, *ids)
    seq = self.last_seq()
    with patch.object(CstoreTenantAdministrationStore, "put", put), \
         patch.object(CstoreTenantAdministrationStore, "get", get):
      self.refused(self.set({"report_approval": "user_wallet"}, 1), 503, "unavailable")
    self.assertEqual([entry["action"] for entry in self.entries() if entry["seq"] > seq], ["signing_policy_changed"])

  def test_a_readback_equal_to_neither_the_before_nor_the_after_is_unconfirmed_with_no_failure_entry(self):
    real_put = CstoreTenantAdministrationStore.put

    def other_policy_then_throw(store, kind, *ids, record):
      # Another session landed a different map first.
      real_put(store, kind, *ids, record={**record, "signing_policy": {**NODE, "role_grant": "user_wallet"}})
      raise TenantStoreError("down")
    seq = self.last_seq()
    with patch.object(CstoreTenantAdministrationStore, "put", other_policy_then_throw):
      self.refused(self.set({"tenant_delete": "user_wallet"}, 0), 503, "unavailable")
    self.assertEqual([entry["action"] for entry in self.entries() if entry["seq"] > seq], ["signing_policy_changed"])

  def test_a_default_that_never_landed_with_no_prior_row_is_failed_with_a_linked_entry(self):
    with patch.object(CstoreTenantAdministrationStore, "put", side_effect=TenantStoreError("down")):
      self.refused(self.set_default({"tenant_delete": "user_wallet"}, 0), 503, "unavailable")
    decision, failed = self.entries()
    self.assertEqual((decision["action"], failed["action"], failed["ref_seq"]),
                     ("signing_policy_changed", "signing_policy_changed_failed", decision["seq"]))

  def test_a_null_tenant_id_is_an_invalid_request_not_a_server_error(self):
    seq = self.last_seq()
    self.refused(self.plugin.set_signing_policy(self.sta, None, {"tenant_delete": "node"}, 0), 400, "invalid_request")
    self.assertEqual(self.last_seq(), seq)

  def test_a_refused_change_appends_nothing(self):
    self.set({"nope": "node"}, 0)
    self.set({"tenant_delete": "node"}, 5)
    self.set({"tenant_delete": "user_wallet"}, 0, actor=self.tenant_admin)
    self.assertEqual(self.entries(), [])


class TestSigningPolicyDefault(PolicyCase):
  def test_the_default_is_the_sta_s_and_changes_no_tenant(self):
    self.assertEqual(self.ok(self.plugin.get_signing_policy_default(self.sta))["policy"], NODE)
    written = self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    self.assertEqual((written["policy"], written["revision"], written["changed_by"]), (WALLET_DELETE, 1, "creator"))
    self.assertEqual(self.ok(self.plugin.get_signing_policy_default(self.sta)), written)
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.tenant))["policy"], NODE)
    entry, = self.entries(action="signing_policy_changed")
    self.assertEqual((entry["tenant_id"], entry["object"]), (None, {"kind": "deployment", "id": "deployment"}))

  def test_only_the_full_portfolio_sta_reaches_the_default(self):
    self.storage.account("scoped", memberships=[{"role": "super_tenant_admin", "tenant_id": self.tenant}])
    for actor in (self.tenant_admin, {"account_id": "scoped"}, {"account_id": "outsider"}):
      with self.subTest(actor=actor):
        self.assertFalse(self.plugin.get_signing_policy_default(actor)["success"])
        self.assertFalse(self.plugin.set_signing_policy_default(actor, {"tenant_delete": "node"}, 0)["success"])
        self.refused(self.plugin.apply_signing_policy_default(actor, 0), 404, "not_found")
    self.assertEqual(self.entries(), [])

  def test_a_stale_default_revision_and_an_unchanged_write(self):
    self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    self.refused(self.set_default({"tenant_delete": "node"}, 0), 409, "signing_policy_conflict")
    seq = self.last_seq()
    self.assertEqual(self.ok(self.set_default({"tenant_delete": "user_wallet"}, 1))["revision"], 1)
    self.assertEqual(self.last_seq(), seq)
    self.refused(self.set_default({"x": "node"}, 1), 400, "invalid_request")

  def test_a_corrupt_default_row_fails_closed(self):
    self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    key = json.dumps(["signing_policy_default", "deployment", "deployment"], separators=(",", ":"))
    for (hkey, field), value in list(self.storage.data.items()):
      if hkey == TENANCY_HKEY and value is not None and "signing_policy_default" in field:
        self.storage.data[(hkey, field)] = {**value, "policy": {"tenant_delete": "maybe"}}
    self.refused(self.plugin.get_signing_policy_default(self.sta), 503, "unavailable")


class TestReceiptSnapshot(PolicyCase):
  def test_a_new_tenant_takes_the_default_at_creation_and_a_later_default_never_moves_it(self):
    self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    request = str(uuid4())
    created = self.prepare("snap", request)
    fresh = self.ok(self.plugin.get_signing_policy(self.sta, created))
    self.assertEqual((fresh["policy"], fresh["revision"], fresh["changed_by"]), (WALLET_DELETE, 0, "creator"))
    self.assertEqual(fresh["signing_policy_changed_request_id"], request)
    before = dict(self.row(created))
    self.ok(self.set_default({"tenant_delete": "node", "report_approval": "user_wallet"}, 1))
    # The retry of the same request: the same tenant record, the same first snapshot.
    prepared = self.entries(action="tenant_prepared")
    again = self.prepare_call("snap", request)
    self.assertEqual(self.ok(again)["tenantId"], created)
    self.assertEqual({entry["payload_hash"] for entry in self.entries(action="tenant_prepared")
                      if entry["request_id"] == request},
                     {entry["payload_hash"] for entry in prepared if entry["request_id"] == request})
    self.assertEqual(self.row(created), before)
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, created))["policy"], WALLET_DELETE)
    # A tenant created now takes the new default.
    newer = self.prepare("newer")
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, newer))["policy"],
                     {**NODE, "report_approval": "user_wallet"})

  def test_the_snapshot_is_in_the_receipt_and_not_in_the_replay_comparison(self):
    self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    request = str(uuid4())
    created = self.prepare("snap", request)
    receipts = [value for (hkey, key), value in self.storage.data.items()
                if hkey == TENANCY_HKEY and value is not None and json.loads(key)[0] == "receipt"
                and value["request_id"] == request]
    receipt, = receipts
    self.assertEqual(receipt["signing_policy_snapshot"], {"policy": WALLET_DELETE, "default_revision": 1})
    self.ok(self.set_default({"tenant_delete": "node"}, 1))
    prepared = self.entries(action="tenant_prepared")
    replay = self.prepare_call("snap", request)
    self.assertEqual(self.ok(replay)["tenantId"], created)
    self.assertEqual({entry["payload_hash"] for entry in self.entries(action="tenant_prepared")
                      if entry["request_id"] == request},
                     {entry["payload_hash"] for entry in prepared if entry["request_id"] == request})
    self.assertEqual(len({entry["payload_hash"] for entry in prepared if entry["request_id"] == request}), 1)

  def test_a_legacy_receipt_builds_a_tenant_that_reads_all_node(self):
    self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    request = str(uuid4())
    self.prepare("legacy", request)
    service = self.plugin._execution_service()
    receipt = dict(service.store.get("receipt", "creator", request))
    self.assertEqual(receipt["signing_policy_snapshot"]["policy"], WALLET_DELETE)
    with_snapshot = service._tenant_payload(receipt)
    self.assertEqual(tenant_signing_policy(with_snapshot)["policy"], WALLET_DELETE)
    del receipt["signing_policy_snapshot"]
    legacy = service._tenant_payload(receipt)
    self.assertFalse([key for key in legacy if key.startswith("signing_policy")])
    self.assertEqual((tenant_signing_policy(legacy)["policy"], tenant_signing_policy(legacy)["revision"]), (NODE, 0))


class TestApplyDefault(PolicyCase):
  def setUp(self):
    super().setUp()
    self.second = self.prepare("second")      # prepared, inactive
    self.third = self.prepare("third")
    self.ok(self.set({"tenant_delete": "user_wallet"}, 0, tenant=self.third))  # already equals the default below
    self.ok(self.set_default({"tenant_delete": "user_wallet"}, 0))
    self.audit_cursor = self.last_seq()

  def apply(self, revision=1):
    return self.plugin.apply_signing_policy_default(self.sta, revision)

  def test_every_record_is_written_with_one_decision_each_and_an_equal_one_is_left_alone(self):
    result = self.ok(self.apply())
    self.assertEqual(result["default_revision"], 1)
    self.assertEqual(UUID(result["batch_id"]).version, 4)
    self.assertEqual((sorted(result["applied"]), result["unchanged"], result["skipped"], result["failed"],
                      result["unconfirmed"]), (sorted([self.tenant, self.second]), [self.third], [], [], []))
    for tenant_id in (self.tenant, self.second):
      policy = self.ok(self.plugin.get_signing_policy(self.sta, tenant_id))
      self.assertEqual((policy["policy"], policy["revision"], policy["changed_by"]), (WALLET_DELETE, 1, "creator"))
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, self.third))["revision"], 1)  # not bumped
    decisions = self.entries(action="signing_policy_changed")
    self.assertEqual(sorted(entry["tenant_id"] for entry in decisions), sorted([self.tenant, self.second]))
    self.assertEqual(len({entry["request_id"] for entry in decisions}), 2)
    for entry in decisions:
      self.assertEqual(entry["payload_hash"], payload_digest({
        "before": NODE, "after": WALLET_DELETE, "revision": 1, "batch_id": result["batch_id"],
        "source": "apply_default", "default_revision": 1}))
      self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, entry["tenant_id"]))[
        "signing_policy_changed_request_id"], entry["request_id"])

  def test_a_repeated_click_changes_nothing_and_a_stale_default_is_refused(self):
    self.ok(self.apply())
    seq, writes = self.last_seq(), len(self.storage.writes)
    again = self.ok(self.apply())
    self.assertEqual((again["applied"], sorted(again["unchanged"])), ([], sorted([self.tenant, self.second, self.third])))
    self.assertEqual((self.last_seq(), len(self.storage.writes)), (seq, writes))
    stale = self.apply(0)
    self.refused(stale, 409, "signing_policy_default_changed")
    self.assertEqual(stale["current_revision"], 1)

  def test_a_deleting_tenant_is_skipped_and_an_onboarding_draft_is_not_touched(self):
    self.change_row(self.second, active=False, deleting={"by": "creator", "at": "t", "deleted_refs": []})
    result = self.ok(self.apply())
    self.assertEqual((result["skipped"], result["applied"]), ([self.second], [self.tenant]))
    self.assertEqual([entry["tenant_id"] for entry in self.entries(action="signing_policy_changed")], [self.tenant])

  def test_an_append_failure_for_one_tenant_is_its_unconfirmed_and_the_answer_stays_200(self):
    real = self.plugin._log_audit_event
    victim = max(self.tenant, self.second)  # applied last, after the other one's result is in

    def append(event, details, **kwargs):
      if event == "signing_policy_changed" and details["tenant_id"] == victim:
        raise AuditStoreError("down")
      return real(event, details, **kwargs)
    with patch.object(self.plugin, "_log_audit_event", append):
      result = self.ok(self.apply())
    other = min(self.tenant, self.second)
    self.assertEqual((result["applied"], result["unconfirmed"]), ([other], [victim]))
    self.assertEqual(self.ok(self.plugin.get_signing_policy(self.sta, victim))["revision"], 0)  # nothing written
    # The retry gives the unconfirmed tenant a new decision.
    retried = self.ok(self.apply())
    self.assertEqual((retried["applied"], sorted(retried["unchanged"])), ([victim], sorted([other, self.third])))

  def test_one_corrupt_tenant_row_is_that_tenants_failure_and_the_rest_go_on(self):
    self.change_row(self.second, schemaVersion=2)  # a row the store validator refuses
    result = self.ok(self.apply())
    self.assertEqual((result["applied"], result["failed"], result["unconfirmed"]),
                     ([self.tenant], [{"tenant_id": self.second, "error": "unavailable"}], []))
    self.assertEqual([entry["tenant_id"] for entry in self.entries(action="signing_policy_changed")], [self.tenant])

  def test_a_bad_field_id_or_a_non_tenant_object_is_that_rows_failure_and_a_foundation_projection_is_skipped(self):
    def stored(key, value):
      self.storage.data[(TENANCY_HKEY, key)] = value
    stored('["tenant", "deployment", "spaced"]', {"x": 1})   # not the canonical field
    stored('["tenant","deployment","  "]', {"x": 1})         # a blank id
    stored('["tenant","deployment","empty"]', {})            # an empty object under a valid key
    stored('["tenant","deployment","alien"]', {"secret": 1})  # a non-tenant object
    stored('["tenant","deployment","found"]', {              # a real foundation projection
      "schemaVersion": 1, "namespace": "deployment", "tenant_id": "found", "active": True, "allow_pentester": False})
    result = self.ok(self.apply())
    self.assertEqual(sorted(result["applied"]), sorted([self.tenant, self.second]))  # the good rows go on
    self.assertEqual(sorted(entry["tenant_id"] for entry in result["failed"]), ["  ", "alien", "empty", "spaced"])
    self.assertNotIn("found", [entry["tenant_id"] for entry in result["failed"]])

  def test_a_corrupt_key_naming_a_tenant_with_a_valid_row_is_not_also_failed(self):
    self.storage.data[(TENANCY_HKEY, f'["tenant", "deployment", "{self.tenant}"]')] = {"x": 1}  # noncanonical duplicate
    result = self.ok(self.apply())
    self.assertEqual(sorted(result["applied"]), sorted([self.tenant, self.second]))
    self.assertEqual(result["failed"], [])

  def test_a_write_that_did_not_commit_is_failed_with_a_linked_entry_and_a_retry_uses_a_new_request_id(self):
    real_put = CstoreTenantAdministrationStore.put

    def put(store, kind, *ids, record):
      if kind == "tenant" and ids[0] == self.second:
        raise TenantStoreError("down")
      return real_put(store, kind, *ids, record=record)
    with patch.object(CstoreTenantAdministrationStore, "put", put):
      result = self.ok(self.apply())
    self.assertEqual((result["applied"], result["failed"]), ([self.tenant], [{"tenant_id": self.second, "error": "write_failed"}]))
    decision, = [e for e in self.entries(tenant_id=self.second) if e["action"] == "signing_policy_changed"]
    failed, = [e for e in self.entries(tenant_id=self.second) if e["action"] == "signing_policy_changed_failed"]
    self.assertEqual((failed["ref_seq"], failed["outcome"]), (decision["seq"], "failed"))
    self.assertNotEqual(failed["request_id"], decision["request_id"])
    self.ok(self.apply())
    retry, = [e for e in self.entries(tenant_id=self.second)
              if e["action"] == "signing_policy_changed" and e["seq"] != decision["seq"]]
    self.assertNotEqual(retry["request_id"], decision["request_id"])

  def test_a_write_that_throws_after_committing_is_applied_only_on_the_exact_expected_record(self):
    real_put = CstoreTenantAdministrationStore.put

    def commit_then_throw(store, kind, *ids, record):
      real_put(store, kind, *ids, record=record)
      raise TenantStoreError("read-back failed")
    with patch.object(CstoreTenantAdministrationStore, "put", commit_then_throw):
      result = self.ok(self.apply())
    self.assertEqual((sorted(result["applied"]), result["failed"], result["unconfirmed"]),
                     (sorted([self.tenant, self.second]), [], []))
    self.assertEqual(self.entries(action="signing_policy_changed_failed"), [])

  def test_the_same_map_with_another_attribution_or_an_unreadable_record_is_unconfirmed(self):
    real_put = CstoreTenantAdministrationStore.put

    def other_session(store, kind, *ids, record):
      # Another session wrote the same map first, with its own decision id.
      real_put(store, kind, *ids, record={**record, "signing_policy_changed_request_id": str(uuid4()),
                                          "signing_policy_changed_by": "other-sta"})
      raise TenantStoreError("down")
    with patch.object(CstoreTenantAdministrationStore, "put", other_session):
      result = self.ok(self.apply())
    self.assertEqual((result["applied"], sorted(result["unconfirmed"])), ([], sorted([self.tenant, self.second])))
    self.assertEqual(self.entries(action="signing_policy_changed_failed"), [])

  def test_an_unreadable_record_after_a_throw_is_unconfirmed_and_appends_nothing_more(self):
    real_get = CstoreTenantAdministrationStore.get
    armed = []

    def put(store, kind, *ids, record):
      armed.append(1)
      raise TenantStoreError("down")

    def get(store, kind, *ids):
      if armed and kind == "tenant":
        raise TenantStoreError("unreadable")
      return real_get(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "put", put), \
         patch.object(CstoreTenantAdministrationStore, "get", get):
      result = self.ok(self.apply())
    self.assertEqual((result["applied"], result["failed"], sorted(result["unconfirmed"])),
                     ([], [], sorted([self.tenant, self.second])))
    self.assertEqual(self.entries(action="signing_policy_changed_failed"), [])


if __name__ == "__main__":
  unittest.main()
