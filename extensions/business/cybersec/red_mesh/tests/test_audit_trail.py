"""Deployment audit chain storage and read isolation."""
from collections import deque
from contextlib import nullcontext
import hashlib
import json
from unittest.mock import patch
from uuid import uuid4

import pytest

from extensions.business.cybersec.red_mesh.tenancy.audit import entry_hash, new_body
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditRequestConflict, AuditStoreError, TenantStoreError


class MemoryOwner:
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
    return [key for store, key in self.fields if store == hkey]

  def chainstore_hgetall(self, *, hkey):
    return {key: value for (store, key), value in self.fields.items() if store == hkey}


@pytest.fixture
def owner():
  return MemoryOwner()


def body(tenant="tenant-x", request=None):
  return new_body(tenant_id=tenant, actor={"account_id": "alice", "role": "tenant_admin", "source": "api"},
                  action="settings_changed", object_kind="tenant", object_id=tenant or "deployment",
                  **({"requested_id": request} if request is not None else {}))


def test_round_trip_restart_chain_order_and_idempotency(owner):
  store = CstoreAuditStore(owner, "namespace")
  requested = str(uuid4())
  first = store.append(body(request=requested))
  assert store.append(body(request=requested)) == first
  second = store.append(body())
  reread = CstoreAuditStore(owner, "namespace").list(tenant_id="tenant-x")
  assert reread["entries"] == [first, second]
  assert [entry["seq"] for entry in reread["entries"]] == [1, 2]
  assert first["prev_hash"] is None and second["prev_hash"] == first["entry_hash"]
  for entry in reread["entries"]:
    assert entry_hash({key: value for key, value in entry.items() if key not in ("prev_hash", "entry_hash")},
                      entry["prev_hash"]) == entry["entry_hash"]
  assert not hasattr(store, "delete") and not hasattr(store, "update")


def test_true_hit_writes_nothing_and_mismatch_or_failed_reference_refuses(owner):
  store = CstoreAuditStore(owner, "namespace")
  requested = str(uuid4())
  first = store.append(body(request=requested))
  snapshot = dict(owner.fields)
  assert store.append(body(request=requested)) == first
  assert owner.fields == snapshot
  changed = body(request=requested)
  changed["payload_hash"] = "1" * 64
  with pytest.raises(AuditRequestConflict):
    store.append(changed)
  failed = body(request=str(uuid4()))
  failed.update(action="settings_changed_failed", outcome="failed", ref_seq=first["seq"])
  store.append(failed)
  with pytest.raises(AuditStoreError, match="request conflict"):
    store.append(body(request=requested))


def test_same_action_hashes_change_parameters_and_omits_secret_fields(owner):
  plugin, _ = plugin_fixture(owner)
  first = plugin._log_audit_event("settings_changed", {
    "tenant_id": "tenant-x", "actor": "alice",
    "change_payload": {"enabled": True, "password": "first-secret"}})
  second = plugin._log_audit_event("settings_changed", {
    "tenant_id": "tenant-x", "actor": "alice",
    "change_payload": {"enabled": False, "password": "second-secret"}})
  third = plugin._log_audit_event("settings_changed", {
    "tenant_id": "tenant-x", "actor": "alice",
    "change_payload": {"enabled": True, "password": "different-secret"}})
  assert first["payload_hash"] != second["payload_hash"]
  assert first["payload_hash"] == third["payload_hash"]


def _unlinked(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = store.append(body())
  wrong = body("tenant-y")
  orphan = {**wrong, "seq": 2, "chain_id": "namespace", "node": "node-1", "prev_hash": "f" * 64}
  orphan["entry_hash"] = entry_hash({key: value for key, value in orphan.items() if key != "prev_hash"},
                                     orphan["prev_hash"])
  owner.fields[(store.chain_key, "000000000002")] = orphan
  return store, first, orphan


def test_repair_quarantines_only_unlinked_slot_then_appends_repair(owner):
  store, first, orphan = _unlinked(owner)
  repaired = store.repair({"account_id": "admin", "role": "super_tenant_admin", "source": "api"})
  assert repaired["seq"] == 2 and repaired["action"] == "audit_chain_repaired"
  assert repaired["prev_hash"] == first["entry_hash"]
  assert repaired["quarantined_entry_hash"] == orphan["entry_hash"]
  assert store.list_quarantine() == [orphan]
  assert store._entry(2) == repaired


def test_repair_never_moves_linked_next_slot(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = store.append(body())
  linked = {**body("tenant-y"), "seq": 2, "chain_id": "namespace", "node": "node-1",
            "prev_hash": first["entry_hash"]}
  linked["entry_hash"] = entry_hash({key: value for key, value in linked.items() if key != "prev_hash"},
                                    linked["prev_hash"])
  owner.fields[(store.chain_key, "000000000002")] = linked
  with pytest.raises(AuditStoreError, match="audit_chain_conflict"):
    store.repair({"account_id": "admin", "role": "super_tenant_admin", "source": "api"})
  assert store._entry(2) == linked
  assert store.list_quarantine() == []


def test_repair_restores_only_when_head_names_quarantined_entry(owner):
  store, _first, orphan = _unlinked(owner)
  original = owner.chainstore_hset

  def race(*, hkey, key, value):
    result = original(hkey=hkey, key=key, value=value)
    if hkey == store.chain_key and key == "000000000002" and value is None:
      owner.fields[(store.chain_key, "head")] = {"seq": 2, "entry_hash": orphan["entry_hash"]}
    return result

  owner.chainstore_hset = race
  assert store.repair({"account_id": "admin", "role": "super_tenant_admin", "source": "api"}) is None
  assert store._entry(2) == orphan
  assert store.list_quarantine() == [orphan]


def test_repair_stops_when_another_node_appended_linked_entry(owner):
  store, first, orphan = _unlinked(owner)
  linked = {**body("tenant-z"), "seq": 2, "chain_id": "namespace", "node": "node-1",
            "prev_hash": first["entry_hash"]}
  linked["entry_hash"] = entry_hash({key: value for key, value in linked.items() if key != "prev_hash"},
                                    linked["prev_hash"])
  original = owner.chainstore_hset

  def race(*, hkey, key, value):
    result = original(hkey=hkey, key=key, value=value)
    if hkey == store.chain_key and key == "000000000002" and value is None:
      owner.fields[(store.chain_key, key)] = linked
      owner.fields[(store.chain_key, "head")] = {"seq": 2, "entry_hash": linked["entry_hash"]}
    return result

  owner.chainstore_hset = race
  assert store.repair({"account_id": "admin", "role": "super_tenant_admin", "source": "api"}) is None
  assert store._entry(2) == linked
  assert store.list_quarantine() == [orphan]


def test_repair_conflicting_reread_fails_closed(owner):
  store, _first, _orphan = _unlinked(owner)
  original = owner.chainstore_hset

  def race(*, hkey, key, value):
    result = original(hkey=hkey, key=key, value=value)
    if hkey == store.chain_key and key == "000000000002" and value is None:
      owner.fields[(store.chain_key, "head")] = {"seq": 2, "entry_hash": "0" * 64}
    return result

  owner.chainstore_hset = race
  with pytest.raises(AuditStoreError, match="audit_chain_conflict"):
    store.repair({"account_id": "admin", "role": "super_tenant_admin", "source": "api"})


def test_hash_uses_raw_digest_bytes_and_canonical_utf8():
  value = new_body(tenant_id=None,
                   actor={"account_id": "alice", "role": "tenant_admin", "source": "api"},
                   action="settings_changed", object_kind="tenant", object_id="tenant-x",
                   requested_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", occurred_at=100)
  value.update({"seq": 1, "chain_id": "namespace", "node": "node-1"})
  encoded = ('{"action":"settings_changed","actor":{"account_id":"alice",'
             '"role":"tenant_admin","source":"api"},"chain_id":"namespace",'
             '"node":"node-1","object":{"id":"tenant-x","kind":"tenant"},'
             '"occurred_at":100,"outcome":"allowed","payload_hash":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",'
             '"request_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","seq":1,"tenant_id":null}')
  expected = hashlib.sha256(bytes(32) + hashlib.sha256(encoded.encode("utf-8")).digest()).hexdigest()
  assert entry_hash(value, None) == expected


def test_payload_hash_omits_secret_fields_and_uses_utf8():
  base = dict(tenant_id=None, actor={"account_id": "alice", "role": "tenant_admin", "source": "api"},
              action="settings_changed", object_kind="tenant", object_id="tenant-x")
  first = new_body(**base, payload={"label": "café", "password": "hidden", "nested": {"token": "old"}})
  second = new_body(**base, payload={"label": "café", "password": "different", "nested": {"token": "new"}})
  expected = hashlib.sha256('{"label":"café","nested":{}}'.encode("utf-8")).hexdigest()
  assert first["payload_hash"] == second["payload_hash"] == expected


def test_orphan_adoption_repairs_indexes(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = store.append(body())
  orphan_body = body("tenant-y")
  orphan = {**orphan_body, "seq": 2, "chain_id": "namespace", "node": "node-1",
            "prev_hash": first["entry_hash"]}
  orphan["entry_hash"] = entry_hash({key: value for key, value in orphan.items() if key != "prev_hash"},
                                      first["entry_hash"])
  owner.fields[(store.chain_key, "000000000002")] = orphan
  assert store.append(body())["seq"] == 3
  assert store.list(tenant_id="tenant-y")["entries"] == [orphan]
  assert store.append(orphan_body) == orphan


def test_tenant_index_filters_and_rejects_mismatch(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = store.append(body("tenant-x"))
  store.append(body("tenant-y"))
  store.append(body(None))
  owner.fields[(store._tenant_key("tenant-x"), "000000000002")] = 2
  assert store.list(tenant_id="tenant-x")["entries"] == [first]
  assert len(store.list()["entries"]) == 3
  assert store.list(tenant_id="tenant-z")["entries"] == []


def test_list_filters_and_pages_by_sequence(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = body()
  first["occurred_at"] = 100
  second = body()
  second["occurred_at"] = 200
  third = body()
  third["occurred_at"] = 300
  for item in (first, second, third):
    store.append(item)
  page = store.list(tenant_id="tenant-x", actor="alice", action="settings_changed",
                    from_ms=100, to_ms=300, limit=1)
  assert [entry["seq"] for entry in page["entries"]] == [1]
  assert page["next_cursor"] == 1
  assert [entry["seq"] for entry in store.list(cursor=page["next_cursor"], limit=2)["entries"]] == [2, 3]
  assert [entry["seq"] for entry in store.list(from_ms=200, to_ms=200)["entries"]] == [2]


def test_invalid_request_and_tamper_fail(owner):
  store = CstoreAuditStore(owner, "namespace")
  with pytest.raises(AuditStoreError, match="request id"):
    body(request="not-a-uuid")
  with pytest.raises(AuditStoreError, match="request id"):
    body(request="")
  store.append(body())
  owner.fields[(store.chain_key, "000000000001")]["action"] = "policy_changed"
  with pytest.raises(AuditStoreError, match="hash mismatch"):
    store.list()


def test_unlinked_orphan_fails_closed(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = store.append(body())
  owner.fields[(store.chain_key, "000000000002")] = {**first, "seq": 2}
  with pytest.raises(AuditStoreError):
    store.append(body())


def test_head_readback_retries_once_then_fails_closed(owner):
  store = CstoreAuditStore(owner, "namespace")
  original = owner.chainstore_hget
  failed = False

  def one_bad_head(*, hkey, key):
    nonlocal failed
    if key == "head" and not failed and (hkey, key) in owner.fields:
      failed = True
      return {"seq": 99, "entry_hash": "0" * 64}
    return original(hkey=hkey, key=key)

  owner.chainstore_hget = one_bad_head
  assert store.append(body())["seq"] == 1
  assert failed
  owner.chainstore_hget = lambda *, hkey, key: ({"seq": 99, "entry_hash": "0" * 64}
                                               if key == "head" and (hkey, key) in owner.fields
                                               else original(hkey=hkey, key=key))
  with pytest.raises(AuditStoreError):
    store.append(body())


def plugin_fixture(owner):
  from extensions.business.cybersec.red_mesh.tests.conftest import mock_plugin_modules
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  plugin = object.__new__(PentesterApi01Plugin)
  plugin._stream_id = "namespace"
  plugin.cfg_instance_id = owner.cfg_instance_id
  plugin.ee_addr = owner.ee_addr
  plugin.ee_id = "node-one"
  plugin._audit_log = deque(maxlen=1000)
  plugin.time = lambda: 1.0
  plugin.json_dumps = json.dumps
  plugin.P = lambda *_args, **_kwargs: None
  plugin.chainstore_hget = owner.chainstore_hget
  plugin.chainstore_hset = owner.chainstore_hset
  plugin.chainstore_hkeys = owner.chainstore_hkeys
  plugin.chainstore_hgetall = owner.chainstore_hgetall
  return plugin, PentesterApi01Plugin


def test_plugin_sink_excludes_body_and_identifiers(owner):
  plugin, _ = plugin_fixture(owner)
  from extensions.business.cybersec.red_mesh.worker.service.common import (
    _SSH_DEFAULT_CREDS, _FTP_DEFAULT_CREDS, _TELNET_DEFAULT_CREDS)
  defaults = sorted({value for pair in (_SSH_DEFAULT_CREDS + _FTP_DEFAULT_CREDS + _TELNET_DEFAULT_CREDS)
                     for value in pair})
  plugin._log_audit_event("document_uploaded", {
    "tenant_id": "tenant-x", "document_id": "doc-1", "actor": "alice",
    "content_b64": "secret-document-body", "email": "alice@example.org",
    "default_credentials": defaults})
  stored = CstoreAuditStore(owner, "namespace").list()["entries"]
  assert len(stored) == 1
  assert stored[0]["actor"]["account_id"] == "alice"
  assert "secret-document-body" not in repr(stored)
  assert "alice@example.org" not in repr(stored)
  assert not any(value in repr(stored) for value in defaults)


def test_job_event_uses_stored_tenant_binding(owner):
  plugin, Plugin = plugin_fixture(owner)
  repository = type("Jobs", (), {"get_job": lambda self, _job_id: {
    "execution_binding": {"namespace": "namespace", "tenant_id": "tenant-x"}}})()
  with patch.object(Plugin, "_get_job_state_repository", return_value=repository):
    plugin._log_audit_event("scan_completed", {"job_id": "job-1"})
  assert CstoreAuditStore(owner, "namespace").list(tenant_id="tenant-x")["entries"][0]["action"] == "scan_completed"


def test_admin_change_proceeds_when_append_fails_but_a_required_event_still_raises(owner):
  # RM-308 ruling: the admin decision append is fail-open (was 404 and no change).
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, _ = plugin_fixture(owner)
  account = AccountView("alice", True, tenant_memberships=(TenantMembership("super_pentester", "tenant-x"),))

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, _account: account})()
    changed = False

    def authorize_tenant_for_account(self, account, tenant_id, operation):
      assert tenant_id == "tenant-x" and operation == "allow_pentester:update"
      return {"active": True, "allow_pentester": False}, account

    def update_tenant_allow_pentester(self, actor, tenant_id, allow_pentester, before_change):
      before_change()
      self.changed = True
      return {"success": True}

  service = Service()
  plugin._execution_service = lambda: service
  plugin.chainstore_hset = lambda **_kwargs: False
  result = plugin.update_tenant_allow_pentester({"account_id": "alice"}, "tenant-x", True)
  assert result == {"success": True} and service.changed
  assert plugin._log_audit_event("unlisted_change", {"actor": "alice"}) is None
  assert plugin._log_audit_event("login_succeeded", {"actor": "alice"}, required=False) is None


def test_export_read_continues_when_append_fails(owner):
  plugin, Plugin = plugin_fixture(owner)
  plugin.chainstore_hset = lambda **_kwargs: False
  with patch.object(Plugin, "_admitted_snapshot", return_value=({"job_id": "job-1"}, "tenant")):
    result = plugin._read_operation({"account_id": "alice"}, "tenant-x",
                                    lambda _job, _mode: {"artifact": "report"},
                                    job_id="job-1", audit_action="report_exported")
  assert result == {"artifact": "report"}


def test_tenant_activation_proceeds_when_decision_cannot_be_recorded(owner):
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, _ = plugin_fixture(owner)
  admin = AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),))

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, _account: admin})()
    activated = False

    def activate_tenant(self, actor, request_id, before_change):
      before_change()
      self.activated = True
      return {"success": True}

  service = Service()
  plugin._execution_service = lambda: service
  plugin.chainstore_hset = lambda **_kwargs: False
  result = plugin.activate_tenant({"account_id": "admin"}, str(uuid4()))
  assert result == {"success": True} and service.activated


def test_access_change_proceeds_when_append_fails(owner):
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, _ = plugin_fixture(owner)
  admin = AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),))

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, _account: admin})()
    changed = False

    def set_compliance_reviewer(self, actor, account_id, enabled, before_change):
      before_change()
      self.changed = True
      return {"success": True, "data": {"dropped": [], "profile": {}}}

  service = Service()
  plugin._execution_service = lambda: service
  plugin.chainstore_hset = lambda **_kwargs: False
  result = plugin.set_compliance_reviewer({"account_id": "admin"}, "reviewer", True)
  assert result["success"] is True and service.changed


@pytest.mark.parametrize("operation", ("tasks:stop", "jobs:purge", "findings:triage"))
def test_effects_proceed_when_the_audit_append_fails(operation, owner):
  plugin, Plugin = plugin_fixture(owner)
  plugin.chainstore_hset = lambda **_kwargs: False
  changed = []
  def validated_write(_job, _mode, ledger):
    ledger.checkpoint()
    changed.append(True)
    return {"status": "success"}

  with patch.object(Plugin, "_admitted_snapshot", return_value=({"job_id": "job-1"}, "tenant_bound")):
    result = plugin._effect_operation({"account_id": "alice"}, "tenant-x",
      validated_write, job_id="job-1", operation=operation)
  assert result == {"status": "success"} and changed == [True]  # RM-308: a missed decision never refuses


def test_failed_effect_writes_a_referenced_failure_with_new_request_id(owner):
  plugin, Plugin = plugin_fixture(owner)

  def fail(*_args):
    raise RuntimeError("write failed")

  with patch.object(Plugin, "_admitted_snapshot", return_value=({"job_id": "job-1"}, "tenant_bound")):
    plugin._effect_operation({"account_id": "alice"}, "tenant-x", fail,
                             job_id="job-1", operation="tasks:stop")
  entries = CstoreAuditStore(owner, "namespace").list()["entries"]
  assert [entry["action"] for entry in entries] == ["scan_stopped", "scan_stopped_failed"]
  assert entries[1]["ref_seq"] == entries[0]["seq"]
  assert entries[1]["request_id"] != entries[0]["request_id"]


def test_review_append_failure_does_not_refuse_the_mutation(owner):
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, Plugin = plugin_fixture(owner)
  plugin.chainstore_hset = lambda **_kwargs: False
  account = AccountView("alice", True, tenant_memberships=(TenantMembership("tenant_admin", "tenant-x"),))

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, _account: account})()

  changed = []
  def validated_review(_job, ledger, _account):
    ledger.checkpoint()
    changed.append(True)
    return {"status": "success"}

  with patch.object(Plugin, "_admitted_snapshot", return_value=({"job_id": "job-1"}, "tenant_bound")), \
       patch.object(Plugin, "_execution_service", return_value=Service()):
    result = plugin._review_operation({"account_id": "alice"}, "tenant-x", "job-1",
      validated_review, audit_at_checkpoint=True)
  assert changed == [True] and result.get("status") == "success"  # RM-308: a missed decision never refuses
  assert plugin._audit_store().list()["entries"] == []


def test_typed_review_and_triage_refusals_do_not_append_decisions(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  plugin, Plugin = plugin_fixture(owner)
  actor = {"account_id": "alice"}
  account = AccountView("alice", True)
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda _key: account))
  denial = {"success": False, "error": "conflict", "status_code": 409}
  with patch.object(Plugin, "_admitted_snapshot", return_value=({}, "tenant_bound")), \
       patch.object(Plugin, "_execution_service", return_value=service):
    assert plugin._review_operation(actor, "tenant-x", "job-1", lambda *_: denial, audit_at_checkpoint=True) == denial
    assert plugin._effect_operation(actor, "tenant-x", lambda *_: denial, job_id="job-1",
                                    operation="findings:triage") == denial
  assert plugin._audit_store().list()["entries"] == []


def test_report_endpoint_keeps_invalid_revision_before_any_review_decision(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  plugin, Plugin = plugin_fixture(owner)
  account = AccountView("alice", True)
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda _: account), reviewer_snapshot=lambda _: {},
                              signing_mode=lambda *_: "node")
  with patch.object(Plugin, "_admitted_snapshot", return_value=({}, "tenant_bound")), \
       patch.object(Plugin, "_execution_service", return_value=service):
    result = plugin.approve_report("job-1", expected_review_revision=-1,
                                   request_actor={"account_id": "alice"}, tenant_id="tenant-x")
  assert result["error_code"] == "review_revision_conflict"
  assert plugin._audit_store().list()["entries"] == []


def test_stale_rulebook_draft_preserves_revision_and_decision_chain():
  from .audit_fixtures import audited_read_endpoint_fixture
  from .read_endpoint_fixtures import as_reviewer

  profile_id = "nis2.eu_baseline.v1"
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = as_reviewer(fixture, "super_pentester")
    repo = fixture.owner._get_job_state_repository()
    draft = repo.put_rulebook_review({"job_id": "job-1", "profile_id": profile_id,
                                      "review_revision": 2, "note": "prior review"})
    result = fixture.Plugin.save_rulebook_review_draft(fixture.owner, "job-1",
      profile_id=profile_id, answers={}, note="stale edit", expected_review_revision=1,
      request_actor=fixture.actor, tenant_id=tenant_id)
    assert result["error_code"] == "review_revision_conflict"
    assert repo.get_rulebook_review("job-1", profile_id) == draft
    assert repo.get_rulebook_review_audit("job-1", profile_id) == []
    assert fixture.owner._audit_store().list()["entries"] == []


def test_rulebook_draft_proceeds_without_a_decision_and_decides_before_write_when_healthy():
  from .audit_fixtures import audited_read_endpoint_fixture
  from .read_endpoint_fixtures import as_reviewer

  profile_id = "nis2.eu_baseline.v1"
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = as_reviewer(fixture, "super_pentester")
    repo = fixture.owner._get_job_state_repository()
    fixture.owner._get_job_from_cstore = repo.get_job
    def save(revision):
      return fixture.Plugin.save_rulebook_review_draft(fixture.owner, "job-1", profile_id=profile_id,
        answers={}, expected_review_revision=revision, request_actor=fixture.actor, tenant_id=tenant_id)

    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("fixture refusal")):
      assert save(0)["status"] == "ok"  # RM-308: the draft is written without a decision
    assert repo.get_rulebook_review("job-1", profile_id)["review_revision"] == 1
    assert fixture.owner._audit_store().list()["entries"] == []

    assert save(1)["status"] == "ok"
    assert repo.get_rulebook_review("job-1", profile_id)["review_revision"] == 2
    assert [row["action"] for row in fixture.owner._audit_store().list()["entries"]] == [
      "review_decision", "rulebook_review_draft_saved"]
    assert fixture.owner._audit_store().list()["entries"][-1]["actor"]["account_id"] == fixture.actor["account_id"]


def test_required_launch_decision_at_writer_refuses_unavailable_store(owner):
  plugin, _ = plugin_fixture(owner)
  plugin.chainstore_hset = lambda **_kwargs: False
  with pytest.raises(AuditStoreError):
    plugin._log_audit_event("scan_launched", {"job_id": "fixture", "tenant_id": "tenant-x"}, required=True)
  assert plugin._audit_store().list()["entries"] == []


def test_pre_admission_launch_refusal_never_calls_execution(owner):
  plugin, Plugin = plugin_fixture(owner)
  denial = {"success": False, "error": "not_found", "status_code": 404}
  with patch.object(Plugin, "_admit_execution", return_value=(None, None, denial)), \
       patch(Plugin.__module__ + ".launch_network_scan", side_effect=AssertionError("execution reached")) as execution:
    assert plugin.launch_network_scan(actor={"account_id": "fixture"}, tenant_id="fixture") == denial
    execution.assert_not_called()
  assert plugin._audit_store().list()["entries"] == []


def test_stop_all_stops_the_job_when_the_audit_append_fails(owner):
  # RM-308: the stop is the safe action; a missed audit entry never keeps a job running.
  from extensions.business.cybersec.red_mesh.services import finalization
  plugin, Plugin = plugin_fixture(owner)
  with patch.object(Plugin, "_get_job_state_repository") as jobs, \
       patch.object(finalization, "stop_monitoring", return_value={"success": True}) as stop:
    jobs.return_value.get_job.return_value = {"execution_binding": {"namespace": "namespace", "tenant_id": "fixture"}}
    plugin.chainstore_hset = lambda **_kwargs: False
    assert finalization.stop_for_stop_all(plugin, {"job_id": "fixture"}, {"generation": 2, "stop_all_at": 1}) is True
    stop.assert_called_once()
  assert plugin._audit_store().list()["entries"] == []


def test_framework_review_append_failure_does_not_refuse_the_mutation(owner):
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, Plugin = plugin_fixture(owner)
  plugin.chainstore_hset = lambda **_kwargs: False
  account = AccountView("alice", True, tenant_memberships=(TenantMembership("tenant_admin", "tenant-x"),))

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, _account: account})()
    changed = False

    def authorize_tenant_for_account(self, account, tenant_id, operation):
      assert tenant_id == "tenant-x" and operation == "compliance_assessments:review"

    def mutate_framework_assessment_review(self, *args, **kwargs):
      kwargs["before_change"]()
      self.changed = True
      return {"success": True}

  service = Service()
  with patch.object(Plugin, "_execution_service", return_value=service), \
       patch.object(Plugin, "_framework_assessment_artifact", return_value={"success": True,
         "data": {"snapshot": {}}}):
    result = plugin.mutate_framework_assessment_review({"account_id": "alice"}, "tenant-x", "pack-1",
      revision=1, action="approve", expected_review_revision=1, request_id=str(uuid4()))
  assert result == {"success": True} and service.changed  # RM-308: a missed decision never refuses
  assert plugin._audit_store().list()["entries"] == []


def test_delete_tenant_proceeds_when_audit_is_unavailable(owner):
  plugin, Plugin = plugin_fixture(owner)

  class Service:
    marked = False

    from extensions.business.cybersec.red_mesh.tenancy.administration import _endpoint

    def signing_mode(self, tenant_id, action_type):
      return "node"

    @_endpoint
    def begin_tenant_delete(self, actor, tenant_id, mark=False, before_change=None, after_mark=None):
      if mark:
        before_change()
        self.marked = True
        after_mark()
      return {"accountId": "admin", "marked": self.marked}

  service = Service()
  plugin._execution_service = lambda: service
  plugin.chainstore_hset = lambda **_kwargs: False
  with patch.object(Plugin, "_tenant_job_ids", return_value=[]), \
       patch.object(Plugin, "_delete_marked_tenant", return_value={"success": True}) as deleted:
    result = plugin.delete_tenant({"account_id": "admin"}, "tenant-x")
  assert result == {"success": True} and service.marked  # RM-308: a missed decision never refuses
  deleted.assert_called_once()
  assert plugin._audit_store().list()["entries"] == []


def test_engagement_endpoint_retry_after_failed_decision_is_generic_and_writes_nothing(owner):
  plugin, _ = plugin_fixture(owner)
  request = str(uuid4())

  class Service:
    calls = 0

    def authorize_engagement_create(self, *args, **kwargs):
      return {"success": True, "data": {"accountId": "alice"}}

    def create_engagement(self, *args, before_change, **kwargs):
      before_change()
      self.calls += 1
      return {"success": False, "error": "unavailable", "status_code": 503}

  service = Service()
  plugin._execution_service = lambda: service
  arguments = {"actor": {"account_id": "alice"}, "tenant_id": "tenant-x",
               "request_id": request, "display_name": "Test", "valid_from": "2026-12-01",
               "valid_until": "2026-12-02", "context": {}, "assets": []}
  first = plugin.create_engagement(**arguments)
  entries = CstoreAuditStore(owner, "namespace").list(tenant_id="tenant-x")["entries"]
  assert first["status_code"] == 503 and service.calls == 1
  assert [entry["action"] for entry in entries] == ["engagement_created", "engagement_created_failed"]
  assert entries[1]["ref_seq"] == entries[0]["seq"]
  before = dict(owner.fields)
  retry = plugin.create_engagement(**arguments)
  assert retry == {"success": False, "error": "not_found", "status_code": 404}
  assert service.calls == 1 and owner.fields == before


def test_list_endpoint_admin_and_tenant_authority(owner):
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, Plugin = plugin_fixture(owner)
  CstoreAuditStore(owner, "namespace").append(body("tenant-x"))
  CstoreAuditStore(owner, "namespace").append(body(None))
  accounts = {
    "alice": AccountView("alice", True, tenant_memberships=(TenantMembership("tenant_admin", "tenant-x"),)),
    "admin": AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)),
  }

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, account: accounts.get(account)})()

    def authorize_tenant_for_account(self, account, tenant_id, operation):
      assert operation == "audit:view"
      if tenant_id != "tenant-x":
        from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
        raise AdministrationDenied(404, "not_found")

  with patch.object(Plugin, "_execution_service", return_value=Service()):
    assert len(plugin.list_audit_events({"account_id": "admin"})["data"]["entries"]) == 2
    assert len(plugin.list_audit_events({"account_id": "alice"}, tenant_id="tenant-x")["data"]["entries"]) == 1
    assert plugin.list_audit_events({"account_id": "alice"})["status_code"] == 404
    assert plugin.list_audit_events({"account_id": "alice"}, tenant_id="tenant-y")["status_code"] == 404


def test_repair_and_quarantine_endpoints_require_full_portfolio_admin(owner):
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, Plugin = plugin_fixture(owner)
  store, _first, orphan = _unlinked(owner)
  accounts = {
    "alice": AccountView("alice", True, tenant_memberships=(TenantMembership("tenant_admin", "tenant-x"),)),
    "admin": AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)),
  }

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, account: accounts.get(account)})()

  with patch.object(Plugin, "_execution_service", return_value=Service()):
    denial = {"success": False, "error": "not_found", "status_code": 404}
    assert plugin.repair_audit_chain({"account_id": "alice"}) == denial
    assert plugin.list_audit_quarantine({"account_id": "alice"}) == denial
    result = plugin.repair_audit_chain({"account_id": "admin"})
    assert result["success"] and result["data"]["entry"]["action"] == "audit_chain_repaired"
    assert plugin.list_audit_quarantine({"account_id": "admin"})["data"]["entries"] == [orphan]
  assert store._entry(2)["action"] == "audit_chain_repaired"


def test_e4_a_repair_entry_is_queued_for_the_chain_like_any_other_entry(owner):
  from extensions.business.cybersec.red_mesh.services import audit_chainref, chain_service
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, Plugin = plugin_fixture(owner)
  _store, _first, _orphan = _unlinked(owner)
  admin = AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),))

  class Service:
    accounts = type("Accounts", (), {"get_account": lambda self, account: admin})()
  hooked, queued = [], []
  with patch.object(Plugin, "_execution_service", return_value=Service()), \
       patch.object(audit_chainref, "recording_on", return_value=True), \
       patch.object(audit_chainref, "attach", side_effect=hooked.append), \
       patch.object(chain_service, "enqueue", side_effect=lambda owner, kind, entry: queued.append((kind, entry["action"]))):
    assert plugin.repair_audit_chain({"account_id": "admin"})["success"]
  assert len(hooked) == 1 and queued == [("audit_entry", "audit_chain_repaired")]  # the intent hook is set before the repair; the entry is queued after it


def test_administrative_projection_keeps_change_parameters_out_of_memory(owner):
  plugin, _ = plugin_fixture(owner)
  lines = []
  plugin.P = lambda line, **kwargs: lines.append(line)
  common = {"object_kind": "asset", "object_id": "ta_example", "tenant_id": "tenant-x",
            "actor_role": "super_tenant_admin"}
  for notes in ("private-fixture-A", "private-fixture-B"):
    plugin._log_audit_event("tenant_asset_updated", {"actor": "alice", "fields": ["notes"]},
                            projection={**common, "change_payload": {"notes": notes}})
  first, second = plugin._audit_store().list(tenant_id="tenant-x")["entries"]
  assert first["object"] == {"kind": "asset", "id": "ta_example"}
  assert first["payload_hash"] != second["payload_hash"]
  assert "private-fixture" not in repr((lines, plugin._audit_log, owner.fields))


def test_wave8_related_records_and_failure_index(owner):
  store = CstoreAuditStore(owner, "namespace")
  original = body()
  parent = store.append(original)
  child = store.append({**body(), "ref_seq": parent["seq"]})
  assert (store.request_key, "ref:1") not in owner.fields
  snapshot = dict(owner.fields)
  assert store.append(original) == parent and owner.fields == snapshot
  store.append({**body(), "ref_seq": parent["seq"]})
  failure = store.append({**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": 1})
  assert owner.fields[store.request_key, "ref:1"] == failure["seq"]
  with pytest.raises(AuditStoreError, match="request conflict"):
    store.append(original)
  assert store.list()["entries"][:2] == [parent, child]

  snapshot = dict(owner.fields)
  for change in ({"ref_seq": 99}, {"action": "unrelated_failed"}, {"tenant_id": "tenant-y"}):
    with pytest.raises(AuditStoreError, match="failure reference"):
      store.append({**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": 1, **change})
    assert owner.fields == snapshot
  assert store.append(body())["seq"] == failure["seq"] + 1


def test_wave8_listing_reads_only_committed_head(owner):
  store = CstoreAuditStore(owner, "namespace")
  first = store.append(body())
  put = owner.chainstore_hset
  seen = []
  def observed_put(*, hkey, key, value):
    if (hkey, key) == (store.chain_key, "head"):
      for tenant in (None, "tenant-x"):
        seen.append(store.list(tenant_id=tenant, actor="alice", action="settings_changed", limit=1))
        seen.append(store.list(tenant_id=tenant, cursor=1))
    return put(hkey=hkey, key=key, value=value)
  owner.chainstore_hset = observed_put
  store.append(body())
  assert seen == [{"entries": [first], "next_cursor": None}, {"entries": [], "next_cursor": None}] * 2
  orphan_owner = MemoryOwner()
  orphan_store, *_ = _unlinked(orphan_owner)
  for tenant in (None, "tenant-x"):
    assert [r["seq"] for r in orphan_store.list(tenant_id=tenant)["entries"]] == [1]


@pytest.mark.parametrize("invalid", [None, "", 42])
def test_wave8_request_id_validation(owner, invalid):
  store = CstoreAuditStore(owner, "namespace")
  with pytest.raises(AuditStoreError, match="request id"):
    store.append({**body(), "request_id": invalid})
  with pytest.raises(AuditStoreError, match="request id"):
    new_body(tenant_id=None, actor=body()["actor"], action="metadata_read", object_kind="deployment",
             object_id="deployment", requested_id=invalid)
  assert not owner.fields


@pytest.mark.parametrize("reason", ["audit_chain_conflict", "fixture-private-string"])
def test_wave8_bounded_alert_at_both_sinks(owner, reason):
  plugin, _ = plugin_fixture(owner)
  lines = []
  plugin.P = lambda line, **kwargs: lines.append(line)
  with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError(reason)) as sink:
    assert plugin._log_audit_event("metadata_read", {}, required=False) is None
  assert sink.call_count == 1
  label = "audit_chain_conflict" if reason == "audit_chain_conflict" else "audit_append_failed"
  assert plugin._audit_log[-1]["event"] == label
  assert any(label in line for line in lines)
  assert "fixture-private-string" not in repr([lines, plugin._audit_log])


def test_wave8_decorated_engagement_replay(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError

  plugin, _ = plugin_fixture(owner)
  records = {}
  store = SimpleNamespace(get=lambda kind, tenant, key: records.get((tenant, key)),
    put=lambda kind, tenant, key, record: records.__setitem__((tenant, key), record))
  service = TenantAdministrationService(None, store)
  account = SimpleNamespace(account_id="alice")
  # Exercise the actual locked record writer and response decorator with prevalidated metadata.
  service._authorized_tenant = lambda *a: ({}, account)
  service.authorize_engagement_create = lambda *a, **kw: {"success": True, "data": {"accountId": "alice"}}
  service._pending_pick = lambda *a: False
  service._tenant_contract_sha256 = lambda *a: "c" * 64
  service._engagement_request = lambda *a, **kw: {"assets": []}
  service._engagement_record = lambda *a: {"create_intent_digest": "a" * 64, "created_by": "alice"}
  service._engagement_row = lambda record, tenant: dict(record)
  service._engagement_assets = lambda *a: []
  service._with_assets = lambda record, assets: record
  plugin._execution_service = lambda: service
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", request_id=str(uuid4()), assets=[])
  first = plugin.create_engagement(**arguments)
  assert first["success"] and not first["data"]["replayed"], first
  snapshot = dict(owner.fields)
  with patch.object(store, "put", side_effect=AssertionError("unexpected record write")):
    assert plugin.create_engagement(**arguments)["data"]["replayed"]
    with patch.object(store, "get", return_value=None):
      interrupted = plugin.create_engagement(**arguments)
      assert (interrupted["status_code"], interrupted["error"]) == (404, "not_found")
  assert owner.fields == snapshot
  arguments["request_id"] = str(uuid4())
  with patch.object(store, "put", side_effect=TenantStoreError("synthetic")) as put:
    assert plugin.create_engagement(**arguments)["status_code"] == 503
    snapshot = dict(owner.fields)
    assert plugin.create_engagement(**arguments)["status_code"] == 404
    assert put.call_count == 1 and owner.fields == snapshot

  # The row can land before put reports a verification failure.
  arguments["request_id"] = str(uuid4())
  healthy_put = store.put
  def landed(*args, **kwargs):
    healthy_put(*args, **kwargs)
    raise TenantStoreError("unacknowledged")
  with patch.object(store, "put", side_effect=landed) as put:
    assert plugin.create_engagement(**arguments)["status_code"] == 503
    snapshot = dict(owner.fields)
    assert plugin.create_engagement(**arguments)["status_code"] == 404
    assert put.call_count == 1 and owner.fields == snapshot
    with patch.object(service, "_engagement_record", return_value={"created_by": "alice", "create_intent_digest": "other"}):
      assert plugin.create_engagement(**arguments)["status_code"] == 404  # the decided UUID is compared first
  decision, failure = plugin._audit_store().list()["entries"][-2:]
  assert decision["request_id"] == arguments["request_id"] and failure["ref_seq"] == decision["seq"]


def test_wave11_changed_engagement_intent_on_durable_uuid_is_concealed(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService

  plugin, _ = plugin_fixture(owner)
  records = {}
  store = SimpleNamespace(get=lambda kind, tenant, key: records.get((tenant, key)),
    put=lambda kind, tenant, key, record: records.__setitem__((tenant, key), record))
  service = TenantAdministrationService(None, store)
  service._authorized_tenant = lambda *a: ({}, SimpleNamespace(account_id="alice"))
  service._pending_pick = lambda *a: False
  service._tenant_contract_sha256 = lambda *a: "c" * 64
  service._engagement_request = lambda name, *a, **kw: {"assets": [], "label": name}
  service._engagement_record = lambda account, tenant, request_id, request, *a: {
    "create_intent_digest": request["label"], "created_by": "alice"}
  service._engagement_row = lambda record, tenant: dict(record)
  service._engagement_assets = lambda *a: []
  service._with_assets = lambda record, assets: record
  plugin._execution_service = lambda: service
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", request_id=str(uuid4()), assets=[],
                   display_name="Original")
  assert plugin.create_engagement(**arguments)["success"]
  snapshot, domain = dict(owner.fields), dict(records)
  changed = plugin.create_engagement(**{**arguments, "display_name": "Revised"})
  assert (changed["status_code"], changed["error"]) == (404, "not_found")
  assert plugin.create_engagement(**arguments)["data"]["replayed"]
  assert (owner.fields, records) == (snapshot, domain)


def test_wave11_local_sink_drops_details_outside_the_allowed_fields(owner):
  plugin, _ = plugin_fixture(owner)
  plugin._log_audit_event("document_uploaded", {
    "tenant_id": "tenant-x", "document_id": "doc-1", "actor": "alice", "outcome": "allowed",
    "unrelated_marker": "fixture-free-form"})
  lines = []
  plugin.P = lines.append
  plugin._log_audit_event("document_uploaded", {"tenant_id": "tenant-x", "actor": "alice",
                                                "unrelated_marker": "fixture-free-form"})
  assert plugin._audit_log[-1]["tenant_id"] == "tenant-x"
  assert "fixture-free-form" not in repr([plugin._audit_log, lines, owner.fields])


@pytest.mark.parametrize("operation", ["submit_rulebook_review", "reopen_rulebook_review"])
def test_wave8_rulebook_invalid_transition_preserves_refusal(operation):
  from .audit_fixtures import audited_read_endpoint_fixture
  from .read_endpoint_fixtures import as_reviewer
  with audited_read_endpoint_fixture() as fixture:
    tenant = as_reviewer(fixture, "super_pentester")
    review = getattr(fixture.Plugin, operation)
    repo = fixture.owner._get_job_state_repository()
    for outage in (False, True):
      with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("unavailable")) if outage else nullcontext():
        result = review(fixture.owner, "job-1", profile_id="unknown", expected_review_revision=1,
                        request_actor=fixture.actor, tenant_id=tenant)
      assert result["error_code"] == "invalid_profile"
      assert repo.get_rulebook_review("job-1", "unknown") is None
      assert not fixture.owner._audit_store().list()["entries"]


def test_wave8_refused_assessment_is_preserved_during_audit_outage(owner):
  plugin, _ = plugin_fixture(owner)
  denied = {"success": False, "status_code": 403, "error": "forbidden"}
  with patch.object(plugin, "_call_tenant_administration", return_value=denied), \
       patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("unavailable")):
    assert plugin.save_framework_assessment_draft(actor={"account_id": "alice"}, tenant_id="tenant-x",
      pack_id="pack", patch={"scores": {"x": {"evidence_refs": ["job:fixture:1"]}}}) == denied
  assert not owner.fields


def test_wave8_maintenance_denials_and_export_availability(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.services import data_maintenance
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  plugin, Plugin = plugin_fixture(owner)
  from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
  accounts = SimpleNamespace(get_account=lambda name: AccountView("known", True) if name == "known" else None)
  service = TenantAdministrationService(accounts, SimpleNamespace(namespace="namespace"))
  allowed = {"success": True, "data": {"accountId": "admin"}}
  with patch.object(Plugin, "_execution_service", return_value=service):
    for claim, expected, status, reason in (("known", "known", 403, "forbidden"),
                                            ("unverified", "system", 404, "not_found")):
      result = plugin.export_redmesh_records({"account_id": claim})
      assert (result["status_code"], result["error"]) == (status, reason)
      entry = plugin._audit_store().list()["entries"][-1]
      assert (entry["outcome"], entry["reason"], entry["actor"]["account_id"]) == ("refused", reason, expected)
    from .test_data_maintenance import CONFIG
    inventory = SimpleNamespace(hkeys=lambda: ["fixture"], rows=lambda h: {"key": "accepted"},
      instance=lambda: "test", is_account_hkey=lambda h: False, describe=lambda h, k, v: {"value": v},
      files=lambda h, f, v: ([{"cid": CONFIG, "withheld": False}] if v == "accepted" else [], True))
    plugin._get_artifact_repository = lambda: SimpleNamespace(get_json=lambda *a: None)
    with patch.object(plugin, "_call_tenant_administration", return_value=allowed), \
         patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")), \
         patch.object(data_maintenance, "Inventory", return_value=inventory), \
         patch.object(data_maintenance, "read_stored_file", return_value={"cid": CONFIG}) as read:
      assert plugin.export_redmesh_records({"account_id": "admin"})["data"]["rows"] == [{"value": "accepted"}]
      assert plugin.export_redmesh_file({"account_id": "admin"}, "fixture", "key", CONFIG)["data"] == {"cid": CONFIG}
      assert plugin.export_redmesh_file({"account_id": "admin"}, "fixture", "absent", CONFIG)["status_code"] == 404
      read.assert_called_once()
      assert plugin._audit_log[-1]["event"] == "audit_append_failed"


@pytest.mark.parametrize("operation", ["restore", "cleanup"])
def test_wave8_maintenance_decision_precedes_first_metadata_write(owner, operation):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.services import data_maintenance as maintenance
  plugin, Plugin = plugin_fixture(owner)
  plugin._get_artifact_repository = lambda: SimpleNamespace(get_json=lambda *a: None)
  plugin.chainstore_hgetall = lambda *, hkey: {k: v for (h, k), v in owner.fields.items() if h == hkey}
  namespace = "namespace"
  hkey = '["redmesh","tenancy-compliance",1,"namespace"]'
  key = (hkey, "fixture")
  value = {"metadata": "example"}
  if operation == "cleanup":
    owner.fields[key] = value
  inventory = maintenance.Inventory(plugin, namespace, lambda *a: None, lambda *a: False)
  row = {"hkey": hkey, "field": key[1], "value": value}
  target = {"hkey": hkey, "field": key[1], "expected_sha256": inventory.row_hash(*key, value)}
  def change():
    if operation == "restore":
      return plugin.restore_redmesh_records({"account_id": "alice"}, [row])
    return plugin.cleanup_redmesh_old_data({"account_id": "alice"}, True, [target])
  before = dict(owner.fields)
  with patch.object(plugin, "_call_tenant_administration", return_value={"success": True, "data": {"accountId": "alice"}}), \
       patch.object(Plugin, "_execution_service", return_value=SimpleNamespace(store=SimpleNamespace(namespace=namespace))):
    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")):
      if operation == "cleanup":
        target["expected_sha256"] = "0" * 64
        assert change()["data"]["outcomes"][0]["outcome"] == "changed"
        target["expected_sha256"] = inventory.row_hash(*key, value)
      else:
        row["hkey"] = "outside"
        assert change()["data"]["outcomes"][0]["outcome"] == "refused"
        row["hkey"] = hkey
      assert change()["success"] is True  # RM-308: the decision append is fail-open, the change proceeds
    owner.fields.clear()
    owner.fields.update(before)
    def fail_mutation(*, hkey, key, value):
      if hkey == row["hkey"]:
        raise RuntimeError("fixture")
      return owner.chainstore_hset(hkey=hkey, key=key, value=value)
    with patch.object(plugin, "chainstore_hset", side_effect=fail_mutation):
      assert change()["status_code"] == 503
    allowed, failed, summary = plugin._audit_store().list()["entries"]
    assert summary["outcome"] == "failed"
    assert (allowed["outcome"], failed["outcome"], failed["ref_seq"]) == ("allowed", "failed", allowed["seq"])
    assert change()["data"]["outcomes"][0]["outcome"] == ("written" if operation == "restore" else "deleted")


@pytest.mark.parametrize("roles", [("tenant_user", "tenant_admin"), ("tenant_admin", "tenant_user")])
def test_wave8_audit_attributes_granting_role(owner, roles):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  plugin, _ = plugin_fixture(owner)
  account = AccountView("alice", True, tenant_memberships=tuple(TenantMembership(r, "tenant-x") for r in roles))
  def update(actor, tenant_id, node_failure_policy, before_change):
    before_change()
    return {"success": True}
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda name: account),
    authorize_tenant_for_account=lambda *a: ({"active": True, "allow_pentester": False}, account),
    update_tenant_node_failure_policy=update)
  plugin._execution_service = lambda: service
  assert plugin.update_tenant_node_failure_policy({"account_id": "alice"}, "tenant-x", "stop")["success"]
  assert plugin._audit_store().list()["entries"][0]["actor"]["role"] == "tenant_admin"


def test_wave8_valid_review_transitions_do_not_wait_for_audit():
  from copy import deepcopy
  from types import SimpleNamespace
  from .audit_fixtures import install_audit_store
  from .conftest import mock_plugin_modules
  from .test_rulebook_assessment import checked_read_producer
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin as Plugin
  approved = AccountView("alice", True)
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda name: approved))
  fixture = checked_read_producer("draft")
  fixture._stream_id = "namespace"
  install_audit_store(fixture, Plugin)
  with patch.object(Plugin, "_admitted_snapshot", return_value=(fixture.job_specs, "tenant_bound")), \
       patch.object(Plugin, "_execution_service", return_value=service):
    common = dict(expected_review_revision=1, request_actor={"account_id": "alice"}, tenant_id="tenant-x",
                  profile_id="nis2.eu_baseline.v1")
    def submit():
      return Plugin.submit_rulebook_review(fixture, "job-1", **common, expected_pass_nr=3,
        expected_profile_version="1.0.0", idempotency_key="submit")
    def reopen():
      return Plugin.reopen_rulebook_review(fixture, "job-1", **common, idempotency_key="reopen")
    chain = fixture._audit_store().list()["entries"]
    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")):
      assert submit()["status"] == "ok"  # RM-308: a missed decision never refuses the transition
    assert fixture._audit_store().list()["entries"] == chain
    assert reopen()["status"] == "ok"
    entries = fixture._audit_store().list()["entries"]
    assert len(entries) == len(chain) + 1 and entries[-1]["actor"]["account_id"] == "alice"


def test_wave8_file_restore_waits_for_digest_and_cid(owner):
  import base64
  import io
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.services import data_maintenance as maintenance
  from .test_data_maintenance import CONFIG, ARCHIVE
  plugin, Plugin = plugin_fixture(owner)
  service = SimpleNamespace(store=SimpleNamespace(namespace="namespace"))
  raw = b"fixture file"
  encoded = base64.b64encode(raw).decode("ascii")
  digest = hashlib.sha256(raw).hexdigest()
  pinned = []
  def fake_ipfs(args, home, **kwargs):
    if "--only-hash" not in args:
      pinned.append(CONFIG)
    return CONFIG
  def restore(cid=CONFIG, sha=digest):
    return plugin.restore_redmesh_file({"account_id": "alice"}, cid, "fixture.txt", encoded, sha)
  with patch.object(plugin, "_call_tenant_administration", return_value={"success": True, "data": {"accountId": "alice"}}), \
       patch.object(Plugin, "_execution_service", return_value=service), \
       patch.object(maintenance.tempfile, "TemporaryDirectory", return_value=nullcontext("/unused")), \
       patch.object(maintenance, "open", side_effect=lambda *a: io.BytesIO(), create=True), \
       patch.object(maintenance, "_ipfs", side_effect=fake_ipfs):
    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")):
      assert restore(sha="0" * 64)["error"] == "hash_mismatch"
      assert restore(cid=ARCHIVE)["error"] == "cid_mismatch"
      assert restore()["success"] is True  # RM-308: the decision append is fail-open
      assert pinned == [CONFIG]
    pinned.clear()
    assert restore()["success"] is True
    assert pinned == [CONFIG]


@pytest.mark.parametrize("change", [{"tenant_id": "foreign"}, {"action": "unrelated_failed"}])
def test_wave9_unrelated_child_never_becomes_the_failure_index(owner, change):
  # An unlinked next slot that is not this decision's failure is recovered without taking the failure index.
  store = CstoreAuditStore(owner, "namespace")
  request = body()
  parent = store.append(request)
  child = {**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": 1,
           "seq": 2, "chain_id": "namespace", "node": owner.ee_addr, **change}
  child["entry_hash"] = entry_hash(child, parent["entry_hash"])
  child["prev_hash"] = parent["entry_hash"]
  owner.fields[store.chain_key, "000000000002"] = child
  assert store.append(request) == parent
  assert store.list()["entries"] == [parent, child]
  failure = store.append({**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": 1})
  assert owner.fields[store.request_key, "ref:1"] == failure["seq"]
  with pytest.raises(AuditStoreError, match="request conflict"):
    store.append(request)


def test_wave9_ledger_maintenance_decides_before_recorder(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.services import data_maintenance as maintenance
  plugin, Plugin = plugin_fixture(owner)
  plugin._get_artifact_repository = lambda: SimpleNamespace(get_json=lambda *args: None)
  grant = {"success": True, "data": {"accountId": "admin"}}
  inventory = SimpleNamespace(ledgers=lambda: {"fixture": ("tenant-x", "eg", "ea")},
                              _live_tenants=lambda: {"tenant-x"}, namespace=lambda: "namespace")
  event = "engagement_ledgers_maintained_decision"
  def call(confirm):
    return plugin.maintain_redmesh_engagement_ledgers({"account_id": "admin"}, confirm=confirm)
  with patch.object(plugin, "_call_tenant_administration", return_value=grant), \
       patch.object(Plugin, "_execution_service", return_value=SimpleNamespace(store=SimpleNamespace(namespace="namespace"))), \
       patch.object(maintenance, "Inventory", return_value=inventory), patch.object(maintenance, "EngagementLedgerStore"), \
       patch.object(maintenance, "EngagementLedgerRecorder") as recorder:
    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")):
      assert call(False)["error"] == "invalid_request"
      recorder.return_value.maintain.return_value = (2, True)
      lines = []
      plugin.P = lambda line, **kwargs: lines.append(line)
      assert call(True)["success"] is True  # RM-308: the decision append is fail-open
      assert any(f"action={event} actor=admin" in line for line in lines)
      recorder.return_value.maintain.assert_called_once()
    recorder.reset_mock()
    def observe(*_):
      assert plugin._audit_store().list()["entries"][-1]["action"] == event
      return 2, True
    recorder.return_value.maintain.side_effect = observe
    assert call(True)["data"]["outcomes"] == [{"hkey": "fixture", "outcome": "folded", "skipped_filled": 2}]
    recorder.return_value.maintain.side_effect = maintenance.LedgerStoreError("fixture")
    assert call(True)["data"]["outcomes"][0]["outcome"] == "failed"
    allowed, failed, summary = plugin._audit_store().list()["entries"][-3:]
    assert (failed["action"], failed["ref_seq"], summary["action"]) == (event + "_failed", allowed["seq"],
                                                                      "engagement_ledgers_maintained")


def test_wave9_projection_on_verified_document_and_export_reads(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  plugin, Plugin = plugin_fixture(owner)
  account = AccountView("registered", True)
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda name: account if name == "registered" else None))
  actor = {"account_id": " Registered "}
  with patch.object(Plugin, "_execution_service", return_value=service), \
       patch.object(Plugin, "_admitted_snapshot", return_value=({}, "tenant_bound")):
    result = {"success": True, "data": {"sha256": "a" * 64}}
    assert plugin._audited_document_read(result, actor, "tenant-x", "doc") is result
    for audit in ("report_exported", "evidence_exported"):
      assert plugin._read_operation(actor, "tenant-x", lambda *_: {"ok": True}, job_id="job", audit_action=audit)["ok"]
    assert plugin._effect_operation(actor, "tenant-x", lambda *_: {"ok": True}, job_id="job",
                                   audit_action="evidence_exported")["ok"]
    entries = plugin._audit_store().list()["entries"]
    assert len(entries) == 4 and all(e["actor"]["account_id"] == "registered" for e in entries)



@pytest.mark.parametrize("event", ["job_write_owner_rejected", "terminal_write_rejected"])
def test_wave9_rejected_projection(owner, event):
  plugin, _ = plugin_fixture(owner)
  entry = plugin._log_audit_event(event, {"tenant_id": "tenant-x", "job_id": "fixture"})
  assert (entry["action"], entry["outcome"], entry["reason"]) == (event, "refused", event)


def test_rejected_job_write_keeps_its_contract_when_the_audit_append_fails(owner):
  """A rejected write returns None (non-launcher) or the current record (terminal), never raises, even when
  the job has no execution_binding so the rejection's audit body cannot be built."""
  from types import SimpleNamespace
  plugin, Plugin = plugin_fixture(owner)
  terminal = {"launcher": plugin.ee_addr, "job_status": "FINALIZED", "job_cid": "cid-1"}
  repo = SimpleNamespace(get_job=lambda job_id: terminal if job_id == "done" else None)
  with patch.object(Plugin, "_get_job_state_repository", return_value=repo):
    assert Plugin._write_job_record(plugin, "job-1", {"launcher": "0xai_other", "job_status": "RUNNING"},
                                    context="worker_reannounce") is None
    assert Plugin._write_job_record(plugin, "done", {"launcher": plugin.ee_addr, "job_status": "RUNNING"},
                                    context="worker_reannounce") is terminal


@pytest.mark.parametrize("persist", [False, True])
def test_wave9_rulebook_generation_checks_decision_after_validation(owner, persist):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  from extensions.business.cybersec.red_mesh.services import rulebook_assessment as rulebook
  plugin, Plugin = plugin_fixture(owner)
  account = AccountView("alice", True)
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda name: account))
  def generate(profile):
    return plugin.generate_rulebook_assessment("job", profile_id=profile, persist=persist,
      request_actor={"account_id": "Alice"}, tenant_id="tenant-x")
  with patch.object(Plugin, "_admitted_snapshot", return_value=({}, "tenant_bound")), \
       patch.object(Plugin, "_execution_service", return_value=service), \
       patch.object(rulebook, "_artifact_repo", side_effect=AssertionError("unexpected artifact I/O")), \
       patch.object(rulebook, "_write_assessment_meta", side_effect=AssertionError("unexpected metadata write")), \
       patch.object(rulebook, "build_rulebook_assessment",
                    return_value={"status": "error", "error": "invalid_profile"}) as validate:
    assert generate("unknown")["error_code"] == "invalid_profile"
    assert [(e["outcome"], e["reason"]) for e in plugin._audit_store().list()["entries"]] == [("refused", "invalid_profile")]
    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")):
      assert generate("unknown")["error_code"] == "invalid_profile"
      validate.return_value = {"status": "ok", "profile_id": rulebook.DEFAULT_RULEBOOK_PROFILE_ID, "pass_nr": 1}
      answer = generate(rulebook.DEFAULT_RULEBOOK_PROFILE_ID)
      if persist:
        assert answer["status_code"] == 503
      else:
        assert answer["status"] == "ok" and not answer["generated"]
    assert validate.call_count == 3


def test_wave9_certificate_retains_committed_and_uncertain_files():
  from .test_account_profile import TestCertificates
  case = TestCertificates()
  case.setUpClass()
  case.setUp()
  case.use_durable_audit()
  call = case.plugin._call_tenant_administration
  failure = {"success": False, "error": "unavailable", "status_code": 503}
  account = case.actor("tuser")
  before = case.upload()["data"]["qualifications"][0]["certificate"]
  for state in ("bound", "unknown", "absent"):
    def administration(operation, *args, **kwargs):
      if operation == "attach_account_certificate":
        if state == "bound":
          assert call(operation, *args, **kwargs)["success"]
        return failure
      if operation == "account_certificate_referenced" and state == "unknown":
        return failure
      return call(operation, *args, **kwargs)
    with patch.object(case.plugin, "_call_tenant_administration", side_effect=administration):
      assert case.upload() == failure
    ref = f"doc-{len(case.documents.puts)}"
    assert (ref in case.documents.envelopes) == (state != "absent")
    decision, failed = case.audit_entries()[-2:]
    assert decision["action"] == "account_certificate_uploaded" and failed["ref_seq"] == decision["seq"]
    assert "doc-1" in case.documents.envelopes
  assert case.plugin.get_account_profile(account)["data"]["qualifications"][0]["certificate"] != before


def test_wave9_document_digest_versions(owner):
  plugin, _ = plugin_fixture(owner)
  def read(sha):
    result = {"success": True, "data": {"sha256": sha, "filename": "private", "content_b64": "private"}}
    return plugin._audited_document_read(result, {"account_id": "reader"}, "tenant", "doc")
  assert read("a" * 64)["success"] and read("a" * 64)["success"] and read("b" * 64)["success"]
  first, same, other = plugin._audit_store().list()["entries"]
  assert first["payload_hash"] == same["payload_hash"] != other["payload_hash"]
  assert "private" not in repr([plugin._audit_log, first, same, other])
  legacy = {"success": True, "data": {"filename": "old"}}
  assert plugin._audited_document_read(legacy, {}, None, "doc") == legacy
  assert not plugin._audited_document_read({"success": False}, {}, None, "doc")["success"]
  assert len(plugin._audit_store().list()["entries"]) == 4


def test_wave9_legacy_rulebook_update_attributes_named_decision():
  from .audit_fixtures import audited_read_endpoint_fixture
  from .read_endpoint_fixtures import as_reviewer
  with audited_read_endpoint_fixture() as fixture:
    tenant = as_reviewer(fixture, "super_pentester")
    actor = {"account_id": " " + fixture.actor["account_id"].upper() + " "}
    result = fixture.Plugin.update_rulebook_review(fixture.owner, "job-1", answers={}, note="private-note",
      review_state="draft", request_actor=actor, tenant_id=tenant)
    assert result["status"] == "ok", result
    parent, named = fixture.owner._audit_store().list()["entries"]
    assert named["action"] == "rulebook_review_updated"
    assert parent["actor"]["account_id"] == named["actor"]["account_id"] == fixture.actor["account_id"]
    assert "private-note" not in repr([parent, named])


def test_wave10_interrupted_failure_recovered_at_existing_row_lookup(owner):
  from copy import deepcopy
  store = CstoreAuditStore(owner, "namespace")
  parent = store.append(body())
  checkpoints = []
  write = owner.chainstore_hset
  def record(**fields):
    result = write(**fields)
    checkpoints.append(deepcopy(owner.fields))
    return result
  owner.chainstore_hset = record
  store.append({**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": parent["seq"]})
  for fields in checkpoints:
    restart = MemoryOwner()
    restart.fields = fields
    recovered = CstoreAuditStore(restart, "namespace")
    assert recovered.failed_request(parent["request_id"], parent["action"], parent["tenant_id"])
    assert fields == owner.fields
    assert not recovered.failed_request(parent["request_id"], parent["action"], "foreign")
    assert not recovered.failed_request(str(uuid4()), parent["action"], parent["tenant_id"])
    assert recovered.append(body())["seq"] == 3


@pytest.mark.parametrize("persist", [True, False])
def test_wave10_known_profile_refusal_survives_writer_outage(owner, persist):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.services import rulebook_assessment as rulebook
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView
  plugin, Plugin = plugin_fixture(owner)
  service = SimpleNamespace(accounts=SimpleNamespace(get_account=lambda name: AccountView("alice", True)))
  rejected = {"status": "error", "error": "pass_not_found"}
  with patch.object(Plugin, "_admitted_snapshot", return_value=({}, "tenant_bound")), \
       patch.object(Plugin, "_execution_service", return_value=service), \
       patch.object(rulebook, "_failed_meta", return_value={}), \
       patch.object(rulebook, "_write_assessment_meta") as metadata, \
       patch.object(rulebook, "_artifact_repo", side_effect=AssertionError("unexpected artifact I/O")), \
       patch.object(rulebook, "build_rulebook_assessment", return_value=rejected):
    def generate():
      return plugin.generate_rulebook_assessment("job", rulebook.DEFAULT_RULEBOOK_PROFILE_ID, persist=persist,
        request_actor={"account_id": "Alice"}, tenant_id="tenant-x")
    healthy = generate()
    assert healthy["error_code"] == "pass_not_found"
    assert metadata.call_count == int(persist)
    with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("outage")):
      assert generate() == healthy
    assert metadata.call_count == 2 * int(persist)  # RM-308: a missed decision never skips the write


def test_wave10_normalized_draft_edits_bind_both_decisions():
  from .audit_fixtures import audited_read_endpoint_fixture
  from .read_endpoint_fixtures import as_reviewer
  question = "nis2.incident.incident_process"
  profile = "nis2.eu_baseline.v1"
  def save(answer, note, revision):
    with audited_read_endpoint_fixture() as fixture:
      tenant = as_reviewer(fixture, "super_pentester")
      repo = fixture.owner._get_job_state_repository()
      fixture.owner._get_job_from_cstore = repo.get_job
      fixture.owner._audit_log = deque()
      lines = []
      fixture.owner.P = lambda message, **kwargs: lines.append(message)
      result = fixture.Plugin.save_rulebook_review_draft(fixture.owner, "job-1", profile_id=profile,
        answers={question: answer}, note=note, expected_review_revision=revision, request_actor=fixture.actor, tenant_id=tenant)
      assert result["status"] == "ok", result
      stored = repo.get_rulebook_review("job-1", profile)
      assert stored["note"] == note and stored["answers"][question]["value"] == (answer if isinstance(answer, str) else answer["value"]).lower().strip()
      rows = fixture.owner._audit_store().list()["entries"]
      assert [r["action"] for r in rows] == ["review_decision", "rulebook_review_draft_saved"]
      from extensions.business.cybersec.red_mesh.tenancy.audit import canonical
      effective = {k: v for k, v in stored.items() if k != "updated_at"}
      effective["answers"] = {k: {field: value for field, value in item.items() if field != "updated_at"}
                              for k, item in stored["answers"].items()}
      for row, meaning in zip(rows, ({"transition": "save", "profile_id": profile, "review_revision": 0,
                                      "draft": effective}, effective)):
        assert row["payload_hash"] == hashlib.sha256(canonical(meaning).encode()).hexdigest()
      assert "fixture-private" not in repr([rows, fixture.owner._audit_log, lines])
      return tuple(r["payload_hash"] for r in rows)
  first = save("yes", "fixture-private note", 0)
  assert save({"value": " YES ", "note": ""}, "fixture-private note", "0") == first
  for other in (save("no", "fixture-private note", 0), save("yes", "fixture-private revision", 0)):
    assert all(a != b for a, b in zip(first, other))


def _engagement_plugin(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService

  plugin, _ = plugin_fixture(owner)
  records = {}
  store = SimpleNamespace(get=lambda kind, tenant, key: records.get((tenant, key)),
    put=lambda kind, tenant, key, record: records.__setitem__((tenant, key), record))
  service = TenantAdministrationService(None, store)
  service._authorized_tenant = lambda *a: ({}, SimpleNamespace(account_id="alice"))
  service._pending_pick = lambda *a: False
  service._tenant_contract_sha256 = lambda *a: "c" * 64
  service._engagement_request = lambda name, *a, **kw: {"assets": [], "label": name}
  service._engagement_record = lambda account, tenant, request_id, request, *a: {
    "create_intent_digest": request["label"], "created_by": "alice"}
  service._engagement_row = lambda record, tenant: dict(record)
  service._engagement_assets = lambda *a: []
  service._with_assets = lambda record, assets: record
  plugin._execution_service = lambda: service
  return plugin, store, service, records


def test_wave13_engagement_create_refusals_leave_one_local_record(owner):
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, store, _, records = _engagement_plugin(owner)
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", request_id=str(uuid4()), assets=[],
                   display_name="Original")
  assert plugin.create_engagement(**arguments)["success"]
  chain = plugin._audit_store().list()["entries"]
  plugin._audit_log.clear()
  assert plugin.create_engagement(**{**arguments, "display_name": "Revised"})["status_code"] == 404
  refused, = plugin._audit_log
  assert (refused["event"], refused["audit_request_id"], refused["actor"], refused["outcome"]) == (
    "engagement_created_refused", arguments["request_id"], "alice", "refused")
  assert refused["reason"] == "request_conflict"
  # A UUID whose first attempt failed is decided: the retry is refused and leaves no `allowed` event.
  arguments["request_id"] = str(uuid4())
  with patch.object(store, "put", side_effect=TenantStoreError("synthetic")):
    assert plugin.create_engagement(**arguments)["status_code"] == 503
    plugin._audit_log.clear()
    assert plugin.create_engagement(**arguments)["status_code"] == 404
  refused, = plugin._audit_log
  assert (refused["event"], refused["audit_request_id"], refused["actor"], refused["reason"]) == (
    "engagement_created_refused", arguments["request_id"], "alice", "request_conflict")
  assert len(plugin._audit_store().list()["entries"]) == len(chain) + 2


def test_wave13_stop_all_changed_reason_leaves_one_local_record(owner):
  from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_id_for
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, store, _, records = _engagement_plugin(owner)
  engagement_id = engagement_id_for(str(uuid4()))
  records["tenant-x", engagement_id] = {"active": True, "stop_all_generation": 0}
  request = str(uuid4())
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", engagement_id=engagement_id, request_id=request)
  with patch.object(store, "put", side_effect=TenantStoreError("synthetic")), \
       patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}):
    assert plugin.stop_engagement_jobs(**arguments, reason="first")["status_code"] == 503
    plugin._audit_log.clear()
    assert plugin.stop_engagement_jobs(**arguments, reason="second")["status_code"] == 404
  refused, = plugin._audit_log
  assert (refused["event"], refused["audit_request_id"], refused["actor"], refused["reason"]) == (
    "engagement_stop_all_refused", request, "alice", "request_conflict")


def test_wave13_endpoint_decided_stop_and_purge_add_no_second_entry():
  from copy import deepcopy
  from extensions.business.cybersec.red_mesh.services import control
  from .test_triage_purge import _PurgeOwner
  from .test_triage_store import TENANT_A
  for decided in (False, True):
    owner = _PurgeOwner()
    owner.add_job("job-1", tenant=TENANT_A)
    owner.scan_jobs = {}
    # An audit outage after the effect must not reach the caller of a decided operation.
    if decided:
      owner._log_audit_event = lambda *a, **kw: (_ for _ in ()).throw(AuditStoreError("outage"))
    assert control.stop_and_delete_job(owner, "absent", decided=decided)["status"] == "success"
    result = control.purge_job(owner, "job-1", checked_job=deepcopy(owner.hashes["inst"]["job-1"]), decided=decided)
    assert result.get("status") == "success", result
    assert "job-1" not in owner.hashes["inst"]
    if not decided:
      assert [event for event, _ in owner.audit] == ["scan_stopped", "job_purged"]


@pytest.mark.parametrize("operation", ("tasks:stop", "jobs:purge", "findings:triage", "engagement:delete"))
def test_wave13_effect_decisions_record_the_canonical_actor(operation, owner):
  plugin, Plugin = plugin_fixture(owner)
  with patch.object(Plugin, "_admitted_snapshot", return_value=({"job_id": "job-1"}, "tenant_bound")):
    def write(_job, _mode, ledger):
      ledger.checkpoint()
      return {"status": "success"}
    plugin._effect_operation({"account_id": " Creator "}, "tenant-x", write, job_id="job-1", operation=operation)
  assert [e["actor"]["account_id"] for e in plugin._audit_store().list()["entries"]] == ["creator"]


def test_wave13_exported_reads_and_stop_all_record_the_canonical_actor(owner):
  from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_id_for
  plugin, store, _, records = _engagement_plugin(owner)
  plugin._audited_document_read({"success": True, "data": {}}, {"account_id": " Creator "}, "tenant-x", "ed_1")
  engagement_id = engagement_id_for(str(uuid4()))
  records["tenant-x", engagement_id] = {"active": True, "stop_all_generation": 0}
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}):
    plugin.stop_engagement_jobs(actor={"account_id": " Creator "}, tenant_id="tenant-x",
                                engagement_id=engagement_id, request_id=str(uuid4()), reason="r")
  assert [e["actor"]["account_id"] for e in plugin._audit_store().list()["entries"]] == ["creator", "creator"]


def test_wave13_local_sink_keeps_reason_codes_and_drops_free_text(owner):
  plugin, _ = plugin_fixture(owner)
  lines = []
  plugin.P = lines.append
  plugin._log_audit_event("engagement_suspended", {"tenant_id": "tenant-x", "engagement_id": "en_1", "actor": "alice",
                                                   "reason": "Contact bob@example.org about the freeze"})
  plugin._log_audit_event("engagement_stop_all_refused", {"tenant_id": "tenant-x", "actor": "alice",
                                                          "outcome": "refused", "reason": "request_conflict"})
  assert "reason" not in plugin._audit_log[0] and plugin._audit_log[1]["reason"] == "request_conflict"
  assert "bob@example.org" not in repr([plugin._audit_log, lines])


def test_wave13_selective_listing_reads_a_bounded_page_and_returns_a_cursor(owner):
  store = CstoreAuditStore(owner, "namespace")
  store.PAGE_SCAN = 4
  for _ in range(10):
    store.append(body())
  wanted = new_body(tenant_id="tenant-x", actor={"account_id": "bob", "role": "tenant_admin", "source": "api"},
                    action="settings_changed", object_kind="tenant", object_id="tenant-x")
  last = store.append(wanted)
  reads = []
  entry = store._entry
  store._entry = lambda seq: reads.append(seq) or entry(seq)
  found, cursor, pages = [], 0, 0
  while cursor is not None:
    reads.clear()
    page = store.list(actor="bob", cursor=cursor)
    assert len(reads) <= 4 + 2  # the page plus the committed-head check
    found += page["entries"]
    cursor, pages = page["next_cursor"], pages + 1
  assert found == [last] and pages == 3


def test_wave13_decision_lookup_outage_is_not_a_conflict_and_not_decided(owner):
  plugin, *_ = _engagement_plugin(owner)
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", request_id=str(uuid4()), assets=[],
                   display_name="Original")
  assert plugin.create_engagement(**arguments)["success"]
  plugin._audit_log.clear()
  with patch.object(CstoreAuditStore, "lookup_decision", side_effect=AuditStoreError("Audit listing unavailable")):
    outage = plugin.create_engagement(**arguments)
  assert outage["success"] and outage["data"]["replayed"]  # RM-308: an unreadable chain means "not decided"
  assert [entry["event"] for entry in plugin._audit_log][-1] == "audit_append_failed"


def test_wave13_review_decision_names_actor_and_object_when_the_service_skips_the_hook(owner):
  plugin, _ = plugin_fixture(owner)
  def service(operation, actor, **kwargs):
    kwargs["before_change"]()  # the service decides without calling `on_replay`
    return {"success": True, "data": {"dropped": [], "profile": {}}}
  with patch.object(plugin, "_framework_assessment_artifact", return_value={"success": True, "data": {"snapshot": {}}}), \
       patch.object(plugin, "_review_repair", return_value=None), \
       patch.object(plugin, "_call_tenant_administration", side_effect=service):
    assert plugin.mutate_framework_assessment_review(actor={"account_id": " Alice "}, tenant_id="tenant-x",
      pack_id="pack-1", revision=1, action="approve", expected_review_revision=0, request_id=str(uuid4()))["success"]
  entry, = plugin._audit_store().list()["entries"]
  assert (entry["actor"]["account_id"], entry["object"]) == ("alice", {"kind": "framework_assessment", "id": "pack-1"})


def test_wave14_second_failure_for_one_parent_is_refused_and_leaves_the_chain_usable(owner):
  store = CstoreAuditStore(owner, "namespace")
  request = body()
  parent = store.append(request)
  failure = {**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": parent["seq"]}
  first = store.append(failure)
  snapshot = dict(owner.fields)
  with pytest.raises(AuditStoreError, match="request conflict"):
    store.append({**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": parent["seq"]})
  assert owner.fields == snapshot  # refused before any slot write
  following = store.append(body())
  assert following["seq"] == first["seq"] + 1 and store.failed_request(
    request["request_id"], "settings_changed", "tenant-x")
  with pytest.raises(AuditStoreError, match="request conflict"):
    store.lookup_decision(request)


def test_wave14_failure_index_pointing_elsewhere_is_refused_without_a_write(owner):
  store = CstoreAuditStore(owner, "namespace")
  parent = store.append(body())
  owner.fields[store.request_key, f"ref:{parent['seq']}"] = 7
  snapshot = dict(owner.fields)
  with pytest.raises(AuditStoreError, match="request conflict"):
    store.append({**body(), "action": "settings_changed_failed", "outcome": "failed", "ref_seq": parent["seq"]})
  assert owner.fields == snapshot


def test_wave14_purge_all_carries_the_batch_decision_through_an_audit_outage():
  from extensions.business.cybersec.red_mesh.services import control
  from .test_triage_purge import _PurgeOwner
  from .test_triage_store import TENANT_A
  owner = _PurgeOwner()
  owner.add_job("job-1", tenant=TENANT_A)
  owner.add_job("job-2", tenant=TENANT_A)["job_status"] = "RUNNING"  # takes the stop-and-delete branch
  owner.scan_jobs = {}
  owner._log_audit_event = lambda *a, **kw: (_ for _ in ()).throw(AuditStoreError("outage"))
  owner._emit_timeline_event = lambda *a, **kw: None
  with patch.object(control, "emit_lifecycle_event"):
    result = control.purge_all_jobs(owner, decided=True)
  # The effects landed; the outage after them neither force-purges a job nor reports it failed.
  assert sorted(row["outcome"] for row in result["outcomes"]) == ["purged", "purged"] and result["jobs_failed"] == 0
  assert not {"job-1", "job-2"} & set(owner.hashes["inst"])


def _admitted(Plugin, job):
  return patch.object(Plugin, "_admitted_snapshot", return_value=(job, "tenant_bound"))


def test_wave14_each_operation_decides_under_its_own_event(owner):
  plugin, Plugin = plugin_fixture(owner)
  module = "extensions.business.cybersec.red_mesh.pentester_api_01."
  caller = dict(request_actor={"account_id": "Creator"}, tenant_id="tenant-x")
  with _admitted(Plugin, {"job_id": "job-1", "job_status": "FINALIZED", "launcher": "node-1"}), \
       patch(module + "stop_and_delete_job", return_value={"status": "success"}), \
       patch(module + "purge_job", return_value={"status": "success"}), \
       patch(module + "purge_all_jobs", return_value={"status": "success"}):
    Plugin.stop_and_delete_job(plugin, "job-1", **caller)
    Plugin.purge_job(plugin, "job-1", **caller)
    Plugin.purge_all_redmesh_data(plugin, confirm=True, **caller)
  assert [e["action"] for e in plugin._audit_store().list()["entries"]] == [
    "scan_stopped", "job_purged", "all_data_purged"]


def test_wave14_refused_purge_requests_write_no_decision(owner):
  plugin, Plugin = plugin_fixture(owner)
  caller = dict(request_actor={"account_id": "Creator"}, tenant_id="tenant-x")
  running = {"job_id": "job-1", "job_status": "RUNNING", "workers": {"node-1": {"finished": False}}}
  foreign = {"job_id": "job-1", "job_status": "FINALIZED", "launcher": "node-other"}
  with _admitted(Plugin, {"job_id": "job-1"}):
    assert Plugin.purge_all_redmesh_data(plugin, confirm=False, **caller)["status"] == "error"
  with _admitted(Plugin, running):
    assert "running" in Plugin.purge_job(plugin, "job-1", **caller)["detail"]
  binding = {"job_id": "job-1", "execution_binding": {"namespace": "namespace", "tenant_id": "tenant-x"}}
  repository = type("Jobs", (), {"get_job": lambda self, _job_id: binding})()
  with _admitted(Plugin, foreign), patch.object(Plugin, "_get_job_state_repository", return_value=repository):
    assert Plugin.purge_job(plugin, "job-1", **caller)["error"] == "job_launcher_mismatch"
    assert Plugin.stop_and_delete_job(plugin, "job-1", **caller)["error"] == "job_launcher_mismatch"
  assert not [e["action"] for e in plugin._audit_store().list()["entries"]
              if e["action"].startswith(("job_purged", "scan_stopped", "all_data_purged"))]


def test_wave14_effect_failure_entries_name_the_actor(owner):
  plugin, Plugin = plugin_fixture(owner)
  with _admitted(Plugin, {"job_id": "job-1"}):
    plugin._effect_operation({"account_id": " Creator "}, "tenant-x", lambda *a: {"status": "error"},
                             job_id="job-1", operation="jobs:purge")
  found = plugin._audit_store().list(actor="creator")["entries"]
  assert [e["action"] for e in found] == ["job_purged", "job_purged_failed"]


def test_wave14_stop_all_failure_entry_names_the_actor(owner):
  plugin, store, _, records = _engagement_plugin(owner)
  def service(operation, actor, **kwargs):
    kwargs["before_change"]()
    return {"success": False, "error": "synthetic", "status_code": 500}
  with patch.object(plugin, "_call_tenant_administration", side_effect=service):
    plugin.stop_engagement_jobs(actor={"account_id": " Creator "}, tenant_id="tenant-x",
                                engagement_id="en_1", request_id=str(uuid4()), reason="r")
  assert [e["action"] for e in plugin._audit_store().list(actor="creator")["entries"]] == [
    "engagement_stop_all", "engagement_stop_all_failed"]


def test_wave14_stop_all_replay_compares_the_decision_before_any_write(owner):
  from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_id_for
  plugin, store, _, records = _engagement_plugin(owner)
  engagement_id = engagement_id_for(str(uuid4()))
  records["tenant-x", engagement_id] = {"active": True, "stop_all_generation": 0}
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", engagement_id=engagement_id)
  first, second = str(uuid4()), str(uuid4())
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all") as serve:
    serve.return_value = {}
    assert plugin.stop_engagement_jobs(**arguments, request_id=first, reason="one")["success"]
    for request_id, marker in ((first, "current"), (second, "replaced")):
      if marker == "replaced":  # a newer marker replaces the first one; the first UUID is then replayed
        assert plugin.stop_engagement_jobs(**arguments, request_id=second, reason="two")["success"]
      before = (dict(records["tenant-x", engagement_id]), len(plugin._audit_store().list()["entries"]), serve.call_count)
      assert plugin.stop_engagement_jobs(**arguments, request_id=first, reason="changed")["status_code"] == 404
      assert (dict(records["tenant-x", engagement_id]), len(plugin._audit_store().list()["entries"]),
              serve.call_count) == before
  assert records["tenant-x", engagement_id]["stop_all_generation"] == 2


def test_wave14_operator_reason_of_a_suspend_stays_out_of_the_local_sinks(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
  plugin, _ = plugin_fixture(owner)
  lines = []
  plugin.P = lines.append
  from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_id_for
  engagement_id = engagement_id_for(str(uuid4()))
  row = {"active": True, "engagement_hash": "h" * 64, "engagement_id": engagement_id}
  store = SimpleNamespace(get=lambda *a: dict(row), put=lambda *a, **kw: None)
  service = TenantAdministrationService(None, store)
  service._authorized_tenant = lambda *a: ({}, SimpleNamespace(account_id="alice", tenant_memberships=[]))
  service._engagement_row = lambda record, tenant=None: record
  from extensions.business.cybersec.red_mesh.pentester_api_01 import _AdministrativeAudit
  audit = _AdministrativeAudit(plugin)
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.holds_platform_role", return_value=True):
    service._change_suspension({}, "tenant-x", engagement_id, "terminated_acme_contract", True, audit)
  assert "terminated_acme_contract" not in repr([plugin._audit_log, lines])
  entry, = plugin._audit_store().list()["entries"]
  assert entry["action"] == "engagement_suspended"


def test_wave14_create_engagement_on_a_decided_uuid_leaves_one_local_record(owner):
  plugin, store, _, records = _engagement_plugin(owner)
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", request_id=str(uuid4()), assets=[],
                   display_name="Original")
  assert plugin.create_engagement(**arguments)["success"]
  chain = plugin._audit_store().list()["entries"]
  records.clear()  # the decision is durable and unfailed, but its row never landed
  plugin._audit_log.clear()
  assert plugin.create_engagement(**arguments)["status_code"] == 404
  refused, = plugin._audit_log
  assert (refused["event"], refused["reason"]) == ("engagement_created_refused", "request_decided")
  assert plugin._audit_store().list()["entries"] == chain


def _stop_all_fixture(owner):
  from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_id_for
  plugin, store, _, records = _engagement_plugin(owner)
  engagement_id = engagement_id_for(str(uuid4()))
  records["tenant-x", engagement_id] = {"active": True, "stop_all_generation": 0}
  arguments = dict(actor={"account_id": "alice"}, tenant_id="tenant-x", engagement_id=engagement_id, reason="halt")
  return plugin, records, engagement_id, arguments


@pytest.mark.parametrize("marker_time", ["decision", "earlier"])
def test_wave16_stale_stop_all_replay_is_ordered_by_decision_sequence_not_time(owner, marker_time):
  from datetime import datetime, timezone
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  first, second = str(uuid4()), str(uuid4())
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all") as serve, \
       patch("extensions.business.cybersec.red_mesh.services.engagement_stop.engagement_jobs", return_value=[]):
    serve.return_value = {}
    assert plugin.stop_engagement_jobs(**arguments, request_id=first)["success"]
    decided = plugin._audit_store().list()["entries"][0]["occurred_at"]
    assert plugin.stop_engagement_jobs(**arguments, request_id=second)["success"]
    row = records["tenant-x", engagement_id]
    # The newer marker carries the first decision's own time, or an earlier one (a slower node clock).
    row["stop_all_at"] = datetime.fromtimestamp(
      (decided if marker_time == "decision" else decided - 60000) / 1000, timezone.utc).isoformat()
    row["suspended"] = False  # the administrator resumes
    before = (dict(row), len(plugin._audit_store().list()["entries"]), serve.call_count)
    replay = plugin.stop_engagement_jobs(**arguments, request_id=first)
    assert replay["success"] and replay["data"]["replayed"] is True
    assert (dict(row), len(plugin._audit_store().list()["entries"]), serve.call_count) == before


def test_wave16_stop_all_retry_of_an_older_marker_with_a_later_clock_still_writes(owner):
  from datetime import datetime, timedelta, timezone
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  first, retried = str(uuid4()), str(uuid4())
  store = plugin._execution_service().store
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}):
    assert plugin.stop_engagement_jobs(**arguments, request_id=first)["success"]
    with patch.object(store, "put", side_effect=TenantStoreError("synthetic")):  # decided, marker never landed
      assert plugin.stop_engagement_jobs(**arguments, request_id=retried)["status_code"] == 503
    row = records["tenant-x", engagement_id]
    row["stop_all_at"] = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()  # a fast clock wrote it
    assert plugin.stop_engagement_jobs(**arguments, request_id=retried)["success"]
  assert records["tenant-x", engagement_id]["stop_all_request_id"] == retried


def _foreign_marker(row, request_id, **extra):
  """What a writer without the audit chain leaves: a new marker and generation, no decision."""
  row.update(stop_all_generation=row["stop_all_generation"] + 1, stop_all_request_id=request_id,
             stop_all_at="2099-01-01T00:00:00+00:00", stop_all_by="legacy", stop_all_reason="legacy", **extra)


@pytest.mark.parametrize("leftover", [{}, {"stop_all_seq": 1}])
def test_wave17_stale_replay_holds_against_a_marker_without_a_usable_seq(owner, leftover):
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  first = str(uuid4())
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all") as serve, \
       patch("extensions.business.cybersec.red_mesh.services.engagement_stop.engagement_jobs", return_value=[]):
    serve.return_value = {}
    assert plugin.stop_engagement_jobs(**arguments, request_id=first)["success"]
    row = records["tenant-x", engagement_id]
    # A base-version or pre-phase node writes a newer marker (a stale `stop_all_seq` may stay beside it).
    _foreign_marker(row, str(uuid4()), **leftover)
    row["suspended"] = False  # the administrator resumes
    before = (dict(row), len(plugin._audit_store().list()["entries"]), serve.call_count)
    replay = plugin.stop_engagement_jobs(**arguments, request_id=first)
    assert replay["success"] and replay["data"]["replayed"] is True
    assert (dict(row), len(plugin._audit_store().list()["entries"]), serve.call_count) == before


def test_wave17_a_pre_phase_marker_present_at_decision_time_does_not_block_the_retry(owner):
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  row = records["tenant-x", engagement_id]
  _foreign_marker(row, str(uuid4()))  # already there when the request is decided
  request = str(uuid4())
  store = plugin._execution_service().store
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}):
    with patch.object(store, "put", side_effect=TenantStoreError("synthetic")):  # first write fails
      assert plugin.stop_engagement_jobs(**arguments, request_id=request)["status_code"] == 503
    assert plugin.stop_engagement_jobs(**arguments, request_id=request)["success"]
  assert records["tenant-x", engagement_id]["stop_all_request_id"] == request


def test_wave18_the_requests_own_marker_landing_between_the_reads_is_a_replay_not_stale(owner):
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  first = str(uuid4())
  service = plugin._execution_service()
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}) as serve, \
       patch("extensions.business.cybersec.red_mesh.services.engagement_stop.engagement_jobs", return_value=[]):
    assert plugin.stop_engagement_jobs(**arguments, request_id=first)["success"]
    row = records["tenant-x", engagement_id]
    first_marker = dict(row)
    _foreign_marker(row, str(uuid4()))
    reads = []
    real_get = service.store.get

    def get(kind, *key):
      found = real_get(kind, *key)
      if kind == "engagement":
        reads.append(1)
        if len(reads) == 2:  # the same request lands its own marker on a newer generation
          records["tenant-x", engagement_id].update(stop_all_request_id=first, stop_all_generation=first_marker["stop_all_generation"] + 2)
          return real_get(kind, *key)
      return found
    with patch.object(service.store, "get", side_effect=get):
      replay = plugin.stop_engagement_jobs(**arguments, request_id=first)
  # Answered as a replay of the request's own marker (served again); a stale answer serves nothing.
  assert replay["success"] and serve.call_count == 2
  assert serve.call_args.args[1]["replayed"] is True  # the service answered a replay
  # The retry wrote nothing more: a write would `put` a new dict in place of `row`.
  assert records["tenant-x", engagement_id] is row and row["stop_all_generation"] == first_marker["stop_all_generation"] + 2


def test_wave18_a_decision_without_observed_generation_is_never_stale(owner):
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  first = str(uuid4())
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}), \
       patch("extensions.business.cybersec.red_mesh.services.engagement_stop.engagement_jobs", return_value=[]):
    assert plugin.stop_engagement_jobs(**arguments, request_id=first)["success"]
    _foreign_marker(records["tenant-x", engagement_id], str(uuid4()))
    real = plugin._log_audit_event
    # A round-15/16 or pre-phase decision: the stored entry has no `observed_generation`.
    with patch.object(plugin, "_log_audit_event",
                      side_effect=lambda *a, **k: {key: v for key, v in real(*a, **k).items() if key != "observed_generation"}):
      replay = plugin.stop_engagement_jobs(**arguments, request_id=first)
  assert replay["success"] and records["tenant-x", engagement_id]["stop_all_request_id"] == first


def test_wave16_stale_stop_all_replay_answers_the_public_shape(owner):
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  first, second = str(uuid4()), str(uuid4())
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}), \
       patch("extensions.business.cybersec.red_mesh.services.engagement_stop.engagement_jobs", return_value=[]):
    assert plugin.stop_engagement_jobs(**arguments, request_id=first)["success"]
    fresh = plugin.stop_engagement_jobs(**arguments, request_id=second)
    replay = plugin.stop_engagement_jobs(**arguments, request_id=first)
  assert replay["success"]
  assert set(replay["data"]) == {"engagementId", "stopAllAt", "replayed", "jobs"}
  assert replay["data"]["jobs"] == [] and replay["data"]["replayed"] is True


def test_wave16_a_non_v4_request_id_is_a_400_before_any_audit(owner):
  from uuid import uuid1
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  refused = plugin.stop_engagement_jobs(**arguments, request_id=str(uuid1()))
  assert (refused["status_code"], refused["error"]) == (400, "invalid_request")
  assert plugin._audit_store().list()["entries"] == []


def test_wave17_a_stored_tenant_binding_keeps_the_canonical_check_only(owner):
  from types import SimpleNamespace
  from uuid import uuid1
  from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
  stored = str(uuid1())
  seen = []
  store = SimpleNamespace(get=lambda *a: {})
  service = TenantAdministrationService(None, store)
  service._receipt = lambda actor, request_id: seen.append(request_id) or {}
  service._assert_tenant_binding = lambda *a: None
  service._binding = lambda receipt: {}
  service._validate_tenant({"tenant_id": "tn_x", "display_name": "d", "domain_id": "d", "created_by": "alice",
                            "created_at": "t", "actor_id": "alice", "allow_pentester": True, "request_id": stored})
  assert seen == [stored]


def test_wave16_a_retried_revoke_write_that_fails_links_to_its_earlier_decision(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.pentester_api_01 import _AdministrativeAudit
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, store, service, records = _engagement_plugin(owner)
  service._engagement_row = lambda record, tenant=None: dict(record)
  records["tenant-x", "en_old"] = {"tenant_id": "tenant-x", "engagement_id": "en_old", "engagement_hash": "h" * 64,
                                   "active": True, "superseded_by": None}
  new = {"tenant_id": "tenant-x", "engagement_id": "en_new", "supersedes": "en_old", "revoke_superseded": True,
         "created_by": "alice"}
  account = SimpleNamespace(account_id="alice", tenant_memberships=[])
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.holds_platform_role", return_value=True):
    for crashed in (True, False):  # the first call dies after its decision; the retry reuses it and fails too
      audit = _AdministrativeAudit(plugin)
      with patch.object(store, "put", side_effect=TenantStoreError("synthetic")), pytest.raises(TenantStoreError):
        service._finish_replacement(new, account, audit)
      if not crashed:
        audit.finish({"success": False, "error": "unavailable"})
  entries = plugin._audit_store().list()["entries"]
  decision, = [e for e in entries if e["action"] == "engagement_revoked"]
  failures = [e for e in entries if e["action"] == "engagement_revoked_failed"]
  assert [f["ref_seq"] for f in failures] == [decision["seq"]]


def test_wave15_stop_all_retry_of_a_marker_that_never_landed_still_writes_it(owner):
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  request = str(uuid4())
  store = plugin._execution_service().store
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}), \
       patch.object(store, "put", side_effect=TenantStoreError("synthetic")):
    assert plugin.stop_engagement_jobs(**arguments, request_id=request)["status_code"] == 503
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}):
    assert plugin.stop_engagement_jobs(**arguments, request_id=request)["success"]
  assert records["tenant-x", engagement_id]["stop_all_request_id"] == request


def test_wave15_audit_outage_on_stop_all_proceeds_and_is_not_a_conflict(owner):
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  plugin, records, engagement_id, arguments = _stop_all_fixture(owner)
  with patch.object(CstoreAuditStore, "append", side_effect=TenantStoreError("outage")):
    assert plugin.stop_engagement_jobs(**arguments, request_id=str(uuid4()))["success"]  # RM-308: fail-open
  request = str(uuid4())
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", return_value={}):
    assert plugin.stop_engagement_jobs(**arguments, request_id=request)["success"]
    assert plugin.stop_engagement_jobs(**{**arguments, "reason": "other"}, request_id=request)["status_code"] == 404


def test_wave15_a_manual_revoke_decision_does_not_satisfy_a_replacements_revoke(owner):
  from types import SimpleNamespace
  from extensions.business.cybersec.red_mesh.pentester_api_01 import _AdministrativeAudit
  plugin, _, service, records = _engagement_plugin(owner)
  service._engagement_row = lambda record, tenant=None: dict(record)
  old = {"tenant_id": "tenant-x", "engagement_id": "en_old", "engagement_hash": "h" * 64, "active": True,
         "superseded_by": None}
  new = {"tenant_id": "tenant-x", "engagement_id": "en_new", "supersedes": "en_old", "revoke_superseded": True,
         "created_by": "alice"}
  records["tenant-x", "en_old"] = old
  # A manual revoke of en_old was decided, then crashed before its row write.
  plugin._log_audit_event("engagement_revoked", {"tenant_id": "tenant-x", "engagement_id": "en_old",
    "actor": "bob", "reason": "manual", "change_payload": {"reason": "manual"}})
  account = SimpleNamespace(account_id="alice", tenant_memberships=[])
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.holds_platform_role", return_value=True):
    service._finish_replacement(new, account, _AdministrativeAudit(plugin))
  entries = [e for e in plugin._audit_store().list()["entries"] if e["action"] == "engagement_revoked"]
  assert [e["actor"]["account_id"] for e in entries] == ["bob", "alice"]
  assert records["tenant-x", "en_old"]["revoke_reason"] == "Replaced by en_new"


def test_wave15_stop_refuses_a_record_the_service_would_not_normalize_without_a_decision(owner):
  plugin, Plugin = plugin_fixture(owner)
  caller = dict(request_actor={"account_id": "Creator"}, tenant_id="tenant-x")
  no_launcher = {"job_id": "job-1", "job_status": "RUNNING"}
  binding = {"job_id": "job-1", "execution_binding": {"namespace": "namespace", "tenant_id": "tenant-x"}}
  repository = type("Jobs", (), {"get_job": lambda self, _job_id: binding})()
  with _admitted(Plugin, no_launcher), patch.object(Plugin, "_get_job_state_repository", return_value=repository):
    assert Plugin.stop_and_delete_job(plugin, "job-1", **caller) == {"error": "job_not_found", "detail": "Job not found", "job_id": "job-1"}
  assert plugin._audit_store().list()["entries"] == []


def test_wave15_owner_rejected_entry_names_the_admitted_actor(owner):
  plugin, Plugin = plugin_fixture(owner)
  caller = dict(request_actor={"account_id": " Creator "}, tenant_id="tenant-x")
  foreign = {"job_id": "job-1", "job_status": "FINALIZED", "launcher": "node-other"}
  binding = {"job_id": "job-1", "execution_binding": {"namespace": "namespace", "tenant_id": "tenant-x"}}
  repository = type("Jobs", (), {"get_job": lambda self, _job_id: binding})()
  with _admitted(Plugin, foreign), patch.object(Plugin, "_get_job_state_repository", return_value=repository):
    assert Plugin.purge_job(plugin, "job-1", **caller)["error"] == "job_launcher_mismatch"
    assert Plugin.stop_and_delete_job(plugin, "job-1", **caller)["error"] == "job_launcher_mismatch"
  assert [e["action"] for e in plugin._audit_store().list(actor="creator")["entries"]] == [
    "job_purge_owner_rejected", "job_stop_and_delete_owner_rejected"]


def test_wave15_stop_and_purge_endpoints_with_real_services_leave_one_entry_each(owner):
  from extensions.business.cybersec.red_mesh.services import control
  from .test_triage_purge import _PurgeOwner, _PurgeRepo
  from .test_triage_store import TENANT_A
  plugin, Plugin = plugin_fixture(owner)
  backing = _PurgeOwner()
  finished = backing.add_job("job-1", tenant=TENANT_A)
  running = backing.add_job("job-2", tenant=TENANT_A)
  running["job_status"] = "RUNNING"
  for name in ("chainstore_hget", "chainstore_hset", "chainstore_hkeys", "chainstore_hgetall",
               "_normalize_job_record", "_get_job_from_cstore"):
    setattr(plugin, name, getattr(backing, name))
  plugin.__class__ = type("RealPlugin", (Plugin,), {  # the services read this off the class
    "_get_artifact_repository": lambda self: _PurgeRepo(backing)})
  plugin._stream_id, plugin.cfg_instance_id, plugin.scan_jobs, plugin.ee_addr = "deployment", "inst", {}, "node-a"
  plugin._emit_timeline_event = lambda *a, **kw: None
  caller = dict(request_actor={"account_id": "Creator"}, tenant_id="tenant-x")
  with patch.object(control, "emit_lifecycle_event"):
    for job_id, job, endpoint in (("job-2", running, Plugin.stop_and_delete_job), ("job-1", finished, Plugin.purge_job)):
      with _admitted(Plugin, dict(job)):
        result = endpoint(plugin, job_id, **caller)
        assert result.get("status") == "success", result
  assert [e["action"] for e in plugin._audit_store().list()["entries"]] == ["scan_stopped", "job_purged"]


def test_a_failed_append_never_refuses_the_action_and_logs_one_error_line(owner):
  # RM-308: the default. An outage or a fork head mismatch returns None and names action, actor and reason.
  for failure in (RuntimeError("fixture-secret"), AuditStoreError("Audit head mismatch")):
    plugin, _ = plugin_fixture(owner)
    lines = []
    plugin.P = lambda line, **kwargs: lines.append(line)
    with patch.object(CstoreAuditStore, "append", side_effect=failure):
      assert plugin._log_audit_event("scan_launched", {"actor": "alice", "change_payload": {"token": "fixture-secret"}}) is None
      assert plugin._log_audit_event("scan_launched", {"actor": "alice\nforged"}) is None
      with pytest.raises(AuditStoreError, match="Audit append unavailable"):
        plugin._log_audit_event("audit_exported", {"actor": "alice"}, required=True)
    missed = [line for line in lines if "Audit append failed" in line and "action=scan_launched actor=alice reason" in line]
    assert len(missed) == 1 and "actor=alice" in missed[0] and f"reason={type(failure).__name__}" in missed[0]
    assert "fixture-secret" not in repr(lines)
    assert all("\n" not in line for line in lines)


def test_a_failure_link_already_recorded_does_not_lose_the_structured_failure():
  # RM-308: two retries can adopt one pending decision; the second compensation meets the existing link.
  from extensions.business.cybersec.red_mesh.pentester_api_01 import _AdministrativeAudit

  class Plugin:
    def _log_audit_event(self, event, details, **kwargs):
      raise AuditRequestConflict("ref_seq already linked")
  audit = _AdministrativeAudit(Plugin())
  audit.decisions[("engagement_revoked", "e1")] = ({"actor": "alice"}, None, 7)
  failure = {"success": False, "error": "unavailable", "status_code": 503}
  assert audit.finish(failure) == failure


def test_a_missed_entry_without_an_actor_logs_the_system_actor_the_entry_would_carry(owner):
  plugin, _ = plugin_fixture(owner)
  lines = []
  plugin.P = lambda line, **kwargs: lines.append(line)
  with patch.object(CstoreAuditStore, "append", side_effect=RuntimeError("down")):
    assert plugin._log_audit_event("continuous_stopped_engagement_ended", {}) is None
  assert any("actor=system" in line and "action=continuous_stopped_engagement_ended" in line for line in lines)


def test_prepare_tenant_replay_lookup_failure_is_not_decided_and_a_good_lookup_still_enforces(owner):
  # RM-308 option B: a lookup that raises is "not decided" (logged); one that succeeds keeps the replay protection.
  plugin, _ = plugin_fixture(owner)
  lines = []
  plugin.P = lambda line, **kwargs: lines.append(line)
  details = {"tenant_id": None, "actor": "alice", "audit_request_id": str(uuid4()), "change_payload": {"x": 1}}
  with patch.object(CstoreAuditStore, "lookup_decision", side_effect=AuditStoreError("Audit head mismatch")):
    assert plugin._lookup_decision("tenant_prepared", details, details["audit_request_id"], "alice") is None
    with pytest.raises(TenantStoreError):
      plugin._lookup_decision("tenant_prepared", details, details["audit_request_id"], "alice", strict=True)
  assert any("Audit append failed" in line and "actor=alice" in line for line in lines)
  decided = {"seq": 7}
  with patch.object(CstoreAuditStore, "lookup_decision", return_value=decided):
    assert plugin._lookup_decision("tenant_prepared", details, details["audit_request_id"], "alice") == decided
  with patch.object(CstoreAuditStore, "lookup_decision", side_effect=AuditRequestConflict("conflict")):
    with pytest.raises(AuditRequestConflict):
      plugin._lookup_decision("tenant_prepared", details, details["audit_request_id"], "alice")


def test_fail_open_hard_stop_and_stop_all_proceed_and_log(owner):
  # RM-308: stopping a scan is a scan flow; a missed audit entry (fork head mismatch) never blocks it.
  from extensions.business.cybersec.red_mesh import pentester_api_01 as module
  plugin, Plugin = plugin_fixture(owner)
  lines = []
  plugin.P = lambda line, **kwargs: lines.append(line)
  stopped = []
  def fake_stop(_owner, job_id, stop_type, checked_job, ledger, before_change):
    before_change()
    stopped.append(stop_type)
    return {"status": "success"}
  def administration(_operation, _actor, before_change, **_kwargs):
    before_change(1)
    return {"success": True, "data": {"stale": False, "confirmed": True}}
  with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("Audit head mismatch")), \
       patch.object(Plugin, "_admitted_snapshot", return_value=({"job_id": "job-1"}, "tenant_bound")), \
       patch.object(Plugin, "_normalize_job_record", side_effect=lambda key, job: (key, job)), \
       patch.object(module, "stop_monitoring", side_effect=fake_stop), \
       patch.object(module, "serve_stop_all", return_value={"jobs": []}), \
       patch.object(plugin, "_call_tenant_administration", side_effect=administration):
    assert plugin.stop_monitoring("job-1", "HARD", {"account_id": "alice"}, "tenant-x")["status"] == "success"
    assert plugin.stop_engagement_jobs({"account_id": "alice"}, "tenant-x", "eg", "request-1")["success"] is True
  assert stopped == ["HARD"]
  for action in ("scan_stopped", "engagement_stop_all"):
    assert any(f"action={action} actor=alice" in line for line in lines), action
