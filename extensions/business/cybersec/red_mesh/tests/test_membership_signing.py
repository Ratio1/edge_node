"""Wallet-signed access writes, edge side (RM-292 phase 4b, contract §14.1, §14.3, §14.4, §14.8 Part B).

Vectors are pinned with the Hardhat account 0 key (a public test key); the Navigator suite pins the same values.
`record_audit_event` runs through the real plugin, administration service and CStore adapters.
"""
import hashlib
import json
from unittest.mock import patch
from uuid import uuid4

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data

from extensions.business.cybersec.red_mesh.services import action_wallet_signature as action
from extensions.business.cybersec.red_mesh.services import report_wallet_signature as wallet
from extensions.business.cybersec.red_mesh.tenancy import tenancy_namespace
from extensions.business.cybersec.red_mesh.tenancy.access_change import OPERATION_EVENT
from extensions.business.cybersec.red_mesh.tenancy.audit_emitter import EMITTED_ACTIONS
from .test_signing_policy import PolicyCase

KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
OTHER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
SIGNED_AT = 1796000000
ZERO = "0x" + "00" * 32
TOKEN = "emitter-token-material-at-least-32-bytes"
PRIOR_1 = "0x214f4f9dff92fbbb77dce6502ef5b034c3d4ae5ad43712af81d6adeeb5346f9b"  # sha256("prior-1")

# One vector per access type and the platform variant (zero `tenantIdHash`). Inputs: deployment `redmesh-test`,
# actor `admin-1`, tenant `tenant-a` (its hash 0x6b46...), the digest, signature and commitment are the pinned outputs.
VECTORS = {
  "role_grant": {
    "request": "11111111-1111-4111-8111-111111111111", "tenant": "tenant-a", "operation": "role_set",
    "target": "member-1", "role": "tenant_user", "state": "", "before": "tenant_user", "after": "tenant_user",
    "prior": PRIOR_1,
    "digest": "0xf16a138fff5f6102cdcc75848318d07de3af0492e7706375d91d1e02ce71bf53",
    "signature": ("0xbee673f3ca52cc7da96d04d87b076eabc519231648d5dfe6c4c41bfc835670ca5528dfd95c8e1266fc5ed5cf17716a49"
                  "9a12d935c0934310a50554be5ca6b3d21c"),
    "commitment": "sha256:771dd604fac97cc57ff8b8faf5e81402ad837791c10b2b16a6005bf49324e6bc"},
  "role_revoke": {
    "request": "22222222-2222-4222-8222-222222222222", "tenant": "tenant-a", "operation": "role_set",
    "target": "member-1", "role": "tenant_user", "state": "", "before": "tenant_admin", "after": "tenant_user",
    "prior": PRIOR_1,
    "digest": "0xc06caea7b7a6f1cb62705744d897d855bb611a4a1ff6a750ac4cb47b603bb209",
    "signature": ("0x0546ab8aa30204146796a18f2527aae0442a0bf1741d2127d2202252676370ac51d627f1f01863c654639b757d4754ea"
                  "b4b4bc846cb34ba2a3b5557caa20c4441b"),
    "commitment": "sha256:6c1e994a4e150ab3d6ae1f9dc6df99bedde0174dbf154dd43f21a9140e747425"},
  "membership_grant": {
    "request": "33333333-3333-4333-8333-333333333333", "tenant": "tenant-a", "operation": "account_restore",
    "target": "member-1", "role": "", "state": "active", "before": "tenant_user", "after": "tenant_user",
    "prior": PRIOR_1,
    "digest": "0xbbf5e4a86b43d3d7f4e9f9636b2eb0e4fa2e03040fb036e3e767e45e7ca7dcf3",
    "signature": ("0xa030ebfe31a16e3a49efb8caad92b2bd9ea4f0003bba8d16df5335e79013b0387292155626cff550d3aa63b10162ce3c"
                  "a9f1f9ce43ff9a5c1cdd66dbab82aed71b"),
    "commitment": "sha256:67c87cbef4b841800a258a378bf2b7c4d2b97734a9ad452a7130162275a0d172"},
  "membership_revoke": {
    "request": "44444444-4444-4444-8444-444444444444", "tenant": "tenant-a", "operation": "account_archive",
    "target": "member-1", "role": "", "state": "deactivated", "before": "tenant_user", "after": "tenant_user",
    "prior": PRIOR_1,
    "digest": "0xe8c9bd84d1f6be6544e833dff564bd13eac5a4c7d133baeba5567a80350b58aa",
    "signature": ("0x6e90d542ed725fc049f61774317d05b0ed92ddb48640b58e5043e22b29421f4e5765445a42b1ec71714ccb1c24a0b44d"
                  "d09206346892878e0e5b9e563088fe311c"),
    "commitment": "sha256:e0bd182acbbb5dd66c49c4d715f22552ad0fdb3c48850d54cacb00d2295563e6"},
  "platform": {
    "type": "membership_grant", "request": "55555555-5555-4555-8555-555555555555", "tenant": None,
    "operation": "account_create", "target": "platform-1", "role": "super_pentester", "state": "", "before": "",
    "after": "super_pentester", "prior": ZERO,
    "digest": "0x4ddb3200bc533f0a28422232fcd7937ca2ef419ed2b8c806bf1a4e4451edb252",
    "signature": ("0x3257eb87dd1df5c3e799d9aa1b958c3db209297f888b4e73ca983298bde9625b1f2bfc4df45ed639cea26232ae716b4f"
                  "81a3ac2aead9bb98b7cc75dccb15a5771c"),
    "commitment": "sha256:15c28e8a55e661af2605ea2cca1aec0bb06e464baf96ec1e774f0f2bc63a8b36"},
}
MEMBERSHIP_TYPE = ("MembershipAction(string schema,string deployment,bytes32 tenantIdHash,string requestId,"
                   "string actionType,string actorAccountId,string operation,string targetAccountId,string role,"
                   "string state,string beforeRoles,string afterRoles,bytes32 priorStateHash,uint64 signedAt)")


def vector_message(name, **override):
  vector = VECTORS[name]
  return action.build_message(
    vector.get("type", name), deployment="redmesh-test", tenant_id=vector["tenant"], request_id=vector["request"],
    actor_account_id="admin-1", signed_at=SIGNED_AT, operation=vector["operation"], targetAccountId=vector["target"],
    role=vector["role"], state=vector["state"], beforeRoles=vector["before"], afterRoles=vector["after"],
    priorStateHash=vector["prior"]) | override


def sign(action_type, message, key=KEY):
  typed = action.build_typed_data(action_type, message)
  signature = Account.sign_message(encode_typed_data(full_message=typed), key).signature.hex()
  return {"address": Account.from_key(key).address, "signature": "0x" + signature.removeprefix("0x"), "typed_data": typed}


def refusal_of(call):
  with pytest.raises(wallet.WalletRefusal) as refusal:
    call()
  return refusal.value


@pytest.mark.parametrize("name", VECTORS)
def test_each_vector_hashes_signs_recovers_and_commits_exactly(name):
  vector, action_type = VECTORS[name], VECTORS[name].get("type", name)
  good = sign(action_type, vector_message(name))
  assert wallet.typed_data_digest(good["typed_data"]) == vector["digest"]
  assert good["signature"] == vector["signature"]
  assert wallet.actor_signature(vector["signature"]) == vector["commitment"]
  recovered = action.recover(good, action_type)
  assert recovered["address"] == ADDRESS
  assert action.match(recovered, action_type, vector_message(name), now=SIGNED_AT)["digest"] == vector["digest"]
  assert good["typed_data"]["primaryType"] == "MembershipAction"


def test_the_platform_vector_has_the_zero_tenant_hash_and_the_type_string_is_the_contracts():
  assert vector_message("platform")["tenantIdHash"] == ZERO
  assert vector_message("role_grant")["tenantIdHash"] == "0x6b46283e0af9c53ce87bca5b931e9c59144ed725fe055fcfba7290ef7d01e26c"
  types = action.types_for("role_grant")["MembershipAction"]
  assert "MembershipAction(" + ",".join(f"{f['type']} {f['name']}" for f in types) + ")" == MEMBERSHIP_TYPE


@pytest.mark.parametrize("field,value", (
  ("operation", "role_remove"), ("beforeRoles", "tenant_admin"), ("afterRoles", "tenant_admin"),
  ("priorStateHash", "0x" + "ee" * 32), ("targetAccountId", "member-2"), ("role", "tenant_admin"),
  ("state", "active"), ("actionType", "role_revoke"), ("tenantIdHash", ZERO), ("actorAccountId", "someone-else")))
def test_each_signed_access_field_must_match_what_the_edge_rebuilt(field, value):
  other = sign("role_grant", vector_message("role_grant", **{field: value}))
  recovered = action.recover(other, "role_grant")
  mismatch = refusal_of(lambda: action.match(recovered, "role_grant", vector_message("role_grant"), now=SIGNED_AT))
  assert (mismatch.code, mismatch.detail) == ("wallet_typed_data_mismatch", {"detail": {"field": field}})


def test_the_other_types_typed_data_is_invalid_for_an_access_type_and_back():
  assert refusal_of(lambda: action.recover(sign("tenant_delete", action.build_message(
    "tenant_delete", deployment="d", tenant_id="t", request_id=VECTORS["role_grant"]["request"],
    actor_account_id="a", signed_at=SIGNED_AT)), "role_grant")).code == "wallet_signature_invalid"


@pytest.mark.parametrize("operation,before,after,expected", (
  ("role_set", ["tenant_admin"], ["tenant_user"], "role_revoke"),   # a grant over an existing higher role
  ("role_set", ["tenant_user"], ["tenant_admin"], "role_revoke"),   # replaces tenant_user: a mixed set is the stricter type
  ("role_set", ["tenant_user"], ["tenant_admin", "tenant_user"], "role_grant"),
  ("role_set", [], ["tenant_user"], "role_grant"),
  ("role_remove", ["tenant_user"], [], "role_revoke"),
  ("account_create", [], ["tenant_user"], "membership_grant"),
  ("account_attach", [], ["tenant_user"], "membership_grant"),
  ("account_restore", ["tenant_user"], ["tenant_user"], "membership_grant"),
  ("account_archive", ["tenant_user"], ["tenant_user"], "membership_revoke"),
  ("account_remove", ["tenant_user"], ["tenant_user"], "membership_revoke")))
def test_the_policy_type_of_each_operation(operation, before, after, expected):
  assert action.policy_type(operation, before, after) == expected


def test_the_prior_state_hash_preimage_is_independent_of_row_order():
  from types import SimpleNamespace as NS
  tenant = "tn_2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
  generation = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  one = NS(account_generation=generation, state="active", tenant_memberships=(NS(role="tenant_user", tenant_id=tenant),))
  two = NS(account_generation=generation, state="deactivated", tenant_memberships=(
    NS(role="tenant_user", tenant_id=tenant), NS(role="super_pentester", tenant_id=None)))
  assert action.prior_state_hash(one) == "0x53c87e7cf297cc79f14f77a47e10c5efe1ae5500a8155f4c339ef486dc24b625"
  assert action.prior_state_hash(two) == "0x1727efc7900e0191500a5d377ca4156045325c47a31f0b2d9cdcdbb158b11930"
  two.tenant_memberships = tuple(reversed(two.tenant_memberships))
  assert action.prior_state_hash(two) == "0x1727efc7900e0191500a5d377ca4156045325c47a31f0b2d9cdcdbb158b11930"
  assert action.prior_state_hash(None) == ZERO


def test_every_operation_maps_to_an_emitted_refused_class_event():
  assert set(OPERATION_EVENT.values()) <= EMITTED_ACTIONS


def prior_hash(store, name):
  """An independent computation of §14.1 from the stored record (the standard `json` module, sorted keys)."""
  record = store.data.get(("deployment:auth", name))
  if not isinstance(record, dict):
    return ZERO
  rows = sorted(({"role": r["role"], "tenant_id": r["tenant_id"]} for r in record["memberships"]),
                key=lambda row: (row["tenant_id"] or "", row["role"]))
  text = json.dumps({"generation": record["generation"], "memberships": rows, "state": record["state"]},
                    sort_keys=True, separators=(",", ":"))
  return "0x" + hashlib.sha256(text.encode()).hexdigest()


class AccessCase(PolicyCase):
  """The decision protocol and the signing payload endpoint, over a tenant with a member, an admin and a platform pentester."""

  def setUp(self):
    super().setUp()
    self.storage.account("bob", memberships=[{"role": "tenant_user", "tenant_id": self.tenant}])
    self.storage.account("boss", memberships=[{"role": "tenant_admin", "tenant_id": self.tenant},
                                              {"role": "tenant_user", "tenant_id": self.tenant}])
    self.storage.account("pent", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.other = self.prepare("other")
    self.storage.account("multi", memberships=[{"role": "super_pentester", "tenant_id": self.tenant},
                                               {"role": "super_pentester", "tenant_id": self.other}])
    self.deployment = tenancy_namespace(self.plugin)
    self.audit_cursor = self.last_seq()  # the second tenant's preparation is not under test
    patcher = patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TOKEN})
    patcher.start()
    self.addCleanup(patcher.stop)

  def view(self, operation, target, tenant, role="", state=""):
    return self.ok(self.plugin._execution_service().access_change_view(
      operation, target, tenant, role or None, state or None))

  def post(self, event, operation, target, tenant="default", *, role="", state="", actor="creator", request=None,
           signature=None, intent=None, decision=True, outcome="allowed", ref_seq=0, **payload):
    tenant = self.tenant if tenant == "default" else tenant
    view = self.view(operation, target, tenant, role, state)
    body = {"operation": operation, "target_account_id": target, "role": role, "state": state,
            "before_roles": view["before_roles"], "after_roles": view["after_roles"],
            "prior_state_hash": view["prior_state_hash"]}
    if view["tenant_ids"]:
      body["tenant_ids"] = view["tenant_ids"]
    body.update(payload)
    call = {"event": event, "request_id": request or str(uuid4()), "tenant_id": view["entry_tenant_id"] if tenant != "route" else None,
            "actor": {"account_id": actor, "role": "super_tenant_admin"}, "object_ref": {"kind": "account", "id": target},
            "payload": body, "decision": decision, "outcome": outcome}
    if tenant == "route":
      call["tenant_id"] = None
    return call, view

  def record(self, call, **extra):
    return self.Plugin.record_audit_event(self.plugin, TOKEN, **{**call, **extra})

  def signature_for(self, call, action_type, key=KEY, **message_override):
    payload = call["payload"]
    message = action.build_message(
      action_type, deployment=self.deployment, tenant_id=call["tenant_id"], request_id=call["request_id"],
      actor_account_id=call["actor"]["account_id"], signed_at=SIGNED_AT, operation=payload["operation"],
      targetAccountId=payload["target_account_id"], role=payload["role"], state=payload["state"],
      beforeRoles=payload["before_roles"], afterRoles=payload["after_roles"], priorStateHash=payload["prior_state_hash"])
    return sign(action_type, {**message, **message_override}, key)

  def chain(self):
    return self.plugin._audit_store().list(cursor=self.audit_cursor)["entries"]

  def invalid(self, result):
    self.refused(result, 400, "invalid_request")

  def set_user_wallet(self, action_type, tenant=None):
    if tenant is None:
      self.ok(self.plugin.set_signing_policy_default(self.sta, {action_type: "user_wallet"}, 0))
    else:
      self.ok(self.plugin.set_signing_policy(self.sta, tenant, {action_type: "user_wallet"}, 0))


class TestForwardedDecisionProtocol(AccessCase):
  def test_an_unsigned_decision_under_node_mode_is_appended_with_no_signature_fields(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    data = self.ok(self.record(call))
    self.assertEqual((data["wallet_signed"], data["wallet_signature_committed"], data["already_decided"]), (False, False, False))
    entry = self.chain()[-1]
    self.assertNotIn("actor_signature", entry)
    self.assertNotIn("wallet_signed", entry)

  def test_a_valid_signature_is_recorded_committed_and_the_digest_equals_the_entry(self):
    call, view = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    self.assertEqual(view["policy_type"], "role_grant")
    signed = self.signature_for(call, "role_grant")
    data = self.ok(self.record(call, wallet_signature=signed))
    self.assertEqual((data["wallet_signed"], data["wallet_signature_committed"]), (True, True))
    entry = self.chain()[-1]
    self.assertEqual(entry["actor_signature"], wallet.actor_signature(signed["signature"]))
    self.assertTrue(entry["wallet_signed"])
    self.assertNotIn("signed_attempt_id", entry)  # the entry's own request id is the attempt
    key = entry["actor_signature"].removeprefix("sha256:")
    self.assertIsNotNone(action.read_record(self.plugin, key))
    fetched = self.plugin.get_action_signature(self.sta, entry["actor_signature"].removeprefix("sha256:"))
    self.assertEqual(self.ok(fetched)["signature"], signed["signature"])

  def test_a_signature_record_that_cannot_be_written_leaves_the_decision_unsigned_and_appended(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    with patch.object(action, "write_record", side_effect=action.SignatureRecordError):
      data = self.ok(self.record(call, wallet_signature=self.signature_for(call, "role_grant")))
    self.assertEqual((data["wallet_signed"], data["wallet_signature_committed"]), (False, False))
    self.assertNotIn("actor_signature", self.chain()[-1])

  def test_a_grant_that_drops_a_role_is_typed_role_revoke_and_a_role_grant_signature_is_refused(self):
    call, view = self.post("membership_changed", "role_set", "boss", role="tenant_user")
    self.assertEqual((view["before_roles"], view["after_roles"], view["policy_type"]),
                     ("tenant_admin,tenant_user", "tenant_user", "role_revoke"))
    wrong = self.signature_for(call, "role_grant")
    result = self.record(call, wallet_signature=wrong)
    self.assertEqual((result["status_code"], result["error"]), (400, "wallet_typed_data_mismatch"))  # on `actionType`
    self.assertEqual(result["detail"], {"field": "actionType"})
    self.assertEqual(self.chain(), [])
    self.ok(self.record(call, wallet_signature=self.signature_for(call, "role_revoke")))

  def test_the_typed_data_mismatch_names_each_field_and_nothing_is_appended(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    for field, value in (("operation", "role_remove"), ("beforeRoles", "tenant_admin"), ("afterRoles", "tenant_admin"),
                         ("priorStateHash", "0x" + "ee" * 32)):
      result = self.record(call, wallet_signature=self.signature_for(call, "role_grant", **{field: value}))
      self.assertEqual((result["status_code"], result["error"]), (400, "wallet_typed_data_mismatch"), field)
    self.assertEqual(self.chain(), [])

  def test_a_signature_by_a_malformed_or_stale_message_is_typed(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    stale = self.signature_for(call, "role_grant", signedAt=SIGNED_AT - 601)
    self.assertEqual(self.record(call, wallet_signature=stale)["error"], "wallet_signature_stale")
    other = self.signature_for(call, "role_grant")
    other["address"] = Account.from_key(OTHER_KEY).address
    self.assertEqual(self.record(call, wallet_signature=other)["error"], "wallet_signer_mismatch")
    self.assertEqual(self.record(call, wallet_signature={"address": "x"})["error"], "wallet_signature_invalid")
    self.assertEqual(self.chain(), [])

  def test_user_wallet_unsigned_is_appended_marked_false_and_node_unsigned_carries_neither_field(self):
    self.set_user_wallet("role_grant", self.tenant)
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    data = self.ok(self.record(call))
    self.assertEqual((data["wallet_signed"], data["wallet_signature_committed"]), (False, False))
    entry = self.chain()[-1]
    self.assertIs(entry["wallet_signed"], False)
    self.assertNotIn("actor_signature", entry)

  def test_a_payload_that_differs_from_the_edges_computation_is_409_account_changed(self):
    base, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    for key, value in (("before_roles", "tenant_admin"), ("after_roles", "tenant_admin"), ("prior_state_hash", "0x" + "ab" * 32),
                       ("tenant_ids", [self.tenant, self.other])):
      call = {**base, "payload": {**base["payload"], key: value}}
      result = self.record(call)
      self.assertEqual((result["status_code"], result["error"]), (409, "account_changed"), key)
    self.assertEqual(self.chain(), [])

  def test_a_membership_change_after_the_read_is_account_changed_signed_or_not(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    signed = self.signature_for(call, "role_grant")
    self.storage.data[("deployment:auth", "bob")]["memberships"].append({"role": "tenant_admin", "tenant_id": self.other})
    for extra in ({}, {"wallet_signature": signed}):
      result = self.record(call, **extra)
      self.assertEqual((result["status_code"], result["error"]), (409, "account_changed"))
    self.assertEqual(self.chain(), [])

  def test_a_true_replay_is_already_decided_with_no_new_decision_record_or_signature_check(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    signed = self.signature_for(call, "role_grant")
    first = self.ok(self.record(call, wallet_signature=signed))
    records = dict(self.storage.data)
    # the account changed since, and a bad signature rides on the replay: nothing is read or checked
    self.storage.data[("deployment:auth", "bob")]["memberships"].append({"role": "tenant_admin", "tenant_id": self.other})
    again = self.ok(self.record(call, wallet_signature={"address": "bad"}))
    self.assertEqual((again["seq"], again["entry_hash"], again["already_decided"]), (first["seq"], first["entry_hash"], True))
    self.assertEqual((again["wallet_signed"], again["wallet_signature_committed"]), (True, False))
    self.assertEqual(len(self.chain()), 1)
    self.assertEqual({k: v for k, v in self.storage.data.items() if k[0] != "deployment:auth"},
                     {k: v for k, v in records.items() if k[0] != "deployment:auth"})

  def test_a_reused_request_id_with_other_content_is_404_not_found(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    self.ok(self.record(call))
    other = {**call, "payload": {**call["payload"], "role": "tenant_admin"}}  # same id, other content
    result = self.record(other)
    self.assertEqual((result["status_code"], result["error"]), (404, "not_found"))
    self.assertEqual(len(self.chain()), 1)

  def test_a_failure_entry_is_accepted_for_its_decision_and_refused_for_another_actor_or_object(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    parent = self.ok(self.record(call))["seq"]
    failed = {"event": "membership_changed_failed", "request_id": str(uuid4()), "tenant_id": self.tenant,
              "actor": call["actor"], "object_ref": call["object_ref"], "payload": None, "outcome": "failed",
              "ref_seq": parent, "reason": "write_failed"}
    stranger = {**failed, "request_id": str(uuid4()), "actor": {"account_id": "initial", "role": "tenant_admin"}}
    self.assertFalse(self.record(stranger)["success"])
    elsewhere = {**failed, "request_id": str(uuid4()), "object_ref": {"kind": "account", "id": "boss"}}
    self.assertFalse(self.record(elsewhere)["success"])
    self.assertEqual(len(self.chain()), 1)
    child = self.ok(self.record(failed))
    self.assertEqual(self.chain()[-1]["ref_seq"], parent)
    self.assertEqual(set(child), {"seq", "entry_hash", "already_decided"})


class TestRefusedBeforeAnyLookup(AccessCase):
  def test_a_client_signature_field_or_a_signature_on_another_event_is_invalid(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    # a client-supplied `actor_signature` or `wallet_signed` is refused by the HTTP guard: test_membership_signing_fix1.py
    plain = {"event": "login_succeeded", "request_id": str(uuid4()), "tenant_id": None,
             "actor": call["actor"], "object_ref": {"kind": "account", "id": "bob"}, "payload": None}
    self.invalid(self.record(plain, wallet_signature=self.signature_for(call, "role_grant")))
    self.invalid(self.record(plain, reviewed_intent={"priorStateHash": ZERO}))
    self.assertEqual(self.chain(), [])

  def test_an_operation_that_disagrees_with_the_event_object_or_scope_is_invalid(self):
    call, _ = self.post("account_state_changed", "account_archive", "bob", state="deactivated")
    cases = (
      {**call, "event": "account_removed"},
      {**call, "payload": {**call["payload"], "operation": "bogus"}},
      {**call, "object_ref": {"kind": "account", "id": "boss"}},
      {**call, "object_ref": {"kind": "tenant", "id": "bob"}},
      {**call, "payload": {k: v for k, v in call["payload"].items() if k != "prior_state_hash"}},
      {**call, "payload": {**call["payload"], "extra": 1}},
      {**call, "outcome": "refused"},
      {**call, "outcome": "failed"},
      {**call, "decision": False, "wallet_signature": None, "reviewed_intent": {}},
      {**call, "tenant_id": "bad"},
    )
    for case in cases:
      self.invalid(self.record(case, wallet_signature=self.signature_for(call, "membership_revoke")))
    attach, _ = self.post("membership_changed", "account_attach", "bob", role="tenant_user")
    self.invalid(self.record({**attach, "tenant_id": None}))
    self.assertEqual(self.chain(), [])

  def test_a_null_tenant_is_only_a_platform_account_change_by_a_platform_role_holder(self):
    call, view = self.post("account_created", "account_create", "platform-1", tenant=None, role="super_pentester")
    self.assertEqual((view["entry_tenant_id"], view["before_roles"], view["after_roles"], view["prior_state_hash"]),
                     (None, "", "super_pentester", ZERO))
    self.invalid(self.record({**call, "actor": {"account_id": "bob", "role": "tenant_user"}}))
    self.invalid(self.record({**call, "actor": {"account_id": "nobody", "role": "super_tenant_admin"}}))
    self.assertEqual(self.chain(), [])
    self.ok(self.record(call))
    self.assertIsNone(self.chain()[-1]["tenant_id"])

  def test_a_tenants_initial_admin_is_created_unscoped_as_a_null_tenant_grant(self):
    call, view = self.post("account_created", "account_create", "first-admin", tenant=None, role="")
    self.assertEqual((view["entry_tenant_id"], view["after_roles"], view["policy_type"]), (None, "", "membership_grant"))
    self.ok(self.record(call))
    self.invalid(self.record({**call, "request_id": str(uuid4()), "payload": {**call["payload"], "role": "nonsense"}}))

  def test_a_tenant_route_event_that_names_no_tenant_is_refused(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    self.invalid(self.record({**call, "tenant_id": None}))
    elsewhere = self.record({**call, "tenant_id": self.other})  # bob holds nothing there: not what the edge reads
    self.assertEqual((elsewhere["status_code"], elsewhere["error"]), (409, "account_changed"))


class TestReviewedIntent(AccessCase):
  def test_the_prior_state_hash_of_the_reviewed_intent_is_checked_and_a_mismatch_is_typed(self):
    call, view = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    self.assertEqual(view["prior_state_hash"], prior_hash(self.storage, "bob"))
    result = self.record(call, reviewed_intent={"priorStateHash": "0x" + "ab" * 32})
    self.assertEqual((result["status_code"], result["error"]), (400, "wallet_typed_data_mismatch"))
    self.invalid(self.record(call, reviewed_intent={"priorStateHash": view["prior_state_hash"], "other": 1}))
    self.assertEqual(self.chain(), [])
    self.ok(self.record(call, reviewed_intent={"priorStateHash": view["prior_state_hash"]}))


class TestPolicyScope(AccessCase):
  """§14.1: which map decides the mode, and what the entry's tenant is."""

  def test_a_tenant_route_change_takes_the_tenants_map(self):
    self.set_user_wallet("role_revoke", self.other)  # another tenant's map does not apply
    self.assertEqual(self.view("role_set", "bob", self.tenant, "tenant_admin")["mode"], "node")
    self.set_user_wallet("role_revoke", self.tenant)
    self.assertEqual(self.view("role_set", "bob", self.tenant, "tenant_admin")["mode"], "user_wallet")

  def test_a_platform_account_change_takes_the_deployment_default(self):
    self.set_user_wallet("membership_grant", self.tenant)  # a tenant map never reaches a platform account
    self.assertEqual(self.view("account_create", "platform-1", None, "super_pentester")["mode"], "node")
    self.set_user_wallet("membership_grant")
    self.assertEqual(self.view("account_create", "platform-1", None, "super_pentester")["mode"], "user_wallet")

  def test_a_one_tenant_member_archive_carries_that_tenant_and_its_map(self):
    self.set_user_wallet("membership_revoke", self.tenant)
    view = self.view("account_archive", "bob", None, state="deactivated")
    self.assertEqual((view["entry_tenant_id"], view["mode"], view["tenant_ids"]), (self.tenant, "user_wallet", None))

  def test_a_several_tenant_target_is_one_null_tenant_entry_with_tenant_ids_and_the_strictest_map(self):
    view = self.view("account_archive", "multi", None, state="deactivated")
    self.assertEqual((view["entry_tenant_id"], view["mode"], view["tenant_ids"]),
                     (None, "node", sorted([self.tenant, self.other])))
    self.set_user_wallet("membership_revoke", self.other)  # one strict map is enough
    self.assertEqual(self.view("account_archive", "multi", None, state="deactivated")["mode"], "user_wallet")
    call, _ = self.post("account_state_changed", "account_archive", "multi", tenant=None, state="deactivated")
    self.assertEqual(call["payload"]["tenant_ids"], sorted([self.tenant, self.other]))
    data = self.ok(self.record(call))
    self.assertIs(data["wallet_signed"], False)
    self.assertIsNone(self.chain()[-1]["tenant_id"])
    self.invalid(self.record({**call, "request_id": str(uuid4()), "tenant_id": self.tenant}))
    wrong = {**call, "request_id": str(uuid4()), "payload": {**call["payload"], "tenant_ids": [self.tenant]}}
    self.assertEqual(self.record(wrong)["error"], "account_changed")

  def test_a_member_of_no_tenant_uses_the_default(self):
    view = self.view("account_archive", "pent", None, state="deactivated")
    self.assertEqual((view["entry_tenant_id"], view["tenant_ids"], view["mode"]), (None, None, "node"))


class TestSigningPayloadEndpoint(AccessCase):
  def payload(self, action_type, operation, target, tenant="default", **params):
    tenant = self.tenant if tenant == "default" else tenant
    return self.plugin.get_action_signing_payload(
      self.sta, action_type, tenant, str(uuid4()), {"operation": operation, "target_account_id": target, **params})

  def test_the_payload_is_the_edges_own_membership_action(self):
    data = self.ok(self.payload("role_grant", "role_set", "bob", role="tenant_user"))
    message = data["typed_data"]["message"]
    self.assertEqual(data["typed_data"]["primaryType"], "MembershipAction")
    self.assertEqual((message["operation"], message["targetAccountId"], message["role"], message["beforeRoles"],
                      message["afterRoles"], message["priorStateHash"], message["actorAccountId"], message["signedAt"]),
                     ("role_set", "bob", "tenant_user", "tenant_user", "tenant_user", prior_hash(self.storage, "bob"),
                      "creator", SIGNED_AT))
    self.assertEqual(message["tenantIdHash"], wallet.tenant_id_hash(self.tenant))

  def test_the_platform_payload_has_the_zero_tenant_hash(self):
    data = self.ok(self.payload("membership_grant", "account_create", "platform-1", tenant="", role="super_pentester"))
    self.assertEqual((data["typed_data"]["message"]["tenantIdHash"], data["typed_data"]["message"]["priorStateHash"]), (ZERO, ZERO))

  def test_a_type_that_is_not_the_operations_own_is_refused_account_changed(self):
    result = self.payload("role_grant", "role_set", "boss", role="tenant_user")  # it drops tenant_admin: role_revoke
    self.assertEqual((result["status_code"], result["error"]), (409, "account_changed"))

  def test_a_caller_who_could_not_run_the_write_gets_no_payload_and_a_malformed_intent_is_invalid(self):
    result = self.plugin.get_action_signing_payload(
      {"account_id": "bob"}, "role_grant", self.tenant, str(uuid4()),
      {"operation": "role_set", "target_account_id": "bob", "role": "tenant_admin"})
    self.assertFalse(result["success"])
    self.assertNotEqual(result["status_code"], 200)
    self.invalid(self.payload("role_grant", "role_set", "bob", role="tenant_admin", extra="x"))
    self.invalid(self.payload("role_grant", "bogus", "bob"))
    self.refused(self.payload("role_grant", "role_set", "bob", role="nonsense"), 400, "invalid_membership")
    self.assertEqual(self.chain(), [])

  def test_the_requirement_names_the_strictest_mode_of_a_tenant_list(self):
    self.set_user_wallet("membership_revoke", self.other)
    single = self.plugin.get_signing_requirement(self.sta, "membership_revoke", None, [self.tenant])
    both = self.plugin.get_signing_requirement(self.sta, "membership_revoke", None, [self.tenant, self.other])
    self.assertEqual((self.ok(single)["mode"], self.ok(both)["mode"]), ("node", "user_wallet"))
    self.invalid(self.plugin.get_signing_requirement(self.sta, "membership_revoke", self.tenant, [self.other]))
    self.invalid(self.plugin.get_signing_requirement(self.sta, "membership_revoke", None, ["not-a-tenant"]))
