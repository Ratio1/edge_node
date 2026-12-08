"""Wallet-signed engagement scope change and tenant delete, function level (RM-292 phase 4a).

Contract: `docs/resources/redmesh/contracts/wallet-signed-report-approval.md` §14.3, §14.4, §14.8.
The vectors are pinned with the Hardhat account 0 key, a public test key. The endpoint flows are in
`test_signing_actions.py`.
"""
from copy import deepcopy
from types import SimpleNamespace

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data

from extensions.business.cybersec.red_mesh.services import action_wallet_signature as action
from extensions.business.cybersec.red_mesh.services import report_wallet_signature as wallet

KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
OTHER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
SIGNED_AT = 1796000000
ATTEMPT = "11111111-1111-4111-8111-111111111111"
DRAFT = "ed_22222222-2222-4222-8222-222222222222"
OLD = "en_33333333-3333-4333-8333-333333333333"

SCOPE = {"supersedes": OLD, "revoke_superseded": False, "contract_id": "c_1", "contract_sha256": "ab" * 32,
         "valid_from": "2026-10-01T00:00:00Z", "valid_until": "2026-10-31T00:00:00Z", "assets": [], "roe": None,
         "document_sha256s": ["cd" * 32]}
SCOPE_JCS = (
  '{"assets":[],"contract_id":"c_1","contract_sha256":"' + "ab" * 32 + '","document_sha256s":["' + "cd" * 32
  + '"],"revoke_superseded":false,"roe":null,"supersedes":"' + OLD
  + '","valid_from":"2026-10-01T00:00:00Z","valid_until":"2026-10-31T00:00:00Z"}')
SCOPE_HASH = "0x24b4850b7735dae14a3610b329684cebe0afc7171e6b220a2b7ed76e11ba87a7"

SCOPE_CHANGE_TYPE = ("EngagementScopeChange(string schema,string deployment,bytes32 tenantIdHash,string requestId,"
                     "string actionType,string actorAccountId,string engagementDraftId,string supersedesId,"
                     "bool revokeSuperseded,bytes32 scopeHash,uint64 signedAt)")
TENANT_DELETE_TYPE = ("TenantDelete(string schema,string deployment,bytes32 tenantIdHash,string requestId,"
                      "string actionType,string actorAccountId,uint64 signedAt)")
VECTORS = {
  "engagement_scope_change": {
    "digest": "0x37e1d28ef8ddd3e874e328bccc341d953815589f964fd8bf54d15b88f38364c6",
    "signature": ("0xb594e4b7e5b678b396d8e3cab11adabc18d52e39c8d3bc8a79abac380bac97660f52846e65847da27db421f5c66525189"
                  "1c9be0b9b70dafca1988a97bd1afdd41c"),
    "commitment": "sha256:479ff11bf04913236f9ee449e520f7b9324b8a0ca12379436e43bf4b9d579858"},
  "tenant_delete": {
    "digest": "0xe3aa94af50745570a53eeecc069fa0588cdcb132dfd5f80c53c7cb22e969b93c",
    "signature": ("0xc9ca77129e2f87eee0112f659ef138108e96bad7c105994c54e728849f9155f9305db4d847b22bd105dcf9a0abc1529f3"
                  "a0c3334f2395c3687199fca118db5e21b"),
    "commitment": "sha256:526b0aeaeb2dfe06193381f6d6112ff154ed919742635bc541c2ce4399ab27dc"},
}


PART_A_TYPES = ("engagement_scope_change", "tenant_delete")  # the access types are in test_membership_signing.py


def message(action_type, **override):
  specific = ({"engagementDraftId": DRAFT, "supersedesId": OLD, "revokeSuperseded": False, "scopeHash": SCOPE_HASH}
              if action_type == "engagement_scope_change" else {})
  return action.build_message(action_type, deployment="redmesh-test", tenant_id="tenant-a", request_id=ATTEMPT,
                              actor_account_id="creator", signed_at=SIGNED_AT, **specific) | override


def signed(action_type, key=KEY, **override):
  typed = action.build_typed_data(action_type, message(action_type, **override))
  encoded = encode_typed_data(full_message=typed)
  return {"address": Account.from_key(key).address,
          "signature": "0x" + Account.sign_message(encoded, key).signature.hex(), "typed_data": typed}


def render(types, primary):
  return primary + "(" + ",".join(f"{field['type']} {field['name']}" for field in types[primary]) + ")"


def test_the_scope_hash_preimage_is_jcs_of_the_frozen_key_set():
  assert action.canonicalize(SCOPE) == SCOPE_JCS
  assert action.scope_hash(SCOPE) == SCOPE_HASH == wallet.sha256_hex(SCOPE_JCS)


def test_the_type_strings_are_the_contracts():
  assert render(action.types_for("engagement_scope_change"), "EngagementScopeChange") == SCOPE_CHANGE_TYPE
  assert render(action.types_for("tenant_delete"), "TenantDelete") == TENANT_DELETE_TYPE
  assert action.DOMAIN == {"name": "RedMesh Action", "version": "1"}
  assert action.SCHEMA == "redmesh.action/1"


@pytest.mark.parametrize("action_type", PART_A_TYPES)
def test_each_vector_hashes_signs_recovers_and_commits_exactly(action_type):
  vector = VECTORS[action_type]
  good = signed(action_type)
  assert wallet.typed_data_digest(good["typed_data"]) == vector["digest"]
  assert good["signature"] == vector["signature"]
  assert wallet.actor_signature(vector["signature"]) == vector["commitment"]
  assert action.commitment(vector["signature"]) == vector["commitment"][len("sha256:"):]
  recovered = action.recover(good, action_type)
  assert recovered["address"] == ADDRESS
  verified = action.match(recovered, action_type, message(action_type), now=SIGNED_AT)
  assert verified["digest"] == vector["digest"]


def refusal_of(call):
  with pytest.raises(wallet.WalletRefusal) as refusal:
    call()
  return refusal.value


@pytest.mark.parametrize("action_type", PART_A_TYPES)
@pytest.mark.parametrize("mutate", (
  lambda w: {**w, "address": w["address"].lower()},
  lambda w: {**w, "signature": w["signature"][:-2]},
  lambda w: {**w, "signature": "0x" + "00" * 65},
  lambda w: {**w, "extra": 1},
  lambda w: "text",
  lambda w: {**w, "typed_data": {**w["typed_data"], "domain": {"name": "RedMesh Report Approval", "version": "1"}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "domain": {"name": "RedMesh Action", "version": "2"}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "primaryType": "Other"}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "types": {**w["typed_data"]["types"], "Extra": []}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "message": {**w["typed_data"]["message"], "x": 1}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "message": {
    k: v for k, v in w["typed_data"]["message"].items() if k != "requestId"}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "message": {**w["typed_data"]["message"], "signedAt": 1.5}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "message": {**w["typed_data"]["message"], "requestId": 7}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "message": {**w["typed_data"]["message"], "tenantIdHash": "0xAB"}}},
))
def test_a_malformed_signature_is_invalid(action_type, mutate):
  assert refusal_of(lambda: action.recover(mutate(signed(action_type)), action_type)).code == "wallet_signature_invalid"


def test_the_other_actions_typed_data_is_invalid_here():
  assert refusal_of(lambda: action.recover(signed("tenant_delete"), "engagement_scope_change")).code == (
    "wallet_signature_invalid")
  assert refusal_of(lambda: action.recover(signed("engagement_scope_change"), "tenant_delete")).code == (
    "wallet_signature_invalid")


def test_a_boolean_where_an_integer_is_signed_is_invalid():
  good = signed("tenant_delete")
  good["typed_data"]["message"]["signedAt"] = True
  assert refusal_of(lambda: action.recover(good, "tenant_delete")).code == "wallet_signature_invalid"
  scope_change = signed("engagement_scope_change")
  scope_change["typed_data"]["message"]["revokeSuperseded"] = 0
  assert refusal_of(lambda: action.recover(scope_change, "engagement_scope_change")).code == "wallet_signature_invalid"


@pytest.mark.parametrize("make", (
  lambda s: "0x" + s[2:66] + "%064x" % (0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
                                        - int(s[66:130], 16)) + "%02x" % (55 - int(s[130:], 16)),
  lambda s: s[:-2] + "00",
  lambda s: s[:-2] + "1d",
))
def test_a_non_canonical_form_is_invalid(make):
  good = signed("tenant_delete")
  assert refusal_of(lambda: action.recover({**good, "signature": make(good["signature"])}, "tenant_delete")
                    ).code == "wallet_signature_invalid"


def test_another_key_than_the_stated_address_is_a_signer_mismatch():
  other = signed("tenant_delete", OTHER_KEY)
  assert refusal_of(lambda: action.recover({**other, "address": ADDRESS}, "tenant_delete")).code == (
    "wallet_signer_mismatch")


# Every field the edge compares, by its name in `detail.field` (`signedAt` is bounded by freshness).
COMMON_FIELDS = (("schema", "redmesh.action/2"), ("deployment", "another"),
                 ("tenantIdHash", wallet.tenant_id_hash("tenant-b")), ("requestId", "22222222-2222-4222-8222-222222222222"),
                 ("actionType", "role_grant"), ("actorAccountId", "someone-else"))
SCOPE_FIELDS = (("engagementDraftId", "ed_other"), ("supersedesId", "en_other"), ("revokeSuperseded", True),
                ("scopeHash", "0x" + "ee" * 32))


@pytest.mark.parametrize("action_type,field,value", (
  [("tenant_delete", f, v) for f, v in COMMON_FIELDS]
  + [("engagement_scope_change", f, v) for f, v in COMMON_FIELDS + SCOPE_FIELDS]))
def test_each_signed_field_must_match_what_the_edge_rebuilt(action_type, field, value):
  other = signed(action_type, **{field: value})
  recovered = action.recover(other, action_type)
  mismatch = refusal_of(lambda: action.match(recovered, action_type, message(action_type), now=SIGNED_AT))
  assert (mismatch.code, mismatch.detail) == ("wallet_typed_data_mismatch", {"detail": {"field": field}})


def test_the_first_differing_field_is_the_one_named():
  other = signed("engagement_scope_change", deployment="another", scopeHash="0x" + "ee" * 32)
  recovered = action.recover(other, "engagement_scope_change")
  assert refusal_of(lambda: action.match(recovered, "engagement_scope_change", message("engagement_scope_change"),
                                         now=SIGNED_AT)).detail == {"detail": {"field": "deployment"}}


@pytest.mark.parametrize("at,ok", ((SIGNED_AT - 600, True), (SIGNED_AT - 601, False),
                                   (SIGNED_AT + 60, True), (SIGNED_AT + 61, False)))
def test_freshness_is_600_back_and_60_forward(at, ok):
  recovered = action.recover(signed("tenant_delete", signedAt=at), "tenant_delete")
  if ok:
    assert action.match(recovered, "tenant_delete", message("tenant_delete"), now=SIGNED_AT)["address"] == ADDRESS
  else:
    assert refusal_of(lambda: action.match(recovered, "tenant_delete", message("tenant_delete"), now=SIGNED_AT)
                      ).code == "wallet_signature_stale"


@pytest.mark.parametrize("change", ({"revoke_superseded": True}, {"contract_sha256": "ef" * 32},
                                    {"document_sha256s": ["cd" * 32, "ef" * 32]},
                                    {"assets": [{"asset_id": "as_1"}]}, {"valid_until": "2026-11-30T00:00:00Z"},
                                    {"roe": {"x": 1}}, {"supersedes": "en_other"}, {"contract_id": "c_2"}))
def test_the_scope_hash_changes_with_every_scope_member(change):
  assert action.scope_hash({**SCOPE, **change}) != SCOPE_HASH


def test_a_scope_that_differs_only_in_revoke_superseded_hashes_differently():
  assert action.scope_hash({**SCOPE, "revoke_superseded": True}) != action.scope_hash(SCOPE)


def test_the_intent_shape_and_comparison():
  keys = ("scopeHash", "revokeSuperseded")
  assert action.valid_intent({"scopeHash": SCOPE_HASH, "revokeSuperseded": False}, keys)
  for bad in (None, "x", {}, {"scopeHash": SCOPE_HASH}, {"scopeHash": 1, "revokeSuperseded": False},
              {"scopeHash": SCOPE_HASH, "revokeSuperseded": "no"},
              {"scopeHash": SCOPE_HASH, "revokeSuperseded": False, "extra": 1}):
    assert not action.valid_intent(bad, keys)
  action.check_intent({"scopeHash": SCOPE_HASH, "revokeSuperseded": False},
                      {"scopeHash": SCOPE_HASH, "revokeSuperseded": False})
  assert refusal_of(lambda: action.check_intent({"scopeHash": SCOPE_HASH, "revokeSuperseded": True},
                                                {"scopeHash": SCOPE_HASH, "revokeSuperseded": False})
                    ).detail == {"detail": {"field": "revokeSuperseded"}}


class _Store(SimpleNamespace):
  def hget(self, *, hkey, key):
    return deepcopy(self.rows.get((hkey, key)))

  def hset(self, *, hkey, key, value):
    self.writes.append((hkey, key))
    if self.fail:
      return False
    self.rows[(hkey, key)] = deepcopy(value)
    return True


def _owner():
  store = _Store(rows={}, writes=[], fail=False)
  return SimpleNamespace(cfg_instance_id="jobs", _stream_id="deployment", store=store,
                         chainstore_hget=store.hget, chainstore_hset=store.hset)


def test_a_record_is_written_once_under_its_commitment_and_never_overwritten():
  owner = _owner()
  verified = action.match(action.recover(signed("tenant_delete"), "tenant_delete"), "tenant_delete",
                          message("tenant_delete"), now=SIGNED_AT)
  key = action.write_record(owner, verified, "2026-12-07T10:00:00+00:00")
  assert key == VECTORS["tenant_delete"]["commitment"][len("sha256:"):]
  assert owner.store.writes == [("jobs:audit-sig:deployment", key)]
  assert action.read_record(owner, key) == {
    "address": ADDRESS, "signature": VECTORS["tenant_delete"]["signature"],
    "typed_data": verified["typed_data"], "verified_at": "2026-12-07T10:00:00+00:00"}
  assert action.write_record(owner, verified, "2027-01-01T00:00:00+00:00") == key  # a duplicate is a no-op
  assert len(owner.store.writes) == 1
  assert action.read_record(owner, key)["verified_at"] == "2026-12-07T10:00:00+00:00"


def test_a_record_the_store_cannot_confirm_raises_and_an_odd_row_reads_as_absent():
  owner = _owner()
  verified = action.match(action.recover(signed("tenant_delete"), "tenant_delete"), "tenant_delete",
                          message("tenant_delete"), now=SIGNED_AT)
  owner.store.fail = True
  with pytest.raises(action.SignatureRecordError):
    action.write_record(owner, verified, "t")
  owner.store.fail = False
  key = action.write_record(owner, verified, "t")
  for odd in ("text", {"address": ADDRESS}, {**owner.store.rows[("jobs:audit-sig:deployment", key)], "signature": "0x12"}):
    owner.store.rows[("jobs:audit-sig:deployment", key)] = odd
    assert action.read_record(owner, key) is None
  assert action.read_record(owner, "0" * 64) is None


def test_an_existing_record_whose_stored_address_is_not_the_signer_is_not_confirmed():
  owner = _owner()
  verified = action.match(action.recover(signed("tenant_delete"), "tenant_delete"), "tenant_delete",
                          message("tenant_delete"), now=SIGNED_AT)
  key = action.write_record(owner, verified, "t")
  row = owner.store.rows[("jobs:audit-sig:deployment", key)]
  row["address"] = "0x" + "1" * 40  # same shape, not the recovered signer
  with pytest.raises(action.SignatureRecordError):
    action.write_record(owner, verified, "t")
