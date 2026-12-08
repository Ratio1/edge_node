"""Wallet-signed policy actions other than the report approval, edge side (RM-292 phase 4a).

Contract: `docs/resources/redmesh/contracts/wallet-signed-report-approval.md` §14.3 and §14.4. This module owns the
typed data of the two edge actions (`EngagementScopeChange`, `TenantDelete`), the checks the edge makes on
a signature, and the signature record. The recovery, the canonical-form rule, the digest and the
`actor_signature` commitment are phase 3's (`report_wallet_signature`); nothing here adds a second library.

A signature is verified inside the locked step of the action it rides on, never earlier: a replay, resume
or recovery verifies nothing and records nothing (contract §14.4 scope principle).
"""
from __future__ import annotations

import re
from copy import deepcopy

from . import report_wallet_signature as wallet
from .jcs import canonicalize
from ..tenancy import tenancy_namespace

SCHEMA = "redmesh.action/1"
DOMAIN = {"name": "RedMesh Action", "version": "1"}
# Part B (RM-292 phase 4b): the four access types share one primary type, `MembershipAction`.
MEMBERSHIP_TYPES = ("role_grant", "role_revoke", "membership_grant", "membership_revoke")
ACTION_TYPES = ("engagement_scope_change", "tenant_delete") + MEMBERSHIP_TYPES
ZERO_HASH = "0x" + "00" * 32

_COMMON = (("schema", "string"), ("deployment", "string"), ("tenantIdHash", "bytes32"), ("requestId", "string"),
           ("actionType", "string"), ("actorAccountId", "string"))
_SPECIFIC = {
  "engagement_scope_change": (("engagementDraftId", "string"), ("supersedesId", "string"),
                              ("revokeSuperseded", "bool"), ("scopeHash", "bytes32")),
  "tenant_delete": (),
  **dict.fromkeys(MEMBERSHIP_TYPES, (("operation", "string"), ("targetAccountId", "string"), ("role", "string"),
                                     ("state", "string"), ("beforeRoles", "string"), ("afterRoles", "string"),
                                     ("priorStateHash", "bytes32"))),
}
PRIMARY_TYPES = {"engagement_scope_change": "EngagementScopeChange", "tenant_delete": "TenantDelete",
                 **dict.fromkeys(MEMBERSHIP_TYPES, "MembershipAction")}
# The order the edge names the first differing field in `wallet_typed_data_mismatch` (`signedAt` is bounded
# by freshness instead).
_MATCH_ORDER = {action: tuple(name for name, _ in _COMMON + _SPECIFIC[action]) for action in ACTION_TYPES}
_DOMAIN_TYPE = [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}]


def types_for(action_type):
  fields = _COMMON + _SPECIFIC[action_type] + (("signedAt", "uint64"),)
  return {"EIP712Domain": deepcopy(_DOMAIN_TYPE),
          PRIMARY_TYPES[action_type]: [{"name": name, "type": kind} for name, kind in fields]}


def build_message(action_type, *, deployment, tenant_id, request_id, actor_account_id, signed_at, **specific):
  """The §14.3 message. `specific` are the type's own fields by their message names (`engagementDraftId`,
  `supersedesId`, `revokeSuperseded`, `scopeHash`); `tenant_delete` has none."""
  if set(specific) != {name for name, _ in _SPECIFIC[action_type]}:
    raise ValueError("Wrong specific fields for " + action_type)
  # A deployment-level change (a platform account) has no tenant: 32 zero bytes (contract §14.3).
  return {"schema": SCHEMA, "deployment": deployment,
          "tenantIdHash": ZERO_HASH if tenant_id is None else wallet.tenant_id_hash(tenant_id),
          "requestId": request_id, "actionType": action_type, "actorAccountId": actor_account_id,
          **specific, "signedAt": signed_at}


def build_typed_data(action_type, message):
  return {"types": types_for(action_type), "primaryType": PRIMARY_TYPES[action_type], "domain": dict(DOMAIN),
          "message": message}


def scope_hash(scope):
  """`0x` + sha256(JCS(scope)): the frozen preimage is `administration._scope_of_draft`'s."""
  return wallet.sha256_hex(canonicalize(scope))


def prior_state_hash(account):
  """Contract §14.1: `0x` + sha256(JCS({generation, state, memberships})), the memberships `{role, tenant_id}`
  sorted by tenant id (none first) then role; 32 zero bytes for an account that does not exist. `account` is the
  identity view (`generation`, `state`, `tenant_memberships`)."""
  if account is None:
    return ZERO_HASH
  rows = sorted(({"role": m.role, "tenant_id": m.tenant_id} for m in account.tenant_memberships),
                key=lambda row: (row["tenant_id"] or "", row["role"]))
  return scope_hash({"generation": account.account_generation, "state": account.state, "memberships": rows})


def roles_text(roles):
  """`beforeRoles` / `afterRoles`: the distinct roles, sorted, comma-joined (`""` for none)."""
  return ",".join(sorted(set(roles)))


def policy_type(operation, before_roles, after_roles):
  """The §14.1 type of an access operation. A `role_set` that drops a role it had is `role_revoke` (the
  stricter key wins)."""
  if operation in ("account_create", "account_attach", "account_restore"):
    return "membership_grant"
  if operation in ("account_archive", "account_remove"):
    return "membership_revoke"
  if operation == "role_remove":
    return "role_revoke"
  return "role_revoke" if set(before_roles) - set(after_roles) else "role_grant"


def _check_shape(action_type):
  """§14.3 check 1 for one action type: exact envelope, types, domain, primary type and message."""
  specific = _SPECIFIC[action_type]
  expected_keys = {name for name, _ in _COMMON + specific} | {"signedAt"}

  def check(wallet_signature):
    from eth_utils import is_checksum_address
    invalid = wallet._invalid
    if not isinstance(wallet_signature, dict) or set(wallet_signature) != {"address", "signature", "typed_data"}:
      raise invalid()
    address, signature, typed = (wallet_signature[key] for key in ("address", "signature", "typed_data"))
    if not isinstance(address, str) or not is_checksum_address(address):
      raise invalid("The wallet address is not an EIP-55 address.")
    if not isinstance(signature, str) or not wallet._SIGNATURE.fullmatch(signature):
      raise invalid()
    if not isinstance(typed, dict) or set(typed) != {"types", "primaryType", "domain", "message"}:
      raise invalid()
    if (typed["types"] != types_for(action_type) or typed["primaryType"] != PRIMARY_TYPES[action_type]
        or typed["domain"] != DOMAIN):
      raise invalid("The typed data is not this action's signing request.")
    message = typed["message"]
    if not isinstance(message, dict) or set(message) != expected_keys:
      raise invalid()
    for name, kind in _COMMON + specific + (("signedAt", "uint64"),):
      value = message[name]
      if kind == "string":
        good = isinstance(value, str)
      elif kind == "bytes32":
        good = isinstance(value, str) and wallet._BYTES32.fullmatch(value) is not None
      elif kind == "bool":
        good = type(value) is bool
      else:
        good = wallet._is_int(value)
      if not good:
        raise invalid()
    return address, signature, typed
  return check


def recover(wallet_signature, action_type):
  """§14.3 checks 1-2: shape, canonical form, recovered signer. Raises `WalletRefusal`."""
  return wallet.recover_signer(wallet_signature, check_shape=_check_shape(action_type))


def match(signed, action_type, expected_message, *, now):
  """§14.3 checks 3-4 for a recovered signature; raises `WalletRefusal`, returns it with the digest.

  `expected_message` is what the edge would have signed for the request it serves, `signedAt` ignored
  (freshness bounds it). The first differing field is named in `detail.field`."""
  message = signed["typed_data"]["message"]
  for field in _MATCH_ORDER[action_type]:
    if message[field] != expected_message[field]:
      raise wallet.WalletRefusal("wallet_typed_data_mismatch", "The signed request does not match this action.",
                                 detail={"field": field})
  if not now - wallet.SIGNED_AT_PAST_SECONDS <= message["signedAt"] <= now + wallet.SIGNED_AT_FUTURE_SECONDS:
    raise wallet.WalletRefusal("wallet_signature_stale", "The signature request is outside the accepted time window.")
  return {**signed, "digest": wallet.typed_data_digest(signed["typed_data"])}


def check_intent(reviewed_intent, expected):
  """§14.6: the intent the user reviewed against what the edge rebuilt now, inside the lock. `expected` is
  `{key: value}`; a difference is `wallet_typed_data_mismatch` naming the key, and nothing is written."""
  for key, value in expected.items():
    if reviewed_intent[key] != value:
      raise wallet.WalletRefusal("wallet_typed_data_mismatch", "The reviewed request changed.", detail={"field": key})


def valid_intent(value, keys):
  """`reviewed_intent` as the Navigator sends it: an object with exactly `keys`, the right JSON types."""
  return (isinstance(value, dict) and set(value) == set(keys)
          and all(isinstance(value[key], bool) if key == "revokeSuperseded" else isinstance(value[key], str)
                  for key in keys))


def commitment(signature):
  """The 64-hex SHA-256 of the signature bytes: the key of its record and the body of `actor_signature`."""
  return wallet.actor_signature(signature)[len("sha256:"):]


def valid_commitment(value):
  return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


class SignatureRecordError(Exception):
  pass


def _hkey(owner):
  return f"{owner.cfg_instance_id}:audit-sig:{tenancy_namespace(owner)}"


def _well_formed(value, key):
  return (isinstance(value, dict) and set(value) == {"address", "signature", "typed_data", "verified_at"}
          and isinstance(value["signature"], str) and wallet._SIGNATURE.fullmatch(value["signature"]) is not None
          and isinstance(value["typed_data"], dict) and commitment(value["signature"]) == key
          and signed_by_address(value))


def signed_by_address(record):
  """Whether the stored record still proves itself: its typed data is one of this module's, and the signature
  recovers to the stored address (nothing but the stored fields is trusted)."""
  from .report_wallet_signature import WalletRefusal
  action_type = next((name for name, primary in PRIMARY_TYPES.items()
                      if record["typed_data"].get("primaryType") == primary), None)
  if action_type is None:
    return False
  try:
    recovered = recover({key: record[key] for key in ("address", "signature", "typed_data")}, action_type)
  except WalletRefusal:
    return False
  return recovered["address"] == record["address"] and recovered["signature"] == record["signature"]


def write_record(owner, verified, verified_at):
  """Store `{address, signature, typed_data, verified_at}` under its commitment: written if absent, never
  overwritten (the key is the hash of the signature, so a duplicate is identical), no expiry. Returns the
  commitment; raises `SignatureRecordError` when the store cannot confirm it."""
  key = commitment(verified["signature"])
  value = {"address": verified["address"], "signature": verified["signature"],
           "typed_data": verified["typed_data"], "verified_at": verified_at}
  try:
    hkey = _hkey(owner)
    existing = owner.chainstore_hget(hkey=hkey, key=key)
    if existing is not None:
      if not _well_formed(existing, key):
        raise SignatureRecordError("Signature record not valid")  # a confirmed record reads back as a record
      return key
    written = owner.chainstore_hset(hkey=hkey, key=key, value=value)
    if written is not True or owner.chainstore_hget(hkey=hkey, key=key) != value:
      raise SignatureRecordError("Signature record not confirmed")
  except SignatureRecordError:
    raise
  except Exception as exc:
    raise SignatureRecordError("Signature record unavailable") from exc
  return key


def read_record(owner, key):
  """The record under a commitment, or None. A stored value that is not a well-formed record reads as absent."""
  try:
    value = owner.chainstore_hget(hkey=_hkey(owner), key=key)
  except Exception as exc:
    raise SignatureRecordError("Signature record unavailable") from exc
  return value if _well_formed(value, key) else None
