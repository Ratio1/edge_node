"""Validated, hash-chained deployment audit entries."""
import hashlib
import json
import re
import time
from threading import RLock
from uuid import UUID, uuid4

from .ports import AuditStoreError


AUDIT_LOCK = RLock()
_OMITTED = object()
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ACTION = re.compile(r"[a-z][a-z0-9_]{0,127}\Z")
_ID = re.compile(r"[a-zA-Z0-9_.:-]{1,128}\Z")
_REQUIRED = frozenset({"tenant_id", "actor", "action", "object", "payload_hash", "outcome", "request_id", "occurred_at"})
_OPTIONAL = frozenset({"reason", "actor_signature", "wallet_signed", "ref_seq",
                       "quarantined_body_hash", "quarantined_entry_hash", "observed_generation",
                       "decision"})


def canonical(value):
  """RFC 8785 serialization for this schema's strings, integers, booleans and null.

  Floats are excluded by validation; UTF-16 key ordering is JCS's property enumeration order.
  """
  if isinstance(value, dict):
    keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
    return "{" + ",".join(canonical(key) + ":" + canonical(value[key]) for key in keys) + "}"
  if isinstance(value, list):
    return "[" + ",".join(canonical(item) for item in value) + "]"
  if isinstance(value, str):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
  if value is None or type(value) in (bool, int):
    return json.dumps(value, separators=(",", ":"))
  raise AuditStoreError("Invalid audit value")


def safe_payload(value):
  """Remove secret-bearing request fields before computing a change digest."""
  if isinstance(value, dict):
    return {key: safe_payload(item) for key, item in value.items()
            if isinstance(key, str) and not any(part in key.lower() for part in
            ("password", "token", "credential", "secret", "content_b64", "document_body"))}
  if isinstance(value, (list, tuple)):
    return [safe_payload(item) for item in value]
  if value is None or type(value) in (str, int, bool):
    return value
  raise AuditStoreError("Invalid audit payload")


def _id(value):
  return isinstance(value, str) and _ID.fullmatch(value) is not None


def request_id(value=_OMITTED):
  if value is _OMITTED:
    return str(uuid4())
  try:
    parsed = UUID(value)
  except (TypeError, ValueError, AttributeError) as exc:
    raise AuditStoreError("Invalid audit request id") from exc
  if parsed.version != 4 or str(parsed) != value:
    raise AuditStoreError("Invalid audit request id")
  return value


def validate_body(body):
  if not isinstance(body, dict) or not _REQUIRED <= body.keys() or body.keys() - (_REQUIRED | _OPTIONAL | {"seq", "chain_id", "node"}):
    raise AuditStoreError("Invalid audit entry fields")
  actor, obj = body["actor"], body["object"]
  if (body["tenant_id"] is not None and not _id(body["tenant_id"])) or not isinstance(actor, dict):
    raise AuditStoreError("Invalid audit tenant or actor")
  if (actor.keys() != {"account_id", "role", "source"}
      or not _id(actor["account_id"]) or not _id(actor["role"])
      or actor["source"] not in ("api", "console", "system")):
    raise AuditStoreError("Invalid audit actor")
  if not isinstance(obj, dict) or obj.keys() != {"kind", "id"} or not _id(obj["kind"]) or not _id(obj["id"]):
    raise AuditStoreError("Invalid audit object")
  if (not isinstance(body["action"], str) or not _ACTION.fullmatch(body["action"])
      or body["outcome"] not in ("allowed", "refused", "failed")
      or type(body["occurred_at"]) is not int or body["occurred_at"] < 0):
    raise AuditStoreError("Invalid audit action")
  request_id(body["request_id"])
  if not isinstance(body["payload_hash"], str) or not _HEX.fullmatch(body["payload_hash"]):
    raise AuditStoreError("Invalid audit payload hash")
  for field in _OPTIONAL & body.keys():
    value = body[field]
    if value is None:
      raise AuditStoreError("Null optional audit field")
    if field in ("quarantined_body_hash", "quarantined_entry_hash") and (not isinstance(value, str) or not _HEX.fullmatch(value)):
      raise AuditStoreError("Invalid audit hash")
    if field == "ref_seq" and (type(value) is not int or value < 1):
      raise AuditStoreError("Invalid audit reference")
    if field == "observed_generation" and (type(value) is not int or value < 0):
      raise AuditStoreError("Invalid audit generation")
    if field in ("wallet_signed", "decision") and type(value) is not bool:
      raise AuditStoreError("Invalid audit signature flag")
    if field in ("reason", "actor_signature") and (not isinstance(value, str) or not _id(value)):
      raise AuditStoreError("Invalid audit metadata")
  if "seq" in body and (type(body["seq"]) is not int or body["seq"] < 1):
    raise AuditStoreError("Invalid audit sequence")
  if ("chain_id" in body and (not isinstance(body["chain_id"], str)
                           or not 1 <= len(body["chain_id"]) <= 256
                           or any(ord(char) < 32 for char in body["chain_id"]))):
    raise AuditStoreError("Invalid audit chain")
  if "node" in body and not _id(body["node"]):
    raise AuditStoreError("Invalid audit node")
  canonical(body)


def entry_hash(body, prev_hash):
  validate_body(body)
  if prev_hash is not None and (not isinstance(prev_hash, str) or not _HEX.fullmatch(prev_hash)):
    raise AuditStoreError("Invalid previous audit hash")
  digest = hashlib.sha256(canonical(body).encode("utf-8")).digest()
  return hashlib.sha256((bytes.fromhex(prev_hash) if prev_hash else bytes(32)) + digest).hexdigest()


def validate_stored_shape(entry, chain_id=None):
  """Everything the store checks about a stored entry except that its hash recomputes (`validate_entry` adds that)."""
  if not isinstance(entry, dict) or entry.keys() - ({"prev_hash", "entry_hash"} | _REQUIRED | _OPTIONAL | {"seq", "chain_id", "node"}):
    raise AuditStoreError("Invalid stored audit entry")
  body = {key: value for key, value in entry.items() if key not in ("prev_hash", "entry_hash")}
  validate_body(body)
  if not {"seq", "chain_id", "node", "prev_hash", "entry_hash"} <= entry.keys():
    raise AuditStoreError("Incomplete stored audit entry")
  if chain_id is not None and entry["chain_id"] != chain_id:
    raise AuditStoreError("Wrong audit chain")
  if entry["seq"] == 1 and entry["prev_hash"] is not None:
    raise AuditStoreError("Invalid first audit link")
  return body


def validate_entry(entry, chain_id=None):
  body = validate_stored_shape(entry, chain_id)
  if entry_hash(body, entry["prev_hash"]) != entry["entry_hash"]:
    raise AuditStoreError("Audit entry hash mismatch")
  return entry


def payload_digest(payload):
  return hashlib.sha256(canonical(safe_payload({} if payload is None else payload)).encode("utf-8")).hexdigest()


def new_body(*, tenant_id, actor, action, object_kind, object_id, outcome="allowed", reason=None,
             requested_id=_OMITTED, occurred_at=None, payload=None):
  body = {"tenant_id": tenant_id, "actor": actor, "action": action,
          "object": {"kind": object_kind, "id": object_id}, "outcome": outcome,
          "request_id": request_id(requested_id),
          "payload_hash": payload_digest(payload),
          "occurred_at": int(time.time() * 1000) if occurred_at is None else occurred_at}
  if reason is not None:
    body["reason"] = reason
  validate_body(body)
  return body
