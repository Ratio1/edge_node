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
                       "decision", "node_facts", "test_mode", "node_count", "engagement", "report_sha256", "score",
                       "job_pass", "request_seq"})
# RM-313 Thin V2: the job entries. Their extra fields are allowed on these actions only; the launcher writes them (design 7, 17).
JOB_ACTIONS = frozenset({"test_start_requested", "test_started", "test_ended"})
JOB_FIELDS = frozenset({"node_facts", "test_mode", "node_count", "engagement", "report_sha256", "score", "job_pass", "request_seq"})
_IP_OBF = re.compile(r"0x[0-9a-f]{4}\Z")
MAX_FACT_NODES = 256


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


def _node_fact(fact):
  """One node of `node_facts`: its address as the product shows it, its full IP (a string, or null; absent in a masked reply) and the V1
  obfuscated form."""
  if not isinstance(fact, dict) or not {"node", "ip_obf"} <= fact.keys() or fact.keys() - {"node", "ip", "ip_obf"}:
    return False
  ip = fact.get("ip")
  return (_id(fact["node"]) and isinstance(fact["ip_obf"], str) and _IP_OBF.fullmatch(fact["ip_obf"]) is not None
          and (ip is None or (isinstance(ip, str) and 1 <= len(ip) <= 64 and ip.isascii() and ip.isprintable())))


def valid_node_facts(value):
  if not isinstance(value, dict) or value.keys() != {"source", "launcher", "workers"} or value["source"] != "node_info":
    return False
  workers = value["workers"]
  return (_node_fact(value["launcher"]) and isinstance(workers, list) and len(workers) <= MAX_FACT_NODES
          and all(_node_fact(worker) for worker in workers)
          and [worker["node"] for worker in workers] == sorted(worker["node"] for worker in workers))


def mask_node_facts(entry):
  """The reader's copy of an entry: the full IPs of `node_facts` removed and `node_facts_masked` set. An entry with no `node_facts` is
  returned as it is. The stored entry and its hash keep the full IP (design 7); a masked copy is never passed to `validate_entry`."""
  facts = entry.get("node_facts") if isinstance(entry, dict) else None
  if not isinstance(facts, dict):
    return entry
  def strip(fact):
    return {key: value for key, value in fact.items() if key != "ip"} if isinstance(fact, dict) else fact
  masked = {**facts, "launcher": strip(facts.get("launcher")), "workers": [strip(w) for w in facts.get("workers") or []]}
  return {**entry, "node_facts": masked, "node_facts_masked": True}


def _really_masked(entry):
  """Whether an entry can carry the masked flag: a job entry whose `node_facts` are valid and hold no full IP (what `mask_node_facts` makes)."""
  facts = entry.get("node_facts")
  if entry.get("action") not in JOB_ACTIONS or not valid_node_facts(facts):
    return False
  return all("ip" not in fact for fact in [facts["launcher"], *facts["workers"]])


def unmask(entry):
  """`(entry without the masked flag, masked)`: what a verifier checks the shape of. The flag is honoured only for an entry whose node facts are
  really masked; on any other entry it is dropped here and the entry is recomputed like one that never had it (a flag added to an altered
  entry cannot skip the hash)."""
  if isinstance(entry, dict) and "node_facts_masked" in entry:
    rest = {key: value for key, value in entry.items() if key != "node_facts_masked"}
    return rest, entry["node_facts_masked"] is True and _really_masked(rest)
  return entry, False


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
  # `request_seq` also rides on the gate's refusal record (`scan_launched_failed`), which names the request it answers.
  if JOB_FIELDS & body.keys() and body["action"] not in JOB_ACTIONS and not (
      body["action"] == "scan_launched_failed" and (body.keys() & JOB_FIELDS) == {"request_seq"}):
    raise AuditStoreError("Job fields on another action")
  for field in _OPTIONAL & body.keys():
    value = body[field]
    if value is None:
      raise AuditStoreError("Null optional audit field")
    if field == "node_facts" and not valid_node_facts(value):
      raise AuditStoreError("Invalid audit node facts")
    if field in ("test_mode", "engagement") and (not isinstance(value, str) or not 1 <= len(value) <= 130 or not value.isascii() or not value.isprintable()):
      raise AuditStoreError("Invalid audit job field")
    if field in ("node_count", "job_pass", "score") and (type(value) is not int or value < 0):
      raise AuditStoreError("Invalid audit job count")
    if field == "request_seq" and (type(value) is not int or value < 1):
      raise AuditStoreError("Invalid audit reference")
    if field == "report_sha256" and (not isinstance(value, str) or not _HEX.fullmatch(value)):
      raise AuditStoreError("Invalid audit hash")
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
