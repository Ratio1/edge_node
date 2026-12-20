"""Event body (contract section 5) and its hash (section 3)."""
import hashlib
import secrets
from datetime import datetime, timezone

from eth_utils import keccak

DOMAIN = "redmesh.attest.v1"
SCHEMA = 1
MAX_SAFE_INT = 2 ** 53 - 1


def keccak256(data):
  return keccak(data)


def _canonical(value, out):
  """RFC 8785 for the types a body may hold: objects, lists, strings, integers, booleans, null."""
  if isinstance(value, bool):
    out.append("true" if value else "false")
  elif isinstance(value, int):
    if abs(value) > MAX_SAFE_INT:  # RFC 8785 numbers are IEEE doubles; larger ints would hash differently elsewhere
      raise ValueError("Attestation body integers must stay within +-(2^53-1)")
    out.append(str(value))
  elif value is None:
    out.append("null")
  elif isinstance(value, str):
    out.append(_string(value))
  elif isinstance(value, (list, tuple)):
    out.append("[")
    for index, item in enumerate(value):
      out.append("," if index else "")
      _canonical(item, out)
    out.append("]")
  elif isinstance(value, dict):
    if not all(isinstance(key, str) for key in value):
      raise ValueError("Attestation body keys must be strings")
    out.append("{")
    for index, key in enumerate(sorted(value, key=lambda k: k.encode("utf-16-be"))):  # JCS: UTF-16 code units
      out.append("," if index else "")
      out.append(_string(key) + ":")
      _canonical(value[key], out)
    out.append("}")
  else:  # floats included: the body holds integers only
    raise ValueError(f"Attestation body cannot hold {type(value).__name__}")


_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def _string(text):
  return '"' + "".join(_ESCAPES.get(c) or (f"\\u{ord(c):04x}" if ord(c) < 0x20 else c) for c in text) + '"'


def canonical_bytes(body):
  out = []
  _canonical(body, out)
  return "".join(out).encode("utf-8")


def hash_body(canonical):
  """keccak256("redmesh.attest.v1:" || canonical bytes), lowercase hex without 0x."""
  return keccak256(f"{DOMAIN}:".encode("utf-8") + canonical).hex()


def build_body(*, category, event_type, item_type, tenant_id, subject_id, node, payload, now=None, salt=None):
  """The common envelope. `salt` is for the known-answer test only; a caller never passes one."""
  moment = now or datetime.now(timezone.utc)
  return {
    "domain": DOMAIN,
    "schema": SCHEMA,
    "category": category,
    "event_type": event_type,
    "item_type": item_type,
    "salt": salt or secrets.token_hex(32),
    "tenant_id": tenant_id,
    "subject_id": subject_id,
    "occurred_at": moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "node": node,
    "payload": payload,
  }


def link_hash(tenant_id, subject_id, parent_id):
  """Contract section 5 link: SHA-256 (not keccak), lowercase hex, of the JCS `{tenant_id, subject_id, parent_id}`."""
  return hashlib.sha256(canonical_bytes({"tenant_id": tenant_id, "subject_id": subject_id,
                                         "parent_id": parent_id})).hexdigest()
