"""Event body (contract section 5) and its hash (section 3)."""
import hashlib
import hmac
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


def event_salt(secret, tenant_id, event_key):
  """The salt of one event: HMAC-SHA256 of the deployment attestation key over the event, lowercase hex. Every node
  of the deployment derives the same salt, nothing is stored, and the body cannot be guessed from its chain hash."""
  return hmac.new(secret.encode("utf-8"), f"{DOMAIN}:salt:{tenant_id}\x1f{event_key}".encode("utf-8"),
                  hashlib.sha256).hexdigest()


def build_body(*, category, event_type, item_type, tenant_id, subject_id, payload, occurred_at, salt):
  """The common envelope: event facts only (no writer node, no writer clock), so one event has one body.
  `occurred_at` is the time the event happened, as its record holds it (ISO 8601)."""
  return {
    "domain": DOMAIN,
    "schema": SCHEMA,
    "category": category,
    "event_type": event_type,
    "item_type": item_type,
    "salt": salt,
    "tenant_id": tenant_id,
    "subject_id": subject_id,
    "occurred_at": _utc(occurred_at).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "payload": payload,
  }


def link_hash(tenant_id, subject_id, parent_id):
  """Contract section 5 link: SHA-256 (not keccak), lowercase hex, of the JCS `{tenant_id, subject_id, parent_id}`."""
  return hashlib.sha256(canonical_bytes({"tenant_id": tenant_id, "subject_id": subject_id,
                                         "parent_id": parent_id})).hexdigest()


# ── Agreement anchors (RM-339) ─────────────────────────────────────────────
# Pure derivation: the committed agreement rows (`TenantAdministrationService.attestation_facts`) to the
# events that should exist, each with a deterministic `event_key`. Nothing here reads or writes a store.

# simplicity: one fixed cutoff, not a per-deployment release stamp; revisit when RM-344 wires a release date.
ATTEST_V2_CUTOFF = datetime(2026, 12, 19, tzinfo=timezone.utc)
_DOCUMENT_ITEMS = {"framework_agreement": "framework_agreement", "data_handling": "data_handling_schedule",
                   "third_party_consent": "third_party_consent", "other": "other", "agreement": "other"}
_ENGAGEMENT_VERSION = 1
# RM-368: the payload key of an event the backfill action anchored after the fact (`occurred_at` stays the event's own)
ANCHORED_LATER = "anchored_later"


def is_v2(stamp):
  """False for a row stamped before the cutoff (or unreadable): such an item has no automatic anchor;
  only the backfill action anchors it."""
  try:
    return _utc(stamp) >= ATTEST_V2_CUTOFF
  except (AttributeError, ValueError):
    return False


def owed(entry):
  """Whether a contract or engagement entry of the facts is anchored: decided by when its activation was committed
  (`committed_at`, the writer's clock), not by `at`, the body's time, which may be a draft's earlier save. A row
  written before `committed_at` existed: by `at`."""
  return is_v2(entry.get("committed_at") or entry["at"])


def activation_key(tenant_id, subject_id, version):
  return f"{tenant_id}:{subject_id}:activated:{version}"


def document_key(owner_id, document_id, event):
  return f"{owner_id}:{document_id}:{event}:1"


def slot_document_id(contract_id, slot):
  """`c_1`'s framework agreement and data handling schedule have no document id of their own."""
  return f"{contract_id}-{slot}"


def _signer(signer_of, ref):
  """`{"signer": [...]}`: one `{fingerprint}` per signature, an empty list for an unsigned file or no file (owner Q6).
  The DER SHA-256 fingerprint names the certificate, which the signed PDF carries; the subject (it may hold a person's
  name or email) stays in the file's envelope only, so no body holds person data that erasure cannot find (Q7)."""
  return {"signer": [{"fingerprint": s["fingerprint"]} for s in (signer_of(ref) if ref is not None else None) or ()]}


def _nodes(entry):
  return [{"address": node["node_address"], "ip": entry["node_ips"].get(node["node_address"])} for node in entry["nodes"]]


def build_payload(spec, depends, signer_of):
  """The anchor payload of one event from its `spec`, a plain dict that survives a CStore round trip, so the
  event can be queued by a request and built later by the node that drains it. `signer_of(ref)` reads the file."""
  kind = spec["kind"]
  if kind == "file":
    return {"parent_id": spec["parent_id"], "file_sha256": spec["ref"]["sha256"], **_signer(signer_of, spec["ref"])}
  if kind == "main":
    ref = spec["ref"]
    return {"version": spec["version"], "nodes": spec["nodes"],
            **({"document_sha256": ref["sha256"]} if ref is not None else {}), **_signer(signer_of, ref)}
  if kind == "withdrawn":
    return {"parent_id": spec["parent_id"], "file_sha256": spec["file_sha256"], "depends_on": depends}
  return {"depends_on": depends}  # follow: a lifecycle step


def file_sha256(spec):
  """The file hash the payload of `spec` names (`file_sha256` or `document_sha256`), None for a lifecycle step or a
  main event without a document: what a read compares with the anchor row's `content_sha256`."""
  if spec["kind"] == "withdrawn":
    return spec["file_sha256"]
  ref = spec.get("ref")
  return ref["sha256"] if isinstance(ref, dict) else None


def agreement_events(facts, backfill=False):
  """The events the rows call for, predecessors first. Each is `{key, scope, subject_id, event_type,
  item_type, depends, at, stored_at, spec}`, plain data (`build_payload(spec, depends_hash, signer_of)` makes the payload).
  `scope` is the contract or engagement the event belongs to; `depends` the key it follows; `at` the time the
  event happened, read from the rows, so every node builds the same body; `stored_at` the time its row was committed
  (later than `at` for an activation dated by its draft's save), never in the body.
  `backfill` (RM-368): as if no item were older than `ATTEST_V2_CUTOFF`."""
  tenant_id, events = facts["tenantId"], []
  applies = (lambda entry: True) if backfill else owed

  def stored(entry):
    return entry.get("committed_at") or entry["at"]

  def add(key, scope, subject_id, event_type, item_type, spec, at, depends=None, stored_at=None):
    events.append({"key": key, "scope": scope, "subject_id": subject_id, "event_type": event_type,
                   "item_type": item_type, "depends": depends, "spec": spec, "at": at,
                   "stored_at": stored_at or at})

  def file_event(owner_id, document_id, ref, event, kind, at, stored_at=None):
    add(document_key(owner_id, document_id, event), owner_id, document_id, event, _DOCUMENT_ITEMS[kind],
        {"kind": "file", "parent_id": owner_id, "ref": ref}, at, stored_at=stored_at)

  def main_event(subject_id, item_type, entry, ref):
    add(activation_key(tenant_id, subject_id, entry["version"]), subject_id, subject_id, "activated", item_type,
        {"kind": "main", "version": entry["version"], "nodes": _nodes(entry), "ref": ref}, entry["at"],
        stored_at=stored(entry))

  times = {}
  for contract in facts["contracts"]:
    times[contract["id"]] = contract["at"], applies(contract), stored(contract)
    if not applies(contract):
      continue
    main_event(contract["id"], "contract", contract, contract["contract"])
    for slot, ref in contract["slots"].items():
      if ref is not None:
        file_event(contract["id"], slot_document_id(contract["id"], slot), ref, "activated", slot, contract["at"],
                   stored(contract))
  for engagement in facts["engagements"]:
    times[engagement["id"]] = engagement["at"], applies(engagement), stored(engagement)
    if not applies(engagement):
      continue
    entry = {**engagement, "version": _ENGAGEMENT_VERSION}
    main_event(engagement["id"], "engagement", entry, engagement["pack"])
    for document in engagement["documents"]:
      file_event(engagement["id"], document["document_id"], document, "activated", document["kind"], engagement["at"],
                 stored(engagement))
  for row in facts["supporting"]:
    event = upload_event(row, times, backfill)
    if event is not None:  # a file bound to a draft is activated with its parent, at the parent's time
      file_event(row["owner_id"], row["document_id"], row["ref"], event, row["kind"],
                 *(times[row["owner_id"]][::2] if event == "activated" else (row["uploaded_at"],)))
  for engagement in facts["engagements"]:
    if not applies(engagement):
      continue
    scope, activated = engagement["id"], activation_key(tenant_id, engagement["id"], _ENGAGEMENT_VERSION)
    for step in engagement["suspension_log"]:  # every transition, anchored with the time it happened (owner Q8)
      add(f"{tenant_id}:{scope}:{step['event']}:{step['at']}", scope, scope, step["event"], "engagement",
          {"kind": "follow"}, step["at"], activated)
    if not engagement["active"]:
      add(f"{tenant_id}:{scope}:revoked:1", scope, scope, "revoked", "engagement", {"kind": "follow"},
          engagement["revoked_at"], activated)
  for row in facts["supporting"]:
    event = upload_event(row, times, backfill)
    if row["withdrawn"] is None or event is None:
      continue
    upload = document_key(row["owner_id"], row["document_id"], event)
    add(document_key(row["owner_id"], row["document_id"], "withdrawn"), row["owner_id"], row["document_id"],
        "withdrawn", _DOCUMENT_ITEMS[row["kind"]],
        {"kind": "withdrawn", "parent_id": row["owner_id"], "file_sha256": row["ref"]["sha256"]},
        row["withdrawn"]["at"], upload)
  return events


def _utc(stamp):
  moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
  return moment.replace(tzinfo=moment.tzinfo or timezone.utc)


def upload_event(row, times, backfill=False):
  """`activated` for a supporting file added while its parent was a draft (`on_draft`, written when the row is bound),
  anchored when its parent is; `uploaded` for one added to a live parent; None for a pre-v2 file or parent, or a parent
  not yet active (a draft: the file is anchored at its activation). `times` maps a parent to `(at, owed, stored_at)`."""
  parent = times.get(row["owner_id"])
  if parent is None:
    return None
  if row["on_draft"]:
    return "activated" if parent[1] else None
  return "uploaded" if backfill or is_v2(row["uploaded_at"]) else None
