"""Durable anchor outbox in CStore (one hkey per tenant) and the one entry point feature code uses."""
import re
import threading
from contextlib import contextmanager

from ..repositories import ArtifactRepository, JobStateRepository
from ..repositories.cstore import AttestationStoreError
from . import codes
from .body import build_body, canonical_bytes, hash_body
from .sink import SinkDuplicate, SinkReverted

QUEUED, SENT, ANCHORED, FAILED = "queued", "sent", "anchored", "failed"
_HASH_HEX = re.compile(r"[0-9a-f]{64}")
_EVENT_KEY = "ek:"  # index entry `ek:<event_key>` -> {hash, cid, node, subject_id, codes}; anchor rows are keyed by their 64-hex hash


_KEY_LOCKS, _KEY_LOCKS_GUARD = {}, threading.Lock()  # (tenant, event key) -> [lock, holders]; dropped when idle


@contextmanager
def _event_lock(tenant_id, event_key):
  """One in-process lock per event key: the check-then-write of `anchor_event` is atomic, so two callers of one
  key (a reconcile and a later one) get one row. simplicity: one process only; see the cross-node note below."""
  key = (tenant_id, str(event_key))
  with _KEY_LOCKS_GUARD:
    entry = _KEY_LOCKS.setdefault(key, [threading.Lock(), 0])
    entry[1] += 1
  try:
    with entry[0]:
      yield
  finally:
    with _KEY_LOCKS_GUARD:
      entry[1] -= 1
      if not entry[1]:
        _KEY_LOCKS.pop(key, None)


def _is_row(key, value):
  return isinstance(value, dict) and isinstance(key, str) and not key.startswith(_EVENT_KEY) and "status" in value


def _row(tenant_id, entry):
  return {
    "hash": entry["hash"], "cid": entry["cid"], "tx_hash": None, "status": QUEUED, "attempts": 0, "last_error": None,
    "node": entry["node"], "tenant_id": tenant_id, "subject_id": entry["subject_id"],
    "category": entry["category"], "event_type": entry["event_type"], "item_type": entry["item_type"],
  }


def anchor_event(owner, *, tenant_id, subject_id, category, event_type, item_type, payload, event_key=None):
  """Queue one anchor; returns `{"hash", "cid", "status"}` once the body and the outbox row are both confirmed.

  `tenant_id` comes from the caller's resolved tenant context, never from the payload. The same
  (tenant_id, event_key) returns the first anchor again, whatever the retry passes; no event_key (or a new
  one) gets a fresh salt. simplicity: no compare-and-set in CStore, so one event_key has one writer node;
  two nodes racing on one key may anchor it twice, a race deferred to RM-344 (the drain wiring).
  """
  if event_key is None:
    return _anchor_event(owner, tenant_id, subject_id, category, event_type, item_type, payload, None)
  with _event_lock(tenant_id, event_key):
    return _anchor_event(owner, tenant_id, subject_id, category, event_type, item_type, payload, event_key)


def _anchor_event(owner, tenant_id, subject_id, category, event_type, item_type, payload, event_key):
  store = JobStateRepository(owner)
  store.attest_hkey(tenant_id)  # validate the tenant before anything is written
  if event_key is not None:
    known = store.get_attest(tenant_id, _EVENT_KEY + str(event_key))
    if isinstance(known, dict) and known.get("hash") and known.get("cid"):
      # a CStore write may be local only after a peer timeout: write the index again, confirmed, before answering
      store.put_attest(tenant_id, _EVENT_KEY + str(event_key), known)
      row = store.get_attest(tenant_id, known["hash"])
      if not isinstance(row, dict):  # crashed between the index and the row: finish from the index only
        row = _row(tenant_id, known)
      store.put_attest(tenant_id, known["hash"], row)  # confirmed whatever the status: a local-only row is not yet acknowledged
      return {"hash": row["hash"], "cid": row["cid"], "status": row["status"]}
  codes_ = (codes.resolve(codes.CATEGORY, category), codes.resolve(codes.EVENT_TYPE, event_type),
            codes.resolve(codes.ITEM_TYPE, item_type))
  body = build_body(category=codes_[0], event_type=codes_[1], item_type=codes_[2], tenant_id=tenant_id,
                    subject_id=subject_id, node=owner.bc.eth_address, payload=payload)
  canonical = canonical_bytes(body)  # raises on a float or a non-string key before anything is written
  hash_hex = hash_body(canonical)
  cid = ArtifactRepository(owner).put_json(body)  # R1FS first
  if not cid:
    raise AttestationStoreError("Attestation body was not stored in R1FS")
  entry = {"hash": hash_hex, "cid": cid, "node": owner.ee_addr, "subject_id": subject_id,
           "category": codes_[0], "event_type": codes_[1], "item_type": codes_[2]}
  if event_key is not None:
    store.put_attest(tenant_id, _EVENT_KEY + str(event_key), entry)
  row = store.put_attest(tenant_id, hash_hex, _row(tenant_id, entry))
  return {"hash": row["hash"], "cid": row["cid"], "status": row["status"]}


def list_anchors(owner, tenant_id, subject_id):
  """The anchor rows of one subject, read from that tenant's hkey only."""
  rows = JobStateRepository(owner).list_attest(tenant_id)
  return [value for key, value in rows.items() if _is_row(key, value) and value.get("subject_id") == subject_id]


def event_index(rows):
  """`{event_key: index entry}` of one `list_attest` read: the tenant-scoped `ek:` entries."""
  return {key[len(_EVENT_KEY):]: value for key, value in rows.items()
          if isinstance(key, str) and key.startswith(_EVENT_KEY) and isinstance(value, dict)
          and isinstance(value.get("hash"), str) and value.get("cid")}


def find_anchor(rows, event_key):
  """One anchor by its event key from an already listed outbox (`list_attest`), or None. An index entry whose
  row is missing (a crash between the two writes) reads as queued, as `anchor_event` finishes it."""
  entry = event_index(rows).get(str(event_key))
  if entry is None:
    return None
  row = rows.get(entry["hash"])
  return row if isinstance(row, dict) and "status" in row else _row(None, entry)


def attestation_dto(rows, event_key):
  """The wire `attestation` of one item: the raw outbox status, the body hash and, once sent, the tx hash;
  None while the item has no anchor (absent = not anchored) or its status is not one of the four."""
  row = find_anchor(rows, event_key)
  if row is None or row["status"] not in (QUEUED, SENT, ANCHORED, FAILED):
    return None
  tx_hash = row.get("tx_hash")
  return {"status": row["status"], "hash": row["hash"], **({"txHash": tx_hash} if isinstance(tx_hash, str) and tx_hash else {})}


def read_body(owner, tenant_id, hash_hex):
  """The canonical body bytes of one of the tenant's anchors, checked against the stored hash; None if unknown."""
  if not isinstance(hash_hex, str) or not _HASH_HEX.fullmatch(hash_hex):  # not the `ek:` index or any other field
    return None
  row = JobStateRepository(owner).get_attest(tenant_id, hash_hex)
  if not isinstance(row, dict):
    return None
  canonical = canonical_bytes(ArtifactRepository(owner).get_json(row["cid"]))
  if hash_body(canonical) != row["hash"]:
    raise AttestationStoreError("Stored attestation body does not match its hash")
  return canonical


def drain(owner, sink, tenant_ids):
  """One drain tick over the given tenants' rows that this node queued; returns the rows it changed.

  simplicity: the caller names the tenants (no cross-tenant scan); revisit when RM-339/RM-344 wire the loop.
  """
  store = JobStateRepository(owner)
  changed = []
  for tenant_id in tenant_ids:
    rows = store.list_attest(tenant_id)
    for entry in event_index(rows).values():  # an index entry without a row (a crash between the two writes)
      if entry.get("node") == owner.ee_addr and not _is_row(entry["hash"], rows.get(entry["hash"])):
        rows[entry["hash"]] = _row(tenant_id, entry)  # written by `_advance` when the row changes
    for key, row in rows.items():
      if _is_row(key, row) and row.get("node") == owner.ee_addr and row["status"] in (QUEUED, SENT):
        try:
          if _advance(store, tenant_id, key, sink, row):
            changed.append(row)
        except Exception:  # CStore write timed out: the row stays as stored; a resend returns SinkDuplicate
          continue
  return changed


def _advance(store, tenant_id, key, sink, row):
  """Move one row a step and persist each step; True when it changed. Anchored only when the sink confirms chain state.

  `attempts` counts failed sends. `last_error` is the exception class name only: messages can carry RPC URLs
  or keys and the row is replicated. A sink error leaves the row where it was; the tick goes on.
  """
  before = dict(row)
  if row["status"] == QUEUED:
    try:
      row["tx_hash"] = sink.send(row["hash"], row["category"], row["event_type"], row["item_type"])
      row["status"], row["last_error"] = SENT, None
    except SinkDuplicate:
      row["status"], row["last_error"] = SENT, None
    except SinkReverted as exc:
      row["attempts"] += 1
      row["last_error"] = type(exc).__name__
      row["status"] = FAILED
    except Exception as exc:  # transient or unexpected: retry on the next tick
      row["attempts"] += 1
      row["last_error"] = type(exc).__name__
    if row != before:
      store.put_attest(tenant_id, key, row)  # the tx hash is stored before confirm can fail
  if row["status"] == SENT:
    mid = dict(row)
    try:
      if sink.confirm(row["hash"]):
        row["status"], row["last_error"] = ANCHORED, None
    except Exception as exc:
      row["last_error"] = type(exc).__name__
    if row != mid:
      store.put_attest(tenant_id, key, row)
  return row != before
