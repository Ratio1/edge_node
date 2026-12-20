"""Durable anchor outbox in CStore (one hkey per tenant) and the one entry point feature code uses."""
import re
import secrets
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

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
    "account_id": entry.get("account_id"), "created_at": entry.get("created_at"),  # off-chain metadata, not in the body
  }


def _lock(owner, tenant_id, key):
  from ..services.rulebook_assessment import _submission_lock  # late: that module imports the tenancy layer
  return _submission_lock(owner, tenant_id, key)


def anchor_event(owner, *, tenant_id, subject_id, category, event_type, item_type, payload, event_key=None, occurred_at=None,
                 account_id=None):
  """Queue one anchor; returns `{"hash", "cid", "status"}` once the body and the outbox row are both confirmed.

  `tenant_id` comes from the caller's resolved tenant context, never from the payload. The same
  (tenant_id, event_key) returns the first anchor again, whatever the retry passes; no event_key (or a new
  one) gets a fresh salt. simplicity: no compare-and-set in CStore, so one event_key has one writer node;
  two nodes racing on one key may anchor it twice, a race deferred to RM-344 (the drain wiring).
  `occurred_at` (ISO 8601 with offset) stamps an event that happened earlier than this call (a late anchor).
  `account_id` is the person the anchor belongs to; with `created_at` it is kept on the row and index entry only
  (never in the anchored body) so erasure and the upload rate limit find an account's anchors without reading bodies.
  """
  if event_key is None:
    return _anchor_event(owner, tenant_id, subject_id, category, event_type, item_type, payload, None, occurred_at, account_id)
  with _event_lock(tenant_id, event_key):
    return _anchor_event(owner, tenant_id, subject_id, category, event_type, item_type, payload, event_key, occurred_at,
                         account_id)


def _anchor_event(owner, tenant_id, subject_id, category, event_type, item_type, payload, event_key, occurred_at, account_id):
  store = JobStateRepository(owner)
  store.attest_hkey(tenant_id)  # validate the tenant before anything is written
  if event_key is not None:
    known = store.get_attest(tenant_id, _EVENT_KEY + str(event_key))
    if isinstance(known, dict) and known.get("hash") and known.get("cid") and not known.get("erased"):
      row = store.get_attest(tenant_id, known["hash"])
      if _is_row(known["hash"], row):  # an index without its row is no anchor: it is written again below
        # a CStore write may be local only after a peer timeout: write both again, confirmed, before answering
        store.put_attest(tenant_id, known["hash"], row)
        store.put_attest(tenant_id, _EVENT_KEY + str(event_key), known)
        return {"hash": row["hash"], "cid": row["cid"], "status": row["status"]}
  salt = None
  held = None
  if event_key is not None:
    # The salt and the time are fixed once per event key (stored below, before the row): a retry after a crash
    # rebuilds the same body, so it finds the same hash and the same row, never a second row for one event.
    held = store.get_salt(tenant_id, event_key)
    if not (isinstance(held, dict) and isinstance(held.get("salt"), str) and isinstance(held.get("occurred_at"), str)):
      held = {"salt": secrets.token_hex(32), "occurred_at": occurred_at or datetime.now(timezone.utc).isoformat()}
    salt, occurred_at = held["salt"], held["occurred_at"]
  codes_ = (codes.resolve(codes.CATEGORY, category), codes.resolve(codes.EVENT_TYPE, event_type),
            codes.resolve(codes.ITEM_TYPE, item_type))
  body = build_body(category=codes_[0], event_type=codes_[1], item_type=codes_[2], tenant_id=tenant_id,
                    subject_id=subject_id, node=owner.bc.eth_address, payload=payload, salt=salt,
                    now=datetime.fromisoformat(occurred_at) if occurred_at else None)
  canonical = canonical_bytes(body)  # raises on a float or a non-string key before anything is written
  hash_hex = hash_body(canonical)
  cid = ArtifactRepository(owner).put_json(body)  # R1FS first
  if not cid:
    raise AttestationStoreError("Attestation body was not stored in R1FS")
  store.note_attest_tenant(tenant_id)  # before its first row: the export finds the hkey of a tenant deleted since
  if held is not None:
    # confirmed, also when read back (maybe local only); the hash and account let an erasure find it
    store.put_salt(tenant_id, event_key, {**held, "hash": hash_hex, "account_id": account_id})
  entry = {"hash": hash_hex, "cid": cid, "node": owner.ee_addr, "subject_id": subject_id,
           "category": codes_[0], "event_type": codes_[1], "item_type": codes_[2],
           "account_id": account_id, "created_at": int(time.time())}
  # The row first, then the index that names it: an index always has its row. A crash between the two leaves a row
  # the retry finds again (same salt, same hash) and keeps, so a row already sent is not reset to queued.
  row = store.get_attest(tenant_id, hash_hex) if event_key is not None else None
  row = store.put_attest(tenant_id, hash_hex, row if _is_row(hash_hex, row) else _row(tenant_id, entry))
  if event_key is not None:
    store.put_attest(tenant_id, _EVENT_KEY + str(event_key), entry)
  return {"hash": row["hash"], "cid": row["cid"], "status": row["status"]}


def list_anchors(owner, tenant_id, subject_id):
  """The anchor rows of one subject, read from that tenant's hkey only."""
  rows = JobStateRepository(owner).list_attest(tenant_id)
  return [value for key, value in rows.items() if _is_row(key, value) and value.get("subject_id") == subject_id]


def event_index(rows):
  """`{event_key: index entry}` of one `list_attest` read: the tenant-scoped `ek:` entries whose anchor row exists."""
  return {key[len(_EVENT_KEY):]: value for key, value in rows.items()
          if isinstance(key, str) and key.startswith(_EVENT_KEY) and isinstance(value, dict)
          and isinstance(value.get("hash"), str) and value.get("cid") and not value.get("erased")
          and _is_row(value["hash"], rows.get(value["hash"]))}


def find_anchor(rows, event_key):
  """One anchor by its event key from an already listed outbox (`list_attest`), or None. An index entry
  without its row is no anchor."""
  entry = event_index(rows).get(str(event_key))
  return None if entry is None else rows[entry["hash"]]


def attestation_dto(rows, event_key):
  """The wire `attestation` of one item: the raw outbox status, the body hash and, once sent, the tx hash;
  None while the item has no anchor (absent = not anchored) or its status is not one of the four."""
  row = find_anchor(rows, event_key)
  if row is None or row["status"] not in (QUEUED, SENT, ANCHORED, FAILED):
    return None
  tx_hash = row.get("tx_hash")
  return {"status": row["status"], "hash": row["hash"], **({"txHash": tx_hash} if isinstance(tx_hash, str) and tx_hash else {})}


def count_recent(rows, account_id, since):
  """How many anchors `account_id` created at or after `since` (epoch seconds), from one `list_attest` read and
  the row metadata only; an anchor's row and index entry count once. A row without metadata is not counted."""
  return len({value.get("hash", key) for key, value in rows.items() if isinstance(value, dict)
              and value.get("account_id") == account_id and (value.get("created_at") or 0) >= since})


def _account_of(artifacts, *items):
  """The account an anchor belongs to: the metadata on its row or index entry; for one written before the
  metadata existed, the person in its R1FS body. An unreadable body raises (erasure fails closed)."""
  for item in items:
    if item.get("account_id") is not None:  # present-but-None reads as missing metadata
      return item["account_id"]
  body = artifacts.get_json(items[0]["cid"])
  if not isinstance(body, dict) or not isinstance(body.get("payload"), dict):
    raise AttestationStoreError("Attestation body could not be read to find its account")
  return body["payload"].get("person_id")


def _erased_key(account_id):
  return "erased:" + str(account_id)


def mark_account_erased(owner, tenant_id, account_id):
  """Durable CStore marker, written before an account purge erases its rows: `account_erased` then refuses any
  later anchor for that account that began before the purge. The marker holds the purge time and stays, so an
  upload that begins after it (the account came back) works. simplicity: the caller holds the account's lock, and
  the lock is per process, so another backend may still race; revisit when RM-344 lands."""
  JobStateRepository(owner).put_attest(tenant_id, _erased_key(account_id), {"erased_at": time.time()})


def account_erased(owner, tenant_id, account_id, started):
  """True when the account was purged after `started` (epoch seconds, float): work begun before the purge is refused."""
  marker = JobStateRepository(owner).get_attest(tenant_id, _erased_key(account_id))
  return isinstance(marker, dict) and started < marker.get("erased_at", float("inf"))


def erase_person(owner, tenant_id, account_id):
  """Owner Q7: drop `account_id` from every anchor not yet sent: its row, its event-key index entries and its R1FS
  body, remote copies included (the body hash would change, so the anchor is removed, not rewritten). Anchors are
  found by the account on the row or index entry, so an index entry whose row is missing (a crash between the two
  writes) and a row already marked `erasing` by an earlier attempt are found too; only a row written before that
  metadata is identified by reading its body. Each anchor, under its lock and read again first: skipped when
  another node has sent it (its hash is on chain, so row and body stay), else marked `erasing` and failed (so
  nothing sends it) and its index entries `erased`, then the body deleted, then the index entries and the row.
  Also removes the salt entries of those anchors and the tenant's registry entry once its hkey is empty.
  Returns the number erased; raises when a body cannot be read or a delete is not confirmed, so the caller
  retries (the erasure is idempotent)."""
  store, artifacts = JobStateRepository(owner), ArtifactRepository(owner)
  rows = store.list_attest(tenant_id)
  fields = {}  # anchor hash -> its index fields
  for field, entry in rows.items():
    if isinstance(field, str) and field.startswith(_EVENT_KEY) and isinstance(entry, dict) and isinstance(entry.get("hash"), str):
      fields.setdefault(entry["hash"], []).append(field)
  doomed = {}
  for key in {*(k for k, v in rows.items() if _is_row(k, v)), *fields}:
    row = rows[key] if _is_row(key, rows.get(key)) else None
    entries = [rows[field] for field in fields.get(key, ())]
    if row is not None and row["status"] not in (QUEUED, FAILED):
      continue
    if _account_of(artifacts, *([row] if row else []), *entries) == account_id:
      doomed[key] = (row or entries[0])["cid"]
  erased = 0
  for key, cid in doomed.items():
    with _lock(owner, tenant_id, key):
      current = store.get_attest(tenant_id, key)
      if isinstance(current, dict) and current.get("status") not in (QUEUED, FAILED):
        continue  # sent since the listing
      if isinstance(current, dict):
        store.put_attest(tenant_id, key, {**current, "status": FAILED, "erasing": True, "account_id": account_id})
      for field in fields.get(key, ()):
        store.put_attest(tenant_id, field, {**rows[field], "erased": True, "account_id": account_id})
      artifacts.delete(cid, raise_on_error=True, purge=True)
      for field in fields.get(key, ()):
        store.delete_attest(tenant_id, field)
      if isinstance(current, dict):
        store.delete_attest(tenant_id, key)
      erased += 1
  # The salt of an anchor not yet sent names its hash and the person, so it goes with the anchor (also one whose
  # row a crash never wrote); the salt of a sent anchor stays. Then the tenant's registry entry, once its hkey is empty.
  sent = {key for key, value in rows.items() if _is_row(key, value) and value["status"] not in (QUEUED, FAILED)}
  for field, salt in store.list_salts().items():
    if (isinstance(salt, dict) and salt.get("account_id") == account_id and salt.get("hash") not in sent
        and str(field).startswith(tenant_id + "\x1f")):
      store.delete_salt(field)
  # simplicity: an anchor queued for this tenant between this read and the registry delete is missed by the export
  # until its next anchor notes the tenant again; revisit when RM-344 gives each tenant one writer.
  # The `erased:` markers do not keep it: the only caller erases under the deployment tenant, which the export always names.
  if not any(not str(key).startswith("erased:") and value is not None for key, value in store.list_attest(tenant_id).items()):
    store.delete_attest_tenant(tenant_id)
  return erased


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
