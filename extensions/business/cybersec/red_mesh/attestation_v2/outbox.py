"""Durable anchor outbox in CStore and the one entry point feature code uses.

An anchor is a pure function of its event: the salt is derived from the deployment attestation key and the event
key (`body.event_salt`), the body holds event facts only, and the row is keyed by the event key. Any node may write
any anchor, at any time and as often as it likes: a retry, a crash recovery and a second node land on the same row
with the same hash, so there is nothing to own, lock or remember besides the row itself.
"""
import re
import time

from ..repositories import ArtifactRepository, JobStateRepository
from ..repositories.cstore import AttestationStoreError
from . import codes
from .body import ANCHORED_LATER, _utc, build_body, canonical_bytes, event_salt, hash_body
from .sink import SinkDuplicate, SinkReverted, SinkUnmapped

QUEUED, SENT, ANCHORED, FAILED = "queued", "sent", "anchored", "failed"
ERASABLE = (QUEUED, SENT, FAILED)  # statuses whose row an account erasure removes, unless marked `on_chain`
BACKFILLED = "backfilled"  # row metadata: the backfill action wrote it, so it is sent in the previewed order
MISMATCH = "mismatch"  # read-only: an anchor whose body names another file than the item shown with it
_HASH_HEX = re.compile(r"[0-9a-f]{64}")
# Owner ruling 2026-12-21: an event that names a stored file is attested by that file's SHA-256, so anyone checks it
# with `sha256sum` and `getAttestation`. The row's `hash` (the record hash sent on chain) is then the file hash and
# `body_hash` keeps the keccak of the body. Identical file bytes attested before anchor the row too (`SinkDuplicate`);
# a row whose bytes another row put on chain is marked `duplicate`: the record's category and item are not its own.
# Only a row that names one stored file is a file event: an agreement's row (the contract or engagement activation,
# for its signed PDF; a slot or engagement document, activated or uploaded), a signed report, a certificate and a
# completed scan. An activation without a signed file keeps its body hash (owner ruling 2026-12-24 for activations).
_FILE_EVENTS = {(codes.CATEGORY[category], codes.EVENT_TYPE[event_type]) for category, event_type in (
  ("agreement", "activated"), ("agreement", "uploaded"), ("signed_report", "uploaded"),
  ("qualification", "uploaded"), ("scan", "completed"))}
INVALID_FILE_HASH = "InvalidFileHash"  # `last_error` of a file row whose stored file hash is not 64 lowercase hex
# A sent row the chain has not confirmed this long is queued again; the sink reads the chain before it resends, so a
# send that landed late is confirmed, never sent twice. Longer than Base's `safe` lag (minutes).
REQUEUE_SECONDS = 600
# RM-368: an item stored longer than this before its anchor is marked `anchored_later`, whichever path anchors it.
LATE_SECONDS = 24 * 3600
# A failed send waits 2**attempts times this (capped) before the next: a wallet without ETH or a refused kind is not
# retried, and its row not rewritten, on every drain.
RETRY_BASE_SECONDS = 15
RETRY_MAX_SECONDS = 3600
# An anchored row without a tx hash (it reached the chain by `SinkDuplicate`: a send whose answer or write this node lost)
# looks its tx up from the chain log this many drains at most.
TX_LOOKUPS = 5
TX_LOOKUPS_PER_DRAIN = 10  # chain log searches one drain runs at most; the rest wait for the next drain
# A drain logs a row's send or confirm error only when its (status, error) changes, and at most this many lines a
# tick: a rate-limit storm over many rows prints these and one count line.
LOG_LINES_PER_DRAIN = 5


def attestation_secret(owner):
  """The deployment attestation key (`ATTESTATION.PRIVATE_KEY`, one per deployment, the same on every node), or None
  when the deployment has none: then nothing is anchored, and the records the anchors derive from wait for it."""
  from ..services.config import get_attestation_config  # late: the services package imports this one
  secret = (get_attestation_config(owner)["PRIVATE_KEY"] or "").strip()
  return secret or None


def salt_secret(owner):
  """The key of every event salt: `ATTESTATION.SALT_SECRET` (the same on every node, never the attestor or a node
  key), else the attestation key, so a deployment that sets no salt secret keeps the salts it already wrote.
  Changing it changes the hash of every event whose row is not written yet; a row already written keeps its hash."""
  from ..services.config import get_attestation_config  # late: the services package imports this one
  return (get_attestation_config(owner).get("SALT_SECRET") or "").strip() or attestation_secret(owner)


def _is_row(value):
  return isinstance(value, dict) and "status" in value and isinstance(value.get("hash"), str)


def is_owed(value):
  """True for an event `record_owed` wrote whose anchor row is not written yet."""
  return isinstance(value, dict) and value.get("pending") is True and not _is_row(value)


def record_owed(owner, tenant_id, event_key, *, account_id, created_at, facts, attached=False):
  """Write, confirmed, the record of one event whose anchor is owed, in the field its row will take: the row
  replaces it, so the event holds one field whatever happens. `facts` is what the anchor is built from, so any node
  writes it later (the anchor pass); `account_id` lets erasure find it, `created_at` (epoch seconds) is the event
  time. `attached`: the change is committed already (as `mark_attached`). Never written over a row or another record
  of the event.
  RM-335 R2a: returns only once the event's field is confirmed. A record or row already there may be a write that
  landed on this node only (its confirmation timed out), so unless this process confirmed it, a record is written
  again (attached when `attached`) and a row confirmed as `known_anchor` does; raises when that is not confirmed."""
  store = JobStateRepository(owner)
  current = store.get_attest(tenant_id, event_key)
  if _is_row(current):
    if _confirm_anchor(owner, tenant_id, event_key, current) is None:
      raise AttestationStoreError("Attestation row not confirmed")
    return
  if is_owed(current):
    value = {**current, "attached": True} if attached else current
  else:
    value = {"pending": True, "account_id": account_id, "created_at": created_at, "facts": facts,
             **({"attached": True} if attached else {})}
  if current != value or _confirmed(owner).get((tenant_id, str(event_key))) != value:
    store.put_attest(tenant_id, event_key, value)
    _confirmed(owner)[(tenant_id, str(event_key))] = value


def owed_event(value):
  """The agreement event (`body.agreement_events` shape) an attached owed record holds, else None. RM-335 R2a: the
  durable intent of a step a later write may drop from its row (a stale overwrite, a tenant delete's tombstone)."""
  facts = value.get("facts") if is_owed(value) and value.get("attached") is True else None
  event = facts.get("event") if isinstance(facts, dict) else None
  return event if isinstance(event, dict) else None


def owed_event_tenants(owner):
  """The tenants that hold an attached owed agreement event, read from the deployment outbox."""
  separator = "\x1f"
  return {field.split(separator, 1)[0] for field, value in JobStateRepository(owner).list_all_attest().items()
          if isinstance(field, str) and separator in field and owed_event(value) is not None}


def mark_attached(owner, tenant_id, event_key):
  """Mark the record of an event whose change committed (the certificate reached the profile), so the anchor pass
  writes its anchor without asking the profile again; a row or a missing record is left as it is."""
  store = JobStateRepository(owner)
  current = store.get_attest(tenant_id, event_key)
  if is_owed(current):
    store.put_attest(tenant_id, event_key, {**current, "attached": True})


def drop_owed(owner, tenant_id, event_key):
  """Remove the record of an event that did not happen (its change was refused); a row is left as it is."""
  store = JobStateRepository(owner)
  if is_owed(store.get_attest(tenant_id, event_key)):
    store.delete_attest(tenant_id, event_key)


def _confirmed(owner):
  """{(tenant, event key): value} of the rows and owed records this process wrote or re-put, confirmed; a restart
  forgets them."""
  return owner.__dict__.setdefault("_attest_confirmed", {})


def _confirm_anchor(owner, tenant_id, event_key, row):
  """`known_anchor`, except that a re-put not confirmed raises."""
  if not _is_row(row):
    return None
  if _confirmed(owner).get((tenant_id, str(event_key))) == row:
    return row
  store = JobStateRepository(owner)
  for _ in range(2):  # a read that differs from `row` gets one more round
    current = store.get_attest(tenant_id, event_key)
    if not _is_row(current):
      return None
    if current["status"] in (SENT, ANCHORED):
      return current  # the sink accepted the event: released as read, never written over
    if current == row:
      store.put_attest(tenant_id, event_key, row)
      _confirmed(owner)[(tenant_id, str(event_key))] = row
      return row
    row = current
  return None


def known_anchor(owner, tenant_id, event_key, row):
  """The event's anchor when `row` (a value read for its field, possibly a while ago) is one and is confirmed, else
  None (no release evidence: no anchor yet, or one not confirmed).

  A hit needs `row` equal to the value this process confirmed for the key. Else the field is read again: a sent or
  anchored row is answered as read; a queued or failed row equal to the read is written back and answered only when
  that write is confirmed (a failed row may be a drain write that landed locally only); a read that differs gets one
  more round; an erased row answers None.
  simplicity: read-then-write is not atomic in CStore, a send landing between the two is overwritten by the identical
  pre-send copy for one tick; revisit when CStore has a compare-and-set."""
  try:
    return _confirm_anchor(owner, tenant_id, event_key, row)
  except AttestationStoreError:
    return None


def record_hash(category, event_type, file_sha256, body_hash):
  """The hash sent on chain for an event: `file_sha256` (the stored file's SHA-256) for a file event that names one,
  else `body_hash`. A file hash that is not 64 lowercase hex raises: it would never match the file."""
  if (category, event_type) not in _FILE_EVENTS or not file_sha256:
    return body_hash
  if not isinstance(file_sha256, str) or not _HASH_HEX.fullmatch(file_sha256):
    raise ValueError("file SHA-256 is not 64 lowercase hex")
  return file_sha256


def row_file_sha256(row):
  """The file hash a file event's row names without its body (`content_sha256`, or a completed scan's displayed
  `reportSha256`); None for any other row."""
  if not isinstance(row, dict) or (row.get("category"), row.get("event_type")) not in _FILE_EVENTS:
    return None
  display = row.get("display") if isinstance(row.get("display"), dict) else {}
  return row.get("content_sha256") or display.get("reportSha256")


class ItemReplaced(Exception):
  """The item changed while its anchor body was stored: no row was written."""


def anchor_event(owner, *, tenant_id, event_key, subject_id, category, event_type, item_type, payload, occurred_at,
                 account_id=None, display=None, stored_at=None, later=False, unchanged=None):
  """Write the anchor of one event once; returns its row once confirmed, or None when the deployment has no
  attestation key.

  `tenant_id` comes from the caller's resolved tenant context, never from the payload. `event_key` names the event
  within the tenant and `occurred_at` (ISO 8601) is when it happened, both read from the event's own record, so a
  retry, a crash recovery or another node builds the same body. A row already there is kept as it is (it may be on
  its way to the chain). `account_id` is the person the anchor belongs to; with `created_at` (the event time) it is
  row metadata only, never in the body, so erasure finds an account's anchors. `display` (small, JSON-safe, derived
  from the event's facts alone, so every writer stores the same) is row metadata too, so a list read needs no body read.
  So is `content_sha256`, the file hash the body names (`file_sha256`, else `document_sha256`), written with the hash it
  belongs to, so a read checks its item against the anchor without the body (`attestation_dto`).

  RM-368, row metadata too: `stored_at` (ISO 8601, default `occurred_at`) is when the item was stored; `anchored_later`
  marks a row the backfill action wrote (`later`) or one written or attested over `LATE_SECONDS` after that; the
  chain's time joins it as `anchored_at` (`_advance`). Only `later` marks the body as well, and never the body of an
  event without a file: its hash is what goes on chain, so every writer must build the same one.

  `unchanged()` is asked once the body is stored: False writes no row, unpins the body and raises `ItemReplaced`.

  A row that landed while the body was stored wins and the body this call stored is unpinned.
  simplicity: two writers that both pass that check in the same instant each pin a body (same content, its own CID)
  and the row names one; the other stays pinned unreferenced; revisit when R1FS can add with a fixed CID.
  """
  secret = attestation_secret(owner)
  if secret is None:
    return None
  store = JobStateRepository(owner)
  row = _confirm_anchor(owner, tenant_id, event_key, store.get_attest(tenant_id, event_key))  # validates the tenant first
  if row is not None:
    return row
  codes_ = (codes.resolve(codes.CATEGORY, category), codes.resolve(codes.EVENT_TYPE, event_type),
            codes.resolve(codes.ITEM_TYPE, item_type))
  content = payload.get("file_sha256") or payload.get("document_sha256")
  if later and content:
    payload = {**payload, ANCHORED_LATER: True}
  body = build_body(category=codes_[0], event_type=codes_[1], item_type=codes_[2], tenant_id=tenant_id,
                    subject_id=subject_id, payload=payload, occurred_at=occurred_at,
                    salt=event_salt(salt_secret(owner), tenant_id, event_key))
  body_hash = hash_body(canonical_bytes(body))  # raises on a float or a non-string key before anything is written
  hash_hex = record_hash(codes_[0], codes_[1], content or payload.get("report_sha256"), body_hash)
  stored = int(_utc(stored_at or occurred_at).timestamp())
  artifacts = ArtifactRepository(owner)
  cid = artifacts.put_json(body)  # R1FS first: a row always has its body
  if not cid:
    raise AttestationStoreError("Attestation body was not stored in R1FS")
  raced = store.get_attest(tenant_id, event_key)  # another writer may have landed while the body was stored
  if _is_row(raced):
    if raced.get("cid") != cid:
      try:
        artifacts.delete(cid, purge=True)  # the row names the other writer's body: ours would be an orphan
      except Exception:
        pass  # best effort, as below
    return _confirm_anchor(owner, tenant_id, event_key, raced)
  try:
    if unchanged is not None and not unchanged():
      raise ItemReplaced()
    row = store.put_attest(tenant_id, event_key, {
      "hash": hash_hex, **({"body_hash": body_hash} if hash_hex != body_hash else {}), "cid": cid, "tx_hash": None, "status": QUEUED, "attempts": 0, "last_error": None,
      "tenant_id": tenant_id, "event_key": str(event_key), "subject_id": subject_id,
      "category": codes_[0], "event_type": codes_[1], "item_type": codes_[2],
      "account_id": account_id, "created_at": int(_utc(occurred_at).timestamp()),
      "stored_at": stored, **({ANCHORED_LATER: True} if later or time.time() - stored > LATE_SECONDS else {}),
      **({BACKFILLED: True} if later else {}),
      **({"display": display} if display is not None else {}),
      **({"content_sha256": content} if content else {})})
  except Exception:
    # A body no row names is found by no purge: unpin it unless the row landed here after all (then it is kept).
    # simplicity: a process that dies between the two writes leaves the body pinned; revisit when R1FS bodies of
    # unanchored events are swept.
    try:
      if not _is_row(store.get_attest(tenant_id, event_key)):
        artifacts.delete(cid, purge=True)
    except Exception:
      pass  # best effort; the write error is the one to report
    raise
  _confirmed(owner)[(tenant_id, str(event_key))] = row
  return row


def list_anchors(owner, tenant_id, subject_id):
  """The anchor rows of one subject of one tenant."""
  rows = JobStateRepository(owner).list_attest(tenant_id)
  return [value for value in rows.values() if _is_row(value) and value.get("subject_id") == subject_id]


def attestation_dto(rows, event_key, sha256=None, owner=None):
  """The wire `attestation` of one item from its tenant's `list_attest` read: the raw outbox status, the body hash
  and, once sent, the tx hash; None while the item has no anchor or its status is not one of the four.

  `sha256`: the content hash of the item shown with the anchor (its stored row's file). When the anchor's body names
  another file (two nodes raced one row without a CStore compare-and-set), the status is `mismatch` and no tx hash is
  given, so the item is never shown as anchored by another file's anchor; logged once per process with `owner`.
  simplicity: a row written before `content_sha256` existed (pre-release only) is not checked; revisit if such rows
  reach a release."""
  row = rows.get(str(event_key))
  if not _is_row(row) or row["status"] not in (QUEUED, SENT, ANCHORED, FAILED):
    return None
  if content_mismatch(owner, row, sha256):
    return {"status": MISMATCH, "hash": row["hash"]}
  tx_hash = row.get("tx_hash")
  return {"status": row["status"], "hash": row["hash"], **({"txHash": tx_hash} if isinstance(tx_hash, str) and tx_hash else {})}


def content_mismatch(owner, row, sha256):
  """True when the anchor `row` names a file (`content_sha256`) other than `sha256`, the item it is shown with;
  False without either. The first mismatch of a row is logged on `owner` (tenant, key, never a hash)."""
  content = row.get("content_sha256") if isinstance(row, dict) else None
  if not (isinstance(sha256, str) and isinstance(content, str)) or content == sha256:
    return False
  seen = owner.__dict__.setdefault("_attest_mismatch_logged", set()) if owner is not None else set()
  key = (row.get("tenant_id"), row.get("event_key"), sha256)
  if owner is not None and key not in seen and hasattr(owner, "P"):
    seen.add(key)
    owner.P(f"[ATTEST] {key[0]}: anchor {key[1]} names another file than its stored item: shown as mismatch", color='r')
  return True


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


def is_erasable(row):
  """True when an account erasure may remove this anchor row: it is not on chain as far as we know."""
  return row.get("status") in ERASABLE and not row.get("on_chain")


def erase_person(owner, tenant_id, account_id):
  """Owner Q7: drop `account_id` from every owed event (`record_owed`) and every anchor not yet anchored, its R1FS
  body (remote copies included) and its row; the body hash would change, so the anchor is removed, not rewritten. A
  sent row is erased too unless it is marked `on_chain`: its send is unconfirmed, and if it lands, the chain holds a salted hash no body explains.
  Each row is read again first and skipped when it has been confirmed or anchored since (its hash is on chain, so row and body
  stay); else it is marked failed (so no drain sends it), then the body is unpinned, then the row goes. Body first: a failed delete keeps the row, so the purge can
  repeat. Returns the number erased; raises when a delete is not confirmed (the erasure is idempotent)."""
  store, artifacts = JobStateRepository(owner), ArtifactRepository(owner)
  erased = 0
  for event_key, row in store.list_attest(tenant_id).items():
    if is_owed(row) and row.get("account_id") == account_id:
      if is_owed(store.get_attest(tenant_id, event_key)):  # no body yet: the record alone goes
        store.delete_attest(tenant_id, event_key)
        erased += 1
      continue
    if not (_is_row(row) and is_erasable(row) and row.get("account_id") == account_id):
      continue
    current = store.get_attest(tenant_id, event_key)
    if not _is_row(current) or not is_erasable(current):
      continue  # confirmed or anchored since the listing
    store.put_attest(tenant_id, event_key, {**current, "status": FAILED, "erasing": True})
    artifacts.delete(current["cid"], raise_on_error=True, purge=True)
    store.delete_attest(tenant_id, event_key)
    _confirmed(owner).pop((tenant_id, str(event_key)), None)
    erased += 1
  return erased


def read_body(owner, tenant_id, event_key):
  """The canonical body bytes of one of the tenant's anchors, checked against its body hash (`body_hash` of a file
  event, else `hash`); None if unknown."""
  row = JobStateRepository(owner).get_attest(tenant_id, event_key)
  body_hash = row.get("body_hash", row.get("hash")) if isinstance(row, dict) else None
  if not _is_row(row) or not isinstance(body_hash, str) or not _HASH_HEX.fullmatch(body_hash):
    return None
  canonical = canonical_bytes(ArtifactRepository(owner).get_json(row["cid"]))
  if hash_body(canonical) != body_hash:
    raise AttestationStoreError("Stored attestation body does not match its hash")
  return canonical


def drain(owner, sink, keep_going=None):
  """One drain tick over every row of the deployment; returns the rows it changed. Any node may run it: a row sent
  twice is a `SinkDuplicate`, confirmed, never sent again. `keep_going()`, asked before each row, stops the drain
  when it returns False (the sender lost its lease). Rows go oldest first (the backfill preview's order). A queued
  row inside its retry wait is skipped; when the backfill wrote it, so is every queued backfill row after it, until it
  is sent or fails for good."""
  store = JobStateRepository(owner)
  changed, logged, unlogged = [], 0, 0
  lookups = [TX_LOOKUPS_PER_DRAIN]
  listed = sorted((row for row in store.list_all_attest().values() if _is_row(row)),
                  key=lambda row: (row.get("created_at") or 0, row["tenant_id"], row["event_key"]))
  held = False
  for row in listed:
    if row["status"] in (QUEUED, SENT) or _needs_file_hash(row) or (_lacks_tx(row) and lookups[0] > 0):
      backfilled = row["status"] == QUEUED and row.get(BACKFILLED)
      if backfilled and held:
        continue
      if row["status"] == QUEUED and (row.get("retry_at") or 0) > time.time():
        held = held or bool(backfilled)
        continue
      if keep_going is not None and not keep_going():
        break
      seen = (row["status"], row.get("last_error"))
      try:
        if _advance(store, sink, row, lookups, listed):
          changed.append(row)
      except Exception:  # CStore write timed out: the row stays as stored; a resend returns SinkDuplicate
        held = held or bool(backfilled)
        continue
      if backfilled and row["status"] == QUEUED and (row.get("retry_at") or 0) > time.time():  # this send failed
        held = True
      if row.get("last_error") and (row["status"], row["last_error"]) != seen:
        if logged < LOG_LINES_PER_DRAIN:  # class name and public hash prefix only: never an RPC text or key
          owner.P(f"[ATTEST] anchor {row['hash'][:10]} (event type {row['event_type']}) {row['status']}: "
                  f"{row['last_error']}", color='y')
          logged += 1
        else:
          unlogged += 1
  if unlogged:
    owner.P(f"[ATTEST] {unlogged} more anchor errors in this drain not logged", color='y')
  return changed


def _needs_file_hash(row):
  """A queued or failed file row written before its file-hash ruling and never sent: it takes the file hash.
  simplicity: a row with `tx_hash` or `sent_at` was broadcast once and keeps its body hash, even when that send never
  landed (known limit of the ruling's migration); revisit if such rows are found on a deployment."""
  return (row["status"] in (QUEUED, FAILED) and "body_hash" not in row and not row.get("tx_hash")
          and not row.get("sent_at") and not row.get("erasing") and row.get("last_error") != INVALID_FILE_HASH
          and row_file_sha256(row) not in (None, "", row["hash"]))


def _first_record(listed, row):
  """Another listed row whose send put `row`'s file hash on chain first, or None (the record is this row's own)."""
  return next((other for other in listed or () if other is not row and other.get("hash") == row["hash"]
               and (other.get("tx_hash") or other["status"] in (SENT, ANCHORED))), None)


def _lacks_tx(row):
  return row["status"] == ANCHORED and not row.get("tx_hash") and row.get("tx_lookups", 0) < TX_LOOKUPS


def _advance(store, sink, row, lookups=None, listed=None):
  """Move one row a step and persist each step; True when it changed. Anchored only when the sink confirms chain state.

  `attempts` counts failed sends. `last_error` is the exception class name only: messages can carry RPC URLs
  or keys and the row is replicated. A sink error leaves the row where it was; the tick goes on. A row the sink has
  no kind for (`SinkUnmapped`) is left queued and untouched. A transient failure sets `retry_at`. A sent row
  unconfirmed for `REQUEUE_SECONDS` and not at the chain head is queued again (its tx may have been dropped); it keeps
  its tx hash until a resend replaces it. An anchored row without a tx hash looks it up (`sink.find_tx`):
  `TX_LOOKUPS` answered lookups per row, `lookups[0]` (the drain's budget) per drain; a refused lookup (rate limit) is
  not counted; an answer of None counts. A queued or failed row never sent that names a file takes the file hash as its
  record hash (rows written before the file-hash ruling), unless its old hash is already on chain; a file hash that is
  not 64 lowercase hex fails the row (`InvalidFileHash`). A file row whose bytes another listed row sent first
  (`listed`) is anchored by that record: `duplicate` is set and the tx hash is that row's. `anchored_at` is the
  chain's time of the record that holds the hash (a duplicate's may precede its item), never this node's clock: a
  confirmed row is marked `on_chain` with the registry that holds its record: its time and its tx hash are read from
  that registry only. While the time is not read yet the row stays sent, asks again every drain, and is never
  requeued.
  simplicity: after a chain change the old registry cannot be read, so such a row stays sent; revisit if a deployment
  changes chain with rows waiting.
  """
  before = dict(row)

  def put(expected):
    """Persist `row` only while the stored row is still `expected`: an erase (row gone or marked) or another node's
    step in between is never written over, so an erased row is not brought back. simplicity: read-then-write, as
    `known_anchor`; the per-process erase lock does not cover drain; revisit when RM-344 lands."""
    if store.get_attest(row["tenant_id"], row["event_key"]) != expected:
      return False
    store.put_attest(row["tenant_id"], row["event_key"], row)
    return True
  if store.get_attest(row["tenant_id"], row["event_key"]) != before:
    return False  # erased or moved on since the listing: never sent from a stale copy
  if _needs_file_hash(row):
    try:
      file_hash = record_hash(row["category"], row["event_type"], row_file_sha256(row), row["hash"])
    except ValueError:  # a stored file hash no file can match: never sent, logged by the drain
      row["status"], row["last_error"] = FAILED, INVALID_FILE_HASH
    else:
      try:
        landed = sink.landed(row["hash"])  # a send whose answer was lost may have put the body hash on chain
      except Exception:
        return False  # unknown: no swap and no send this tick
      # A landed body hash stays (`body_hash` == `hash` marks the row checked); else the file hash replaces it.
      row["body_hash"], row["hash"] = row["hash"], (row["hash"] if landed else file_hash)
    if row["status"] == FAILED:  # a failed row is never sent: only its hash (or its failure) is stored
      return row != before and put(before)
  if row["status"] == QUEUED:
    try:
      row["tx_hash"] = sink.send(row["hash"], row["category"], row["event_type"], row["item_type"])
      row["status"], row["last_error"], row["sent_at"] = SENT, None, time.time()
      row.pop("retry_at", None)
    except SinkUnmapped:
      return False
    except SinkDuplicate:  # keeps the tx hash of the earlier send, when this node made it
      row["status"], row["last_error"], row["sent_at"] = SENT, None, time.time()
      row.pop("retry_at", None)
      first = _first_record(listed, row) if row.get("body_hash") not in (None, row["hash"]) else None
      if first is not None:  # identical file bytes of another event: anchored by that record, not by its own
        row["duplicate"], row["tx_hash"] = True, first.get("tx_hash")  # never its own send: dropped or reverted
    except SinkReverted as exc:
      row["attempts"] += 1
      row["last_error"] = type(exc).__name__
      row["status"] = FAILED
    except Exception as exc:  # transient or unexpected: retry after a wait that doubles per failure
      row["attempts"] += 1
      row["last_error"] = type(exc).__name__
      row["retry_at"] = time.time() + min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * 2 ** min(row["attempts"], 20))
    if row != before and not put(before):  # the tx hash is stored before confirm can fail
      return False
  mid = dict(row)  # the row as stored after the send step
  if row["status"] == SENT:
    try:
      if row.get("on_chain") or sink.confirm(row["hash"]):
        # set before the time is read: that read may fail or come from a server that is behind
        row.setdefault("on_chain", sink.registry_address)
        attested_at = sink.attested_at(row["hash"], registry=row["on_chain"])
        if attested_at:
          row["anchored_at"] = attested_at
          row["status"], row["last_error"] = ANCHORED, None
          if "stored_at" in row and attested_at - row["stored_at"] > LATE_SECONDS:
            row[ANCHORED_LATER] = True
      elif time.time() - (row.get("sent_at") or 0) >= REQUEUE_SECONDS and not sink.landed(row["hash"]):
        row["status"], row["last_error"] = QUEUED, "Unconfirmed"
        row["attempts"] += 1
    except Exception as exc:
      row["last_error"] = type(exc).__name__
  if _lacks_tx(row) and (lookups is None or lookups[0] > 0):
    if lookups is not None:
      lookups[0] -= 1
    try:
      row["tx_hash"] = sink.find_tx(row["hash"], registry=row.get("on_chain"))  # the registry that dated the row
      row["tx_lookups"] = row.get("tx_lookups", 0) + 1  # an answered lookup only: a rate limit costs none
    except Exception:  # rate limit or RPC error: the next drain tries again
      pass
  if row != mid and not put(mid):
    row.clear()
    row.update(mid)  # what this tick stored, not the step it could not
  return row != before
