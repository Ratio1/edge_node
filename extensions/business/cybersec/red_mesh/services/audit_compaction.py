"""RM-291 phase 5: the audit segment compactor (contract multi-tenant-workspaces.md §Audit, Storage).

It moves closed ranges of the deployment audit chain from CStore to R1FS and keeps one segment record per segment in
CStore (`tenancy/audit_segments.py`). It runs from its own periodic call (`compact_if_due`, last in the plugin tick),
never in the anchor sweep that runs before a job launch, and always under a time budget.

Model: write, then settle, then remove. CStore has no compare-and-set and replicas converge late, so any "check, then
delete" can race; the compactor therefore never deletes on a single look.
- Write: a sweep may upload a segment document and write its record at any time (one upload per sweep: the SDK's upload
  takes no timeout). A segment is whole checkpoint ranges from the previous record's `seq_to + 1` until they hold
  `SEGMENT_ENTRIES` entries (a code constant, 500) and ends at a checkpoint end. Each range is read again as a
  `verified` row whose `root_hash` equals the root recomputed from the CStore entries. The two newest entries never leave
  CStore. The record in force is the one read back after the write (two nodes may upload one range; one record wins).
- Settle: nothing derived from a record happens until it has read back identical (every field) in sweeps at least
  `SEGMENT_SETTLE_SECONDS` apart, its document reads back from R1FS and matches the record, and no conflicting record
  was seen: a different record at the same key in a later sweep, or a record that does not validate (an overlap, a gap,
  a range not made of verified checkpoint ends), stops all removal and is logged once. The first-seen time is this
  process's own memory (`_audit_segment_seen`), not a shared field: a restart starts the wait again, which only delays.
- Remove only what equals the archive: an entry field is removed only when its value is the archive's entry, compared
  inside `AUDIT_LOCK` right before the removal (no R1FS call under the lock); a field that differs is kept, removal of
  that segment stops, and verify reports it as a `segment_mismatch`. A checkpoint row is deleted only when it is `verified`
  and equals the folded copy; any other row stays and wins on read.
- The budget is checked before the enumeration and before every step, cleanup included; R1FS reads get the remaining time
  as their timeout. Residual: the SDK upload takes no timeout, so one upload can run past the budget.
- R1FS failing, a read-back differing, or a record not yet settled keeps every entry in CStore and holds up no append: the
  next sweep starts again.
"""
import copy
import json
import os
import time
from datetime import datetime, timezone

from ..repositories.artifacts import ArtifactRepository, json_document
from ..tenancy import audit_segments
from ..tenancy.adapters.cstore_audit import AuditBudgetSpent as _Spent, AuditConflict, AuditReadUnavailable, segment_key
from ..tenancy.ports import AuditStoreError, TenantStoreError
from .config import get_attestation_config


def _note(owner, why):
  """Log a reason the compactor stops, once per change of reason; `None` clears it. Never raises."""
  try:
    if owner.__dict__.get("_audit_compaction_note") != why:
      owner._audit_compaction_note = why
      if why:
        owner.P(f"[AUDIT] Segment compaction: {why}; retried at the next sweep.", color='y')
  except Exception:
    pass  # a log line is never a reason to stop


def _next_group(rows, done, target):
  """The verified, contiguous checkpoint rows after `done` (None: a row that does not read) that make the next segment, or
  [] when there are not enough of them yet. The segment starts at `done + 1` and ends at a checkpoint end."""
  group, total, expected = [], 0, done + 1
  for row in rows:
    if row is None or row["seq_from"] != expected or row["status"] != "verified":
      return []
    group.append(row)
    total += row["seq_to"] - row["seq_from"] + 1
    expected = row["seq_to"] + 1
    if total >= target:
      return group
  return []


def _read_entries(store, audit, group, previous, spent):
  """The stored entries of the group's range, checked; None when any does not hold (it is not compacted). Each range
  is read again as a checkpoint row that is `verified` now, and its `root_hash` must be the hash the CStore entries
  of the range recompute to (the chain is linked, so the root is the last entry's hash)."""
  entries, prev = [], previous
  for row in group:
    if spent():
      raise _Spent()
    fresh = store.get("audit_checkpoint", audit.namespace, f"{row['seq_to']:012d}")
    if fresh is None or fresh["status"] != "verified" or not audit_segments.same(fresh, row):
      return None
    for seq in range(row["seq_from"], row["seq_to"] + 1):
      entry = audit.entry(seq, segments=False)  # validated: its hash recomputes; CStore only
      if entry is None or entry["prev_hash"] != prev:
        return None
      entries.append(entry)
      prev = entry["entry_hash"]
    if prev != fresh["root_hash"]:
      return None
  return entries


def _write_segment(owner, store, audit, group, entries, previous, spent, key, meta):
  """Steps 2 and 3: the R1FS document and its record. The record in force; AuditStoreError when R1FS or CStore fails."""
  namespace = audit.namespace
  seq_from, seq_to = group[0]["seq_from"], group[-1]["seq_to"]
  document = audit_segments.document(namespace, seq_from, seq_to, entries)
  repo = ArtifactRepository(owner)
  # (namespace, seq_to) -> (CID, key id, key version): uploaded here, no record yet. An upload under a key that is no
  # longer in force is dropped: it could not be read back, and the next sweep uploads afresh under the key in force.
  pending = owner.__dict__.setdefault("_audit_segment_pending", {})
  held = pending.get((namespace, seq_to))
  if held is not None and held[1:] != (meta["key_id"], meta["key_version"]):
    pending.pop((namespace, seq_to), None)
    held = None
  cid = held[0] if held else None
  try:
    if spent():
      raise _Spent()
    if cid is None:
      # The SDK drains its relay retry queue before every download and ignores the download's timeout: one CID that
      # is not published yet is all this process adds to that queue.
      if any(not _relay_published(owner, other) for other in owner.__dict__.get("_audit_segment_uploads", ())):
        raise AuditStoreError("an earlier upload is not published to the relay yet")
      cid = repo.put_json(document, secret=key)
      if not isinstance(cid, str) or not cid:
        raise AuditStoreError("R1FS returned no CID")
      owner.__dict__.setdefault("_audit_segment_uploads", set()).add(cid)  # this process uploaded it
      _remember_upload(owner, cid)
      pending[(namespace, seq_to)] = (cid, meta["key_id"], meta["key_version"])
    # The upload stands until its record is written: a failed read-back or write is retried at every sweep on the
    # same CID, never by uploading again.
    if spent():
      raise _Spent()
    read = repo.get_json(cid, secret=key, timeout=audit.read_timeout() if callable(audit.read_timeout) else None)
  except (AuditStoreError, _Spent):
    raise
  except Exception as exc:
    raise AuditStoreError("R1FS unavailable") from exc
  if not audit_segments.same(read, json_document(document)):
    raise AuditStoreError("R1FS read-back differs")
  record = {"chain_id": namespace, "seq_from": seq_from, "seq_to": seq_to, "cid": cid, "prev_hash": previous,
            "last_entry_hash": entries[-1]["entry_hash"], "first_occurred_at": entries[0]["occurred_at"],
            "checkpoint_key": f"{seq_to:012d}", "checkpoints": group,
            "compacted_at": datetime.now(timezone.utc).isoformat(), "key_id": meta["key_id"],
            "key_version": meta["key_version"], "uploader": owner.ee_addr}
  for row in group:  # the rows the record folds in must still be what they were when the entries were checked
    live = store.get("audit_checkpoint", namespace, f"{row['seq_to']:012d}")
    if live is None or not audit_segments.same_folded_checkpoint(live, row):
      raise AuditStoreError("a checkpoint row changed while the segment was uploaded")
  if spent():  # after the rereads, and put_segment checks again after its lookup: an expired budget writes nothing
    raise _Spent()
  written = audit.put_segment(record, spent)
  if written is None:
    raise _Spent()
  pending.pop((namespace, seq_to), None)  # only now: a failed or skipped write keeps the upload for the next sweep
  return written


def _settled(owner, audit, record, now):
  """Track `record` in this process's memory; whether it has settled. A different record at a key already seen is a
  conflict for good (until a restart): that key never settles. That the document reads back and matches the record is
  checked where it is used (`point_index` and `remove_entries` refuse an unreadable segment)."""
  seen = owner.__dict__.setdefault("_audit_segment_seen", {})
  key = (audit.namespace, record["seq_to"])
  item = seen.get(key)
  if item is None:
    seen[key] = {"record": copy.deepcopy(record), "first": now, "conflict": False}
    return False
  if not audit_segments.same(item["record"], record) and not item["conflict"]:
    item["conflict"] = True
    _note(owner, f"two different records at the segment key {record['seq_to']}")
  return not item["conflict"] and now - item["first"] >= audit_segments.SEGMENT_SETTLE_SECONDS


_UPLOADS_FILE = "audit_segment_uploads.json"
_UPLOADS_KEPT = 1000


def _uploads_path(owner):
  return os.path.join(owner.get_data_folder(), owner._get_instance_data_subfolder(), _UPLOADS_FILE)


def _persisted_uploads(owner):
  """CIDs this node uploaded in any process, kept on its data volume: a node reprovisioned under a new address keeps its
  IPFS pins and this file together, so it still knows the pin is its own. Unreadable means none known."""
  try:
    with open(_uploads_path(owner), "r", encoding="utf-8") as fh:
      data = json.load(fh)
    return {item for item in data if isinstance(item, str)} if isinstance(data, list) else set()
  except Exception:
    return set()


def _remember_upload(owner, cid):
  """Best effort: a failed write only leaves the older, weaker check (the record's `uploader`)."""
  try:
    path = _uploads_path(owner)
    kept = sorted(_persisted_uploads(owner) | {cid})[-_UPLOADS_KEPT:]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
      json.dump(kept, fh)
    os.replace(tmp, path)
  except Exception:
    pass


def _relay_published(owner, cid, record=None):
  """A CID this process uploaded is removed for only once the SDK reports it published to the relay (`add_json`
  publishes synchronously and queues a retry on failure; the outcome is in `get_upload_status`, in this process only).
  `not-configured` never removes. A CID another node uploaded has only its R1FS read-back to go on, as that node did the
  publishing. The node the record names as `uploader` that no longer knows the upload (a restart) never removes: its own
  local pin can serve its read-back, which then proves no copy elsewhere (RM-291 final repair C2).
  A `record` that names no uploader (written before that repair) has an unknown uploader: no node removes for it.
  simplicity: that node leaves the removal to the other nodes; revisit when a single-node deployment must compact after
  an uploader restart, or when segments of records without an uploader must leave CStore."""
  uploader = (record or {}).get("uploader")
  if record is not None and uploader is None:
    return False
  if cid not in owner.__dict__.get("_audit_segment_uploads", ()):
    if cid in _persisted_uploads(owner):
      return False  # uploaded by this node under an earlier process or address: its own pin is no copy elsewhere (C2)
    return uploader != owner.ee_addr
  try:
    return owner.r1fs.get_upload_status(cid).get("relay_published") is True
  except Exception:
    return False


def _archive_confirmed(audit, held, record):
  """Whether the archive of `record` reads back and matches it. A confirmation is held (by record key and CID) with the
  sweep state, so a sweep the budget cuts short does not read the same archive again and goes on to the next one."""
  if held["confirmed"].get(record["seq_to"]) == record["cid"]:
    return True
  status = audit.segment_entries(record)[0]
  if status == "mismatch":
    raise AuditConflict("Audit segment does not match its record")  # R1FS returns another document: a conflict, not an outage
  if status != "ok":
    return False
  held["confirmed"][record["seq_to"]] = record["cid"]
  return True


class _Conflict(Exception):
  """A segment record changed behind the compactor's back: no removal and no new segment in this sweep."""


def _revalidate(owner, audit, held, spent, now):
  """Walk the cleaned leading records that were last read a settle window ago, one fresh read each, from where the last sweep
  stopped (`through`): each must still be the record that was validated. A change (a same-key overwrite) is a conflict.
  Progress is kept when the budget ends the walk; `checked_at` starts a new window only when the walk reaches the cursor."""
  cursor, records, checked_at, through = held["cleaned"]
  if now - checked_at < audit_segments.SEGMENT_SETTLE_SECONDS:
    return
  for index in range(through, len(records)):
    if spent():
      held["cleaned"] = (cursor, records, checked_at, index)  # the next sweep goes on from here
      raise _Spent()
    if not audit.record_unchanged(records[index]):
      _note(owner, f"the cleaned segment record {records[index]['seq_from']}-{records[index]['seq_to']} changed: no removal")
      raise _Conflict()
  held["cleaned"] = (cursor, records, now, 0)


def _clean(owner, store, audit, held, record, settled, live, spent):
  """One record: its live checkpoint rows compared with their folded copies, then, once it has settled, tenant-index pointers,
  entry removal and the fold of its rows. Whether its entries and rows are all gone. Unavailability (a `TenantStoreError`, a
  listed row that reads nothing included) skips this record only; a conflict ends the sweep."""
  try:
    store.check_folded_audit_checkpoints(audit.namespace, [record], live, spent)
    if not settled:
      return False
    if audit.entries_in_cstore(record):
      if not _relay_published(owner, record["cid"], record):
        _note(owner, f"the upload of the segment {record['seq_from']}-{record['seq_to']} is not published to the relay")
      elif audit.point_index(record, spent):
        audit.remove_entries(record, spent)
    if audit.entries_in_cstore(record):
      return False
    if not any(row["seq_to"] in live for row in record["checkpoints"]):
      held["confirmed"].pop(record["seq_to"], None)  # entries and rows are both gone: no archive is read again
      return True
    # The entries are gone, here or on another node. The rows go only on the terms of every other removal: the archive reads
    # back and matches, and the relay has the upload.
    if _relay_published(owner, record["cid"], record) and _archive_confirmed(audit, held, record):
      store.drop_folded_audit_checkpoints(audit.namespace, [record], spent, live)
    else:
      _note(owner, f"the checkpoint rows of the segment {record['seq_from']}-{record['seq_to']} are kept: its archive is not confirmed")
  except AuditConflict:
    raise
  except TenantStoreError as exc:  # unavailable, or a listing or delete the store could not verify: this segment only
    _note(owner, f"the segment {record['seq_from']}-{record['seq_to']} is not finished ({exc})")
  return False


def _recover(owner, store, audit, held, spent, now):
  """Track every record after the cleaned ones and clean the settled ones in order; the sweep's one listing of the checkpoint
  hkey. Every live checkpoint row a record folds in (cleaned, tracked or settling alike) is compared with its folded copy before
  that record or a later one is acted on: a disagreement is a conflict, and so are a record that does not validate (an overlap,
  a gap, an unaligned range) and two different records at one key. The leading records whose entries and rows are all
  gone are held (`held["cleaned"]`) and neither read nor tracked again, except for one fresh read of each per settle window
  (`_revalidate`), so a long history never uses up the budget that a new segment needs."""
  if held["cleaned"]:
    # Before the records after the cleaned ones are enumerated: a backlog of them must not use up the budget of this refresh.
    _revalidate(owner, audit, held, spent, now)
  cleaned = held["cleaned"]
  audit.reuse = (cleaned[0], cleaned[1]) if cleaned else (0, [])
  records = audit.segments()
  tracked = [(record, _settled(owner, audit, record, now)) for record in records if record["seq_to"] > audit.reuse[0]]
  if audit.invalid_segments():
    _note(owner, "a segment record does not validate (overlap, gap or unaligned range): no removal")
    raise _Conflict()
  seen = owner.__dict__.get("_audit_segment_seen", {})
  if any(item["conflict"] for (namespace, _), item in seen.items() if namespace == audit.namespace):
    _note(owner, "two different records at one segment key: no removal")
    raise _Conflict()  # no new segment either
  live = store.audit_checkpoint_fields(audit.namespace)  # once per sweep: a failed listing ends the sweep
  try:  # the cleaned prefix has nothing left to remove: a row of it that reads nothing holds up no other record
    store.check_folded_audit_checkpoints(audit.namespace, cleaned[1] if cleaned else [], live, spent)
  except AuditReadUnavailable as exc:
    _note(owner, f"a checkpoint row of a cleaned segment is not compared ({exc})")
  prefix, checked_at = (list(cleaned[1]), cleaned[2]) if cleaned else ([], now)  # one list, appended to (O(n) in all)
  advancing = True
  for record, settled in tracked:
    if spent():
      raise _Spent()
    advancing = _clean(owner, store, audit, held, record, settled, live, spent) and advancing
    if not advancing:
      continue  # the cleaned prefix ends before this record; the records after it are still cleaned
    prefix.append(record)
    held["cleaned"] = (record["seq_to"], prefix, checked_at, 0)
    audit.reuse = (record["seq_to"], prefix)
  return live


def _rows_after(store, live, done):
  """The live checkpoint rows after `done`, read in seq order from the sweep's one listing (no second scan of the hkey) and
  only as far as the next segment needs; a row that does not read or validate is None, which ends the segment."""
  for seq in sorted(seq for seq in live if seq > done):
    try:
      yield store.get("audit_checkpoint", *live[seq][0])
    except TenantStoreError:
      yield None


def _sweep(owner, store, audit, held, spent):
  """The steps of one sweep (`compact_due`): recovery, then at most one new segment from the rows after the last record."""
  if spent():
    raise _Spent()
  audit.forget_segments()
  now = owner.time()
  live = _recover(owner, store, audit, held, spent, now)
  if spent():
    raise _Spent()
  records = audit.segments()
  done = records[-1]["seq_to"] if records else 0
  group = _next_group(_rows_after(store, live, done), done, audit_segments.SEGMENT_ENTRIES)
  head, _ = audit.head()
  if not group or group[-1]["seq_to"] > head - 2:
    return 0
  previous = records[-1]["last_entry_hash"] if records else None
  if audit.has_record(group[-1]["seq_to"]):
    return 0  # the key is taken: an upload now would only be orphaned
  key, meta = segment_key(owner)  # before any entry is read: a node without a dedicated key writes nothing
  if meta.get("unsafe_fallback") or not key:
    _note(owner, "no dedicated secret-store key: segments are not written with the built-in plugin key")
    return 0
  try:
    entries = _read_entries(store, audit, group, previous, spent)
    if entries is None:
      _note(owner, f"the entries {group[0]['seq_from']}-{group[-1]['seq_to']} do not hold and are not compacted")
      return 0
    record = _write_segment(owner, store, audit, group, entries, previous, spent, key, meta)
  except AuditConflict:
    raise
  except AuditStoreError as exc:
    _note(owner, f"the segment {group[0]['seq_from']}-{group[-1]['seq_to']} could not be written ({exc})")
    return 0
  _note(owner, None)
  _settled(owner, audit, record, now)  # first sight of the record in force: it settles in a later sweep
  return 1


def compact_due(owner, store, audit, *, spent=None, left=None):
  """One sweep: finish what has settled, then write at most one new segment; the number written (0 or 1). `spent()` says
  that the sweep's budget is gone and `left()` how many seconds remain (the timeout of an R1FS read). Raises on a failing
  read of the store (the caller logs it); an R1FS failure is logged and ends the run.
  The sweep state is one object per namespace (`_audit_segment_held`, this process's memory): the records read by sweeps the
  budget cut short (`partial`, read by `CstoreAuditStore._read_records`), the cleaned prefix and the confirmed archives. A
  sweep the budget cuts short keeps it; a whole sweep clears `partial`, so the next one reads every record after the cleaned
  ones again; a conflict or a failed read (a failed listing included) drops all of it, so no decision after that event rests
  on a record read before it."""
  spent = spent or (lambda: False)
  audit.read_timeout = (lambda: max(1, left())) if left else None
  states = owner.__dict__.setdefault("_audit_segment_held", {})
  held = states.setdefault(audit.namespace, {"partial": {}, "cleaned": None, "confirmed": {}})
  audit.partial, audit.read_spent = held["partial"], spent
  try:
    written = _sweep(owner, store, audit, held, spent)
    held["partial"].clear()
    return written
  except _Spent:
    return 0
  except Exception as exc:
    states.pop(audit.namespace, None)
    if not isinstance(exc, (_Conflict, AuditConflict)):
      raise
    if isinstance(exc, AuditConflict):
      _note(owner, f"a conflict in the stored audit data ({exc}): no removal and no new segment")
    return 0
  finally:
    audit.read_spent, audit.partial = None, None


def compact_if_due(owner, store, audit):
  """The periodic run, last in the plugin tick: at most once per `ANCHOR_SWEEP_SECONDS` of the node's clock and within
  `ANCHOR_BUDGET_SECONDS`; whether it ran. Never in the sweep that precedes a job launch."""
  config = get_attestation_config(owner)
  now = owner.time()
  last = owner.__dict__.get("_last_audit_compaction")
  if last is not None and now - last < config["ANCHOR_SWEEP_SECONDS"]:
    return False
  owner._last_audit_compaction = now
  started = time.monotonic()
  left = lambda: config["ANCHOR_BUDGET_SECONDS"] - (time.monotonic() - started)
  compact_due(owner, store, audit, spent=lambda: left() <= 0, left=left)
  return True
