"""RM-313 Thin V2 (design 5, 9): the chain reference rows of the audit trail.

One row per audited action, in CStore, written by the node that stored the entry (its `node` is in the entry hash). The row is the
outbox row of the chain service (`chain_service.py`): `stored -> sent -> recorded`, or `failed`. This module is the CStore side
(rows, the open list, the split list, the start mark), the intent hook of the audit store, and the trail check.

Rules the code below keeps:
- Nothing here ever fails an audited action. The hook and the post-append write catch every error and log the exception type.
- A row is written once. A second write of the same entry (`chain_service.enqueue` after `append`, beside the intent row) changes nothing.
- A row is written by its author only: another node's entry (a replayed request) gets no row, so no field is shared between nodes.
- The open list is per node (`chainref_open:<node>`): ONE value, `{row field: {since}}`, rewritten as a whole, so a tick reads and costs by the
  open rows only, never by history (a removed hash field would stay as a tombstone). Only this node's process writes it, under `_OPEN_LOCK`,
  and keeps a copy on the owner: a write is one store call, a read after the first one is none.
- A hash is sent only after the entry is seen in the trail (`confirmed`, by the re-read at least `READBACK_SECONDS` after the row): the intent
  row may exist before, but an append that lost the slot race (or never completed) leaves a row that is marked `in_trail=false` and is never sent.
  The whole entry stays in the row until the last trail check because the replaced entry exists nowhere else (the split list is written from it).
- The trail check compares the stored entry at `seq` with the row's own. A different slot, or an empty slot after the grace, sets
  `in_trail=false` and copies the whole entry to the split list, so every reader finds it. V1 can overwrite an entry silently
  (design 9); this makes it visible, it does not prevent it.
"""
import threading
import time

from .config import get_attestation_config
from ..tenancy.ports import AuditStoreError

EVENT_TYPE = "audit_entry"
READBACK_SECONDS = 5.0       # the first trail check: the other writer of a simultaneous pair is done by then
GRACE_SECONDS = 60.0         # an open field with no row is not dropped before this long after it was written (an empty slot is never "replaced")
RECHECK_SECONDS = 3600.0     # one last trail check this long after `recorded`
LATE_CHECK_SECONDS = 600.0   # a row that used all its resends is read from the chain this often ...
LATE_CHECK_WINDOW_SECONDS = 7 * 86400.0  # ... until this long after it failed

# The badge words of design 8 for the states the rows alone decide (the detail chain check adds the others).
BADGES = {
  "stored": "Stored",
  "sent": "Sent",
  "recorded": "Recorded",
  "not_in_trail": "Not in the trail",
  "failed": "Not sent: chain problem",
  "not_recorded": "Not recorded",
  "no_chain_record": "No chain record found",
}


def recording_on(owner):
  """The recording switch (design 5): `CHAIN_ID`, `RECORD_LOG_ADDRESS` and the sender key are set and valid. An owner without a
  readable configuration is off."""
  try:
    return bool(get_attestation_config(owner)["RECORDING"])
  except Exception:
    return False


_OPEN_LOCK = threading.RLock()  # the open list of a node is rewritten as a whole: its writers (the append path, the tick) take turns


def row_field(event_type, content_hash):
  return f"{event_type}:{content_hash}"


def _log(owner, what, exc):
  """One log line: the exception type only, never its text (an RPC error text can carry the endpoint)."""
  try:
    owner.P(f"[CHAINREF] {what} ({type(exc).__name__}).", color='y')
  except Exception:
    pass


class ChainRefs:
  """The chain reference fields of one audit namespace in CStore, for one node."""

  def __init__(self, owner, namespace):
    self.owner = owner
    self.node = owner.ee_addr
    base = f"{owner.cfg_instance_id}"
    self.rows_key = f"{base}:chainref:{namespace}"
    self.open_key = f"{base}:chainref_open:{namespace}:{self.node}"
    self.split_key = f"{base}:chainref_split:{namespace}"
    self.start_key = f"{base}:chainref_start:{namespace}"
    self.status_key = f"{base}:chainstatus:{namespace}"

  def _set(self, hkey, key, value):
    if self.owner.chainstore_hset(hkey=hkey, key=key, value=value) is False:
      raise AuditStoreError("Chain reference write not confirmed")

  def get(self, field):
    return self.owner.chainstore_hget(hkey=self.rows_key, key=field)

  def put(self, field, row):
    self._set(self.rows_key, field, row)

  def _open(self):
    """This node's open list `{field: {since}}`: the copy on the owner, read from the store once."""
    cache = self.owner.__dict__.setdefault("_chainref_open", {})
    if self.open_key not in cache:
      value = self.owner.chainstore_hget(hkey=self.open_key, key="list")
      if not isinstance(value, dict):
        # A miss (never written, or a replica that is behind) is not cached: the next call reads again, and a read error raises. One more
        # read here so that a write never starts from a single miss. simplicity: a list missed twice in a row still reads as empty.
        value = self.owner.chainstore_hget(hkey=self.open_key, key="list")
        if not isinstance(value, dict):
          return {}
      cache[self.open_key] = dict(value)
    return cache[self.open_key]

  def open_fields(self):
    """The row fields this node still has to settle or re-check, in no order."""
    with _OPEN_LOCK:
      return list(self._open())

  def _write_open(self, value):
    self._set(self.open_key, "list", value)
    self.owner.__dict__.setdefault("_chainref_open", {})[self.open_key] = value

  def open_since(self, field):
    """When the field entered the open list (0.0 when it has no usable time: it counts as old)."""
    with _OPEN_LOCK:
      since = (self._open().get(field) or {}).get("since")
    return float(since) if isinstance(since, (int, float)) else 0.0

  def add_open(self, field, now):
    with _OPEN_LOCK:
      current = self._open()
      if field not in current:
        self._write_open({**current, field: {"since": now}})

  def drop_open(self, field):
    with _OPEN_LOCK:
      current = self._open()
      if field in current:
        self._write_open({key: value for key, value in current.items() if key != field})

  def add_split(self, entry):
    self._set(self.split_key, entry["entry_hash"], entry)

  def splits(self, limit=200):
    """The entries the trail check found replaced, `{entry_hash: entry}` (at most `limit`, newest seq first). Never raises."""
    found = {}
    try:
      for key in self.owner.chainstore_hkeys(hkey=self.split_key) or []:
        value = self.owner.chainstore_hget(hkey=self.split_key, key=key)
        if isinstance(value, dict) and isinstance(value.get("seq"), int):
          found[key] = value
    except Exception:
      return {}
    return dict(sorted(found.items(), key=lambda item: -item[1]["seq"])[:limit])

  def put_status(self, node, value):
    self._set(self.status_key, node, value)

  def get_split(self, entry_hash):
    return self.owner.chainstore_hget(hkey=self.split_key, key=entry_hash)

  def start(self):
    """The first seq written while recording was on, or None. Each node writes its own field and the lowest value wins on read, so two
    nodes that start recording in the same moment give every reader the same boundary."""
    seqs = []
    for field in self.owner.chainstore_hkeys(hkey=self.start_key) or []:
      value = self.owner.chainstore_hget(hkey=self.start_key, key=field)
      if type(value) is int:
        seqs.append(value)
    return min(seqs) if seqs else None

  def ensure_start(self, seq):
    """Written once per node while no node has written it. CStore has no compare-and-set: two nodes that start in the same moment
    both write (each its own field), and `start` takes the lowest. Once seen, it is not read again by this process."""
    if self.owner.__dict__.get("_chainref_started") == self.start_key:
      return
    if self.start() is None:
      self._set(self.start_key, f"seq:{self.node}", seq)
    self.owner.__dict__["_chainref_started"] = self.start_key

  def apply(self, field, row, updates, done):
    """Persist the changes of a check or a settle step; a settled row leaves the open list. Returns the new row. A change that changes
    nothing is not written."""
    if updates:
      changed = {**row, **updates}
      if changed != row:
        row = changed
        self.put(field, row)
    if done:
      self.drop_open(field)
    return row

  def new_row(self, event_type, content_hash, fields, now):
    return {"event_type": event_type, "content_hash": content_hash, "state": "stored", "tx_hash": None,
            "first_sent_block": None, "block": None, "chain_time": None, "attempts": 0, "resends": 0, "sent_at": None,
            "recorded_seen_at": None, "stored_at": now, "node": self.node, **fields}

  def ensure_row(self, event_type, content_hash, fields, now):
    """Write the row and its open-list field unless the row exists. Returns the row."""
    field = row_field(event_type, content_hash)
    row = self.get(field)
    if row is None:
      row = self.new_row(event_type, content_hash, fields, now)
      self.add_open(field, now)  # first: an open field with no row is dropped by the sweep, a row with no open field is never settled
      self.put(field, row)
    elif row.get("state") in ("stored", "sent") and field not in self.open_fields():
      self.add_open(field, now)
    return row


def entry_row_fields(entry):
  return {"entry": entry, "in_trail": True, "confirmed": False}  # `confirmed`: the trail check saw the entry in the trail; only then is the hash sent


def _now(owner):
  clock = getattr(owner, "time", None)
  return float(clock()) if callable(clock) else time.time()


def write_row(refs, entry):
  """The row of a stored entry (idempotent); None when the entry is another node's. Raises on a failed write."""
  if entry.get("node") != refs.node:
    return None
  refs.ensure_start(entry["seq"])
  return refs.ensure_row(EVENT_TYPE, entry["entry_hash"], entry_row_fields(entry), _now(refs.owner))


def hook_errors(owner):
  """How many intent writes of this process failed (each one is logged by type; the append went on)."""
  return owner.__dict__.get("_chainref_hook_errors", 0)


def attach(store):
  """Install the intent hook on an audit store: the row is written after the entry hash is known and before the slot write, so a
  crash between the slot write and the end of `append` still leaves the row. The hook runs inside `AUDIT_LOCK`, so it does two store
  writes and no read (the open list, then the row), and never raises: a failed write is logged and counted, the append goes on. The start
  mark is written after the append, by the chain service. The row is not sent before the trail check has seen the entry."""
  def hook(entry):
    try:
      refs = ChainRefs(store.owner, store.namespace)
      if entry.get("node") != refs.node:
        return
      field = row_field(EVENT_TYPE, entry["entry_hash"])
      now = _now(store.owner)
      refs.add_open(field, now)
      refs.put(field, refs.new_row(EVENT_TYPE, entry["entry_hash"], entry_row_fields(entry), now))
    except Exception as exc:
      try:
        store.owner.__dict__["_chainref_hook_errors"] = hook_errors(store.owner) + 1
      except Exception:
        pass
      _log(store.owner, "Intent row not written", exc)

  store.before_slot_write = hook
  return hook


def observed_in_trail(store, row, now):
  """Whether the entry of the row is the stored one at its seq: True, False (another entry is stored there), or None (not decidable now:
  a read error, an empty slot, or a segment that cannot be read). A slot a compaction moved to a segment counts as in the trail only when
  the entry inside the segment has the row's hash. An empty slot is never "replaced", at the first check or the late recheck: a read that
  returned nothing is not a read of another entry (CStore answers None for an absent slot and a failed read), only a stored entry with another
  hash replaces. simplicity: an entry that never reached its slot (a crash between the intent row and the slot write) stays open and unsent;
  revisit when the store can tell "absent" from "unreadable"."""
  entry = row["entry"]
  try:
    stored = store.raw_entry(entry["seq"], segments=False)
    if stored is None:
      record = store.segment_record_of(entry["seq"])
      if record is not None:
        status, archived = store.segment_entries(record)  # the entry inside the segment, not the range metadata: a loser's hash is not "in the trail"
        found = archived.get(entry["seq"])
        return found.get("entry_hash") == entry["entry_hash"] if status == "ok" and isinstance(found, dict) else None  # unreadable: decided later
      return None
  except Exception:
    return None
  if not isinstance(stored, dict):
    return None
  return stored.get("entry_hash") == entry["entry_hash"]


def check_row(store, refs, row, now, immediate=False):
  """The trail check of one open row (design 5 step 1). `(updates, done)`: the fields to change in the row and whether the row
  leaves the open list (settled and checked). A split writes the whole entry to the split list first. `immediate` skips the read-back delay
  (the launch gate has just appended the entry).

  The slot is read once, at least `READBACK_SECONDS` after the row: the entry is `confirmed` (the hash may go out) or replaced, `in_trail`
  false (final: the hash is not sent, the whole entry is in the split list). A `recorded` row is read once more `RECHECK_SECONDS` after
  `recorded`, and then keeps only the seq and hash of its entry. Nothing is read again in between."""
  state = row["state"]
  if state == "recorded":
    if row.get("recorded_seen_at") is None or now - row["recorded_seen_at"] < RECHECK_SECONDS:
      return {}, False
  else:
    late = state == "failed" and row.get("reason") == "resends_exhausted" and now - (row.get("failed_at") or now) < LATE_CHECK_WINDOW_SECONDS
    if row.get("in_trail") is False:
      return {}, state in ("stored", "failed") and not late  # replaced: final unless a transaction of it may still mine
    if row.get("confirmed") is True:
      return {}, state == "failed" and not late
    if not (immediate or now - row["stored_at"] >= READBACK_SECONDS):
      return {}, False
  seen = observed_in_trail(store, row, now)
  if seen is None:
    return {}, False
  if seen is False and row.get("in_trail") is not False:
    refs.add_split(row["entry"])
  if state == "recorded":
    kept = {"entry": {"seq": row["entry"]["seq"], "entry_hash": row["entry"]["entry_hash"]}} if seen else {}
    return {"in_trail": seen, **kept}, True
  late = state == "failed" and row.get("reason") == "resends_exhausted" and now - (row.get("failed_at") or now) < LATE_CHECK_WINDOW_SECONDS
  return {"in_trail": seen, "confirmed": seen}, (state in ("failed",) or not seen and state == "stored") and not late


def chain_state(row, seq, start, recording):
  """The badge key of one entry from its row alone (design 8): the row's state, `not_in_trail` for a replaced entry, and for an
  entry with no row `no_chain_record` at or above the start mark with recording on, else `not_recorded`."""
  if row is None:
    return "no_chain_record" if recording and start is not None and seq >= start else "not_recorded"
  if row.get("in_trail") is False:
    return "not_in_trail"
  return row["state"]
