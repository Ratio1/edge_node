"""RM-313 Thin V2 (design 5, 9): the chain reference rows of the audit trail.

One row per audited action, in CStore, written by the node that stored the entry (its `node` is in the entry hash). The row is the
outbox row of the chain service (`chain_service.py`): `stored -> sent -> recorded`, or `failed`. This module is the CStore side
(rows, the open list, the split list, the start mark), the intent hook of the audit store, and the trail check.

Rules the code below keeps:
- Nothing here ever fails an audited action. The hook and the post-append write catch every error and log the exception type.
- A row is written once. A second write of the same entry (`chain_service.enqueue` after `append`, beside the intent row) changes nothing.
- A row is written by its author only: another node's entry (a replayed request) gets no row, so no field is shared between nodes.
- The open list is per node (`chainref_open:<node>`): it names the rows this node still has to settle or re-check.
- The trail check compares the stored entry at `seq` with the row's own. A different slot, or an empty slot after the grace, sets
  `in_trail=false` and copies the whole entry to the split list, so every reader finds it. V1 can overwrite an entry silently
  (design 9); this makes it visible, it does not prevent it.
"""
import time

from .config import get_attestation_config
from ..tenancy.ports import AuditStoreError

EVENT_TYPE = "audit_entry"
READBACK_SECONDS = 5.0       # the first trail check: the other writer of a simultaneous pair is done by then
GRACE_SECONDS = 60.0         # an empty slot is not "replaced" before this long after the row was stored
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

  def open_fields(self):
    """The row fields this node still has to settle or re-check, in no order."""
    fields = self.owner.chainstore_hkeys(hkey=self.open_key) or []
    return [field for field in fields if self.owner.chainstore_hget(hkey=self.open_key, key=field) is not None]

  def add_open(self, field, now):
    self._set(self.open_key, field, {"since": now})

  def drop_open(self, field):
    self._set(self.open_key, field, None)

  def add_split(self, entry):
    self._set(self.split_key, entry["entry_hash"], entry)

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
    both write (each its own field), and `start` takes the lowest."""
    if self.start() is None:
      self._set(self.start_key, f"seq:{self.node}", seq)

  def apply(self, field, row, updates, done):
    """Persist the changes of a check or a settle step; a settled row leaves the open list. Returns the new row."""
    if updates:
      row = {**row, **updates}
      self.put(field, row)
    if done:
      self.drop_open(field)
    return row

  def ensure_row(self, event_type, content_hash, fields, now):
    """Write the row and its open-list field unless the row exists. Returns the row."""
    field = row_field(event_type, content_hash)
    row = self.get(field)
    if row is None:
      row = {"event_type": event_type, "content_hash": content_hash, "state": "stored", "tx_hash": None,
             "first_sent_block": None, "block": None, "chain_time": None, "attempts": 0, "resends": 0, "sent_at": None,
             "recorded_seen_at": None, "stored_at": now, "node": self.node, **fields}
      self.add_open(field, now)  # first: an open field with no row is dropped by the sweep, a row with no open field is never settled
      self.put(field, row)
    elif row.get("state") in ("stored", "sent") and self.owner.chainstore_hget(hkey=self.open_key, key=field) is None:
      self.add_open(field, now)
    return row


def entry_row_fields(entry):
  return {"entry": entry, "in_trail": True}


def _now(owner):
  clock = getattr(owner, "time", None)
  return float(clock()) if callable(clock) else time.time()


def write_row(refs, entry):
  """The row of a stored entry (idempotent); None when the entry is another node's. Raises on a failed write."""
  if entry.get("node") != refs.node:
    return None
  refs.ensure_start(entry["seq"])
  return refs.ensure_row(EVENT_TYPE, entry["entry_hash"], entry_row_fields(entry), _now(refs.owner))


def attach(store):
  """Install the intent hook on an audit store: the row is written after the entry hash is known and before the slot write, so a
  crash between the slot write and the end of `append` still leaves the row. A failed write is logged; the append goes on."""
  def hook(entry):
    try:
      write_row(ChainRefs(store.owner, store.namespace), entry)
    except Exception as exc:
      _log(store.owner, "Intent row not written", exc)

  store.before_slot_write = hook
  return hook


def observed_in_trail(store, row, now):
  """Whether the entry of the row is the stored one at its seq: True, False (another entry, or an empty slot past the grace), or
  None (not decidable now: a read error, or an empty slot inside the grace). A slot a compaction moved to a segment counts as in
  the trail (compaction keeps `entry_hash`; the segment is not read here)."""
  entry = row["entry"]
  try:
    stored = store.raw_entry(entry["seq"], segments=False)
    if stored is None:
      if store.segment_record_of(entry["seq"]) is not None:
        return True
      return False if now - row["stored_at"] >= GRACE_SECONDS else None
  except Exception:
    return None
  if not isinstance(stored, dict):
    return None
  return stored.get("entry_hash") == entry["entry_hash"]


def check_row(store, refs, row, now, immediate=False):
  """The trail check of one open row (design 5 step 1). `(updates, done)`: the fields to change in the row and whether the row
  leaves the open list (settled and checked). A split writes the whole entry to the split list first. `immediate` skips the read-back delay
  (the launch gate has just appended the entry)."""
  state = row["state"]
  if state == "recorded":
    due = row.get("recorded_seen_at") is not None and now - row["recorded_seen_at"] >= RECHECK_SECONDS
  else:
    due = immediate or now - row["stored_at"] >= READBACK_SECONDS
  if not due:
    return {}, False
  seen = observed_in_trail(store, row, now)
  if seen is None:
    return {}, False
  if seen is False and row.get("in_trail") is not False:
    refs.add_split(row["entry"])
  # A failed row is final: once it is checked it leaves the list; one that used its resends stays for the late chain reads. A recorded row
  # is checked once, 1 hour after `recorded`.
  late = state == "failed" and row.get("reason") == "resends_exhausted" and now - (row.get("failed_at") or now) < LATE_CHECK_WINDOW_SECONDS
  return {"in_trail": seen}, state in ("recorded", "failed") and not late


def chain_state(row, seq, start, recording):
  """The badge key of one entry from its row alone (design 8): the row's state, `not_in_trail` for a replaced entry, and for an
  entry with no row `no_chain_record` at or above the start mark with recording on, else `not_recorded`."""
  if row is None:
    return "no_chain_record" if recording and start is not None and seq >= start else "not_recorded"
  if row.get("in_trail") is False:
    return "not_in_trail"
  return row["state"]
