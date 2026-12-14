"""RM-291 phase 2: the audit checkpoint cutter.

A checkpoint is `{chain_id, seq_from, seq_to, root_hash}` where `root_hash` is the `entry_hash` of entry `seq_to`
(contract multi-tenant-workspaces.md §Audit anchoring). The cutter writes it as a `pending` `audit_checkpoint`
row; the RM-105 sweep (`engagement_anchor.py`) submits and reads it back.

Rules the code below keeps:
- Cadence: a checkpoint is cut after `AUDIT_CHECKPOINT_ENTRIES` new entries (default 100) or at a time boundary,
  `AUDIT_CHECKPOINT_SECONDS` (default 24 h) apart, whichever comes first, and only when the chain has entries after
  the last checkpoint. An idle chain gets no checkpoint.
- A time cut is deterministic, so that two nodes reading the same chain cut the same range. The boundaries are a fixed
  grid from the `occurred_at` of entry 1: entry 1's time plus k times the interval. The boundary of a range is the
  first grid point at or after the first entry the range covers (a boundary with no uncovered entry before it is
  skipped by the same arithmetic). A time cut ends at the entry before the first one (in order, from `seq_from`) whose
  `occurred_at` is above the boundary, never more than one count range long. The boundary counts as passed when such
  an entry exists or the node's clock is past it. A count cut is exactly `AUDIT_CHECKPOINT_ENTRIES` entries, cut when
  the window is full and no entry past the boundary ends it earlier. The cutter reads nothing but the chain and the
  last valid row's `seq_to`: a stored `boundary` is information only, never an input, so a restart, another node or a different clock at an earlier cut changes nothing. The chain's
  clock is the entries' own `occurred_at`; a node's clock only decides when the chain does not.
- The cutter reads and writes local state only: it never calls the chain and takes no audit lock, so it can neither
  wait for an RPC nor hold up an append. Whatever fails here is the sweep's log line; no append depends on it. A cut is
  one confirmed write and makes no network call, so the sweep counts it against its time budget only, never against
  `ANCHOR_BATCH` (a cut each interval would otherwise starve the submissions), and one run cuts at most
  `MAX_CUTS_PER_RUN`.
- No cut when on-chain proof is off or unusable by configuration (`PROOF: disabled`, no or shared registry address, no
  key): the row records the registry, network and attester, and there is nothing to record without them. The
  chain being unreachable is not a reason: it only delays the submission.
- A row that does not validate elsewhere in the listing is only logged. A row at the next cut key that cannot be read
  or does not validate stops the cutter for that sweep (it is logged, and the sweep goes on): a range cut past it
  could never be signed, because the sweep signs a range only after its predecessor row validates. The cutter stays
  stopped until the row is repaired, the same accepted stall as a bad predecessor. An absent row is cut, unless the
  listing named that key as invalid: `chainstore_get` turns a read error into None, so the listing's verdict wins and
  the cutter never writes over a row the listing saw. The verifier reports a bad row (`audit_verify`).
- Two nodes may cut at the same moment. Rows are keyed `(chain_id, seq_to)` and a row is written only when none
  exists. CStore has no compare-and-set, so the absence check and the write are two steps: a node that stalls between
  them can still write `pending` over another node's `submitted` row (the same limit as the RM-105 sweep). The row's
  anchor is not lost: the registry holds one anchor per key, drop recovery finds it by its event and adopts it
  (`engagement_anchor.py`), and the cost is at most one more transaction that reverts.

Limits, accepted:
- Overlapping ranges. Without compare-and-set, two nodes whose views differ can cut ranges with different end keys
  that overlap (one node lists before the other's row is written). The registry accepts both
  end keys and the verifier reports the overlap. The cutter reads the head before it lists the rows, so a row that
  lies within that head and is visible by the time of the listing is seen. What is left is a conflicting row written
  after the listing snapshot.
- A pending checkpoint starts the sweep on its own. The sweep runs inline in `process()` under
  `ANCHOR_BUDGET_SECONDS`, as it has since RM-105 for a pending engagement anchor; each RPC has a timeout of the
  smaller of the RPC timeout and the budget left, so the time on the loop is bounded by the budget. One exception is
  shared with RM-105: once a row is written `submitted`, its single broadcast is still sent after the deadline,
  bounded by `ANCHOR_RPC_TIMEOUT`.
- Cut writes on the plugin loop. A cut is one CStore write with peer confirmation, made on the plugin loop, as every
  tenancy write and every RM-105 anchor row already is. The time budget is checked between cuts and `MAX_CUTS_PER_RUN`
  (5) bounds a sweep, but one write is not interrupted: the worst case is `MAX_CUTS_PER_RUN` writes, each as slow as a
  CStore write can be (with the default of three 10-second confirmation attempts, up to 150 s in all), during which
  the loop does not serve other requests.
- Older verified rows. The sweep re-checks the not-yet-verified rows and the `RECENT_CHECKPOINTS` newest, which is a
  bound on its cost. A `verified` row older than that is not re-read by the sweep; `verify_audit_chain` reads the
  receipt of every row on demand, and a later verified checkpoint covers the earlier entries through the hash links.
- A rewritten stored root. A writer to CStore can change a stored row's `root_hash`. The sweep checks the first link
  of a range against the previous row's root before it signs, as defence in depth, but it does not check that row's
  own anchor. The verifier compares every row's root with the receipt on chain and reports the conflict.
"""
from datetime import datetime, timezone

from ..tenancy.audit_checkpoints import AUDIT_CHECKPOINT_FUNCTION, AUDIT_CHECKPOINT_KIND, checkpoint_anchor, checkpoint_ids
from ..tenancy.engagement_anchors import RESUBMITTABLE_STATES
from ..tenancy.ports import TenantStoreError
from . import redmesh_registry as registry
from .config import get_attestation_config

# simplicity: one run catches up at most this many ranges (each a confirmed write); revisit when a chain regularly
# gains more than `MAX_CUTS_PER_RUN * AUDIT_CHECKPOINT_ENTRIES` entries between two sweeps.
MAX_CUTS_PER_RUN = 5
# The sweep reads the checkpoints that are not yet `verified` and this many of the newest.
RECENT_CHECKPOINTS = 50


def audit_message(row):
  """The signed fields of an audit checkpoint, by name, from its row."""
  return {"chainIdHash": bytes.fromhex(row["chain_id_hash"]), "seqFrom": row["seq_from"],
          "seqTo": row["seq_to"], "rootHash": bytes.fromhex(row["root_hash"])}


def _occurred(audit, seq):
  entry = audit.entry(seq)
  if entry is None:
    raise RuntimeError("the audit chain has no entry at seq " + str(seq))
  return entry["occurred_at"]


def _note_skipped(owner, skipped):
  """Log the rows the cutter skips because they do not validate: up to ten ids, sorted, once per change of the set.
  No shape of id can raise here: the cutter never stops for a log line."""
  try:
    names = tuple(sorted(skipped))
    if names == owner.__dict__.get("_audit_checkpoint_invalid", ()):
      return
    owner._audit_checkpoint_invalid = names
    if names:
      more = f" and {len(names) - 10} more" if len(names) > 10 else ""
      owner.P(f"[ANCHOR] {len(names)} audit checkpoint row(s) do not validate and are skipped by the cutter: "
              f"{', '.join(names[:10])}{more}.", color='y')
  except Exception:
    pass  # a log line is never a reason to stop cutting


def _next_cut(audit, seq_from, head, origin, now_ms, count, every_ms):
  """`(seq_to, boundary)` of the next checkpoint from `seq_from`, or None when none is due.

  `origin` is the `occurred_at` of entry 1; the boundaries are `origin + k * every_ms` (k from 1). The boundary of
  the range is the first one at or after the first uncovered entry. Nothing here comes from a stored row or from the
  clock of an earlier cut, so two nodes that read the same chain agree.

  The chain decides when a boundary has passed whenever it can: an entry from `seq_from` on that occurred after it
  ends the range at the entry before (the prefix rule, which also holds for timestamps out of order: the range stops
  at the first entry past the boundary, whatever follows). Only an idle chain waits for the node's clock."""
  due = origin + every_ms
  first = _occurred(audit, seq_from)
  if due < first:
    due += -(-(first - due) // every_ms) * every_ms
  end = min(head, seq_from + count - 1)  # a range is never longer than one count range
  seq_to = seq_from
  for seq in range(seq_from + 1, end + 1):
    if _occurred(audit, seq) > due:
      return seq_to, due
    seq_to = seq
  if end < head and _occurred(audit, end + 1) > due:
    return end, due
  if now_ms >= due or end - seq_from + 1 >= count:
    return end, due
  return None


def _last_in_range(owner, rows, head):
  """The newest row (rows in `seq_to` order) the chain can have produced: its `seq_to` is not beyond the head. A
  forged far row would otherwise move the cutter past the chain for good; it is dropped, and logged once per change.
  Every row is judged before the last is taken, so newer forged rows never hide an older valid one. The stored
  `boundary` is not read, so a forged one costs nothing, and the clock does not decide which row is trusted."""
  good, ignored = None, []
  for row in rows:
    if row["seq_to"] <= head:
      good = row
    else:
      ignored.append(row["seq_to"])
  ignored = tuple(ignored)
  if ignored != owner.__dict__.get("_audit_checkpoint_ignored", ()):
    owner._audit_checkpoint_ignored = ignored
    if ignored:
      owner.P(f"[ANCHOR] {len(ignored)} audit checkpoint row(s) lie beyond the audit chain (seq_to {ignored[0]} first); "
              "the cutter ignores them.", color='y')
  return good


def cut_due(owner, store, audit, *, now=None, spent=None):
  """Cut every checkpoint that is due and write it `pending`; the `seq_to` of the rows written. `spent(n)` says that
  the sweep's budget is gone after `n` cuts. Raises on a store failure (the caller logs it), never on an unreachable
  chain."""
  now = now or datetime.now(timezone.utc)
  if owner.get_attestation_status(check_registry=False)["state"] != "enabled":
    return []
  key = owner._attestation_get_tenant_private_key()
  evm_chain_id = owner._attestation_expected_chain_id()
  if key is None or evm_chain_id is None:
    return []
  from eth_account import Account
  config = get_attestation_config(owner)
  facts = {"network": owner.bc.get_evm_network(), "chain_id_evm": evm_chain_id,
           "registry": config["REGISTRY_ADDRESS"], "attester": Account.from_key(key).address}
  chain_id = audit.namespace
  # The head first, then the rows: a row written before the head was read is always seen, so a node never cuts a
  # range that starts before a row that already existed at that head.
  head, _ = audit.head()
  # Every row, not the recent ones: newer rows may be forged, and the last valid one is found after judging them all.
  rows, invalid = store.list_audit_checkpoints(chain_id)
  skipped = {repr(tuple(ids)) if isinstance(ids, (tuple, list)) else repr(ids) for ids in invalid}  # rows that do not validate
  now_ms = int(now.timestamp() * 1000)
  last = _last_in_range(owner, list(rows.values()), head)
  seq_from = last["seq_to"] + 1 if last else 1
  count, every_ms = config["AUDIT_CHECKPOINT_ENTRIES"], max(1, int(config["AUDIT_CHECKPOINT_SECONDS"] * 1000))
  origin = audit.first_occurred_at() if head >= 1 else 0  # entry 1 may be in a segment: its record holds the time
  cut = []
  while head >= seq_from and len(cut) < MAX_CUTS_PER_RUN and not (spent and spent(len(cut))):
    step = _next_cut(audit, seq_from, head, origin, now_ms, count, every_ms)
    if step is None:
      break
    seq_to, used = step
    ids = checkpoint_ids(chain_id, seq_to)
    if repr(ids) in skipped:
      break  # the listing saw this row and it does not validate: a point read of None (a hidden read error) never overrides it
    try:
      existing = store.get(AUDIT_CHECKPOINT_KIND, *ids)  # another node may have cut it meanwhile
    except TenantStoreError:
      skipped.add(repr(ids))  # the same row as in the listing, when the listing named it
      break  # a range cut past an unreadable or invalid row could never be signed
    if existing is None:
      _note_skipped(owner, skipped)  # before the write, so a failed write cannot lose the ids
      store.put(AUDIT_CHECKPOINT_KIND, *ids, record={
        "chain_id": chain_id, "chain_id_hash": registry.audit_chain_id_hash(chain_id).hex(),
        "seq_from": seq_from, "seq_to": seq_to, "root_hash": audit.entry(seq_to)["entry_hash"],
        "function": AUDIT_CHECKPOINT_FUNCTION, "status": "pending", "attempts": 0, "cut_at": now.isoformat(),
        "boundary": min(used, now_ms), **facts})  # a count cut ahead of its boundary records the moment it was cut
      cut.append(seq_to)
    seq_from = seq_to + 1
  _note_skipped(owner, skipped)
  return cut


class ResubmitRefused(Exception):
  """The resubmit request is refused: `status_code` and `error` are the answer."""

  def __init__(self, status_code, error):
    super().__init__(error)
    self.status_code, self.error = status_code, error


def _resubmit_state(row):
  """What a concurrent sweep or request would change: compared before the write, as the sweep does."""
  return row["status"], row.get("tx_hash"), row.get("checked_at"), row.get("resubmit_requested_at")


def request_resubmit(store, chain_id, seq_to, account_id, before=None):
  """RM-291 phase 7: mark a `failed` or `mismatched` checkpoint for the sweep to send again, as an engagement anchor
  resubmit does (`resubmit_requested_*`); this call never touches the chain, so the sweep reads the registry first
  and adopts an anchor that exists. A `verified`, `pending` or `submitted` row is refused (409
  `checkpoint_not_resubmittable`): a verified checkpoint is never sent again. A row already marked is a replay and
  writes nothing. `before(row)` records the decision (the audit entry) and runs only when a write follows; the row is
  read again after it, and one that another node or the sweep moved meanwhile is refused (409 `checkpoint_changed`),
  never overwritten. CStore has no compare-and-set, so a write that races this put is last-writer-wins, the limit
  the sweep itself has. Returns `(row, replayed)`."""
  if type(seq_to) is not int or seq_to < 1:
    raise ResubmitRefused(400, "invalid_request")
  ids = checkpoint_ids(chain_id, seq_to)
  row = store.get(AUDIT_CHECKPOINT_KIND, *ids)
  if row is None:
    raise ResubmitRefused(404, "not_found")
  if row["status"] not in RESUBMITTABLE_STATES:
    raise ResubmitRefused(409, "checkpoint_not_resubmittable")
  if "resubmit_requested_at" in row:
    return row, True
  if before:
    before(row)
  latest = store.get(AUDIT_CHECKPOINT_KIND, *ids)
  if latest is None or _resubmit_state(latest) != _resubmit_state(row):
    raise ResubmitRefused(409, "checkpoint_changed")
  store.put(AUDIT_CHECKPOINT_KIND, *ids, record={
    **latest, "resubmit_requested_by": account_id, "resubmit_requested_at": datetime.now(timezone.utc).isoformat()})
  return store.get(AUDIT_CHECKPOINT_KIND, *ids), False


def resubmit_view(row, replayed):
  """The answer of a resubmit request: the row's `anchor` block (as an audit entry carries it) and the request."""
  return {"chain_id": row["chain_id"], "anchor": {**checkpoint_anchor(row),
          "resubmit_requested_at": row["resubmit_requested_at"], "resubmit_requested_by": row["resubmit_requested_by"]},
          "replayed": replayed}
