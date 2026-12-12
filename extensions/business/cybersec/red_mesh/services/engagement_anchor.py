"""RM-105 phase 2: the engagement anchor sweep.

Engagement creation and revoke never touch the chain. This sweep, run from the plugin's process loop at a
throttle, moves the `engagement_anchor` and `engagement_revoke_anchor` rows (tenancy/engagement_anchors.py)
along: no row or a `pending` row -> `submitted` -> `verified` or `mismatched`, `failed` for a rejected or
reverted transaction. It reuses the RM-295 chain code (`redmesh_registry`, the mixin's web3 and readiness
checks); it has no chain client of its own.

Rules the code below keeps:
- The sweep never waits for a receipt. A new row first gets a `pending` row with the salt of the engagement id
  hash. The transaction is then signed, its hash computed from the signed bytes, the row written `submitted`
  (hash, nonce, time) and only after that broadcast, once, with no retry in the same sweep. A broadcast that
  fails or whose answer is lost leaves a `submitted` row: the drop path below clears it if the node never
  knew the transaction.
- An unreachable chain, a timeout or any RPC error changes nothing: the row stays as it was and the next sweep
  tries again. `failed` is recorded for a contract rejection, or for a mined revert whose key is not anchored.
  A key the registry holds (`anchoredAt` not zero) is never `failed`; if its event cannot be read yet the row
  keeps its state with reason `event_pending`.
- Before every send the registry is read (`anchoredAt` and the event) and the row is read again: an anchor that
  already exists is adopted, and a row another node already wrote `submitted` is left alone. `pending` is
  written only when there is no row, never over another node's row, and every write re-reads the row first.
  There is no lock or leader election, and CStore has no compare-and-set, so the re-read narrows the race but
  cannot close it: two nodes can still both broadcast, and a row can be reset to `pending` just after another
  node broadcast. The registry anchors a key once, so the loser's transaction reverts and its sweep adopts the
  winner's hash: the final state is right and the cost is gas.
- A `submitted` row with no receipt after `ANCHOR_DROP_SECONDS` reads the registry: anchored by another
  transaction means adopt it; anchored by the same hash with no receipt is read again, never persisted as a
  terminal state (`receipt_unavailable` is not one); not anchored and a transaction the
  node no longer knows means back to `pending` (`dropped`), sent again.
- A row is `verified` only after its receipt is read back: chain, registry, attester, event, digest and
  finality all hold. Finality (`_final`, the one model, RM-308): the receipt block is at or below the chain's `finalized` block AND the
  canonical block at that height has the receipt's `blockHash` (a height alone may be an orphaned block); an RPC that
  answers the `finalized` call with JSON-RPC error -32602 or -32601 needs `ATTESTATION.ANCHOR_CONFIRMATIONS`
  blocks on top (default 12). Any other error reading the tag leaves the row as it is.
- A `verified` row is read again every `ANCHOR_REREAD_SECONDS` under the same finality rule; only final data
  moves it to `mismatched` (a final mismatch, revert or moved block). A lost receipt, or a receipt that is not final, leaves it as it is.
- One sweep makes at most `ANCHOR_BATCH` attempts (reads and sends alike), stops at `ANCHOR_BUDGET_SECONDS`
  counted from its start (readiness RPCs included; every RPC inside a row checks it first), and visits the row
  this node visited longest ago first (an in-memory map, so a row that cannot be read or written still goes to
  the back and never starves the others; the stored `checked_at` breaks ties and survives a restart). A row
  that waits or fails is stamped `checked_at`, except a `verified` row, whose stamp is its last good re-read.
  The sweep's web3 client uses `ANCHOR_RPC_TIMEOUT` and has the provider's request retries off, for reads and
  the broadcast alike, so retries come only from the sweep's own bounded loop and one sweep posts the signed
  bytes once. A time budget is checked before the readiness probe and before each RPC of a row. Each budgeted RPC
  runs with a timeout of `min(ANCHOR_RPC_TIMEOUT, budget left)`, floored at `MIN_RPC_SECONDS` (1 s), and is never started
  with less than that left. The one call
  allowed past the deadline is the broadcast of a transaction whose row was just written `submitted`: not
  sending it would leave a phantom `submitted` row until the drop window; it is bounded by `ANCHOR_RPC_TIMEOUT`.
- An anchor lookup the budget cuts short keeps its bisection range in memory (per node and key) and resumes at
  the next sweep, so a slow RPC cannot keep an anchored row from ever being found.
- RM-291 phase 6: with `FACTORY_ADDRESS` and `DEPLOYMENT_ID_HASH` pinned, the sweep first requires the factory's
  `RegistryCreated` log for the configured registry (`registry.check_factory`); a registry it does not name, or a
  malformed pin, skips the whole sweep and sends nothing. No pin means no check.
- `failed` and `mismatched` rows are sent again only after the Super-Tenant Admin's resubmit operation set
  `resubmit_requested_at` on the row.
- RM-291 phase 2: the `audit_checkpoint` rows (tenancy/audit_checkpoints.py) ride the same sweep, one more kind
  beside the two engagement kinds, under the same budget, batch, fairness, read-back and finality rules. What differs
  is in one place, the subject classes below (`_Engagement`, `_Checkpoint`): ids, the signed message and its scope and
  identity hashes, the call arguments, the check before signing and the digest the receipt is compared with. The
  cutter (`services/audit_checkpoint.py`) writes the `pending` row, so a row always exists, and a cut counts
  against the sweep's time budget only (no network call, so it never uses up `ANCHOR_BATCH`). A checkpoint is judged against the local audit chain through
  `chain.audit`; a sweep without an audit store leaves the checkpoints alone. The sweep reads only the checkpoints it
  needs (the ones not yet `verified` and the newest), whatever their number.
"""
import time
from datetime import datetime, timedelta, timezone

from ..tenancy import audit_verify
from ..tenancy.audit import validate_entry
from ..tenancy.audit_checkpoints import AUDIT_CHECKPOINT_FUNCTION, AUDIT_CHECKPOINT_KIND, MAX_CHECKPOINT_RANGE, checkpoint_ids
from ..tenancy.ports import AuditStoreError, TenantStoreError
from ..tenancy.engagement_anchors import ANCHOR_FUNCTIONS, ANCHOR_KINDS, RESUBMITTABLE_STATES
from . import redmesh_registry as registry
from .audit_checkpoint import RECENT_CHECKPOINTS, audit_message, cut_due
from .config import get_attestation_config
from .resilience import run_bounded_retry

ANCHOR_KIND, REVOKE_KIND = ANCHOR_KINDS
# A contract refusal is a rejected transaction. Every other failure (an RPC error, a lack of gas funds, a failed
# registry check) says nothing about the transaction and is retried at the next sweep.
_REJECTIONS = frozenset(item["name"] for item in registry.REGISTRY_ABI if item["type"] == "error") - {"AlreadyAnchored"}
_monotonic = time.monotonic
# JSON-RPC "invalid params" and "method not found": the RPC does not know the `finalized` block tag.
_UNSUPPORTED_TAG_CODES = (-32602, -32601)
_RECORD_ENVELOPE = ("schemaVersion", "namespace", "kind", "ids")


class _BudgetSpent(Exception):
  """The sweep's time budget ran out; raised before the next RPC of a row."""
  propagate = True  # a block-time read must not take it for a block the RPC does not serve


MIN_RPC_SECONDS = 1.0  # a call is never started with less budget than this left, and never given a shorter timeout


def budget_check(clock, started, budget):
  """A check for `_BudgetedWeb3`: the seconds left of `budget` since `started`, or `_BudgetSpent` when fewer than
  `MIN_RPC_SECONDS` are left."""
  def check():
    left = budget - (clock() - started)
    if left < MIN_RPC_SECONDS:
      raise _BudgetSpent()
    return left
  return check


class _BudgetedWeb3:
  """A web3 whose `eth` calls and reads check the time budget first and run with a timeout that fits what is left:
  `min(the provider's timeout, seconds left)`, so a call that starts close to the deadline cannot run past it by
  more than the floor."""

  def __init__(self, w3, check):
    self._w3 = w3
    self.eth = _BudgetedEth(w3.eth, check, getattr(getattr(w3, "provider", None), "_request_kwargs", None))

  def __getattr__(self, name):
    return getattr(self._w3, name)


class _BudgetedEth:
  def __init__(self, eth, check, request_kwargs=None):
    self._eth, self._check = eth, check
    self._kwargs = request_kwargs if isinstance(request_kwargs, dict) and "timeout" in request_kwargs else None
    self._base = self._kwargs["timeout"] if self._kwargs else None

  def _fit(self):
    left = self._check()
    if self._kwargs is not None and isinstance(self._base, (int, float)):
      self._kwargs["timeout"] = max(MIN_RPC_SECONDS, min(self._base, left))

  def __getattr__(self, name):
    self._fit()
    value = getattr(self._eth, name)
    if not callable(value):
      return value

    def checked(*args, **kwargs):
      self._fit()
      return value(*args, **kwargs)
    return checked


class _EventPending(Exception):
  """The registry holds the key (`anchoredAt` is not zero) but no event could be read for it yet."""


def sweep_if_due(owner, store, audit=None):
  """Run `sweep` at most once per `ANCHOR_SWEEP_SECONDS` of the node's clock; whether it ran."""
  now = owner.time()
  last = getattr(owner, "_last_engagement_anchor_sweep", None)
  if last is not None and now - last < get_attestation_config(owner)["ANCHOR_SWEEP_SECONDS"]:
    return False
  owner._last_engagement_anchor_sweep = now
  sweep(owner, store, audit=audit)
  return True


def _note_skip(owner, why):
  """Log a reason the sweep does nothing once per change of reason; `None` clears it."""
  if getattr(owner, "_engagement_anchor_skip", None) == why:
    return
  owner._engagement_anchor_skip = why
  if why:
    owner.P(f"[ANCHOR] {why}", color='y')


def sweep(owner, store, *, now=None, audit=None):
  """One pass over the due rows, within the batch and the time budget; a small count summary.

  A store failure while listing propagates (the caller logs it); a failure on one engagement is logged and
  costs only that engagement. `audit` is the deployment audit store (RM-291): with it the audit checkpoints are cut
  and judged too; without it they are left alone.
  """
  started = _monotonic()
  now = now or datetime.now(timezone.utc)
  config = get_attestation_config(owner)
  checkpoints = []
  if audit is not None:
    try:
      # Local reads and one confirmed write per cut; no network call, so a cut costs time budget, not an attempt.
      cut_due(owner, store, audit, now=now, spent=lambda cut: _monotonic() - started >= config["ANCHOR_BUDGET_SECONDS"])
    except Exception as exc:  # a cut that fails (an unreadable head, say) never keeps the cut rows from the sweep
      owner.P(f"[ANCHOR] Audit checkpoint cut failed ({type(exc).__name__}); retried at the next sweep.", color='y')
    try:
      checkpoints = list(store.list_audit_checkpoints(audit.namespace, recent=RECENT_CHECKPOINTS)[0].values())
    except Exception as exc:
      owner.P(f"[ANCHOR] Audit checkpoints could not be listed ({type(exc).__name__}); retried at the next sweep.", color='y')
  engagements, unreadable = store.list_all_engagements()
  anchors = {kind: store.list_engagement_anchors(kind) for kind in ANCHOR_KINDS}
  visits = owner.__dict__.setdefault("_engagement_anchor_visits", {})  # (kind, tenant, engagement) -> visit number
  times = owner.__dict__.setdefault("_engagement_anchor_visit_times", {})  # the same keys -> the sweep instant of the visit
  entries = [(_SUBJECTS[kind], row, anchors[kind].get(_SUBJECTS[kind].ids(row))) for row in engagements for kind in ANCHOR_KINDS]
  entries += [(_SUBJECTS[AUDIT_CHECKPOINT_KIND], row, row) for row in checkpoints]  # a checkpoint row is its own record
  if not unreadable:  # a full listing: what it does not name (a deleted tenant's rows) is forgotten
    seen = {subject.ids(row) for subject, row, _ in entries}
    searches = owner.__dict__.get("_engagement_anchor_searches", {})
    for memory in (visits, times, searches):
      for key in [key for key in memory if key[1:] not in seen]:
        del memory[key]
  work = _work(entries, config, now, visits, times)
  summary = {"read": 0, "submitted": 0}
  if not work:
    return summary
  if _monotonic() - started >= config["ANCHOR_BUDGET_SECONDS"]:
    return summary  # the listing took the whole budget
  reasons = []
  web3_options = {"timeout": config["ANCHOR_RPC_TIMEOUT"], "retries": False}
  check_budget = budget_check(lambda: _monotonic(), started, config["ANCHOR_BUDGET_SECONDS"])
  try:
    if owner.get_attestation_status(check_registry=False)["state"] == "enabled":  # the cold check runs under the budget
      owner._attestation_registry_check(config["REGISTRY_ADDRESS"], web3_options,
                                        wrap=lambda client: _BudgetedWeb3(client, check_budget), raises=True)
  except Exception as exc:  # the cold readiness probe: an RPC error or the spent budget
    _note_skip(owner, f"rpc_unavailable ({type(exc).__name__}). Engagement anchor sweep skipped.")
    return summary
  ready = owner._attestation_ready("Engagement anchor sweep", reasons, web3_options=web3_options)
  if ready is None:
    _note_skip(owner, reasons[-1] if reasons else "On-chain proof is not ready; anchors stay as they are.")
    return summary
  config, key = ready
  try:
    raw = owner._attestation_web3(**web3_options)
    w3 = _BudgetedWeb3(raw, check_budget)
    chain = _Chain(owner, w3, raw, config, key, int(w3.eth.chain_id), now, visits)
    chain.audit, chain.store = audit, store
  except Exception as exc:
    _note_skip(owner, f"The chain is unreachable ({type(exc).__name__}); anchors stay as they are.")
    return summary
  if chain.chain_id != chain.expected_chain_id:
    # A node on the wrong chain judges no row and sends nothing (a primed readiness check cannot see a switch).
    _note_skip(owner, f"The RPC is on chain {chain.chain_id}, not {chain.expected_chain_id}; the sweep is skipped.")
    return summary
  try:
    named, why = registry.check_factory(w3, config)  # RM-291 phase 6: the pinned factory must name the registry
  except Exception as exc:
    _note_skip(owner, f"rpc_unavailable ({type(exc).__name__}). Engagement anchor sweep skipped.")
    return summary
  if not named:
    _note_skip(owner, f"The registry {config['REGISTRY_ADDRESS']} is not named by the pinned factory ({why}); the sweep is skipped.")
    return summary
  _note_skip(owner, None)
  attempts = 0

  def spent():
    return attempts >= config["ANCHOR_BATCH"] or _monotonic() - started >= config["ANCHOR_BUDGET_SECONDS"]

  chain.spent = spent
  for action, kind, row, record in work:
    if spent():
      break
    attempts += 1
    wrote = _visit(chain, store, action, kind, row, record)
    summary["submitted" if action == "submit" else "read"] += bool(wrote)
  return summary


_UNLINKED = object()  # the hash that links into the entry after an absent slot is not known


class _PredecessorBlocked(Exception):
  """The checkpoint row before a range is missing or does not validate: the range is not signed this sweep."""

  def __init__(self, reason):
    super().__init__(reason)
    self.reason = reason


class _EntryUnavailable(Exception):
  """An entry of the range is compacted out of CStore: its root cannot be recomputed here, which never changes the row."""


class _SlotMissing(_EntryUnavailable):
  """A slot of the range is not readable on this node (a CStore replica gap, or a read error the adapter turns into None):
  the root is not decidable here, so the range is neither signed nor judged `mismatched`; it is retried later."""


def _note_blocked(chain, record, reason, outcome):
  """Log that a checkpoint's predecessor row blocks its root check, once per change of state for the range."""
  blocked = chain.owner.__dict__.setdefault("_audit_predecessor_blocked", {})  # seq_to -> reason last logged
  if blocked.get(record["seq_to"]) != reason:
    blocked[record["seq_to"]] = reason
    chain.owner.P(f"[ANCHOR] Audit checkpoint {record['seq_from']}-{record['seq_to']}: {reason} "
                  f"(the row ending at seq {record['seq_from'] - 1}); {outcome}.", color='y')


def _clear_blocked(chain, record):
  """The root of a checkpoint was decided: a later blocked predecessor is logged again."""
  if "seq_to" in record:
    chain.owner.__dict__.setdefault("_audit_predecessor_blocked", {}).pop(record["seq_to"], None)


class _Chain:
  """What one sweep shares: the owner, its web3, the configuration, the key and the clock."""

  def __init__(self, owner, w3, raw_w3, config, key, chain_id, now, visits):
    from eth_account import Account
    self.owner, self.w3, self.raw_w3, self.config, self.key, self.chain_id, self.now = owner, w3, raw_w3, config, key, chain_id, now
    self.registry = config["REGISTRY_ADDRESS"]
    self.attester = Account.from_key(key).address
    self.network = owner.bc.get_evm_network()
    self.expected_chain_id = owner._attestation_expected_chain_id()
    self.spent = lambda: False
    self.audit = None  # the audit store a checkpoint is judged against (RM-291)
    self.store = None  # the checkpoint rows, for the root a range must continue from
    self.visits = visits
    self.searches = owner.__dict__.setdefault("_engagement_anchor_searches", {})  # anchor key -> bisection range

  def visit(self, kind, row):
    """Record that this node visits the row now (a running number; `_work` ranks by it and by the visit's time)."""
    self.visits[(kind, *_SUBJECTS[kind].ids(row))] = max(self.visits.values(), default=0) + 1

  def instant(self):
    return self.now.isoformat()

  def audit_root(self, seq_from, seq_to):
    """The `entry_hash` of entry `seq_to`, once the whole range `seq_from..seq_to` holds in the local audit chain:
    every slot present and valid (body hash and own link recompute), each `prev_hash` the previous entry's hash, and
    the first one linked to what the range continues from: genesis when `seq_from` is 1, else the root of the
    checkpoint row that ends at `seq_from - 1` (so a predecessor re-chained together with the range is refused). There
    is no fallback to the local entry before the range: the production CStore read turns a read error into None, so a
    missing row cannot be told from an unreadable one. A missing slot inside the range raises `_SlotMissing` (not
    decidable: never a mismatch). A missing or invalid predecessor row raises
    `_PredecessorBlocked` and the range is not signed this sweep, unless the entries inside it already break (None). None when the range does not hold. A range longer
    than `MAX_CHECKPOINT_RANGE` is refused before anything is read, so the cost is bounded. A store failure
    propagates and leaves the row. Entries are read from CStore only; one compacted into a segment raises
    `_EntryUnavailable` (the row is left as it is)."""
    namespace = self.audit.namespace
    if seq_to - seq_from + 1 > MAX_CHECKPOINT_RANGE:
      return None
    prev, blocked = None, None
    if seq_from > 1:
      try:
        earlier = self.store.get(AUDIT_CHECKPOINT_KIND, *checkpoint_ids(namespace, seq_from - 1))
      except TenantStoreError as exc:
        earlier, blocked = None, _PredecessorBlocked("predecessor_invalid")
        blocked.__cause__ = exc
      if earlier is None:
        blocked = blocked or _PredecessorBlocked("predecessor_missing")
      else:
        prev = earlier["root_hash"]
      if blocked:
        prev = _UNLINKED  # the link into the range cannot be checked; the entries inside it still are
    # The same precedence as the verifier: the range is walked in order up to the first absent slot. A hash or link that
    # does not hold before it is a break (None); else an absent slot is not decidable (`_SlotMissing`); else the root.
    broken = missing = unavailable = False
    for seq in range(seq_from, seq_to + 1):
      try:
        entry = self._valid_entry(seq, namespace)
      except _SlotMissing:
        missing = True  # the walk stops at the first hole: nothing after it is read
        break
      except _EntryUnavailable:
        unavailable, prev = True, _UNLINKED
        continue
      if entry is None or (prev is not _UNLINKED and entry["prev_hash"] != prev):
        broken = True
        break
      prev = entry["entry_hash"]
    if broken:
      return None  # a break inside the range is a mismatch, whether or not the predecessor row can be read
    if blocked:
      raise blocked  # else the range waits for its predecessor row
    if missing:
      raise _SlotMissing()
    if unavailable:
      raise _EntryUnavailable()
    return prev

  def _valid_entry(self, seq, namespace):
    entry = self.audit.raw_entry(seq, segments=False)  # CStore only: this sweep runs before a launch, never R1FS
    if entry is None and self.audit.segment_of(seq) is not None:
      raise _EntryUnavailable()  # compacted: not judged here (the folded copy and `verify_audit_chain` cover it)
    if entry is None:
      raise _SlotMissing()  # absent here: a replica gap cannot be told from a lost entry, so nothing is judged from it
    try:
      validate_entry(entry, namespace)
    except AuditStoreError:
      return None  # an entry whose own hash no longer recomputes holds no root
    return entry if entry["seq"] == seq else None


# --- what is anchored ---------------------------------------------------------------------------------------

def _message(row, salt):
  return {"tenantIdHash": registry.tenant_id_hash(row["tenant_id"]),
          "engagementIdHash": registry.engagement_id_hash(row["engagement_id"], salt),
          "engagementHash": bytes.fromhex(row["engagement_hash"])}


def _chain_facts(chain):
  return {"network": chain.network, "registry": chain.registry, "attester": chain.attester}


class _Engagement:
  """The subject of `engagement_anchor` and `engagement_revoke_anchor`: an engagement row, anchored or revoked under
  the salt of its id hash. `row` is the engagement; the record is its anchor row (None until the first sweep)."""

  def __init__(self, kind, order):
    self.kind, self.function, self.order = kind, ANCHOR_FUNCTIONS[kind], order
    self.evm_chain_field = "chain_id"

  def ids(self, row):
    return row["tenant_id"], row["engagement_id"]

  def created(self, row):
    return row["created_at"]

  def may_submit(self, row):
    return self.kind == ANCHOR_KIND or not row["active"]  # a revoke is due once the engagement is revoked

  def message(self, row, record):
    return _message(row, bytes.fromhex(record["salt"]))

  def scope_identity(self, message):
    """The two hashes the registry keys an anchor by (and the event indexes)."""
    return message["tenantIdHash"], message["engagementIdHash"]

  def begin(self, chain, store, row, existing):
    """`(message, record fields)` of the row to write, or None when there is nothing to send yet. One salt per
    engagement id, reused by the revoke (README, "Encoding and commitments")."""
    ids = self.ids(row)
    anchor = existing if self.kind == ANCHOR_KIND else store.get(ANCHOR_KIND, *ids)
    if self.kind == REVOKE_KIND and anchor is None:
      return None  # the revoke follows its anchor row, which holds the salt
    salt = (bytes.fromhex((existing or anchor)["salt"]) if (existing or anchor) else
            registry.derive_salt(chain.key, "engagement-id", f"{ids[0]}/{ids[1]}"))
    return _message(row, salt), {"tenant_id": ids[0], "engagement_id": ids[1], "function": self.function,
                                 "engagement_hash": row["engagement_hash"], "salt": salt.hex(),
                                 "chain_id": chain.chain_id, **_chain_facts(chain)}

  def presign(self, chain, base):
    """An outcome that stops the signature, or None."""
    return None

  def args(self, chain, message):
    return [message[name] for name, _ in registry.TYPE_FIELDS[registry.EVENT_NAMES[self.function]]]

  def digest_holds(self, chain, record, row):
    return record["engagement_hash"] == row["engagement_hash"]


class _Checkpoint:
  """The subject of `audit_checkpoint`: the row the cutter wrote is both the subject and its record, so it is never
  absent and its signed fields are its own."""
  kind, function, order = AUDIT_CHECKPOINT_KIND, AUDIT_CHECKPOINT_FUNCTION, len(ANCHOR_KINDS)
  evm_chain_field = "chain_id_evm"

  def ids(self, row):
    return checkpoint_ids(row["chain_id"], row["seq_to"])

  def created(self, row):
    return row["cut_at"]

  def may_submit(self, row):
    return True

  def message(self, row, record):
    return audit_message(record)

  def scope_identity(self, message):
    return message["chainIdHash"], registry.audit_checkpoint_key(message["chainIdHash"], message["seqTo"])

  def begin(self, chain, store, row, existing):
    if existing is None:
      return None  # the cutter writes the row; a row that vanished is not recreated here
    # The chain facts are the current ones: a `pending` checkpoint holds nothing on chain yet.
    return audit_message(existing), {
      **{name: existing[name] for name in ("chain_id", "chain_id_hash", "seq_from", "seq_to", "root_hash", "cut_at", "boundary")},
      "function": self.function, "chain_id_evm": chain.chain_id, **_chain_facts(chain)}

  def presign(self, chain, base):
    """Never sign a commitment this node does not hold: the chain id hash is the chain's, the root is the local one."""
    if base["chain_id_hash"] != registry.audit_chain_id_hash(base["chain_id"]).hex():
      return {"mismatched": "chain_id_hash_mismatch"}
    try:
      root = chain.audit_root(base["seq_from"], base["seq_to"])
    except _PredecessorBlocked as exc:
      _note_blocked(chain, base, exc.reason, "it is not signed and stays pending")
      return {"wait": True}  # not signed this sweep, the row stays pending
    except _SlotMissing:
      chain.owner.P(f"[ANCHOR] Audit checkpoint {base['seq_from']}-{base['seq_to']}: a slot of the range is not readable "
                    "on this node; it is not signed and stays pending.", color='y')
      return {"wait": True}
    _clear_blocked(chain, base)
    if root != base["root_hash"]:
      return {"mismatched": "root_mismatch"}  # the local chain no longer holds what was cut
    return None

  def args(self, chain, message):
    return registry.audit_checkpoint_args(chain.key, chain.chain_id, chain.registry, message)

  def digest_holds(self, chain, record, row):
    """The checkpoint's root against what the local chain holds at `seq_to` now; None when the root cannot be
    recomputed because the predecessor row blocks it (the receipt checks that need no predecessor still run)."""
    try:
      return record["root_hash"] == chain.audit_root(record["seq_from"], record["seq_to"])
    except _PredecessorBlocked as exc:
      _note_blocked(chain, record, exc.reason, "its root is not checked")
      return None
    except _EntryUnavailable:
      return None


_SUBJECTS = {**{kind: _Engagement(kind, index) for index, kind in enumerate(ANCHOR_KINDS)}, AUDIT_CHECKPOINT_KIND: _Checkpoint()}


# --- what is due ------------------------------------------------------------------------------------------

def _digest_retry(record):
  """A checkpoint stored `mismatch: digest`: a digest read on an incomplete replica may have failed it."""
  return record["status"] == "mismatched" and record.get("reason") == "mismatch: digest" and "seq_to" in record


def _read_due(record, config, now, local=None):
  """`local`: when this node last visited the row. A read it could not decide (an incomplete replica) is remembered here
  only, never in the replicated row, so it never delays a node that can decide."""
  if record["status"] == "submitted":
    return True
  if _digest_retry(record):
    pass  # re-read at the slow cadence, below
  elif record["status"] != "verified":
    return False
  last = datetime.fromisoformat(record.get("checked_at") or record["verified_at"])
  if local is not None and _digest_retry(record):
    last = max(last, local)
  return now - last >= timedelta(seconds=config["ANCHOR_REREAD_SECONDS"])


def _needs_submission(record):
  return (record is None or record["status"] == "pending"
          or (record["status"] in RESUBMITTABLE_STATES and "resubmit_requested_at" in record))


def _instant_of(value):
  """An ISO instant as an aware datetime, for ranking rows of different kinds (UTC when it names no zone)."""
  moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
  return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _work(entries, config, now, visits, times):
  """The rows to visit, oldest rank first, then the least recently checked. A row's rank is the time of this node's
  last visit to it, or, when it never visited it, the time the row was created (an engagement's `created_at`, a
  checkpoint's `cut_at`), so a row that waits since an old visit goes before a row created after that visit, whatever
  its kind. `entries`: `(subject, row, record)`; `record` is the anchor row, None when there is none.
  A revoke anchor is due once the engagement is revoked; it follows its engagement anchor, whose row holds the salt."""
  work = []
  for subject, row, record in entries:
    if record is not None and _read_due(record, config, now, times.get((subject.kind, *subject.ids(row)))):
      action = "read"
    elif _needs_submission(record) and subject.may_submit(row):
      action = "submit"
    else:
      continue
    ids = subject.ids(row)
    key = (subject.kind, *ids)
    rank = (times[key], visits[key]) if key in times else (_instant_of(subject.created(row)), 0)
    work.append((rank, (record or {}).get("checked_at", ""),
                 subject.created(row), ids[1], subject.order, action, subject.kind, row, record))
  work.sort(key=lambda item: item[:5])
  return [item[5:] for item in work]


def _visit(chain, store, action, kind, row, record):
  """One row; True when it was written. A failure is logged and costs only this row, which is stamped."""
  chain.visit(kind, row)
  chain.owner.__dict__.setdefault("_engagement_anchor_visit_times", {})[(kind, *_SUBJECTS[kind].ids(row))] = chain.now
  try:
    if action == "submit":
      return _submit(chain, store, kind, row)
    wrote = _read_back(chain, store, kind, row, record)
  except Exception as exc:
    chain.owner.P(f"[ANCHOR] {action} of {_SUBJECTS[kind].ids(row)[1]} failed ({type(exc).__name__}); retried at the next sweep.", color='y')
    wrote = False
  # a verified row's stamp is its last good re-read; a digest retry is never stamped (the stamp is shared: an incomplete
  # node's undecided read must not hold back a complete peer; this node's own `times` throttle it)
  if wrote is False and record is not None and record["status"] != "verified" and not _digest_retry(record):
    try:
      _stamp(chain, store, kind, _SUBJECTS[kind].ids(row), record)
    except Exception:
      pass  # the next sweep visits it again
  return bool(wrote)


def _stamp(chain, store, kind, ids, record):
  """Mark a row visited (`checked_at`), unless another node moved it meanwhile."""
  latest = store.get(kind, *ids)
  if latest is None or (latest["status"], latest.get("tx_hash")) != (record["status"], record.get("tx_hash")):
    return
  store.put(kind, *ids, record={**_plain(latest), "checked_at": chain.instant()})


def _plain(record):
  return {key: value for key, value in record.items() if key not in _RECORD_ENVELOPE}


# --- submit -----------------------------------------------------------------------------------------------

def _find(chain, subject, ids, message):
  """The anchoring event, or None when the key is not anchored. A key the registry holds without a readable
  event is `_EventPending`: it is never taken for "not anchored". A search the budget cuts short resumes later."""
  function = subject.function
  scope, identity = subject.scope_identity(message)
  progress = chain.searches.setdefault((function, *ids), {})
  try:
    found = registry.find_anchor_event(chain.w3, chain.registry, function, scope, identity, message,
                                       from_block=chain.config["REGISTRY_DEPLOY_BLOCK"], progress=progress)
  finally:
    if not progress:
      chain.searches.pop((function, *ids), None)
  if found is None and registry.anchored_at(chain.w3, chain.registry, function, scope, identity):
    raise _EventPending()
  return found


def _adopted(found):
  """The row fields for an anchor the registry already holds, under another transaction than any we recorded."""
  if found["matches"]:
    return {"status": "submitted", "tx_hash": found["tx_hash"]}
  return {"status": "mismatched", "tx_hash": found["tx_hash"], "reason": "anchored_with_other_digest"}


def _put(store, kind, ids, record):
  store.put(kind, *ids, record=_plain(record))
  return store.get(kind, *ids)


def _submit(chain, store, kind, row):
  """Anchor or revoke one engagement, or anchor one checkpoint. True when a row was written. Salt first, then the
  registry and the row are read again, the transaction is signed, the row written `submitted`, and only then it is
  broadcast."""
  subject = _SUBJECTS[kind]
  ids, function = subject.ids(row), subject.function
  existing = store.get(kind, *ids)  # the listed snapshot may be old
  if existing is not None and not _needs_submission(existing):
    return False
  began = subject.begin(chain, store, row, existing)
  if began is None:
    return False
  message, base = began
  attempts = (existing or {}).get("attempts", 0)
  if existing is None:
    # The only place `pending` is written: there was no row. The salt is stored before the first broadcast.
    existing = _put(store, kind, ids, {**base, "status": "pending", "attempts": 0, "checked_at": chain.instant()})

  def compose(status, **fields):
    return {**base, "status": status, "attempts": attempts, "checked_at": chain.instant(), **fields}

  tries = []

  def prepare():
    """Reads and the signature only: nothing is sent here, so a retry cannot send twice."""
    if tries and chain.spent():
      raise RuntimeError("the sweep budget is spent")
    tries.append(1)
    ok, reason = registry.check_registry(chain.w3, chain.registry, chain.expected_chain_id)
    if not ok:
      raise registry.RegistryError("registry_check_failed", reason)
    try:
      found = _find(chain, subject, ids, message)
    except _EventPending:
      return {"wait": True}
    if found is not None:
      return {"found": found}
    refused = subject.presign(chain, base)
    if refused:
      return refused
    args = subject.args(chain, message)
    try:
      return {"signed": registry.sign_registry_call(chain.w3, chain.key, chain.registry, function, args)}
    except registry.RegistryError as exc:
      if exc.name != "AlreadyAnchored" and exc.name not in _REJECTIONS:
        raise
      # Whatever the contract said (`AlreadyAnchored`, or `NotAttestor` from a node that lost its role), a key the
      # registry holds is adopted, never `failed`.
      try:
        found = _find(chain, subject, ids, message)
      except _EventPending:
        return {"wait": True}
      if found is not None:
        return {"found": found}
      if exc.name == "AlreadyAnchored":
        raise
      return {"failed": exc.name}

  outcome = run_bounded_retry(chain.owner, "engagement_anchor", chain.config["RETRIES"], prepare)
  if outcome is None or outcome.get("wait"):
    _stamp(chain, store, kind, ids, existing)  # unreachable chain, an RPC error or an event not readable yet
    return False
  latest = store.get(kind, *ids)
  if latest is None or not _needs_submission(latest):
    return False  # another node wrote the row meanwhile
  if "failed" in outcome:
    record = compose("failed", reason=outcome["failed"])
  elif "mismatched" in outcome:
    record = compose("mismatched", reason=outcome["mismatched"])
  elif "found" in outcome:
    if not outcome["found"]["matches"] and not _found_final(chain, outcome["found"]):
      _stamp(chain, store, kind, ids, existing)  # another digest anchored in a block that is not final: no terminal state yet
      return False
    adopted = _adopted(outcome["found"])
    adopted.update({"final": True, "block_hash": outcome["found"]["block_hash"]} if not outcome["found"]["matches"] else {})
    status = adopted.pop("status")
    record = compose(status, **adopted, attempts=max(attempts, 1),
                     **({"submitted_at": chain.instant()} if status == "submitted" else {}))
  else:
    raw, tx_hash, nonce = outcome["signed"]
    record = compose("submitted", tx_hash=tx_hash, nonce=nonce, submitted_at=chain.instant(), attempts=attempts + 1)
  _put(store, kind, ids, record)
  if "signed" in outcome:
    try:
      chain.raw_w3.eth.send_raw_transaction(outcome["signed"][0])  # past the deadline on purpose; see the docstring
    except Exception as exc:
      # Not retried here: the row is `submitted` and the drop path decides whether the node ever knew the transaction.
      chain.owner.P(f"[ANCHOR] Broadcast for {ids[1]} failed ({type(exc).__name__}); the row waits.", color='y')
  return True


# --- receipt read-back ------------------------------------------------------------------------------------

def chain_lookup(read, tx_hash):
  """The ONE tri-state read of a transaction (RM-308): `(proof, value)`. `proven_match`: the chain returned it.
  `proven_mismatch`: the chain answered "no such transaction" (`TransactionNotFound`). `unavailable`: the chain could not
  answer yet (`TransactionIndexingInProgress`); any other RPC error or timeout propagates and the caller leaves the row as it is.
  Only a proven mismatch is evidence of loss; an unavailable answer is never one."""
  try:
    return audit_verify.MATCH, read(tx_hash)
  except Exception as exc:
    name = type(exc).__name__
    if name == "TransactionNotFound":
      return audit_verify.MISMATCH, None
    if name == "TransactionIndexingInProgress":
      return audit_verify.UNAVAILABLE, None
    raise


def _rpc_code(exc):
  """The JSON-RPC error code of an RPC failure, read from the error object (never from message text); else None."""
  for candidate in (getattr(exc, "rpc_response", None), *getattr(exc, "args", ())):
    error = candidate.get("error", candidate) if isinstance(candidate, dict) else None
    if isinstance(error, dict) and type(error.get("code")) is int:
      return error["code"]
  code = getattr(exc, "code", None)
  return code if type(code) is int else None


def _final(chain, block, block_hash):
  """THE finality model (RM-308): a block is final when it is at or below the `finalized` block (when the RPC answers that call with
  an unsupported-tag error code, `ANCHOR_CONFIRMATIONS` blocks deep) AND the canonical block at that height has the hash the receipt
  or event named. A height alone is not enough: the receipt may sit in an orphaned block. No hash is not final. Any other error
  propagates and the row stays. Only final data may give a terminal state, positive or broken."""
  if block_hash is None:
    return False
  return _deep(chain, block) and registry.hex_hash(chain.w3.eth.get_block(block)["hash"]) == block_hash


def _deep(chain, block):
  """Whether `block` is at or below the finalized block (the unsupported-tag fallback is `ANCHOR_CONFIRMATIONS` deep)."""
  try:
    return block <= int(chain.w3.eth.get_block("finalized")["number"])
  except Exception as exc:
    if _rpc_code(exc) not in _UNSUPPORTED_TAG_CODES:
      raise
    return int(chain.w3.eth.block_number) - block >= chain.config["ANCHOR_CONFIRMATIONS"]


def _found_final(chain, found):
  """Whether the block of an anchoring event the registry returned is final."""
  return _final(chain, found["block"], found.get("block_hash"))


def _checks(chain, subject, record, row, receipt):
  """The receipt checks by name; each True when it holds. `receipt_event` reads only the configured registry's
  event and requires every committed value to equal ours (the subject's signed message)."""
  event = registry.receipt_event(receipt, record["registry"], subject.function, subject.message(row, record))
  return {
    "chain": chain.chain_id == chain.expected_chain_id == record[subject.evm_chain_field],
    "registry": record["registry"].lower() == chain.registry.lower(),
    "event": event is not None,
    "digest": subject.digest_holds(chain, record, row),
    "attester": event is not None and str(event["attestor"]).lower() == record["attester"].lower(),
  }


def _read_back(chain, store, kind, row, record):
  """Check one submitted or verified row against its receipt; True when the row was written."""
  try:
    return _judge(chain, store, kind, row, record)
  except _EventPending:
    return _write(chain, store, kind, _SUBJECTS[kind].ids(row), record, record["status"], reason="event_pending")


def _judge(chain, store, kind, row, record):
  subject = _SUBJECTS[kind]
  ids = subject.ids(row)
  proof, receipt = chain_lookup(chain.w3.eth.get_transaction_receipt, record["tx_hash"])
  if proof == audit_verify.UNAVAILABLE:
    return False  # still indexing: nothing is proven either way, the row is left as it is
  was_verified = record["status"] == "verified"
  retry = record["status"] == "mismatched"  # a digest mismatch re-read (`_read_due`): only a clean read changes it
  message = subject.message(row, record)
  if retry and (receipt is None or receipt["status"] != 1):
    return False
  if receipt is None:
    if was_verified:
      return False  # a receipt not served now is no final fact: the row is read again
    return _missing_receipt(chain, store, kind, ids, record, subject, message)
  block = int(receipt["blockNumber"])
  block_hash = registry.hex_hash(receipt.get("blockHash"))
  final = _final(chain, block, block_hash)  # a block that is not final may be reorged away: no terminal state from its receipt
  if receipt["status"] != 1:
    if was_verified:
      return _write(chain, store, kind, ids, record, "mismatched", reason="reverted", block_hash=block_hash, final=True) if final else False
    # A revert of a key that is anchored (another node's transaction won) is adopted, never `failed`.
    found = _find(chain, subject, ids, message)
    if found is not None:
      return _adopt(chain, store, kind, ids, record, found)
    if not final:
      return False  # the row stays submitted and is read again
    return _write(chain, store, kind, ids, record, "failed", reason="reverted", block_hash=block_hash, final=True)
  checks = _checks(chain, subject, record, row, receipt)
  failed = [name for name, held in checks.items() if held is False]  # None: not decidable now, so it fails nothing
  if None not in checks.values():
    _clear_blocked(chain, record)  # the root was decided, whatever the finality says
  if failed:
    if not final:
      return False
    return _write(chain, store, kind, ids, record, "mismatched", reason="mismatch: " + ",".join(failed), block=block, block_hash=block_hash, final=True)
  if was_verified:
    if not final:
      return False  # a verified row whose receipt is not final now stays as it is: no terminal state from it
    if block != record.get("block"):
      return _write(chain, store, kind, ids, record, "mismatched", reason="block_changed", block=block, block_hash=block_hash, final=True)
    if None in checks.values():
      return None  # nothing lost, but the root could not be recomputed: the row is not re-stamped as read
    return _write(chain, store, kind, ids, record, "verified", block=block)
  if None in checks.values():
    return None  # undecided on this node (an incomplete replica): kept node-local, never stamped on the replicated row
  if not final:
    return False  # a row is verified only once every check held, the root among them
  return _write(chain, store, kind, ids, record, "verified", block=block, verified_at=chain.instant())


def _adopt(chain, store, kind, ids, record, found):
  """Take the transaction that anchored the key. Its nonce is not known, so the row drops ours."""
  if not found["matches"]:
    if not _found_final(chain, found):
      return False  # another digest anchored in a block that is not final: no terminal state yet
    return _write(chain, store, kind, ids, record, "mismatched", tx_hash=found["tx_hash"],
                  reason="anchored_with_other_digest", block_hash=found["block_hash"], final=True, drop=("nonce", "block"))
  if found["tx_hash"] == record.get("tx_hash"):
    return _write(chain, store, kind, ids, record, "submitted")  # same hash: the drop clock keeps running
  return _write(chain, store, kind, ids, record, "submitted", tx_hash=found["tx_hash"], submitted_at=chain.instant(),
                drop=("nonce", "block"))


def _missing_receipt(chain, store, kind, ids, record, subject, message):
  """A submitted row with no receipt. Inside `ANCHOR_DROP_SECONDS` it waits. After that the registry is read:
  another transaction's anchor is adopted; the same hash with no receipt for a second period is
  `receipt_unavailable`; no anchor and a transaction the node no longer knows send the row back to `pending`."""
  drop = timedelta(seconds=chain.config["ANCHOR_DROP_SECONDS"])
  age = chain.now - datetime.fromisoformat(record["submitted_at"])
  if age < drop:
    return False
  found = _find(chain, subject, ids, message)
  if found is not None:
    if found["matches"] and found["tx_hash"] == record["tx_hash"]:
      return False  # the anchor is ours but the receipt is not served: `receipt_unavailable` is no terminal state, the row is read again
    return _adopt(chain, store, kind, ids, record, found)
  proof, _ = chain_lookup(chain.w3.eth.get_transaction, record["tx_hash"])
  if proof != audit_verify.MISMATCH:
    return False  # still in the pool, or the node cannot say yet
  return _write(chain, store, kind, ids, record, "pending", reason="dropped", attempts=record["attempts"] + 1,
                drop=("tx_hash", "nonce", "submitted_at", "block"))


def _write(chain, store, kind, ids, record, status, *, drop=(), **fields):
  """Write `record` moved to `status`, unless another node moved the row since it was read."""
  latest = store.get(kind, *ids)
  if latest is None or (latest["status"], latest.get("tx_hash")) != (record["status"], record.get("tx_hash")):
    return False
  kept = {key: value for key, value in record.items()
          if key not in (*_RECORD_ENVELOPE, "reason", "final", "resubmit_requested_by", "resubmit_requested_at", *drop)}
  store.put(kind, *ids, record={**kept, "status": status, "checked_at": chain.instant(), **fields})
  return True
