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
  transaction means adopt it; anchored by the same hash with no receipt for a second `ANCHOR_DROP_SECONDS`
  means `mismatched` (`receipt_unavailable`, a resubmit can recover it); not anchored and a transaction the
  node no longer knows means back to `pending` (`dropped`), sent again.
- A row is `verified` only after its receipt is read back: chain, registry, attester, event, digest and
  finality all hold. Finality: the receipt block is at or below the chain's `finalized` block; an RPC that
  answers the `finalized` call with JSON-RPC error -32602 or -32601 needs `ATTESTATION.ANCHOR_CONFIRMATIONS`
  blocks on top (default 12). Any other error reading the tag leaves the row as it is.
- A `verified` row is read again every `ANCHOR_REREAD_SECONDS` under the same finality rule; a lost receipt or
  a later mismatch moves it to `mismatched`.
- One sweep makes at most `ANCHOR_BATCH` attempts (reads and sends alike), stops at `ANCHOR_BUDGET_SECONDS`
  counted from its start (readiness RPCs included; every RPC inside a row checks it first), and visits the row
  this node visited longest ago first (an in-memory map, so a row that cannot be read or written still goes to
  the back and never starves the others; the stored `checked_at` breaks ties and survives a restart). A row
  that waits or fails is stamped `checked_at`, except a `verified` row, whose stamp is its last good re-read.
  The sweep's web3 client uses `ANCHOR_RPC_TIMEOUT` and has the provider's request retries off, for reads and
  the broadcast alike, so retries come only from the sweep's own bounded loop and one sweep posts the signed
  bytes once. A time budget is checked before the readiness probe and before each RPC of a row. The one call
  allowed past the deadline is the broadcast of a transaction whose row was just written `submitted`: not
  sending it would leave a phantom `submitted` row until the drop window; it is bounded by `ANCHOR_RPC_TIMEOUT`.
- An anchor lookup the budget cuts short keeps its bisection range in memory (per node and key) and resumes at
  the next sweep, so a slow RPC cannot keep an anchored row from ever being found.
- `failed` and `mismatched` rows are sent again only after the Super-Tenant Admin's resubmit operation set
  `resubmit_requested_at` on the row.
"""
import time
from datetime import datetime, timedelta, timezone

from ..tenancy.engagement_anchors import ANCHOR_FUNCTIONS, ANCHOR_KINDS, RESUBMITTABLE_STATES
from . import redmesh_registry as registry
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


class _BudgetedWeb3:
  """A web3 whose `eth` calls and reads check the sweep's time budget first."""

  def __init__(self, w3, check):
    self._w3 = w3
    self.eth = _BudgetedEth(w3.eth, check)

  def __getattr__(self, name):
    return getattr(self._w3, name)


class _BudgetedEth:
  def __init__(self, eth, check):
    self._eth, self._check = eth, check

  def __getattr__(self, name):
    self._check()
    value = getattr(self._eth, name)
    if not callable(value):
      return value

    def checked(*args, **kwargs):
      self._check()
      return value(*args, **kwargs)
    return checked


class _EventPending(Exception):
  """The registry holds the key (`anchoredAt` is not zero) but no event could be read for it yet."""


def sweep_if_due(owner, store):
  """Run `sweep` at most once per `ANCHOR_SWEEP_SECONDS` of the node's clock; whether it ran."""
  now = owner.time()
  last = getattr(owner, "_last_engagement_anchor_sweep", None)
  if last is not None and now - last < get_attestation_config(owner)["ANCHOR_SWEEP_SECONDS"]:
    return False
  owner._last_engagement_anchor_sweep = now
  sweep(owner, store)
  return True


def _note_skip(owner, why):
  """Log a reason the sweep does nothing once per change of reason; `None` clears it."""
  if getattr(owner, "_engagement_anchor_skip", None) == why:
    return
  owner._engagement_anchor_skip = why
  if why:
    owner.P(f"[ANCHOR] {why}", color='y')


def sweep(owner, store, *, now=None):
  """One pass over the due rows, within the batch and the time budget; a small count summary.

  A store failure while listing propagates (the caller logs it); a failure on one engagement is logged and
  costs only that engagement.
  """
  started = _monotonic()
  now = now or datetime.now(timezone.utc)
  config = get_attestation_config(owner)
  engagements, unreadable = store.list_all_engagements()
  anchors = {kind: store.list_engagement_anchors(kind) for kind in ANCHOR_KINDS}
  visits = owner.__dict__.setdefault("_engagement_anchor_visits", {})  # (kind, tenant, engagement) -> visit number
  if not unreadable:  # a full listing: what it does not name (a deleted tenant's rows) is forgotten
    seen = {_ids(row) for row in engagements}
    searches = owner.__dict__.get("_engagement_anchor_searches", {})
    for memory in (visits, searches):
      for key in [key for key in memory if key[1:] not in seen]:
        del memory[key]
  work = _work(engagements, anchors, config, now, visits)
  summary = {"read": 0, "submitted": 0}
  if not work:
    return summary
  if _monotonic() - started >= config["ANCHOR_BUDGET_SECONDS"]:
    return summary  # the listing took the whole budget
  reasons = []
  web3_options = {"timeout": config["ANCHOR_RPC_TIMEOUT"], "retries": False}
  ready = owner._attestation_ready("Engagement anchor sweep", reasons, web3_options=web3_options)
  if ready is None:
    _note_skip(owner, reasons[-1] if reasons else "On-chain proof is not ready; anchors stay as they are.")
    return summary
  config, key = ready
  try:
    def check_budget():
      if _monotonic() - started >= config["ANCHOR_BUDGET_SECONDS"]:
        raise _BudgetSpent()

    raw = owner._attestation_web3(**web3_options)
    w3 = _BudgetedWeb3(raw, check_budget)
    chain = _Chain(owner, w3, raw, config, key, int(w3.eth.chain_id), now, visits)
  except Exception as exc:
    _note_skip(owner, f"The chain is unreachable ({type(exc).__name__}); anchors stay as they are.")
    return summary
  if chain.chain_id != chain.expected_chain_id:
    # A node on the wrong chain judges no row and sends nothing (a primed readiness check cannot see a switch).
    _note_skip(owner, f"The RPC is on chain {chain.chain_id}, not {chain.expected_chain_id}; the sweep is skipped.")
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
    self.visits = visits
    self.searches = owner.__dict__.setdefault("_engagement_anchor_searches", {})  # anchor key -> bisection range

  def visit(self, kind, row):
    """Record that this node visits the row now; rows visited longest ago go first at the next sweep."""
    self.visits[(kind, *_ids(row))] = max(self.visits.values(), default=0) + 1

  def instant(self):
    return self.now.isoformat()


# --- what is due ------------------------------------------------------------------------------------------

def _ids(row):
  return row["tenant_id"], row["engagement_id"]


def _read_due(record, config, now):
  if record["status"] == "submitted":
    return True
  if record["status"] != "verified":
    return False
  last = datetime.fromisoformat(record.get("checked_at") or record["verified_at"])
  return now - last >= timedelta(seconds=config["ANCHOR_REREAD_SECONDS"])


def _needs_submission(record):
  return (record is None or record["status"] == "pending"
          or (record["status"] in RESUBMITTABLE_STATES and "resubmit_requested_at" in record))


def _work(engagements, anchors, config, now, visits):
  """The rows to visit, the one this node visited longest ago first (a row it never visited first), then the
  least recently checked. A revoke anchor is due once the
  engagement is revoked; it follows its engagement anchor, whose row holds the salt."""
  work = []
  for row in engagements:
    for index, kind in enumerate(ANCHOR_KINDS):
      record = anchors[kind].get(_ids(row))
      if record is not None and _read_due(record, config, now):
        action = "read"
      elif _needs_submission(record) and (kind == ANCHOR_KIND or not row["active"]):
        action = "submit"
      else:
        continue
      work.append((visits.get((kind, *_ids(row)), 0), (record or {}).get("checked_at", ""),
                   row["created_at"], row["engagement_id"], index, action, kind, row, record))
  work.sort(key=lambda item: item[:5])
  return [item[5:] for item in work]


def _visit(chain, store, action, kind, row, record):
  """One row; True when it was written. A failure is logged and costs only this row, which is stamped."""
  chain.visit(kind, row)
  try:
    if action == "submit":
      return _submit(chain, store, kind, row)
    wrote = _read_back(chain, store, kind, row, record)
  except Exception as exc:
    chain.owner.P(f"[ANCHOR] {action} of {row['engagement_id']} failed ({type(exc).__name__}); retried at the next sweep.", color='y')
    wrote = False
  if not wrote and record is not None and record["status"] != "verified":  # a verified row's stamp is its last good re-read
    try:
      _stamp(chain, store, kind, _ids(row), record)
    except Exception:
      pass  # the next sweep visits it again
  return wrote


def _stamp(chain, store, kind, ids, record):
  """Mark a row visited (`checked_at`), unless another node moved it meanwhile."""
  latest = store.get(kind, *ids)
  if latest is None or (latest["status"], latest.get("tx_hash")) != (record["status"], record.get("tx_hash")):
    return
  store.put(kind, *ids, record={**_plain(latest), "checked_at": chain.instant()})


def _plain(record):
  return {key: value for key, value in record.items() if key not in _RECORD_ENVELOPE}


# --- submit -----------------------------------------------------------------------------------------------

def _message(row, salt):
  return {"tenantIdHash": registry.tenant_id_hash(row["tenant_id"]),
          "engagementIdHash": registry.engagement_id_hash(row["engagement_id"], salt),
          "engagementHash": bytes.fromhex(row["engagement_hash"])}


def _find(chain, function, ids, message):
  """The anchoring event, or None when the key is not anchored. A key the registry holds without a readable
  event is `_EventPending`: it is never taken for "not anchored". A search the budget cuts short resumes later."""
  scope, identity = message["tenantIdHash"], message["engagementIdHash"]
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
  """Anchor or revoke one engagement. True when a row was written. Salt first, then the registry and the row
  are read again, the transaction is signed, the row written `submitted`, and only then it is broadcast."""
  ids, function = _ids(row), ANCHOR_FUNCTIONS[kind]
  existing = store.get(kind, *ids)  # the listed snapshot may be old
  if existing is not None and not _needs_submission(existing):
    return False
  anchor = existing if kind == ANCHOR_KIND else store.get(ANCHOR_KIND, *ids)
  if kind == REVOKE_KIND and anchor is None:
    return False  # the revoke follows its anchor row, which holds the salt
  # One salt per engagement id, reused by the revoke (README, "Encoding and commitments").
  salt = (bytes.fromhex((existing or anchor)["salt"]) if (existing or anchor) else
          registry.derive_salt(chain.key, "engagement-id", f"{ids[0]}/{ids[1]}"))
  message = _message(row, salt)
  args = [message[name] for name, _ in registry.TYPE_FIELDS[registry.EVENT_NAMES[function]]]
  base = {"tenant_id": ids[0], "engagement_id": ids[1], "function": function, "engagement_hash": row["engagement_hash"],
          "salt": salt.hex(), "network": chain.network, "chain_id": chain.chain_id, "registry": chain.registry,
          "attester": chain.attester}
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
      found = _find(chain, function, ids, message)
    except _EventPending:
      return {"wait": True}
    if found is not None:
      return {"found": found}
    try:
      return {"signed": registry.sign_registry_call(chain.w3, chain.key, chain.registry, function, args)}
    except registry.RegistryError as exc:
      if exc.name != "AlreadyAnchored" and exc.name not in _REJECTIONS:
        raise
      # Whatever the contract said (`AlreadyAnchored`, or `NotAttestor` from a node that lost its role), a key the
      # registry holds is adopted, never `failed`.
      try:
        found = _find(chain, function, ids, message)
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
  elif "found" in outcome:
    adopted = _adopted(outcome["found"])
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

def _not_found(exc):
  return type(exc).__name__ in ("TransactionNotFound", "TransactionIndexingInProgress")


def _rpc_code(exc):
  """The JSON-RPC error code of an RPC failure, read from the error object (never from message text); else None."""
  for candidate in (getattr(exc, "rpc_response", None), *getattr(exc, "args", ())):
    error = candidate.get("error", candidate) if isinstance(candidate, dict) else None
    if isinstance(error, dict) and type(error.get("code")) is int:
      return error["code"]
  code = getattr(exc, "code", None)
  return code if type(code) is int else None


def _final(chain, block):
  """Whether `block` is final: at or below the `finalized` block; when the RPC answers that call with an
  unsupported-tag error code, `ANCHOR_CONFIRMATIONS` blocks deep. Any other error propagates and the row stays."""
  try:
    return block <= int(chain.w3.eth.get_block("finalized")["number"])
  except Exception as exc:
    if _rpc_code(exc) not in _UNSUPPORTED_TAG_CODES:
      raise
  return int(chain.w3.eth.block_number) - block >= chain.config["ANCHOR_CONFIRMATIONS"]


def _checks(chain, record, row, receipt, function):
  """The receipt checks by name; each True when it holds. `receipt_event` reads only the configured registry's
  event and requires every committed value to equal ours (tenant, engagement id, digest)."""
  want = _message(row, bytes.fromhex(record["salt"]))
  event = registry.receipt_event(receipt, record["registry"], function, want)
  return {
    "chain": chain.chain_id == chain.expected_chain_id == record["chain_id"],
    "registry": record["registry"].lower() == chain.registry.lower(),
    "event": event is not None,
    "digest": record["engagement_hash"] == row["engagement_hash"],
    "attester": event is not None and str(event["attestor"]).lower() == record["attester"].lower(),
  }


def _read_back(chain, store, kind, row, record):
  """Check one submitted or verified row against its receipt; True when the row was written."""
  try:
    return _judge(chain, store, kind, row, record)
  except _EventPending:
    return _write(chain, store, kind, _ids(row), record, record["status"], reason="event_pending")


def _judge(chain, store, kind, row, record):
  function, ids = ANCHOR_FUNCTIONS[kind], _ids(row)
  try:
    receipt = chain.w3.eth.get_transaction_receipt(record["tx_hash"])
  except Exception as exc:
    if not _not_found(exc):
      raise
    receipt = None
  was_verified = record["status"] == "verified"
  message = _message(row, bytes.fromhex(record["salt"]))
  if receipt is None:
    if was_verified:
      return _write(chain, store, kind, ids, record, "mismatched", reason="confirmation_lost")
    return _missing_receipt(chain, store, kind, ids, record, function, message)
  if receipt["status"] != 1:
    if was_verified:
      return _write(chain, store, kind, ids, record, "mismatched", reason="reverted")
    # A revert of a key that is anchored (another node's transaction won) is adopted, never `failed`.
    found = _find(chain, function, ids, message)
    if found is not None:
      return _adopt(chain, store, kind, ids, record, found)
    return _write(chain, store, kind, ids, record, "failed", reason="reverted")
  failed = [name for name, held in _checks(chain, record, row, receipt, function).items() if not held]
  block = int(receipt["blockNumber"])
  if failed:
    return _write(chain, store, kind, ids, record, "mismatched", reason="mismatch: " + ",".join(failed), block=block)
  if was_verified:
    if block != record.get("block") or not _final(chain, block):
      return _write(chain, store, kind, ids, record, "mismatched", reason="confirmation_lost")
    return _write(chain, store, kind, ids, record, "verified", block=block)
  if not _final(chain, block):
    return False
  return _write(chain, store, kind, ids, record, "verified", block=block, verified_at=chain.instant())


def _adopt(chain, store, kind, ids, record, found):
  """Take the transaction that anchored the key. Its nonce is not known, so the row drops ours."""
  if not found["matches"]:
    return _write(chain, store, kind, ids, record, "mismatched", tx_hash=found["tx_hash"],
                  reason="anchored_with_other_digest", drop=("nonce", "block"))
  if found["tx_hash"] == record.get("tx_hash"):
    return _write(chain, store, kind, ids, record, "submitted")  # same hash: the drop clock keeps running
  return _write(chain, store, kind, ids, record, "submitted", tx_hash=found["tx_hash"], submitted_at=chain.instant(),
                drop=("nonce", "block"))


def _missing_receipt(chain, store, kind, ids, record, function, message):
  """A submitted row with no receipt. Inside `ANCHOR_DROP_SECONDS` it waits. After that the registry is read:
  another transaction's anchor is adopted; the same hash with no receipt for a second period is
  `receipt_unavailable`; no anchor and a transaction the node no longer knows send the row back to `pending`."""
  drop = timedelta(seconds=chain.config["ANCHOR_DROP_SECONDS"])
  age = chain.now - datetime.fromisoformat(record["submitted_at"])
  if age < drop:
    return False
  found = _find(chain, function, ids, message)
  if found is not None:
    if found["matches"] and found["tx_hash"] == record["tx_hash"]:
      if age >= 2 * drop:
        return _write(chain, store, kind, ids, record, "mismatched", reason="receipt_unavailable")
      return False
    return _adopt(chain, store, kind, ids, record, found)
  try:
    chain.w3.eth.get_transaction(record["tx_hash"])
    return False  # still in the pool
  except Exception as exc:
    if not _not_found(exc):
      raise
  return _write(chain, store, kind, ids, record, "pending", reason="dropped", attempts=record["attempts"] + 1,
                drop=("tx_hash", "nonce", "submitted_at", "block"))


def _write(chain, store, kind, ids, record, status, *, drop=(), **fields):
  """Write `record` moved to `status`, unless another node moved the row since it was read."""
  latest = store.get(kind, *ids)
  if latest is None or (latest["status"], latest.get("tx_hash")) != (record["status"], record.get("tx_hash")):
    return False
  kept = {key: value for key, value in record.items()
          if key not in (*_RECORD_ENVELOPE, "reason", "resubmit_requested_by", "resubmit_requested_at", *drop)}
  store.put(kind, *ids, record={**kept, "status": status, "checked_at": chain.instant(), **fields})
  return True
