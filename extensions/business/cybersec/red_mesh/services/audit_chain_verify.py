"""RM-291 phase 2: `verify_audit_chain`, the re-walk of the deployment audit chain against its checkpoints.

The pure comparison is `tenancy/audit_verify.py`; this module reads what it needs: the stored entries and
checkpoint rows, and the registry's record of each submitted checkpoint.

Rules the code below keeps:
- The verifier trusts none of the store's own pointers. It walks up to the highest seq the store claims (the head
  pointer or the last checkpoint's `seq_to`, whichever is higher) and a damaged head or entry is named, never a 503.
  Only a failing read of the store (it cannot be reached) is an error, answered 503 by the caller. A missing head is
  probed: when entry 1 exists the chain is not empty and the head is reported missing.
- Accepted limit: a store whose every read returns None (`chainstore_get` hides its errors) looks like an empty chain.
- The registry is read once per submitted or verified row, by the row's own `tx_hash`: the row names the configured
  registry and EVM chain, the receipt succeeded, the log is the configured registry's `AuditCheckpointAnchored`, its
  `attestor` is the row's attester, `seqFrom`, `seqTo`, `rootHash` and `chainIdHash` equal the row's, a `verified`
  row's block is the one it was verified in (`block_changed`) and is still final (`confirmation_lost`, as the sweep reads it; a row never verified is `not_final` until then), and the block is final by the sweep's rule
  (`engagement_anchor._final`). Reading needs a reachable RPC on the node's chain and a usable configured registry;
  it needs no signing key. A row is `verified` only when all of these hold; otherwise the status is the check
  that failed (`audit_verify`). Rows are read newest first under the sweep's time budget
  (`ANCHOR_BUDGET_SECONDS`, counted from the start of the call, the setup calls included); `anchors` says `checked`, `partial` (and `unchecked` how many rows were left) or
  `not_checked` (no usable RPC: "anchors not checked").
- A call runs on the plugin's loop thread (naeural_core's FastAPI plugin calls an endpoint inline from its
  `_process`, the thread that also runs the sweep). It is therefore bounded: the chain read has the time budget above,
  and the result is cached per `(chain id, tenant, head pointer, every field of every checkpoint row, proof setting,
  registry)` for `ANCHOR_SWEEP_SECONDS` of the node's clock. The registry reads have their own cache, keyed by the rows
  and the settings alone, so an append or another tenant costs a walk and no chain read. The result says when it was
  made (`checked_at`).
"""
from bisect import bisect_right
import copy
import json
import time
from datetime import datetime, timezone
from types import SimpleNamespace

from ..tenancy import audit_verify
from ..tenancy.audit import validate_stored_shape
from ..tenancy.ports import AuditStoreError
from . import redmesh_registry as registry
from .audit_checkpoint import audit_message
from .config import get_attestation_config
from .engagement_anchor import _BudgetedWeb3, _final, _not_found, budget_check

_monotonic = time.monotonic
CACHE_ENTRIES = 16


def _events(receipt, address):
  found = []
  for log in receipt.get("logs") or []:
    if str(log["address"]).lower() != address.lower():
      continue  # an event of another contract is never read
    try:
      found.append(registry.decode_event("AuditCheckpointAnchored", log))
    except Exception:
      continue
  return found


def _check_row(chain, row):
  """`verified`, `not_final` or the name of the first check that failed for one submitted checkpoint."""
  address = chain.config["REGISTRY_ADDRESS"]
  if row["registry"].lower() != address.lower():
    return "wrong_registry"
  if row["chain_id_evm"] != chain.expected_chain_id:
    return "wrong_chain"  # the sweep's `chain` check: the row was anchored on the chain this node is on
  try:
    receipt = chain.w3.eth.get_transaction_receipt(row["tx_hash"])
  except Exception as exc:
    if not _not_found(exc):
      raise
    return "no_receipt"
  if receipt["status"] != 1:
    return "reverted"
  message = audit_message(row)
  events = _events(receipt, address)
  if not events:
    return "no_event"
  event = next((item for item in events if bytes(item["chainIdHash"]) == message["chainIdHash"]
                and int(item["seqTo"]) == message["seqTo"]), events[0])
  if str(event["attestor"]).lower() != row["attester"].lower() and not (
      chain.attestor_role and chain.attestor_role(str(event["attestor"]))):  # an export also accepts a registry attestor
    return "wrong_attestor"
  if int(event["seqFrom"]) != message["seqFrom"] or int(event["seqTo"]) != message["seqTo"]:
    return "wrong_range"
  if bytes(event["chainIdHash"]) != message["chainIdHash"]:
    return "wrong_chain_id_hash"
  if bytes(event["rootHash"]) != message["rootHash"]:
    return "wrong_root"
  block = int(receipt["blockNumber"])
  if row["status"] == "verified" and row.get("block") is not None and block != row["block"]:
    return "block_changed"  # the sweep's rule: a verified receipt that moved is a lost confirmation
  if _final(chain, block):
    return "verified"
  return "confirmation_lost" if row["status"] == "verified" else "not_final"  # the sweep's rule: a verified row lost its finality


def read_chain_checks(owner, rows, started=None, attestor_role=False, key=None):
  """`({seq_to: check}, state, unchecked)`: what the registry says of each submitted checkpoint. `state` is `checked`,
  `partial` (the budget or an RPC error stopped the reading; `unchecked` rows were left) or `not_checked` (nothing was
  read: no row is `submitted` or `verified`, or no usable RPC: on-chain proof is off or the registry unusable by
  configuration, the RPC is unreachable or on another chain). `checked` means at least one receipt was read and none
  was left unread. `attestor_role`: a receipt whose attestor is not the row's attester is also accepted when the
  registry's `attestors` view holds that address (the export check, where the row's attester is the node's pin).
  The result is keyed by `key(row)` (default `seq_to`): an export keys by the row's identity. Any failure of the
  `attestors` call (a spent budget, a timeout, a decode failure) leaves the row unchecked: the registry has that view,
  and no error shape tells a missing view from a node-side or truncated answer.
  Needs no signing key. Every RPC, the setup ones too, runs under the budget counted from `started`. Never raises."""
  due = [row for row in rows if row["status"] in ("submitted", "verified") and "tx_hash" in row]
  if not due:
    return {}, "not_checked", 0  # nothing was read, so nothing was checked
  config = get_attestation_config(owner)
  options = {"timeout": config["ANCHOR_RPC_TIMEOUT"], "retries": False}
  started = _monotonic() if started is None else started

  check_budget = budget_check(lambda: _monotonic(), started, config["ANCHOR_BUDGET_SECONDS"])

  try:
    if owner.get_attestation_status(check_registry=False)["state"] != "enabled":
      return {}, "not_checked", len(due)
    expected = owner._attestation_expected_chain_id()
    w3 = _BudgetedWeb3(owner._attestation_web3(**options), check_budget)
    ok, _ = registry.check_registry(w3, config["REGISTRY_ADDRESS"], expected)
    if not ok:
      return {}, "not_checked", len(due)
  except Exception:
    return {}, "not_checked", len(due)
  def role(address):
    return bool(registry._call(w3, config["REGISTRY_ADDRESS"], "attestors", [address])[0])  # a failure leaves the row unchecked

  role = role if attestor_role else None
  chain = SimpleNamespace(w3=w3, config=config, expected_chain_id=expected, attestor_role=role)
  checks = {}
  for row in reversed(due):  # newest first: the rows beyond the budget are the oldest
    try:
      checks[key(row) if key else row["seq_to"]] = _check_row(chain, row)
    except Exception:
      break
  return checks, ("partial" if len(checks) < len(due) else "checked"), len(due) - len(checks)


def project_foreign(audit, entry, seq, *, link):
  """A foreign entry as a tenant view holds it: `{seq, body_hash, entry_hash}` (and `prev_hash` when `link`), nothing
  of its content. An entry that is not a valid one of its slot becomes empty hashes: the verifier reports it, naming
  nothing of it."""
  try:
    validate_stored_shape(entry, audit.namespace)  # what the store applies on append, before the body is dropped
    if entry["seq"] != seq:
      raise ValueError("the entry is not the one of its slot")  # checked before the projection drops the field
    if not (audit_verify._is_hash(entry["entry_hash"]) and (not link or entry["prev_hash"] is None or audit_verify._is_hash(entry["prev_hash"]))):
      raise ValueError("the entry's hashes are not digests")
    return {"seq": seq, "body_hash": audit_verify.body_hash(entry), "entry_hash": entry["entry_hash"],
            **({"prev_hash": entry["prev_hash"]} if link else {})}
  except (AuditStoreError, KeyError, TypeError, AttributeError, ValueError):
    return {"seq": seq, "body_hash": "", "entry_hash": ""}


def anchors_note(rows):
  """Why `anchors` is `not_checked`, for a caller to show."""
  return ("anchors not checked" if any(row["status"] in ("submitted", "verified") and "tx_hash" in row for row in rows)
          else "no checkpoint has been submitted to the registry yet")


def _walk(audit, top, tenant_id):
  """The stored entries `1..top` as the verifier takes them. A gap with an entry after it stays a gap (the verifier
  names it, and `slots` says where each item sat); the walk ends at the first empty slot with none after it, so a forged `top` costs nothing.
  Across two empty slots in a row a tenant walk goes on to its next own entry from the tenant's index. The index can
  lag the chain (CStore has no compare-and-set), so the "before your entry seq N" wording is best effort from the
  index: it never names a foreign seq, and the break itself is reported either way."""
  items, slots = [], []
  later = audit.own_seqs(tenant_id) if tenant_id is not None else []  # the caller's own entries, from its index
  seq = 0
  while seq < top:
    seq += 1
    entry = audit.raw_entry(seq)
    if entry is None:
      if seq >= top or audit.raw_entry(seq + 1) is None:  # never a read above `top`
        index = bisect_right(later, seq)  # two empty slots: go on only to the next own entry (a binary search)
        if index == len(later) or later[index] > top:
          break
        ahead = later[index]
        seq = ahead - 1
      continue
    if tenant_id is not None and not (isinstance(entry, dict) and entry.get("tenant_id") == tenant_id):
      entry = project_foreign(audit, entry, seq, link=True)  # the link too: the endpoint holds the stored chain
    items.append(entry)
    slots.append(seq)
  return items, slots


def _fingerprint(rows):
  """Every field of every row: nothing a result or a registry read depends on can change unseen."""
  return json.dumps(rows, sort_keys=True, default=str)


def _cached(cache, key, now, ttl, make):
  """`make()` unless `cache` holds `key` made less than `ttl` seconds ago (and not in the future)."""
  hit = cache.get(key)
  if hit is not None and 0 <= now - hit[0] < ttl:
    return copy.deepcopy(hit[1])
  value = make()
  if len(cache) >= CACHE_ENTRIES:
    cache.pop(next(iter(cache)))
  cache[key] = (now, copy.deepcopy(value))
  return value


def chain_top(audit, head, rows):
  """`(head_seq, top)`: the head pointer's seq (0 when its shape is not a head) and the highest seq the store claims, the
  head or the last valid checkpoint's `seq_to`. A missing head is not an empty chain when entry 1 exists. The one rule of
  the verifier and of an export: `head is None and top > 0` is `head_missing`, `head_seq < top` is `head_behind`."""
  head_seq = head["seq"] if isinstance(head, dict) and type(head.get("seq")) is int and head["seq"] >= 1 else 0
  top = max([head_seq] + [row["seq_to"] for row in rows])
  if head is None and top == 0 and audit.raw_entry(1) is not None:
    top = 1
  return head_seq, top


def verify_chain(owner, store, audit, *, tenant_id=None):
  """Re-walk the stored deployment chain against its checkpoints (`audit_verify.verify_entries`).

  Without `tenant_id` this is the full check: every entry is recomputed. With one it is the tenant-export check: the
  tenant's entries are recomputed, every other entry is taken as `(seq, body_hash, entry_hash)`, and the counts are
  those of the tenant's own entries. The registry's record of each submitted checkpoint is read.
  A failure of the local store raises (the caller answers 503); an unreachable chain does not.
  """
  # simplicity: the whole chain is read and hashed per call on the plugin loop thread (cached for one sweep interval);
  # a cold walk of 10,000 entries took 0.3 s in the test harness (in-memory CStore, tenant-less full mode; real CStore reads add to it);
  # revisit when a deployment's chain outgrows a request or the walk shows in the loop's latency.
  started = _monotonic()
  head = audit.raw_head()
  rows_by_ids, invalid = store.list_audit_checkpoints(audit.namespace)
  rows = list(rows_by_ids.values())
  config = get_attestation_config(owner)
  now = owner.time()
  ttl = config["ANCHOR_SWEEP_SECONDS"]
  settings = (config["PROOF"], config["REGISTRY_ADDRESS"])
  rows_key = (audit.namespace, _fingerprint(rows), settings)
  key = (audit.namespace, tenant_id, json.dumps(head, sort_keys=True, default=str), rows_key, len(invalid))

  def make():
    head_seq, top = chain_top(audit, head, rows)
    mode = "full" if tenant_id is None else "tenant"
    checks, anchors, unchecked = _cached(owner.__dict__.setdefault("_audit_chain_check_cache", {}), rows_key, now, ttl,
                                         lambda: read_chain_checks(owner, rows, started))
    items, slots = _walk(audit, top, tenant_id)
    result = audit_verify.verify_entries(
      items, chain_id=audit.namespace, mode=mode, checkpoints=rows, chain_checks=checks,
      head=head, top=top, invalid=len(invalid), slots=slots)
    result["checkpoints"] = [{**item, "anchor_status": row["status"]} for item, row in zip(result["checkpoints"], rows)]
    return {**result, "chain_id": audit.namespace, "anchors": anchors, "unchecked": unchecked,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            **({"head_seq": head_seq} if mode == "full" else {}),
            **({"anchors_note": anchors_note(rows)} if anchors == "not_checked" else {})}

  if head is None:
    return make()  # never cached, either way: the entry-1 probe must run on every call
  return _cached(owner.__dict__.setdefault("_audit_verify_cache", {}), key, now, ttl, make)
