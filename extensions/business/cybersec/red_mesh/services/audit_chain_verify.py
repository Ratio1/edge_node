"""RM-291 phase 2: `verify_audit_chain`, the re-walk of the deployment audit chain against its checkpoints.

The pure comparison is `tenancy/audit_verify.py`; this module reads what it needs: the stored entries and
checkpoint rows, and the registry's record of each submitted checkpoint.

Rules the code below keeps:
- The verifier trusts none of the store's own pointers. It walks up to the highest seq the store claims (the head
  pointer or the last checkpoint's `seq_to`, whichever is higher) and a damaged head or entry is named, never a 503.
  Only a failing read of the store (it cannot be reached) is an error, answered 503 by the caller. A missing head is
  probed: when entry 1 exists the chain is not empty and the head is reported missing.
- Accepted limit: a store whose every read returns None (`chainstore_get` hides its errors) looks like an empty chain.
- RM-291 phase 5: a compacted range is read from its R1FS segment (`CstoreAuditStore.raw_entry` falls back to it). A
  segment R1FS cannot return is `unavailable_segments` in the result, not a break: the verifier steps over its range
  with the segment record's last hash, so the entries after it are still linked and checked. A segment that returns
  something other than its record names (a header, a seq, a link, a hash or the last entry's hash that differs) is a
  `segment` break at the range's first seq. A tenant caller is told how many segments were unavailable, never where.
  An unavailable segment makes the result `partial`, never `ok`: coverage (`anchored_through`) stops before the first one,
  nothing inside or at the end of it is credited, and a receipt failure inside it is still a break. A live slot that
  differs from the archive's entry is a `segment_mismatch`. A segment is read only when the walk reaches its first slot: nothing after a replica hole is
  fetched, and a hole result is never cached. A cached result stands only while every compacted segment still
  reads (checked first), and its key covers every field of every segment record.
- The registry is read once per submitted or verified row, by the row's own `tx_hash`: the row names the configured
  registry and EVM chain, the receipt succeeded, the log is the configured registry's `AuditCheckpointAnchored`, its
  `attestor` is the row's attester, `seqFrom`, `seqTo`, `rootHash` and `chainIdHash` equal the row's, a `verified`
  row's block is the one it was verified in (`block_changed`) and is still final (`confirmation_lost`, as the sweep reads it; a row never verified is `not_final` until then), and the block is final by the sweep's rule
  (`engagement_anchor._final`). Reading needs a reachable RPC on the node's chain and a usable configured registry;
  it needs no signing key. RM-291 phase 6: with the factory pinned (`FACTORY_ADDRESS`, `DEPLOYMENT_ID_HASH`) every row also needs the
  factory's `RegistryCreated` log for the registry, else it is `registry_not_created_by_factory`. A row is `verified` only when all of these hold; otherwise the status is the check
  that failed (`audit_verify`). Rows are read newest first under the sweep's time budget
  (`ANCHOR_BUDGET_SECONDS`, counted from the start of the call, the setup calls included); `anchors` says `checked`, `partial` (and `unchecked` how many rows were left) or
  `not_checked` (no usable RPC: "anchors not checked"). `factory_check` says `checked`, `skipped` (no pin, or no RPC read) or `invalid` (bad pin), so an unpinned node never reads as a clean factory check.
- RM-291 phase 8: the verifier also reads the registry's `AuditCheckpointAnchored` logs for the chain (`registry.audit_checkpoint_events`, paged and
  capped) and reports those no local row accounts for (`read_onchain_extras`: `onchain_scan`, `onchain_unknown`, and `onchain_extra` in full mode). It is a finding,
  never a change to `ok`; a failed or capped read is `not_checked` or `partial`, never "none".
- A call runs on the plugin's loop thread (naeural_core's FastAPI plugin calls an endpoint inline from its
  `_process`, the thread that also runs the sweep). It is therefore bounded: the chain read has the time budget above,
  and the result is cached per `(chain id, tenant, head pointer, every field of every checkpoint row, proof setting,
  registry)` for `ANCHOR_SWEEP_SECONDS` of the node's clock. The registry reads have their own cache, keyed by the rows
  and the settings alone, so an append or another tenant costs a walk and no chain read. The result says when it was
  made (`checked_at`).
"""
import copy
import hashlib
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
from .engagement_anchor import _BudgetedWeb3, _final, budget_check, chain_lookup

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


def _waiting(chain, row):
  """A submitted row inside `ANCHOR_DROP_SECONDS` of its submission (the sweep's own rule): its transaction may not be mined
  yet, so a missing receipt proves nothing. An export row carries no `submitted_at`: there is no such window."""
  try:
    age = datetime.now(timezone.utc) - datetime.fromisoformat(row["submitted_at"])
  except (KeyError, TypeError, ValueError):
    return False
  return row["status"] == "submitted" and age.total_seconds() < chain.config["ANCHOR_DROP_SECONDS"]


def _check_row(chain, row):
  """`verified`, `not_final`, `unavailable` (a receipt that cannot yet be told absent) or the name of the first check that
  failed for one submitted checkpoint. The receipt is read through `chain_lookup`; `audit_verify.chain_proof` reads the result."""
  address = chain.config["REGISTRY_ADDRESS"]
  if row["registry"].lower() != address.lower():
    return "wrong_registry"
  if row["chain_id_evm"] != chain.expected_chain_id:
    return "wrong_chain"  # the sweep's `chain` check: the row was anchored on the chain this node is on
  proof, receipt = chain_lookup(chain.w3.eth.get_transaction_receipt, row["tx_hash"])  # a timeout or RPC error raises: unread, not absent
  if proof == audit_verify.UNAVAILABLE:
    return "unavailable"
  if proof == audit_verify.MISMATCH:
    return "unavailable" if _waiting(chain, row) else "no_receipt"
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
  `partial` (the budget or an RPC error stopped the reading, or a receipt cannot be told yet (indexing, not final); `unchecked` rows were left or unproven) or `not_checked` (nothing was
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
    named, why = registry.check_factory(w3, config)  # RM-291 phase 6: every row fails when the pinned factory does not name the registry
    if not named:
      return {row["seq_to"] if key is None else key(row): why for row in due}, "checked", 0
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
  unproven = len(due) - len(checks) + sum(1 for check in checks.values() if audit_verify.chain_proof(check) == audit_verify.UNAVAILABLE)
  return checks, ("partial" if unproven else "checked"), unproven  # an answer that proves nothing yet is not a check


def read_onchain_extras(owner, chain_id, rows, started=None):
  """RM-291 phase 8: `(extra, state)`. `extra` lists the `AuditCheckpointAnchored` events of this deployment chain that no local
  row accounts for: `{seq_from, seq_to, root_hash, attestor, tx_hash, block, reason}`, `reason` `no_local_record` (no row at that
  `seq_to`) or `differs_from_local` (a row at that `seq_to` has another range or root). A row accounts for an event whatever
  its status. `state` is `checked`, `partial` (the page cap ended the scan before the chain head: events past it are unread)
  or `not_checked` (proof off, no usable RPC, the pinned factory does not name the registry or the read failed: never
  taken for "none found"). Same pins and start block as `check_factory`; the budget counts from `started`. Never raises."""
  config = get_attestation_config(owner)
  options = {"timeout": config["ANCHOR_RPC_TIMEOUT"], "retries": False}
  started = _monotonic() if started is None else started
  check_budget = budget_check(lambda: _monotonic(), started, config["ANCHOR_BUDGET_SECONDS"])
  try:
    if owner.get_attestation_status(check_registry=False)["state"] != "enabled":
      return [], "not_checked"
    expected = owner._attestation_expected_chain_id()
    w3 = _BudgetedWeb3(owner._attestation_web3(**options), check_budget)
    ok, _ = registry.check_registry(w3, config["REGISTRY_ADDRESS"], expected)
    named, _ = registry.check_factory(w3, config) if ok else (False, "")
    if not named:
      return [], "not_checked"  # a registry the factory does not vouch for is not read for events
    events, complete = registry.audit_checkpoint_events(
      w3, config["REGISTRY_ADDRESS"], registry.audit_chain_id_hash(chain_id), config["REGISTRY_DEPLOY_BLOCK"])
  except Exception:
    return [], "not_checked"
  local = {row["seq_to"]: row for row in rows}
  extra = []
  for event in events:
    row = local.get(event["seq_to"])
    if row is None:
      extra.append({**event, "reason": "no_local_record"})
    elif (row["seq_from"], row["root_hash"].lower()) != (event["seq_from"], event["root_hash"][2:].lower()):
      extra.append({**event, "reason": "differs_from_local"})
  return extra, ("checked" if complete else "partial")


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


def factory_check(owner, anchors):
  """`invalid` for a malformed pin, else `checked` when the pinned factory was read for this result, `skipped` when no pin is set or no RPC was read."""
  state = get_attestation_config(owner)["FACTORY_STATE"]
  if state == "invalid":
    return "invalid"  # a malformed pin is reported whether or not the RPC was read
  return "skipped" if anchors == "not_checked" or state == "unpinned" else "checked"


def anchors_note(rows):
  """Why `anchors` is `not_checked`, for a caller to show."""
  return ("anchors not checked" if any(row["status"] in ("submitted", "verified") and "tx_hash" in row for row in rows)
          else "no checkpoint has been submitted to the registry yet")


def _record_gaps(audit, record):
  """RM-291 phase 5: `{seq_from: (seq_to, last_entry_hash, status, prev_hash, segment_from[, first_changed_seq])}` of ONE compacted range that cannot be read
  as its record names it: `unavailable` (R1FS returned nothing) or `mismatch` (it returned another document, or
  bytes that are not JSON). A slot still in CStore is read from CStore: each run of removed slots is a gap (deletions may reach a replica in any
  order), and when live entries follow a run its end hash is None (the verifier takes the next entry's own link). The verifier steps over each gap."""
  found = {}
  status = audit.segment_entries(record)[0]
  changed = audit.differs(record)
  if changed is not None:  # a live slot that is another entry than the archive's: the whole range is a mismatch, naming it
    first = min([changed, *audit.malformed_slots(record)])  # a malformed slot below the edited one is the first break
    return {record["seq_from"]: (record["seq_to"], record["last_entry_hash"], "mismatch", record["prev_hash"], record["seq_from"], first)}
  for slot in audit.malformed_slots(record):  # a live slot that is no entry (JSON, a float, a shape): named, archive or not
    archived = audit.segment_entries(record)[1].get(slot) if status == "ok" else None
    found[slot] = (slot, archived["entry_hash"] if archived else None, "mismatch", audit_verify._ANY, record["seq_from"])
  if status == "ok":
    return found
  for first, last in audit.removed_runs(record):  # every run of removed slots, whatever order the deletions arrived in
    # The run that opens the range is linked to the record's `prev_hash`; one that ends it ends with the record's hash.
    # Any other end is unknown (a live entry follows it: the verifier takes that entry's own link), and so is the link
    # into an interior run. The live slots between the runs are read and checked one by one.
    found[first] = (last, record["last_entry_hash"] if last == record["seq_to"] else None, status,
                    record["prev_hash"] if first == record["seq_from"] else audit_verify._ANY, record["seq_from"])
  return found


def _walk(audit, top, tenant_id, gaps=None, holes=None):
  """`(items, slots)`: the stored entries `1..top` as the verifier takes them, in slot order. The walk STOPS at the first
  empty slot (a replica hole): nothing after it is read, and the verifier reports the first missing slot. A compacted entry
  comes through `raw_entry` from its segment. `gaps` (a dict the walk fills, `_record_gaps`): a compacted segment is read only when the
  walk reaches its first slot, so a hole before it keeps its archive unread; the range of a segment that cannot be read is
  not walked, and the verifier steps over it. In a tenant walk an entry that is not the caller's is projected to
  `{seq, body_hash, entry_hash, prev_hash}`. `holes` (a list the walk fills): the slot it stopped at."""
  pending = [] if gaps is None else sorted((record for record in audit.segments() if record["seq_from"] <= top), key=lambda record: record["seq_from"])
  gaps = {} if gaps is None else gaps
  items, slots = [], []
  seq = 0
  while seq < top:
    seq += 1
    while pending and pending[0]["seq_from"] <= seq:
      gaps.update(_record_gaps(audit, pending.pop(0)))
    if seq in gaps:
      seq = gaps[seq][0]
      continue
    entry = audit.raw_entry(seq)
    if entry is None:
      if holes is not None:
        holes.append(seq)
      break
    if tenant_id is not None and not (isinstance(entry, dict) and entry.get("tenant_id") == tenant_id):
      entry = project_foreign(audit, entry, seq, link=True)  # the link too: the endpoint holds the stored chain
    items.append(entry)
    slots.append(seq)
  return items, slots


def _fingerprint(rows):
  """Every field of every row: nothing a result or a registry read depends on can change unseen."""
  return json.dumps(rows, sort_keys=True, default=str)


def _cached(cache, key, now, ttl, make, keep=lambda value: True):
  """`make()` unless `cache` holds `key` made less than `ttl` seconds ago (and not in the future). A value `keep` refuses is returned, never stored."""
  hit = cache.get(key)
  if hit is not None and 0 <= now - hit[0] < ttl:
    return copy.deepcopy(hit[1])
  value = make()
  if not keep(value):
    return value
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
  # simplicity: the whole chain is still read and hashed per call on the plugin loop thread (cached for one sweep interval).
  # Since RM-291 phase 5 the compacted part comes from R1FS, one document read per segment per call (500 entries by default)
  # and not one CStore read per entry; the CStore tail stays one read per entry. A cold walk of 10,000 entries took 0.3 s in
  # the test harness (in-memory CStore, tenant-less full mode; real CStore and R1FS reads add to it);
  # revisit when a deployment's chain outgrows a request (about 100 segments) or the walk shows in the loop's latency.
  started = _monotonic()
  audit.read_budget = get_attestation_config(owner)["ANCHOR_BUDGET_SECONDS"]  # the segment reads share the request budget
  head = audit.raw_head()
  rows_by_ids, invalid = store.list_audit_checkpoints(audit.namespace)
  rows = list(rows_by_ids.values())
  config = get_attestation_config(owner)
  now = owner.time()
  ttl = config["ANCHOR_SWEEP_SECONDS"]
  settings = (config["PROOF"], config["REGISTRY_ADDRESS"], config["FACTORY_ADDRESS"], config["DEPLOYMENT_ID_HASH"], config["FACTORY_STATE"])
  rows_key = (audit.namespace, _fingerprint(rows), settings)
  # every field of every segment record: a record changed in any field (the link, the hash, the CID) is another key
  identity = hashlib.sha256(json.dumps([audit.segments(), audit.live_digest()], sort_keys=True, default=str).encode()).hexdigest()  # and every live slot inside a compacted range
  key = (audit.namespace, tenant_id, json.dumps(head, sort_keys=True, default=str), rows_key, len(invalid), identity)

  holes = []  # the slot a walk stopped at (a replica hole), set by `make`

  def make():
    head_seq, top = chain_top(audit, head, rows)
    mode = "full" if tenant_id is None else "tenant"
    holes.clear()
    gaps = {}
    items, slots = _walk(audit, top, tenant_id, gaps, holes)  # the walk first: a receipt past the hole is never read
    readable = [row for row in rows if not holes or row["seq_to"] < holes[0]]
    checks, anchors, unchecked = _cached(owner.__dict__.setdefault("_audit_chain_check_cache", {}), (*rows_key, holes[0] if holes else None), now, ttl,
                                         lambda: read_chain_checks(owner, readable, started),
                                         lambda value: value[1] == "checked")  # the one gate: only a read that proved every receipt is remembered
    extra, onchain = _cached(owner.__dict__.setdefault("_audit_onchain_cache", {}), rows_key, now, ttl,
                             lambda: read_onchain_extras(owner, audit.namespace, rows, started),
                             lambda value: value[1] != "not_checked")  # `partial` is the page cap: the same on every call
    result = audit_verify.verify_entries(
      items, chain_id=audit.namespace, mode=mode, checkpoints=rows, chain_checks=checks,
      head=head, top=top, invalid=len(invalid), slots=slots, gaps=gaps)
    result["checkpoints"] = [{**item, "anchor_status": row["status"]} for item, row in zip(result["checkpoints"], rows)]
    return {**result, "chain_id": audit.namespace, "anchors": anchors, "unchecked": unchecked, "factory_check": factory_check(owner, anchors),
            # RM-291 phase 8: on-chain checkpoints no local row accounts for are a finding, never a failure of `ok`. A tenant reader
            # is told how many, never which (the ranges are the deployment's).
            "onchain_scan": onchain, "onchain_unknown": len(extra),
            **({"onchain_extra": extra} if mode == "full" and extra else {}),
            "checked_at": datetime.now(timezone.utc).isoformat(),
            **({"head_seq": head_seq} if mode == "full" else {}),
            **({"anchors_note": anchors_note(rows)} if anchors == "not_checked" else {})}

  if head is None:
    return make()  # never cached, either way: the entry-1 probe must run on every call
  cache = owner.__dict__.setdefault("_audit_verify_cache", {})
  # A cached result stands only while every segment it stepped over or read can still be read: R1FS going away since
  # is an outage the key cannot see, so availability is checked first (one read per segment, once per store object).
  # Only when there is a result to stand: a replica hole is never cached, so no archive is read ahead of the walk.
  if key in cache and any(audit.removed_runs(record) and audit.segment_entries(record)[0] != "ok" for record in audit.segments()):
    cache.pop(key, None)
  due = any(row["status"] in ("submitted", "verified") and "tx_hash" in row for row in rows)

  def conclusive(value):  # with proof on, a failed or budget-capped chain read is retried on the next call, never remembered; a replica hole is re-read too, whatever else it found
    return not holes and value["status"] != "replica_incomplete" and not (config["PROOF"] == "enabled" and (value["anchors"] == "partial" or value["onchain_scan"] == "not_checked" or (due and value["anchors"] == "not_checked")))

  result = _cached(cache, key, now, ttl, make, conclusive)
  if result.get("unavailable_segments") or (result.get("break") or {}).get("kind") == "segment":
    cache.pop(key, None)  # an outage or a segment break is never remembered: the next call reads R1FS again
  return result
