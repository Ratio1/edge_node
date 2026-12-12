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
  fetched. Nothing is cached: every call reads the chain proofs fresh.
- The registry is read once per submitted or verified row, by the row's own `tx_hash`: the row names the configured
  registry and EVM chain, the receipt succeeded, the log is the configured registry's `AuditCheckpointAnchored`, its
  `attestor` is the row's attester, `seqFrom`, `seqTo`, `rootHash` and `chainIdHash` equal the row's, a `verified`
  row's block is the one it was verified in (`block_changed`) and is final (`confirmation_lost` when it is not; a row never verified is `not_final` until then; both are unproven, never a break), and the block is final by the sweep's rule
  (`engagement_anchor._final`: at or below the `finalized` block and the canonical hash at that height is the receipt's). Reading needs a reachable RPC on the node's chain and a usable configured registry;
  it needs no signing key. RM-291 phase 6: with the factory pinned (`FACTORY_ADDRESS`, `DEPLOYMENT_ID_HASH`) every row also needs the
  factory's `RegistryCreated` log for the registry, else it is `registry_not_created_by_factory`. A row is `verified` only when all of these hold; otherwise the status is the check
  that failed (`audit_verify`). Rows are read newest first under the sweep's time budget
  (`ANCHOR_BUDGET_SECONDS`, counted from the start of the RPC phase, the setup calls included); `anchors` says `checked`, `partial` (and `unchecked` how many rows were left) or
  `not_checked` (no usable RPC: "anchors not checked"). `factory_check` says `checked`, `skipped` (no pin, or no RPC read) or `invalid` (bad pin), so an unpinned node never reads as a clean factory check.
- RM-291 phase 8: the verifier also reads the registry's `AuditCheckpointAnchored` logs for the chain (`registry.audit_checkpoint_events`, paged and
  capped) and reports those no local row accounts for (`read_onchain_extras`: `onchain_scan`, `onchain_unknown`, and `onchain_extra` in full mode). It is a finding,
  never a change to `ok`; a failed or capped read is `not_checked` or `partial`, never "none".
- A call runs on the plugin's loop thread (naeural_core's FastAPI plugin calls an endpoint inline from its
  `_process`, the thread that also runs the sweep). It is therefore bounded: the segment reads have the time budget above,
  and the chain reads (receipts, then the event scan) share one RPC budget (`ANCHOR_BUDGET_SECONDS`) counted from the end
  of the local walk. A spent budget leaves the remaining checks unchecked (`partial`), never `ok`. The result says when it was
  made (`checked_at`).
"""
import json
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import requests

from ..tenancy import audit_verify
from ..tenancy.audit import validate_stored_shape
from ..tenancy.ports import AuditStoreError
from . import redmesh_registry as registry
from .audit_checkpoint import audit_message
from .config import get_attestation_config
from .engagement_anchor import _deep, _final, budget_check, chain_lookup

_monotonic = time.monotonic
_sleep = time.sleep
RATE_LIMIT_TRIES = 4  # one read, then three more after 1, 2 and 3 s
MAX_RPC_BODY_BYTES = 1024 * 1024  # a 2xx body past this is unavailable; it is never read further


class RpcUnavailable(Exception):
  """The chain could not answer: a non-2xx status (a redirect included), a body that is not a JSON-RPC answer, or a JSON-RPC error."""


class TransactionNotFound(Exception):
  """`eth_getTransactionReceipt` answered null: the chain knows no such transaction (the name `chain_lookup` reads)."""


class BlockNotFound(Exception):
  """`eth_getBlockByNumber` answered null."""


def _abort(stop, box):
  """End an exchange the caller stopped waiting for: the worker's next chunk sees `stop`, and the socket is shut down so a read blocked on
  a stalled body returns now (best effort: the connection object is urllib3's, so any failure here is ignored)."""
  stop.set()
  response = box.get("response")
  try:
    import socket
    response.raw._connection.sock.shutdown(socket.SHUT_RDWR)
  except Exception:
    pass
  try:
    response.close()
  except Exception:
    pass


def _exchange(url, body, timeout, deadline):
  """`(status, bytes)` of one POST that ends by the absolute `deadline` (`_monotonic`) whatever the server does. `requests` bounds only the wait
  for each socket read, so the exchange runs in a thread the caller stops waiting for at the deadline. The status is taken as soon as the headers
  arrive: a non-2xx never waits for its body. The body of a 2xx is read in chunks and ends at the deadline. Whatever ends the exchange early
  (`_abort`) closes it. A deadline that passes is `RpcUnavailable`, and so is an answer that arrives after it."""
  box, stop, headers, done = {}, threading.Event(), threading.Event(), threading.Event()

  def work():
    try:
      response = requests.post(url, json=body, timeout=timeout, allow_redirects=False, stream=True)
      box["response"], box["code"] = response, response.status_code
      headers.set()
      if 200 <= response.status_code < 300:
        chunks, size = [], 0
        for chunk in response.iter_content(chunk_size=65536):
          if stop.is_set() or _monotonic() >= deadline:
            return
          size += len(chunk)
          if size > MAX_RPC_BODY_BYTES:
            box["oversize"] = True
            return
          chunks.append(chunk)
        box["body"] = b"".join(chunks)
    except Exception as exc:
      box["error"] = exc
    finally:
      headers.set()
      done.set()
      try:
        if "response" in box:
          box["response"].close()
      except Exception:
        pass

  threading.Thread(target=work, daemon=True, name="audit-rpc-exchange").start()
  if not headers.wait(max(0.0, deadline - _monotonic())):
    _abort(stop, box)
    raise RpcUnavailable("deadline")
  if "error" in box:
    raise box["error"]
  status = box["code"]
  if not 200 <= status < 300:
    _abort(stop, box)
    return status, b""
  if not done.wait(max(0.0, deadline - _monotonic())) or "body" not in box or _monotonic() >= deadline:
    _abort(stop, box)
    if box.get("oversize"):
      raise RpcUnavailable("body too large")
    raise RpcUnavailable("deadline")
  return status, box["body"]


def _rpc_post(url, method, params, check, timeout):
  """THE chain read of the verify and export paths (RM-308): one JSON-RPC POST under the call's single wall-clock deadline.
  `check` (the budget's check) runs before every attempt and raises when the budget is spent; the request timeout is
  `min(timeout, seconds left)` and the whole exchange, body and decoding included, ends by the deadline (`_exchange`): an answer
  that comes later is unavailable. A redirect is never followed: a 3xx is unavailable. Only a 429 is tried again (after 1, 2, 3 s,
  and never past the time left); every other non-2xx is unavailable at once. A 2xx body over `MAX_RPC_BODY_BYTES` is unavailable, read no further.
  Budget contract: the call ends by its deadline plus at most one request timeout of overshoot (the endpoint is operator-configured
  infrastructure, so a sub-second slow close or JSON decode past the deadline is accepted). Reads only: nothing is posted twice that matters."""
  body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
  for attempt in range(1, RATE_LIMIT_TRIES + 1):
    left = check()
    deadline = _monotonic() + left
    status, content = _exchange(url, body, min(timeout, left), deadline)
    if status == 429 and attempt < RATE_LIMIT_TRIES:
      _sleep(min(attempt, check()))
      continue
    if not 200 <= status < 300:
      raise RpcUnavailable(f"status {status}")
    try:
      answer = json.loads(content)
    except ValueError:
      raise RpcUnavailable("not JSON") from None
    if _monotonic() >= deadline:
      raise RpcUnavailable("deadline")
    if not isinstance(answer, dict) or "error" in answer or "result" not in answer:
      raise RpcUnavailable("no result")
    return answer["result"]


def _number(value):
  return int(value, 16) if isinstance(value, str) else value


class _Eth:
  """The reads the verifier makes, over `_rpc_post`, answering what `registry` and `engagement_anchor` take from a web3 `eth`:
  quantities as ints, hashes and data as 0x text (`hex_hash`, `decode_event` and `_log_topics` take text)."""

  def __init__(self, url, check, timeout):
    self._url, self._check, self._timeout = url, check, timeout

  def _rpc(self, method, *params):
    return _rpc_post(self._url, method, list(params), self._check, self._timeout)

  @property
  def chain_id(self):
    return _number(self._rpc("eth_chainId"))

  @property
  def block_number(self):
    return _number(self._rpc("eth_blockNumber"))

  def get_code(self, address):
    return bytes.fromhex(self._rpc("eth_getCode", address, "latest")[2:])

  def call(self, tx):
    return bytes.fromhex(self._rpc("eth_call", tx, "latest")[2:])

  def get_logs(self, query):
    ends = {key: hex(query[key]) if isinstance(query[key], int) else query[key] for key in ("fromBlock", "toBlock")}
    logs = self._rpc("eth_getLogs", {**query, **ends})
    return [{**log, "blockNumber": _number(log["blockNumber"])} for log in logs]

  def get_block(self, ident):
    block = self._rpc("eth_getBlockByNumber", hex(ident) if isinstance(ident, int) else ident, False)
    if block is None:
      raise BlockNotFound()
    return {**block, **{key: _number(block[key]) for key in ("number", "timestamp") if key in block}}

  def get_transaction_receipt(self, tx_hash):
    receipt = self._rpc("eth_getTransactionReceipt", tx_hash)
    if receipt is None:
      raise TransactionNotFound()
    return {**receipt, "blockNumber": _number(receipt["blockNumber"]), "status": _number(receipt["status"]),
            "logs": [{**log, "blockNumber": _number(log["blockNumber"])} for log in receipt.get("logs") or []]}


def _open(owner, check, timeout):
  """The verifier's chain client: an object with `.eth`, no web3 provider and no middleware."""
  return SimpleNamespace(eth=_Eth(owner._attestation_rpc_url(), check, timeout))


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


def _final_claim_contradicted(chain, row):
  """An absent receipt proves a loss only against a row that itself claims final inclusion (`final` and `block_hash`): the
  finalized tag is past its block and the canonical block there has another hash or does not list the transaction. A row that
  never claimed final, or a block the chain does not yet answer for, proves nothing."""
  if not (row.get("final") is True and row.get("block_hash") and row.get("block") is not None):
    return False
  block = int(row["block"])
  if not _deep(chain, block):
    return False
  canonical = chain.w3.eth.get_block(block)
  if registry.hex_hash(canonical.get("hash")) is None:
    return False  # a block the node cannot name yet proves nothing
  listed = canonical.get("transactions")
  return registry.hex_hash(canonical["hash"]) != registry.hex_hash(row["block_hash"]) or (
    listed is not None and registry.hex_hash(row["tx_hash"]) not in {registry.hex_hash(item) for item in listed})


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
    return "no_receipt" if not _waiting(chain, row) and _final_claim_contradicted(chain, row) else "unavailable"
  block = int(receipt["blockNumber"])
  if not _final(chain, block, registry.hex_hash(receipt.get("blockHash"))):  # a reorg may still change a receipt in a block that is not final: nothing is judged against it, a moved one too
    return "confirmation_lost" if row["status"] == "verified" else "not_final"  # the sweep's rule: a verified row lost its finality
  if row["status"] == "verified" and row.get("block") is not None and block != row["block"]:
    return "block_changed"  # the sweep's rule: a verified receipt that moved, to a final block, is a lost confirmation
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
  return "verified"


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
  timeout = config["ANCHOR_RPC_TIMEOUT"]
  started = _monotonic() if started is None else started

  check_budget = budget_check(lambda: _monotonic(), started, config["ANCHOR_BUDGET_SECONDS"])

  try:
    if owner.get_attestation_status(check_registry=False)["state"] != "enabled":
      return {}, "not_checked", len(due)
    expected = owner._attestation_expected_chain_id()
    w3 = _open(owner, check_budget, timeout)
    ok, _ = registry.check_registry(w3, config["REGISTRY_ADDRESS"], expected)
    if not ok:
      return {}, "not_checked", len(due)
    named, why = registry.check_factory(w3, config)  # RM-291 phase 6: every row fails when the pinned factory does not name the registry
    if not named:
      return {row["seq_to"] if key is None else key(row): why for row in due}, "checked", 0
  except Exception as exc:
    owner.P(f"[AUDIT-VERIFY] chain setup failed: {type(exc).__name__}", color='y')  # the type only: an RPC error text may carry the endpoint
    return {}, "not_checked", len(due)
  def role(address):
    return bool(registry._call(w3, config["REGISTRY_ADDRESS"], "attestors", [address])[0])  # a failure leaves the row unchecked

  role = role if attestor_role else None
  chain = SimpleNamespace(w3=w3, config=config, expected_chain_id=expected, attestor_role=role)
  checks = {}
  for row in reversed(due):  # newest first: the rows beyond the budget are the oldest
    try:
      checks[key(row) if key else row["seq_to"]] = _check_row(chain, row)
    except Exception as exc:
      owner.P(f"[AUDIT-VERIFY] receipt read stopped: {type(exc).__name__}", color='y')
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
  timeout = config["ANCHOR_RPC_TIMEOUT"]
  started = _monotonic() if started is None else started
  check_budget = budget_check(lambda: _monotonic(), started, config["ANCHOR_BUDGET_SECONDS"])
  try:
    if owner.get_attestation_status(check_registry=False)["state"] != "enabled":
      return [], "not_checked"
    expected = owner._attestation_expected_chain_id()
    w3 = _open(owner, check_budget, timeout)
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


def anchors_note(rows, owner=None):
  """Why `anchors` is `not_checked`, for a caller to show. A node on no chain (`EE_VPN_IMPL`: network `VPN`) cannot read a receipt at all;
  that is node configuration, so only the deployment side gets it: a tenant caller passes `owner=None`."""
  if not any(row["status"] in ("submitted", "verified") and "tx_hash" in row for row in rows):
    return "no checkpoint has been submitted to the registry yet"
  try:
    no_chain = owner is not None and owner._attestation_expected_chain_id() is None
  except Exception:
    no_chain = False
  # The ranges listed as unavailable are submitted checkpoints whose receipts cannot be read here, not archived segments; the reply's
  # `segment_unavailable` reason (the schema's only one for them) is shown as sent, so this note is where the reader learns the cause.
  return ("this node has no chain access (VPN mode): the listed ranges are anchored checkpoints that cannot be proven here, "
          "not archived segments, and retrying will not help" if no_chain else "anchors not checked")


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


def _walk(audit, top, tenant_id, gaps=None, holes=None, budget=None, capped=None):
  """`(items, slots)`: the stored entries `1..top` as the verifier takes them, in slot order. The walk STOPS at the first
  empty slot (a replica hole): nothing after it is read, and the verifier reports the first missing slot. A compacted entry
  comes through `raw_entry` from its segment. `gaps` (a dict the walk fills, `_record_gaps`): a compacted segment is read only when the
  walk reaches its first slot, so a hole before it keeps its archive unread; the range of a segment that cannot be read is
  not walked, and the verifier steps over it. In a tenant walk an entry that is not the caller's is projected to
  `{seq, body_hash, entry_hash, prev_hash}`. `holes` (a list the walk fills): the slot it stopped at.
  `budget` (`(max_entries, seconds)`, the Demo session chain): the walk stops BEFORE reading the slot that would pass either limit and
  puts that slot in `capped`; the verifier reports the rest as `unwalked_ranges` (`partial`), never as read."""
  started = _monotonic() if budget is not None else 0  # the clock is read only for a budgeted walk
  pending = [] if gaps is None else sorted((record for record in audit.segments() if record["seq_from"] <= top), key=lambda record: record["seq_from"])
  gaps = {} if gaps is None else gaps
  items, slots = [], []
  seq = 0
  while seq < top:
    seq += 1
    if budget is not None and (len(items) >= budget[0] or _monotonic() - started >= budget[1]):
      capped.append(seq)
      break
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


def chain_top(audit, head, rows):
  """`(head_seq, top)`: the head pointer's seq (0 when its shape is not a head) and the highest seq the store claims, the
  head or the last valid checkpoint's `seq_to`. A missing head is not an empty chain when entry 1 exists. The one rule of
  the verifier and of an export: `head is None and top > 0` is `head_missing`, `head_seq < top` is `head_behind`."""
  head_seq = head["seq"] if isinstance(head, dict) and type(head.get("seq")) is int and head["seq"] >= 1 else 0
  top = max([head_seq] + [row["seq_to"] for row in rows])
  if head is None and top == 0 and audit.raw_entry(1) is not None:
    top = 1
  return head_seq, top


def verify_chain(owner, store, audit, *, tenant_id=None, walk_budget=None):
  """Re-walk the stored deployment chain against its checkpoints (`audit_verify.verify_entries`).

  Without `tenant_id` this is the full check: every entry is recomputed. With one it is the tenant-export check: the
  tenant's entries are recomputed, every other entry is taken as `(seq, body_hash, entry_hash)`, and the counts are
  those of the tenant's own entries. The registry's record of each submitted checkpoint is read.
  `walk_budget` is `(max_entries, seconds)` for a chain that stays whole in CStore (the Demo session chain): past either limit the rest of the
  chain is `not_checked` (`unwalked_ranges`, `partial`), never `ok`. Without it the walk is unbounded (the Live chain compacts into segments).
  A failure of the local store raises (the caller answers 503); an unreachable chain does not.
  """
  # simplicity: the whole chain is still read and hashed per call on the plugin loop thread.
  # Since RM-291 phase 5 the compacted part comes from R1FS, one document read per segment per call (500 entries by default)
  # and not one CStore read per entry; the CStore tail stays one read per entry. A cold walk of 10,000 entries took 0.3 s in
  # the test harness (in-memory CStore, tenant-less full mode; real CStore and R1FS reads add to it);
  # revisit when a deployment's chain outgrows a request (about 100 segments) or the walk shows in the loop's latency.
  audit.read_budget = get_attestation_config(owner)["ANCHOR_BUDGET_SECONDS"]  # the segment reads share the request budget
  head = audit.raw_head()
  rows_by_ids, invalid = store.list_audit_checkpoints(audit.namespace)
  rows = list(rows_by_ids.values())
  head_seq, top = chain_top(audit, head, rows)
  mode = "full" if tenant_id is None else "tenant"
  holes = []  # the slot the walk stopped at (a replica hole)
  gaps = {}
  capped = []  # the slot a budgeted walk stopped before
  items, slots = _walk(audit, top, tenant_id, gaps, holes, walk_budget, capped)  # the walk first: a receipt past a hole is never read
  readable = [row for row in rows if (not holes or row["seq_to"] < holes[0]) and (not capped or row["seq_to"] < capped[0])]
  # Nothing is cached: every call reads the chain fresh. The RPC budget (receipts, then the event scan) counts from here, after
  # the local walk, so a slow walk cannot starve a healthy RPC; a spent budget leaves the rest unchecked (`partial`), never `ok`.
  rpc_started = _monotonic()
  checks, anchors, unchecked = read_chain_checks(owner, readable, rpc_started)
  extra, onchain = read_onchain_extras(owner, audit.namespace, rows, rpc_started)
  result = audit_verify.verify_entries(
    items, chain_id=audit.namespace, mode=mode, checkpoints=rows, chain_checks=checks,
    head=head, top=top, invalid=len(invalid), slots=slots, gaps=gaps,
    **({"walked_to": capped[0] - 1} if capped else {}))
  result["checkpoints"] = [{**item, "anchor_status": row["status"]} for item, row in zip(result["checkpoints"], rows)]
  return {**result, "chain_id": audit.namespace, "anchors": anchors, "unchecked": unchecked, "factory_check": factory_check(owner, anchors),
          # RM-291 phase 8: on-chain checkpoints no local row accounts for are a finding, never a failure of `ok`. A tenant reader
          # is told how many, never which (the ranges are the deployment's).
          "onchain_scan": onchain, "onchain_unknown": len(extra),
          **({"onchain_extra": extra} if mode == "full" and extra else {}),
          "checked_at": datetime.now(timezone.utc).isoformat(),
          **({"head_seq": head_seq} if mode == "full" else {}),
          **({"anchors_note": anchors_note(rows, owner if mode == "full" else None)} if anchors == "not_checked" else {})}
