"""RM-313 Thin V2 (design 14): the event types the chain service sends, one descriptor each.

A descriptor says what one kind of record is: which contract and function carry it, how many go in one transaction, how a payload
becomes a content hash, and how the service reads the chain back to decide "recorded". Adding a type is one descriptor passed to
`register`; the service core (`chain_service.py`) does not change.

The V1 writes (`jobStarted`, `testCompleted`, `anchorAuditCheckpoint`, `anchorEngagement`, `revokeEngagement`) are described in the
design only. They carry a node-key signature, keep their own state and have their own tests, so no V1 write moves behind the
service in Thin V2.
"""
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from . import audit_chainref
from . import redmesh_registry as registry

MAX_BATCH = 64  # `AuditRecordLog.MAX_HASHES`: the contract refuses a longer array
EVENT_PAGE_BLOCKS = registry.AUDIT_EVENT_PAGE_BLOCKS  # the first `eth_getLogs` range; it shrinks where the provider caps it
EVENT_MAX_CALLS = 24  # one log search makes at most this many `eth_getLogs` calls (paging and shrinking together): it is bounded
LOGS_REFUSED_SECONDS = 3600.0  # a provider that refused even a one-block range is not asked for logs again for this long
AUDIT_BATCH = MAX_BATCH  # hashes of one audit_entry transaction: the contract maximum (about 25.6k gas each, 1.65M for 64: far below a block's gas limit)
_HASH = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class EventType:
  """One record kind of the chain service. `contract` is the `ATTESTATION` key that holds the contract address."""
  name: str
  contract: str
  function: str
  batch: int  # most items in one transaction; the service never sends more than `MAX_BATCH`
  build: Callable  # (payload) -> (content_hash: 64 lowercase hex, row fields): the row keeps the fields beside its own state
  item: Callable  # (row) -> the item this row adds to the call
  batch_args: Callable  # (items) -> the call's arguments
  read_back: Callable  # (w3, address, content_hash, tag) -> chain time in seconds, or None when the chain does not hold it at `tag`
  find_event: Callable  # (w3, address, content_hash, from_block) -> {"tx_hash", "block"} of the first event, or None
  author: Callable = lambda payload: None  # (payload) -> the node that must enqueue it (None: any node)
  on_new: Optional[Callable] = None  # (refs, payload): once for a payload that gets a new row
  check: Optional[Callable] = None  # (env, row, now, immediate=False) -> (row updates, done): an own check beside the settle step
  ready: Callable = lambda row: True  # (row) -> whether a `stored` row may be sent now (the audit entry waits for its trail check)


EVENTS = {}


def register(event_type):
  """Add (or replace) a descriptor. The name is the first half of every row field, so it holds no colon."""
  if ":" in event_type.name or not event_type.name:
    raise ValueError("an event type name has no colon")
  if not 1 <= event_type.batch <= MAX_BATCH:
    raise ValueError("an event type batch is 1 to the contract maximum")
  EVENTS[event_type.name] = event_type
  return event_type


def get(name):
  return EVENTS.get(name)


# --- audit_entry: AuditRecordLog.record(bytes32[]), read back with recordedAt ------------------------------------------------

def _audit_build(entry):
  content_hash = entry.get("entry_hash") if isinstance(entry, dict) else None
  if not isinstance(content_hash, str) or not _HASH.fullmatch(content_hash):
    raise ValueError("an audit entry has a V1 entry_hash")
  return content_hash, audit_chainref.entry_row_fields(entry)


def _audit_read_back(w3, address, content_hash, tag):
  return registry.recorded_at(w3, address, bytes.fromhex(content_hash), tag) or None


_LOG_RANGE = {}  # contract address -> {"size": blocks a call may span (the last size that worked), "refused_until": monotonic time}
_LOG_RANGE_LOCK = threading.Lock()


def _range_error(exc):
  """Whether a provider answer to `eth_getLogs` means "this range or answer is too big" (or the method is refused): a JSON-RPC error, or
  HTTP 400, 413 or 422. An outage (timeout, refused connection, 5xx, 429) is not a range problem and is not matched."""
  from .chain_service import RpcError, RpcUnavailable
  return isinstance(exc, RpcError) or (isinstance(exc, RpcUnavailable) and getattr(exc, "status", None) in (400, 413, 422))


def _audit_find_event(w3, address, content_hash, from_block):
  """The first `Recorded` log of the hash, from `from_block` to the head, or None. This is the last resort for the transaction link of a
  row (the receipts come first and cost no log scan). A provider caps the range of `eth_getLogs` at its own size: on a range error the
  span is halved down to one block and the size that worked is kept per contract; one that refuses even one block is not asked again for
  `LOGS_REFUSED_SECONDS`, and the answer is None (never an error: the row settles with no link). The search makes at most
  `EVENT_MAX_CALLS` calls."""
  topics = ["0x" + registry.event_topic("Recorded").hex(), "0x" + content_hash]
  key = address.lower()
  with _LOG_RANGE_LOCK:
    memory = _LOG_RANGE.setdefault(key, {"size": EVENT_PAGE_BLOCKS, "refused_until": 0.0})
    if time.monotonic() < memory["refused_until"]:
      return None
    size = memory["size"]
  head, start, calls = int(w3.eth.block_number), int(from_block), 0
  while start <= head and calls < EVENT_MAX_CALLS:
    calls += 1
    end = min(head, start + size - 1)
    try:
      logs = w3.eth.get_logs({"address": address, "fromBlock": start, "toBlock": end, "topics": topics})
    except Exception as exc:
      if not _range_error(exc):
        raise
      if size == 1:
        with _LOG_RANGE_LOCK:
          memory["refused_until"] = time.monotonic() + LOGS_REFUSED_SECONDS
        return None
      size = max(1, size // 2)
      with _LOG_RANGE_LOCK:
        memory["size"] = size
      continue
    for log in logs:
      if str(log["address"]).lower() == key and not log.get("removed"):
        return {"tx_hash": registry._tx_hash_hex(log["transactionHash"]), "block": int(log["blockNumber"])}
    start = end + 1
  return None


def _audit_check(env, row, now, immediate=False):
  return audit_chainref.check_row(env.audit_store(), env.refs, row, now, immediate)


AUDIT_ENTRY = register(EventType(
  name=audit_chainref.EVENT_TYPE, contract="RECORD_LOG_ADDRESS", function="record", batch=AUDIT_BATCH,
  build=_audit_build, item=lambda row: bytes.fromhex(row["content_hash"]), batch_args=lambda items: [list(items)],
  read_back=_audit_read_back, find_event=_audit_find_event,
  author=lambda entry: entry.get("node"),  # `node` is in the entry hash: only the author node sends it
  on_new=lambda refs, entry: refs.ensure_start(entry["seq"]),
  check=_audit_check,
  ready=lambda row: row.get("confirmed") is True))  # a hash goes out only after the trail check has seen its entry
