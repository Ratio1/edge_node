"""RM-313 Thin V2 (design 14, 15): the chain service. One module owns the chain work of the audit record log.

What it keeps inside: the configuration and its start-up checks, the RPC client with a timeout on every call and a budget for one
tick, the wallet and signing, nonce, fee estimate and fee cap, sending, receipts and finality reads, retries with backoff and the
chain status. Nothing else builds its transactions or reads its key. The signing key comes only from
`get_attestation_config(owner)["PRIVATE_KEY"]` (the runtime-injected secret); it is a local of the sending step, never an
attribute, a log line, a status or a row.

Rules the code below keeps:
- No audited action waits for the chain. `enqueue` writes a row and returns; nothing in this module raises into its caller.
- A row is `sent` only after the broadcast answered (a hash, or "already known"); `recorded` only from the contract read at
  `FINALITY_TAG` (`EventType.read_back`), never from a receipt alone; `failed` for a reverted receipt or after `MAX_RESENDS`
  resends (backoff `BACKOFF_SECONDS`). A rejected broadcast leaves the row `stored`.
- One transaction per node per tick, at most `EventType.batch` items, oldest row first. The tick of a node runs at a fixed phase
  derived from its address (`jitter_ms`), so nodes sharing the wallet do not all read the same pending nonce at once. "Nonce too
  low", "already known" and "replacement underpriced" are a plain retry at the next tick.
- Every error is recorded by its code and exception type only, never with the endpoint or the key (the RPC host can be a
  secret, and an HTTP error text can carry it).
- No chain id is refused. The one configuration check is `CHAIN_ID` against the id the RPC reports.
- The V1 chain writes (jobs, checkpoints, engagement anchors) do not move here; they share `redmesh_registry` and the budgeted
  client only.

simplicity: every open row of the node is read once per tick and a JSON-RPC answer is read whole; revisit when a node holds more than
a few hundred open rows or an RPC endpoint returns bodies of megabytes.
"""
import hashlib
import threading
import time
from types import SimpleNamespace

import requests

from . import chain_events
from . import redmesh_registry as registry
from .audit_chainref import ChainRefs
from .config import get_attestation_config
from ..tenancy import tenancy_namespace
from ..tenancy.ports import AuditStoreError

MIN_RPC_SECONDS = 1.0  # a call is never started with less budget than this left, and never given a shorter timeout
TICK_BUDGET_SECONDS = 20.0  # what the RPC calls of one tick may take together
STARTUP_RECHECK_SECONDS = 600.0  # a failed configuration check is run again after this long
STATUS_REFRESH_SECONDS = 300.0  # an unchanged chain status is written again after this long
BACKOFF_SECONDS = (120.0, 240.0, 480.0, 960.0, 1920.0)  # the wait before resend 1 to 5 of a row with no receipt
MAX_RESENDS = len(BACKOFF_SECONDS)
JITTER_MS = 5000
POLL_SECONDS = 2.0  # `record_now` asks for the receipt this often
LOOKUP_WAIT_SECONDS = 30.0  # a broadcast whose answer was lost is looked up, and sent again only when the node still does not know it after this long
_FUNDS = ("insufficient_funds", "over_cost_cap", "wrong_chain", "l1_fee_unavailable")  # V1 codes `RegistryError` carries
_RETRY_AT_NEXT_TICK = ("nonce too low", "replacement transaction underpriced", "replacement underpriced", "underpriced")
_KNOWN = ("already known", "known transaction")


# --- the budgeted client (moved here from the engagement anchor sweep, which imports it back) ---------------------------------

class _BudgetSpent(Exception):
  """The sweep's time budget ran out; raised before the next RPC of a row."""
  propagate = True  # a block-time read must not take it for a block the RPC does not serve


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


# --- the RPC client ----------------------------------------------------------------------------------------------------------

class RpcError(Exception):
  """The node answered with a JSON-RPC error. `str()` is the node's own text (matched here, never logged); `data` is the revert data."""

  def __init__(self, code, message, data=None):
    super().__init__(message)
    self.code, self.data = code, data


class RpcUnavailable(Exception):
  """A non-2xx status, or a body that is not a JSON-RPC answer."""


class HttpRpcClient:
  """`request(method, params, timeout)` over HTTP JSON-RPC. The timeout bounds each wait of the socket; a redirect is not followed."""

  def __init__(self, url):
    self._url = url

  def request(self, method, params, timeout):
    answer = requests.post(self._url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                           timeout=timeout, allow_redirects=False)
    if not 200 <= answer.status_code < 300:
      raise RpcUnavailable("status") from None
    try:
      data = answer.json()
    except ValueError:
      raise RpcUnavailable("not JSON") from None
    if not isinstance(data, dict):
      raise RpcUnavailable("no result")
    error = data.get("error")
    if error is not None:
      error = error if isinstance(error, dict) else {}
      raise RpcError(error.get("code"), str(error.get("message") or ""), error.get("data"))
    if "result" not in data:
      raise RpcUnavailable("no result")
    return data["result"]


def _hex_fields(tx):
  return {key: (hex(value) if isinstance(value, int) else value) for key, value in tx.items()}


def _number(value):
  return int(value, 16) if isinstance(value, str) else value


class _RpcEth:
  """The `w3.eth` the registry library takes, over a client: quantities as ints, data as bytes, every call with the current timeout."""

  def __init__(self, client, kwargs):
    self._client, self._kwargs = client, kwargs

  def _r(self, method, *params):
    return self._client.request(method, list(params), self._kwargs["timeout"])

  @property
  def chain_id(self):
    return _number(self._r("eth_chainId"))

  @property
  def block_number(self):
    return _number(self._r("eth_blockNumber"))

  @property
  def gas_price(self):
    return _number(self._r("eth_gasPrice"))

  def get_transaction_count(self, address, block="pending"):
    return _number(self._r("eth_getTransactionCount", address, block))

  def estimate_gas(self, tx):
    return _number(self._r("eth_estimateGas", _hex_fields(tx)))

  def get_balance(self, address):
    return _number(self._r("eth_getBalance", address, "latest"))

  def get_code(self, address):
    return bytes.fromhex(self._r("eth_getCode", address, "latest")[2:])

  def call(self, tx, block="latest"):
    return bytes.fromhex(self._r("eth_call", _hex_fields(tx), block)[2:])

  def send_raw_transaction(self, raw):
    return self._r("eth_sendRawTransaction", "0x" + bytes(raw).hex())

  def get_transaction(self, tx_hash):
    return self._r("eth_getTransactionByHash", tx_hash)

  def get_transaction_receipt(self, tx_hash):
    receipt = self._r("eth_getTransactionReceipt", tx_hash)
    if receipt is None:
      return None
    return {**receipt, "status": _number(receipt.get("status")), "blockNumber": _number(receipt.get("blockNumber"))}

  def get_logs(self, query):
    ends = {key: hex(query[key]) if isinstance(query[key], int) else query[key] for key in ("fromBlock", "toBlock")}
    return [{**log, "blockNumber": _number(log["blockNumber"])} for log in self._r("eth_getLogs", {**query, **ends})]

  def get_block(self, ident):
    return self._r("eth_getBlockByNumber", hex(ident) if isinstance(ident, int) else ident, False)


class RpcW3:
  """A web3-shaped object over an RPC client, with its timeout where `_BudgetedWeb3` looks for it."""

  def __init__(self, client, timeout):
    self.provider = SimpleNamespace(_request_kwargs={"timeout": float(timeout)})
    self.eth = _RpcEth(client, self.provider._request_kwargs)


# --- helpers -------------------------------------------------------------------------------------------------------------------

def jitter_ms(address):
  """The node's fixed offset inside a tick, 0 to 4999 ms, from its address."""
  return int(hashlib.sha256(str(address).encode("utf-8")).hexdigest(), 16) % JITTER_MS


def _code_of(exc):
  """The chain status code of an exception (design 5 step 4): what went wrong, never its text."""
  if isinstance(exc, registry.RegistryError):
    return exc.name if exc.name in _FUNDS else "reverted"
  if isinstance(exc, RpcError) and "insufficient funds" in str(exc).lower():
    return "insufficient_funds"
  return "rpc_unavailable"


def _message(exc):
  return str(exc).lower()


class ChainService:
  """The chain service of one node. Built lazily by `service(owner)`; the rows are durable, so the object holds only caches."""

  def __init__(self, owner, client=None):
    self.owner, self._client = owner, client
    self.passed = False  # the start-up checks have passed
    self.state = "starting"  # `ok`, or the code of the failed start-up check
    self.next_check = 0.0
    self.sender_ok = None
    self.funds = None
    self.last_error = None  # {code, time, node}
    self._written = (None, float("-inf"))  # (code, time) of the last chain status write
    self._logged = None
    self._slot = None
    self._error = None
    self._lock = threading.Lock()  # held by whoever signs and sends: the tick, or `record_now`; the nonce is read and used under it
    self._pause = time.sleep  # tests replace these two to run a wait without waiting
    self._mono = time.monotonic

  # -- small things --

  def _now(self):
    clock = getattr(self.owner, "time", None)
    return float(clock()) if callable(clock) else time.time()

  def _refs(self):
    namespace = tenancy_namespace(self.owner)
    if namespace is None:
      raise AuditStoreError("Chain reference namespace unavailable")
    return ChainRefs(self.owner, namespace)

  def audit_store(self):
    return self.owner._audit_store()

  @property
  def refs(self):
    return self._refs()

  def _log(self, text):
    try:
      self.owner.P(f"[CHAIN] {text}", color='y')
    except Exception:
      pass

  def _w3(self, cfg, started, budget=TICK_BUDGET_SECONDS):
    client = self._client
    if client is None:
      url = cfg["RPC_URL"] or self.owner._attestation_rpc_url()
      client = HttpRpcClient(url)
    return _BudgetedWeb3(RpcW3(client, cfg["RPC_TIMEOUT_SECONDS"]), budget_check(time.monotonic, started, budget))

  def _note(self, code, now):
    """Keep the node's last chain error (`None` clears it): in memory for `health`, and in CStore for the page banner. Written when the
    code changes and every `STATUS_REFRESH_SECONDS`; a node that never failed writes nothing."""
    node = getattr(self.owner, "ee_addr", None)
    self.last_error = {"code": code, "time": now, "node": node} if code else None
    if code != self._logged:
      self._logged = code
      self._log(f"{code or 'recovered'}.")
    if code is None and self._written[0] is None:
      return
    if code == self._written[0] and now - self._written[1] < STATUS_REFRESH_SECONDS:
      return
    try:
      self.refs.put_status(node, {"code": code, "time": now, "node": node})
      self._written = (code, now)
    except Exception as exc:
      self._log(f"chain status not written ({type(exc).__name__}).")

  # -- the interface --

  def enqueue(self, event_type, payload):
    cfg = get_attestation_config(self.owner)
    if not cfg["RECORDING"]:
      return {"state": "off", "ref": None}
    event = chain_events.get(event_type)
    if event is None:
      raise KeyError("unknown event type")
    content_hash, fields = event.build(payload)
    ref = f"{event_type}:{content_hash}"
    if event.author(payload) not in (None, getattr(self.owner, "ee_addr", None)):
      return {"state": "not_author", "ref": ref}  # another node sends it: no row of ours
    refs = self.refs
    if event.on_new is not None and refs.get(ref) is None:
      event.on_new(refs, payload)
    return {"state": refs.ensure_row(event_type, content_hash, fields, self._now())["state"], "ref": ref}

  def status(self, ref):
    row = self.refs.get(ref)
    if not isinstance(row, dict):
      return None
    keys = ("state", "tx_hash", "block", "chain_time", "in_trail", "attempts", "resends", "stored_at", "sent_at", "recorded_seen_at", "reason")
    return {"ref": ref, **{key: row.get(key) for key in keys}}

  def health(self):
    cfg = get_attestation_config(self.owner)
    configured = cfg["RECORDING"]
    return {"configured": configured,
            "state": self.state if configured else "not_configured",
            "chain_id": cfg["CHAIN_ID"] or None,
            "contract": cfg["RECORD_LOG_ADDRESS"] or None,
            "sender_ok": self.sender_ok, "funds": self.funds,
            "last_error": dict(self.last_error) if self.last_error else None,
            "finality_tag": cfg["FINALITY_TAG"],
            "explorer_tx_url": cfg["EXPLORER_TX_URL"] or None}

  def check(self, event_type, content_hash):
    """The detail chain check of one record: one read at `FINALITY_TAG`. `("confirmed", chain_time)`, `("not_found", None)` or
    `("unavailable", None)` (recording off, no answer): never "ok" from a read that did not happen. Never raises."""
    try:
      cfg = get_attestation_config(self.owner)
      if not cfg["RECORDING"]:
        return "unavailable", None
      event = chain_events.get(event_type)
      w3 = self._w3(cfg, time.monotonic())
      found = event.read_back(w3, cfg[event.contract], content_hash, cfg["FINALITY_TAG"])
      return ("confirmed", int(found)) if found else ("not_found", None)
    except Exception:
      return "unavailable", None

  def requeue(self, ref):
    """A `failed` row goes back to `stored` with its resend count reset (the retry of a job whose record failed). Any other row is left
    as it is. Returns `{state, ref}`, or None when there is no such row."""
    refs = self.refs
    row = refs.get(ref)
    if not isinstance(row, dict):
      return None
    if row.get("state") == "failed":
      row = refs.apply(ref, row, {"state": "stored", "resends": 0, "attempts": 0, "tx_hash": None, "signed_tx": None, "signed_at": None,
                                  "first_sent_block": None, "sent_at": None}, False)
      refs.add_open(ref, self._now())
    return {"state": row["state"], "ref": ref}

  def record_now(self, event_type, payload, timeout=120):
    """The one call that waits for the chain (the launch gate, design 17). It works on the row `enqueue` makes, so there is one row, one
    transaction and one nonce path. A mined receipt with status 1 for a hash the contract holds is `ok` (no finality is awaited: the sweep
    moves the row to `recorded` later). Up to `RETRIES` attempts of `timeout` seconds: a resend is safe because the contract skips a known
    hash. Returns `{ok, state, tx_hash, reason}`; never raises. Reasons: `reverted`, `timeout`, `rpc_error`, a start-up check code
    (`not_configured`, `chain_id_mismatch`, `no_code`, `sender_mismatch`, `insufficient_funds`, `finality_tag_unsupported`) or a fee code."""
    try:
      cfg = get_attestation_config(self.owner)
      if not cfg["RECORDING"]:
        return {"ok": False, "reason": "not_configured"}
      queued = self.enqueue(event_type, payload)
      if queued["state"] in ("off", "not_author", "unqueued"):
        return {"ok": False, "reason": "not_configured" if queued["state"] == "off" else queued["state"]}
    except Exception:
      return {"ok": False, "reason": "unqueued"}
    try:
      if not self._lock.acquire(timeout=timeout):
        return {"ok": False, "reason": "timeout"}
    except Exception:
      return {"ok": False, "reason": "timeout"}
    try:
      return self._record_locked(cfg, chain_events.get(event_type), queued["ref"], timeout)
    except _BudgetSpent:
      return {"ok": False, "reason": "timeout"}
    except Exception as exc:
      code = _code_of(exc)
      self._note(code, self._now())
      return {"ok": False, "reason": code if code in _FUNDS or code == "reverted" else "rpc_error"}
    finally:
      self._lock.release()

  def _record_locked(self, cfg, event, ref, timeout):
    retries = max(int(cfg["RETRIES"] or 1), 1)
    started = time.monotonic()
    w3 = self._w3(cfg, started, budget=timeout * retries + TICK_BUDGET_SECONDS)
    refs = self.refs
    if not self.passed:  # a gate does not wait for the 10-minute recheck: it asks now
      code = self._run_checks(w3, cfg)
      if code:
        self.state, self.next_check = code, self._now() + STARTUP_RECHECK_SECONDS
        self._note(code, self._now())
        return {"ok": False, "reason": code}
      self.passed, self.state = True, "ok"
    last = "timeout"
    for attempt in range(retries):
      row = refs.get(ref)
      if not isinstance(row, dict) or row.get("state") == "failed":
        return {"ok": False, "reason": "reverted"}
      if row["state"] == "recorded":
        return {"ok": True, "state": "recorded", "tx_hash": row.get("tx_hash")}
      now = self._now()
      if row["state"] == "stored" or attempt > 0:
        if row["state"] == "stored" and row.get("signed_tx") and w3.eth.get_transaction(row["signed_tx"]):
          row = refs.apply(ref, row, {"state": "sent", "tx_hash": row["signed_tx"], "sent_at": now, "attempts": row.get("attempts", 0) + 1}, False)
        else:
          if self._broadcast(w3, cfg, refs, {ref: row}, event, [(ref, row)], now) is None:
            last = "rpc_error"
            continue  # another node took the nonce: sign again with a fresh one
          row = refs.get(ref)
      receipt = self._wait(w3, row["tx_hash"], timeout)
      if receipt is None:
        last = "timeout"
        continue
      if receipt.get("status") != 1:
        refs.apply(ref, row, {"state": "failed", "reason": "reverted"}, event.check is None)
        self._note("reverted", self._now())
        return {"ok": False, "reason": "reverted", "tx_hash": row["tx_hash"]}
      if event.read_back(w3, cfg[event.contract], row["content_hash"], "latest"):
        return {"ok": True, "state": "sent", "tx_hash": row["tx_hash"]}
      last = "rpc_error"  # a status-1 receipt and no record: nothing was recorded
    return {"ok": False, "reason": last, **({"tx_hash": refs.get(ref).get("tx_hash")} if last == "timeout" else {})}

  def _wait(self, w3, tx_hash, timeout):
    """The receipt of `tx_hash`, polled until `timeout` seconds have passed; None when it did not come."""
    end = self._mono() + timeout
    while True:
      receipt = w3.eth.get_transaction_receipt(tx_hash)
      if receipt is not None:
        return receipt
      if self._mono() >= end:
        return None
      self._pause(POLL_SECONDS)

  def tick_if_due(self):
    """One tick per `TICK_SECONDS`, at this node's phase. Returns the tick's summary, or None when it is not due or recording is off."""
    cfg = get_attestation_config(self.owner)
    if not cfg["RECORDING"]:
      return None
    now = self._now()
    tick = cfg["TICK_SECONDS"]
    phase = (jitter_ms(self.owner.ee_addr) / 1000.0) % tick
    slot = int((now - phase) // tick)
    if slot == self._slot:
      return None
    self._slot = slot
    return self.tick(now)

  def close(self):
    self._client = None

  # -- one tick --

  def tick(self, now):
    """The steps of design 5 in order: trail checks (local), the start-up checks, settle, send. Never raises."""
    summary = {"settled": 0, "sent": 0, "failed": 0}
    if not self._lock.acquire(blocking=False):
      return summary  # a `record_now` holds the send path: this tick is skipped, never raced
    try:
      return self._tick(now, summary)
    finally:
      self._lock.release()

  def _tick(self, now, summary):
    started = time.monotonic()
    try:
      cfg = get_attestation_config(self.owner)
      refs = self.refs
      rows = self._load(refs)
      rows = self._checks(refs, rows, now)
      self._error = None  # the code of this tick's last failure; `_note` keeps it for `health` and the page banner
      try:
        w3 = self._w3(cfg, started)
        if not self._startup(w3, cfg, now):
          return summary
        awaiting = self._settle(w3, cfg, refs, rows, now, summary)
        self._send(w3, cfg, refs, rows, awaiting, now, summary)
      except _BudgetSpent:
        pass
      except Exception as exc:
        self._error = _code_of(exc)
      self._note(self._error, now)
    except Exception as exc:
      self._log(f"tick failed ({type(exc).__name__}).")
    return summary

  def _load(self, refs):
    """The open rows of this node, oldest first, as `{field: row}`. An open field with no row is dropped."""
    rows = {}
    for field in refs.open_fields():
      row = refs.get(field)
      if isinstance(row, dict) and chain_events.get(row.get("event_type")) is not None:
        rows[field] = row
      elif row is None:
        refs.drop_open(field)
    return dict(sorted(rows.items(), key=lambda item: (item[1].get("stored_at", 0), item[0])))

  def _checks(self, refs, rows, now):
    """Step 1: the own check of each type (the trail check of an audit entry). A row it finishes leaves the list."""
    for field, row in list(rows.items()):
      event = chain_events.get(row["event_type"])
      if event.check is None:
        continue
      try:
        updates, done = event.check(self, row, now)
        row = refs.apply(field, row, updates, done)
      except Exception as exc:
        self._log(f"check not run ({type(exc).__name__}).")
        continue
      if done:
        del rows[field]
      else:
        rows[field] = row
    return rows

  def _startup(self, w3, cfg, now):
    """The configuration checks of design 14, on first use and every `STARTUP_RECHECK_SECONDS` until they pass. A chain that cannot
    be reached is not a configuration failure: it is tried again at the next tick."""
    if self.passed:
      return True
    if now < self.next_check:
      return False
    try:
      code = self._run_checks(w3, cfg)
    except _BudgetSpent:
      raise
    except Exception:
      self.state = "rpc_unavailable"
      raise
    if code:
      self.state, self.next_check = code, now + STARTUP_RECHECK_SECONDS
      self._note(code, now)
      return False
    self.passed, self.state = True, "ok"
    return True

  def _run_checks(self, w3, cfg):
    from eth_account import Account
    address = cfg["RECORD_LOG_ADDRESS"]
    try:
      wallet = Account.from_key(cfg["PRIVATE_KEY"]).address
    except Exception:
      return "not_configured"
    if int(w3.eth.chain_id) != cfg["CHAIN_ID"]:
      return "chain_id_mismatch"
    if not bytes(w3.eth.get_code(address)):
      return "no_code"
    self.sender_ok = registry.record_log_sender(w3, address).lower() == wallet.lower()
    if not self.sender_ok:
      return "sender_mismatch"
    self.funds = int(w3.eth.get_balance(wallet)) > 0
    if not self.funds:
      return "insufficient_funds"
    try:
      block = w3.eth.get_block(cfg["FINALITY_TAG"])
    except RpcError:
      block = None  # the RPC answered with an error: it does not serve the tag
    if block is None:
      return "finality_tag_unsupported"
    return None

  # -- settle --

  def _finish(self, refs, event, field, row, updates):
    """Apply a settled state. A type with no check of its own leaves the open list here; one with a check decides there."""
    return refs.apply(field, row, updates, event.check is None)

  def _settle(self, w3, cfg, refs, rows, now, summary):
    """Step 2: receipt status and the read at `FINALITY_TAG` of every row that may be on chain. Returns the fields that have a
    status-1 receipt and wait for finality (they are not sent again)."""
    awaiting = set()
    for field, row in rows.items():
      event = chain_events.get(row["event_type"])
      address = cfg[event.contract]
      if not (row["state"] == "sent" or (row["state"] == "stored" and row.get("first_sent_block") is not None)):
        continue
      looked = row.get("tx_hash") or row.get("signed_tx")  # a `stored` row may hold the hash of a broadcast whose answer was lost
      receipt = w3.eth.get_transaction_receipt(looked) if looked else None
      if receipt is None and row["state"] == "stored" and row.get("signed_tx") and w3.eth.get_transaction(row["signed_tx"]):
        row = rows[field] = refs.apply(field, row, {"state": "sent", "tx_hash": row["signed_tx"], "sent_at": now,
                                                    "attempts": row.get("attempts", 0) + 1}, False)  # the node holds it: it is sent
      if receipt is not None and receipt.get("status") != 1:
        rows[field] = self._finish(refs, event, field, row, {"state": "failed", "reason": "reverted"})
        self._error = "reverted"
        summary["failed"] += 1
        continue
      chain_time = event.read_back(w3, address, row["content_hash"], cfg["FINALITY_TAG"])
      if not chain_time:
        if receipt is not None:
          awaiting.add(field)
        continue
      # Recorded at the finality tag. The event of the FIRST transaction holds the block: a resend of a known hash emits none.
      found = event.find_event(w3, address, row["content_hash"], row.get("first_sent_block") or cfg["RECORD_LOG_DEPLOY_BLOCK"])
      updates = {"state": "recorded", "chain_time": int(chain_time), "recorded_seen_at": now}
      if found:
        updates.update(tx_hash=found["tx_hash"], block=found["block"])
      elif receipt is not None:
        updates["block"] = receipt.get("blockNumber")
      rows[field] = self._finish(refs, event, field, row, updates)
      summary["settled"] += 1
    return awaiting

  # -- send --

  def _forget_signed(self, refs, rows, chunk):
    for field, _ in chunk:
      try:
        rows[field] = refs.apply(field, rows[field], {"signed_tx": None, "signed_at": None}, False)
      except Exception as exc:
        self._log(f"signed hash not cleared ({type(exc).__name__}).")

  def _due(self, refs, event, field, row, awaiting, now, summary):
    """Whether the row goes into this tick's transaction: `stored`, or `sent` with no receipt past its backoff. A row that used all its
    resends is `failed` here."""
    if row["state"] == "stored":
      # a broadcast whose answer was lost, still unknown to the node: wait before signing again (the settle step looks it up first)
      return not (row.get("signed_tx") and now - (row.get("signed_at") or 0) < LOOKUP_WAIT_SECONDS)
    if row["state"] != "sent" or field in awaiting:
      return False
    if now - (row.get("sent_at") or 0) < BACKOFF_SECONDS[min(row.get("resends", 0), MAX_RESENDS - 1)]:
      return False
    if row.get("resends", 0) >= MAX_RESENDS:
      self._finish(refs, event, field, row, {"state": "failed", "reason": "resends_exhausted"})
      summary["failed"] += 1
      return False
    return True

  def _send(self, w3, cfg, refs, rows, awaiting, now, summary):
    """Step 3: one transaction for the oldest rows of the first type that has any."""
    for name, event in chain_events.EVENTS.items():
      due = [(field, row) for field, row in rows.items()
             if row["event_type"] == name and self._due(refs, event, field, row, awaiting, now, summary)]
      if not due:
        continue
      chunk = due[:event.batch]
      if self._broadcast(w3, cfg, refs, rows, event, chunk, now) is not None:
        summary["sent"] += len(chunk)
      return

  def _broadcast(self, w3, cfg, refs, rows, event, chunk, now):
    """Sign and broadcast the rows of `chunk` as one transaction; the shared send path of the tick and of `record_now`. `sent` and the
    transaction hash are written only after the broadcast answered (a hash, or "already known"). Returns that hash, or None when another node
    took the nonce (the rows are unchanged and the next signing reads a new one). Any other error is raised."""
    address = cfg[event.contract]
    key = cfg["PRIVATE_KEY"]  # a local: the key is read for this call only
    args = event.batch_args([event.item(row) for _, row in chunk])
    raw, tx_hash, _ = registry.sign_registry_call(w3, key, address, event.function, args, chain_id=cfg["CHAIN_ID"],
                                                  max_cost_wei=cfg["MAX_TX_COST_WEI"] or None)
    block = int(w3.eth.block_number)
    for field, row in chunk:  # the signed hash is kept before the broadcast: a lost answer is looked up, not sent again every tick
      marks = {"signed_tx": tx_hash, "signed_at": now}
      if row.get("first_sent_block") is None:
        marks["first_sent_block"] = block
      try:
        rows[field] = refs.apply(field, row, marks, False)
      except Exception as exc:
        self._log(f"signed hash not written ({type(exc).__name__}).")
    try:
      answered = w3.eth.send_raw_transaction(raw)
    except _BudgetSpent:
      raise
    except Exception as exc:
      text = _message(exc)
      if isinstance(exc, RpcError) and not any(item in text for item in _KNOWN):
        self._forget_signed(refs, rows, chunk)  # the node answered with an error: it did not take the transaction
      if any(item in text for item in _KNOWN):
        answered = tx_hash  # the node already holds this transaction: it is sent
      elif any(item in text for item in _RETRY_AT_NEXT_TICK):
        return None
      else:
        raise
    sent_hash = registry._tx_hash_hex(answered) if answered else tx_hash
    for field, row in chunk:
      row = rows[field]
      again = row["state"] == "sent"
      try:
        rows[field] = refs.apply(field, row, {"state": "sent", "tx_hash": sent_hash, "sent_at": now,
                                              "attempts": row.get("attempts", 0) + 1,
                                              "resends": row.get("resends", 0) + (1 if again else 0)}, False)
      except Exception as exc:
        self._log(f"row not written ({type(exc).__name__}).")
    return sent_hash


# --- the plugin-facing interface (functions on the owner plugin, like `sweep_if_due`) ----------------------------------------

def service(owner):
  """The node's service, built on the first use and kept as `owner._chain_service`."""
  found = owner.__dict__.get("_chain_service")
  if found is None:
    found = owner._chain_service = ChainService(owner)
  return found


def enqueue(owner, event_type, payload):
  """Queue one record and return at once, `{state, ref}`: `stored` (a row exists), `off` (recording is off), `not_author` (another node
  sends it) or `unqueued` (the row could not be written; logged, and the action goes on). The same content twice is one row."""
  try:
    return service(owner).enqueue(event_type, payload)
  except Exception as exc:
    try:
      owner.P(f"[CHAIN] Not queued ({type(exc).__name__}).", color='y')
    except Exception:
      pass
    return {"state": "unqueued", "ref": None}


def status(owner, ref):
  """The row of `ref` (`<event type>:<content hash>`) as `{ref, state, tx_hash, block, chain_time, ...}`, or None."""
  try:
    return service(owner).status(ref)
  except Exception:
    return None


def health(owner):
  """`{configured, state, chain_id, contract, sender_ok, funds, last_error, finality_tag, explorer_tx_url}`: no key, no endpoint."""
  return service(owner).health()


def record_now(owner, event_type, payload, timeout=120):
  """The blocking write of the launch gate: `{ok, state, tx_hash, reason}`. Never raises."""
  try:
    return service(owner).record_now(event_type, payload, timeout)
  except Exception:
    return {"ok": False, "reason": "rpc_error"}


def check(owner, event_type, content_hash):
  """`(verdict, chain_time)` of the detail chain check; see `ChainService.check`. Never raises."""
  try:
    return service(owner).check(event_type, content_hash)
  except Exception:
    return "unavailable", None


def requeue(owner, ref):
  """A `failed` row back to `stored`; `{state, ref}` or None. Never raises."""
  try:
    return service(owner).requeue(ref)
  except Exception:
    return None


def tick_if_due(owner):
  """Called by the plugin's `process()` beside the anchor sweep. Never raises."""
  try:
    return service(owner).tick_if_due()
  except Exception:
    return None


def close(owner):
  """Called by the plugin's `on_close`: the rows are durable, so this only drops the client."""
  found = owner.__dict__.get("_chain_service")
  if found is not None:
    found.close()
    owner._chain_service = None
