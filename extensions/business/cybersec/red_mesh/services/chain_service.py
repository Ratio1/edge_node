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
- The send always gets its turn. Settling reads one `finalized` block number per tick and a bounded, rotating set of rows; a row whose
  lookup raises costs that row only. After an RPC outage the node backs off (`OUTAGE_BACKOFF_SECONDS`, growing to a cap) and tries again
  with no restart; a changed configuration is read again at the next tick.
- A transaction with no receipt after its wait is replaced at the same nonce with a higher fee (inside the cap), never queued behind
  itself at a new nonce. A row that used all its resends is read again, slowly, for `LATE_CHECK_WINDOW_SECONDS`.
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
from .audit_chainref import GRACE_SECONDS, LATE_CHECK_SECONDS, ChainRefs
from .config import get_attestation_config
from ..tenancy import tenancy_namespace
from ..tenancy.ports import AuditStoreError

MIN_RPC_SECONDS = 1.0  # a call is never started with less budget than this left, and never given a shorter timeout
TICK_BUDGET_SECONDS = 10.0  # what the RPC calls of one tick may take together
SETTLE_BUDGET_SECONDS = 4.0  # no new row is looked up after this long: the send keeps the rest
SEND_RESERVE_SECONDS = 4.0  # what the sign and broadcast of a tick keep: the pre-send checks stop this long before the tick budget ends
SETTLE_ROWS_PER_TICK = 20  # rows whose receipt or record is read in one tick; the others follow in the next ticks (rotating)
OUTAGE_BACKOFF_SECONDS = (30.0, 60.0, 120.0, 240.0, 300.0)  # no RPC call after a failed tick for this long, growing to the last value
REBROADCAST_SECONDS = 15.0  # `record_now` sends its signed transaction again this often while the node does not know it
STARTUP_RECHECK_SECONDS = 600.0  # a failed configuration check is run again after this long
STATUS_REFRESH_SECONDS = 300.0  # an unchanged chain status is written again after this long
BACKOFF_SECONDS = (120.0, 240.0, 480.0, 960.0, 1920.0)  # the wait before resend 1 to 5 of a row with no receipt
MAX_RESENDS = len(BACKOFF_SECONDS)
JITTER_MS = 5000
REQUEUE_WAIT_SECONDS = 30.0  # a retry waits this long for a tick that holds the service; then it answers "not queued" and the next retry tries again
POLL_SECONDS = 2.0  # `record_now` asks for the receipt this often
LOOKUP_WAIT_SECONDS = 30.0  # a broadcast whose answer was lost is looked up, and sent again only when the node still does not know it after this long
_FUNDS = ("insufficient_funds", "over_cost_cap", "wrong_chain", "l1_fee_unavailable")  # V1 codes `RegistryError` carries
HASHES_KEPT = 6  # transaction hashes of one row that are looked up for a receipt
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
  """A non-2xx status, or a body that is not a JSON-RPC answer. `status` is the HTTP status when there was one (a number, never a URL)."""

  def __init__(self, message, status=None):
    super().__init__(message)
    self.status = status


class HttpRpcClient:
  """`request(method, params, timeout)` over HTTP JSON-RPC. The timeout bounds each wait of the socket; a redirect is not followed."""

  def __init__(self, url):
    self._url = url

  def request(self, method, params, timeout):
    answer = requests.post(self._url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                           timeout=timeout, allow_redirects=False)
    if not 200 <= answer.status_code < 300:
      raise RpcUnavailable("status", answer.status_code) from None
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

  @property
  def max_priority_fee(self):
    return _number(self._r("eth_maxPriorityFeePerGas"))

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


def _is_outage(exc):
  """The RPC could not be reached or answered no JSON-RPC (a timeout, a refused connection, a bad status): not one row's bad data."""
  return isinstance(exc, (RpcUnavailable, OSError, requests.RequestException))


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
    self._lock = threading.Lock()  # held by whoever signs and sends (the tick, or `record_now` for its broadcast only): the nonce is read and used under it
    self._backoff_until = 0.0  # no RPC call before this time (after an outage or a fee refusal)
    self._backoff_n = 0
    self._slow = False
    self._fit = {}  # event type -> the batch size to try first (the last halved size); simplicity: never grows back; revisit when fee caps change often
    self._cursor = 0  # where the next tick starts in the rotating list of rows to look up
    self._missed = {}  # open field -> consecutive ticks its row read as absent (a lone transient miss never drops a marker)
    self._fin_high = {}  # tag -> the highest block number the tag ever answered: a load-balanced provider's answers are not monotonic
    self._cfg_err = None  # the config error code this node has noted, until the configuration is corrected
    self._cfg_sig = None  # a digest of what the start-up checks read: a change runs them again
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

  def _config_errors(self, cfg):
    """The named configuration errors (design 14): a set key that is wrong, or no endpoint at all. While one stands nothing is sent."""
    errors = list(cfg["CONFIG_ERRORS"])
    if self._client is None and not cfg["RPC_URL"] and not errors:
      url = getattr(self.owner, "_attestation_rpc_url", None)
      try:
        found = url() if callable(url) else None
      except Exception:
        found = None
      if cfg["RECORDING"] and not found:
        errors.append("rpc_url_missing")
    return errors

  def _follow_errors(self, cfg, now):
    """Note a standing configuration error (health state, node status for the banner), or clear it once the configuration is corrected: the
    start-up checks then run again at the next tick, with no restart. Returns the error code, or None."""
    errors = self._config_errors(cfg)
    if errors:
      self.state, self._cfg_err = errors[0], errors[0]
      self._note(errors[0], now)
      return errors[0]
    if self._cfg_err:
      self._cfg_err = None
      self.passed, self.state, self.next_check, self._backoff_until, self._backoff_n = False, "starting", 0.0, 0.0, 0
      self._note(None, now)
    return None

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
    if event.on_new is not None:
      event.on_new(refs, payload)  # idempotent, and read once per process
    return {"state": refs.ensure_row(event_type, content_hash, fields, self._now())["state"], "ref": ref}

  def status(self, ref):
    row = self.refs.get(ref)
    if not isinstance(row, dict):
      return None
    keys = ("state", "tx_hash", "chain_id", "block", "chain_time", "in_trail", "attempts", "resends", "stored_at", "sent_at", "recorded_seen_at", "reason")
    return {"ref": ref, **{key: row.get(key) for key in keys}}

  def health(self):
    cfg = get_attestation_config(self.owner)
    configured = cfg["RECORDING"]
    errors = self._config_errors(cfg)
    return {"configured": configured,
            "state": errors[0] if errors else (self.state if configured else "not_configured"),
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
      if not cfg["RECORDING"] or self._config_errors(cfg):
        return "unavailable", None
      event = chain_events.get(event_type)
      w3 = self._w3(cfg, time.monotonic())
      found = event.read_back(w3, cfg[event.contract], content_hash, cfg["FINALITY_TAG"])
      return ("confirmed", int(found)) if found else ("not_found", None)
    except Exception:
      return "unavailable", None

  def requeue(self, ref):
    """A `failed` row goes back to `stored` with its resend count reset (the retry of a job whose record failed). Any other row is left
    as it is. Returns `{state, ref}`, or None when there is no such row, or when a tick or a gate send holds the service for longer than
    `REQUEUE_WAIT_SECONDS`. It runs under the service lock: a tick that read the row as failed would otherwise drop the open marker the retry
    wrote (CStore has no compare-and-set), and the row would never be sent."""
    if not self._lock.acquire(timeout=REQUEUE_WAIT_SECONDS):
      return None
    try:
      refs = self.refs
      row = refs.get(ref)
      if not isinstance(row, dict):
        return None
      if row.get("state") == "failed":
        refs.add_open(ref, self._now())  # first: a row written `stored` with no open field would never be sent, nor requeued again
        row = refs.apply(ref, row, {"state": "stored", "resends": 0, "attempts": 0, "tx_hash": None, "signed_tx": None, "signed_at": None,
                                    "first_sent_block": None, "sent_at": None}, False)
      return {"state": row["state"], "ref": ref}
    finally:
      self._lock.release()

  def record_now(self, event_type, payload, timeout=120):
    """The one call that waits for the chain (the launch gate, design 17). It works on the row `enqueue` makes, so there is one row, one
    transaction and one nonce path. A mined receipt with status 1 for a hash the contract holds is `ok` (no finality is awaited: the sweep
    moves the row to `recorded` later). One overall deadline of `timeout` seconds: the service lock is held only to sign and broadcast, the
    wait for the receipt is outside it (gate calls of one node run side by side), and a transaction the node loses is sent again as the same
    signed bytes, never at a second nonce. Returns `{ok, state, tx_hash, reason}`; never raises. Reasons: `reverted`, `timeout`, `rpc_error`,
    `not_in_trail`, a start-up check code (`not_configured`, `chain_id_mismatch`, `no_code`, `sender_mismatch`, `insufficient_funds`,
    `finality_tag_unsupported`) or a fee code."""
    deadline = self._mono() + timeout
    try:
      cfg = get_attestation_config(self.owner)
      if not cfg["RECORDING"]:
        return {"ok": False, "reason": "not_configured"}
      if self._config_errors(cfg):
        return {"ok": False, "reason": self._config_errors(cfg)[0]}
      queued = self.enqueue(event_type, payload)
      if queued["state"] in ("off", "not_author", "unqueued"):
        return {"ok": False, "reason": "not_configured" if queued["state"] == "off" else queued["state"]}
    except Exception:
      return {"ok": False, "reason": "unqueued"}
    event, ref = chain_events.get(event_type), queued["ref"]
    try:
      w3 = self._w3(cfg, time.monotonic(), budget=timeout + TICK_BUDGET_SECONDS)
      sent = self._gate_send(w3, cfg, event, ref, deadline)
      if "wait" not in sent:
        return {"ok": False, "reason": "timeout"} if sent.get("ok") and self._mono() > deadline else sent  # a gate answer that came late admits nothing
      return self._gate_wait(w3, cfg, event, ref, sent["wait"], sent["raw"], deadline)
    except _BudgetSpent:
      return {"ok": False, "reason": "timeout"}
    except Exception as exc:
      code = _code_of(exc)
      self._note(code, self._now())
      return {"ok": False, "reason": code if code in _FUNDS or code == "reverted" else "rpc_error"}

  def _gate_send(self, w3, cfg, event, ref, deadline):
    """Under the lock, for the broadcast only: the start-up checks, the trail confirmation of the entry, then sign and send. Returns
    `{wait: tx hash, raw}` (raw is None when the row is already sent: nothing to send again) or the final answer."""
    if not self._lock.acquire(timeout=max(deadline - self._mono(), 0)):
      return {"ok": False, "reason": "timeout"}
    try:
      refs = self.refs
      if not self.passed:  # a gate does not wait for the 10-minute recheck: it asks now
        code = self._run_checks(w3, cfg)
        if code:
          self.state, self.next_check = code, self._now() + STARTUP_RECHECK_SECONDS
          self._note(code, self._now())
          return {"ok": False, "reason": code}
        self.passed, self.state = True, "ok"
      for _ in range(3):  # a send the node answers "nonce too low" never reached it: sign again with a fresh nonce
        row = refs.get(ref)
        if not isinstance(row, dict) or row.get("state") == "failed":
          return {"ok": False, "reason": "reverted"}
        if row["state"] == "recorded":
          return {"ok": True, "state": "recorded", "tx_hash": row.get("tx_hash")}
        now = self._now()
        if row["state"] == "sent" and row.get("tx_hash"):
          return {"wait": row["tx_hash"], "raw": None}
        if row.get("signed_tx") and w3.eth.get_transaction(row["signed_tx"]):  # a broadcast whose answer was lost, held by the node
          row = refs.apply(ref, row, {"state": "sent", "tx_hash": row["signed_tx"], "sent_at": now, "attempts": row.get("attempts", 0) + 1,
                                      **self._held(row)}, False)
          return {"wait": row["tx_hash"], "raw": None}
        if event.check is not None:  # the entry was just appended: its slot is read now, not after the grace of the tick
          updates, done = event.check(self, row, now, True)
          row = refs.apply(ref, row, updates, done)
        if not event.ready(row):
          return {"ok": False, "reason": "not_in_trail"}
        if not self._drop_known(w3, cfg, refs, {ref: row}, event, [(ref, row)], now):  # the chain holds the hash already
          row = refs.get(ref)
          return {"ok": True, "state": row.get("state"), "tx_hash": row.get("tx_hash")}
        kept = []
        if self._broadcast(w3, cfg, refs, {ref: row}, event, [(ref, row)], now, kept=kept) is not None:
          return {"wait": refs.get(ref)["tx_hash"], "raw": kept[0]}
      return {"ok": False, "reason": "rpc_error"}
    finally:
      self._lock.release()

  def _gate_wait(self, w3, cfg, event, ref, tx_hash, raw, deadline):
    """Outside the lock: the receipt of `tx_hash` until the one deadline. While the node does not know the transaction it is sent again
    as the same signed bytes (same hash, same nonce)."""
    refs = self.refs
    cast = self._mono()
    while True:
      row = refs.get(ref)
      found, receipt = self._receipt(w3, row if isinstance(row, dict) else {"tx_hash": tx_hash})  # a replacement of the transaction counts
      tx_hash = found or tx_hash
      if receipt is not None:
        break
      now = self._mono()
      if now >= deadline:
        return {"ok": False, "reason": "timeout", "tx_hash": tx_hash}
      if raw is not None and now - cast >= REBROADCAST_SECONDS:
        cast = now
        if not w3.eth.get_transaction(tx_hash):
          try:
            w3.eth.send_raw_transaction(raw)
          except _BudgetSpent:
            raise
          except Exception as exc:
            if _is_outage(exc):
              self._log(f"gate send again failed ({type(exc).__name__}).")
      self._pause(min(POLL_SECONDS, max(deadline - now, 0.0)))
    if receipt.get("status") != 1:
      row = refs.get(ref)
      if isinstance(row, dict):
        refs.apply(ref, row, {"state": "failed", "reason": "reverted"}, event.check is None)
      self._note("reverted", self._now())
      return {"ok": False, "reason": "reverted", "tx_hash": tx_hash}
    if self._mono() > deadline:  # a receipt that came after the deadline does not admit the launch (the tick records the hash later)
      return {"ok": False, "reason": "timeout", "tx_hash": tx_hash}
    if event.read_back(w3, cfg[event.contract], refs.get(ref)["content_hash"], "latest") and self._mono() <= deadline:
      return {"ok": True, "state": "sent", "tx_hash": tx_hash}
    return {"ok": False, "reason": "timeout" if self._mono() > deadline else "rpc_error"}  # a status-1 receipt and no record: nothing was recorded

  def tick_if_due(self):
    """One tick per `TICK_SECONDS`, at this node's phase. Returns the tick's summary, or None when it is not due or recording is off."""
    cfg = get_attestation_config(self.owner)
    now = self._now()
    if not cfg["RECORDING"]:
      self._follow_errors(cfg, now)  # a set key that is wrong is named in `health`, though nothing is on
      return None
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
      return summary  # a `record_now` is signing: this tick is skipped, never raced
    try:
      return self._tick(now, summary)
    finally:
      self._lock.release()

  def _follow_config(self, cfg):
    """A changed chain, contract, key, endpoint or finality tag runs the start-up checks again at once (no restart, no 10-minute wait)."""
    sig = hashlib.sha256("|".join(str(cfg[key]) for key in ("CHAIN_ID", "RECORD_LOG_ADDRESS", "PRIVATE_KEY", "RPC_URL", "FINALITY_TAG")).encode("utf-8")).hexdigest()
    if sig != self._cfg_sig:
      if self._cfg_sig is not None:
        self.passed, self.state, self.next_check, self._backoff_until, self._backoff_n = False, "starting", 0.0, 0.0, 0
        self._fin_high = {}
      self._cfg_sig = sig

  def _tick(self, now, summary):
    started = time.monotonic()
    try:
      cfg = get_attestation_config(self.owner)
      self._follow_config(cfg)
      refs = self.refs
      rows = self._load(refs, now)
      rows = self._checks(refs, rows, now)
      if self._follow_errors(cfg, now):
        return summary  # a configuration error stands: nothing is read from or sent to the chain
      self._error, self._slow = None, False  # the code of this tick's last failure (`_note` keeps it for `health` and the page banner); whether the chain did not answer
      if now < self._backoff_until:
        return summary  # backed off: the last error stays shown, no call goes out
      try:
        w3 = self._w3(cfg, started)
        if not self._startup(w3, cfg, now):
          return summary
        self._settle(w3, cfg, refs, rows, now, summary, started)
        self._send(w3, cfg, refs, rows, now, summary, started)
      except _BudgetSpent:
        pass
      except Exception as exc:
        self._error = _code_of(exc)
        self._slow = _is_outage(exc) or self._error in _FUNDS
      self._after(now)
      self._note(self._error, now)
    except Exception as exc:
      self._log(f"tick failed ({type(exc).__name__}).")
    return summary

  def _after(self, now):
    """Back off after an outage or a fee refusal: 30 s, 60 s, ... up to 5 minutes; a clean tick starts over."""
    if self._slow:
      self._backoff_until = now + OUTAGE_BACKOFF_SECONDS[min(self._backoff_n, len(OUTAGE_BACKOFF_SECONDS) - 1)]
      self._backoff_n += 1
    elif self._error is None:
      self._backoff_until, self._backoff_n = 0.0, 0

  def _load(self, refs, now):
    """The open rows of this node, oldest first, as `{field: row}`. An open field with no row is dropped only after `GRACE_SECONDS` and two ticks in a row that read no row: the
    append path writes the field first and the row a moment later, and a field dropped in between would leave the row, once written,
    with no open field (a crash before the post-append enqueue would make it unfindable)."""
    rows = {}
    for field in refs.open_fields():
      row = refs.get(field)
      if row is not None:
        self._missed.pop(field, None)
      if isinstance(row, dict) and chain_events.get(row.get("event_type")) is not None:
        rows[field] = row
      elif row is None and now - refs.open_since(field) >= GRACE_SECONDS:
        # simplicity: a missing row and a failed read look alike (CStore answers None for both); two ticks in a row must miss, so a lone
        # transient miss keeps the marker. Revisit when the store can tell "absent" from "unreadable".
        self._missed[field] = self._missed.get(field, 0) + 1
        if self._missed[field] >= 2:
          self._missed.pop(field, None)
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

  def _late_due(self, row, now):
    """A row that used all its resends is read again every `LATE_CHECK_SECONDS` until `LATE_CHECK_WINDOW_SECONDS` after it failed."""
    if row["state"] != "failed" or row.get("reason") != "resends_exhausted":
      return False
    return now - (row.get("late_checked_at") or row.get("failed_at") or 0) >= LATE_CHECK_SECONDS

  def _wants_receipt(self, row):
    state = row["state"]
    return row.get("mined_block") is None and (state == "sent" or (state == "stored" and row.get("first_sent_block") is not None))

  def _finalized(self, w3, tag):
    block = w3.eth.get_block(tag)
    number = block.get("number") if isinstance(block, dict) else None
    if number is None:
      return None
    high = self._fin_high[tag] = max(self._fin_high.get(tag, 0), _number(number))  # never lower than a number already seen
    return high

  def _settle(self, w3, cfg, refs, rows, now, summary, started):
    """Step 2, bounded. One `finalized` block-number read; then at most `SETTLE_ROWS_PER_TICK` rows, rotating from where the last tick
    stopped, inside `SETTLE_BUDGET_SECONDS`: a row with no receipt yet gets its receipt read; a mined row is looked at only once its
    block is at or below the finalized block, and then confirmed with the contract read at `FINALITY_TAG`; a row that used its resends gets
    a slow late read. An error of one row costs that row only (logged by type); an outage ends the step and the send still runs."""
    watching = any((row.get("mined_block") is not None and row["state"] in ("sent", "stored")) or self._wants_receipt(row)
                   for row in rows.values())
    finalized = None
    if watching:
      try:
        finalized = self._finalized(w3, cfg["FINALITY_TAG"])
      except _BudgetSpent:
        return
      except Exception as exc:
        self._log(f"finalized block not read ({type(exc).__name__}).")
        if _is_outage(exc):
          self._error, self._slow = "rpc_unavailable", True
          return
    work = [field for field, row in rows.items()
            if self._wants_receipt(row) or self._late_due(row, now)
            or (row.get("mined_block") is not None and finalized is not None and row["state"] in ("sent", "stored")
                and row["mined_block"] <= finalized)]
    if not work:
      return
    first = self._cursor % len(work)
    turn = (work[first:] + work[:first])[:SETTLE_ROWS_PER_TICK]
    for field in turn:
      if time.monotonic() - started >= SETTLE_BUDGET_SECONDS:
        break
      self._cursor += 1
      try:
        self._settle_row(w3, cfg, refs, rows, field, rows[field], now, summary, finalized)
      except _BudgetSpent:
        break
      except Exception as exc:
        self._log(f"row not settled ({type(exc).__name__}).")
        if _is_outage(exc):
          self._error, self._slow = "rpc_unavailable", True
          break

  def _receipt(self, w3, row):
    """`(hash, receipt)` of the newest transaction of the row the node has a receipt for, or `(None, None)`."""
    seen = []
    for tx_hash in reversed([*(row.get("hashes") or []), row.get("tx_hash"), row.get("signed_tx")]):
      if tx_hash and tx_hash not in seen:
        seen.append(tx_hash)
    for tx_hash in seen[:HASHES_KEPT]:
      receipt = w3.eth.get_transaction_receipt(tx_hash)
      if receipt is not None:
        return tx_hash, receipt
    return None, None

  def _proof(self, w3, cfg, event, row, known):
    """`{tx_hash, block}` of the transaction that holds the event of the row's hash, or None. Where the answer comes from: the receipts
    of the row's own transactions (the logs of a receipt hold the event; no log scan), and only when none of them shows it, the bounded log
    search of the descriptor (a provider that cannot answer it gives None, never an error). `known` is `{tx hash: receipt}` already read."""
    topic, wanted = "0x" + registry.event_topic("Recorded").hex(), "0x" + row["content_hash"]
    mine = [item for item in (row.get("tx_hash"), *reversed(row.get("hashes") or []), row.get("signed_tx")) if item]
    for tx_hash in list(dict.fromkeys(mine))[:HASHES_KEPT]:
      receipt = known.get(tx_hash) or w3.eth.get_transaction_receipt(tx_hash)
      for log in (receipt or {}).get("logs") or []:
        topics = [str(item).lower() for item in log.get("topics") or []]
        if (receipt.get("status") == 1 and str(log.get("address")).lower() == cfg[event.contract].lower() and topics[:2] == [topic, wanted]
            and not log.get("removed")):
          return {"tx_hash": tx_hash, "block": _number(receipt.get("blockNumber"))}
    if row.get("first_sent_block") is None:
      return None  # nothing of ours was sent for it: no transaction to find
    try:
      return event.find_event(w3, cfg[event.contract], row["content_hash"], row["first_sent_block"])
    except _BudgetSpent:
      raise
    except Exception as exc:
      self._log(f"event search not answered ({type(exc).__name__}).")
      return None

  def _recorded(self, w3, cfg, event, row, chain_time, now, receipt=None):
    """The fields of a row the contract holds at the finality tag. The transaction link and block are set only for a transaction proven to
    hold the event (the event of the FIRST transaction: a resend of a known hash emits none); otherwise both are None, never a guess."""
    known = {row["tx_hash"]: receipt} if receipt is not None and row.get("tx_hash") else {}
    try:
      found = self._proof(w3, cfg, event, row, known)
    except _BudgetSpent:
      found = None  # the hash is confirmed: that is saved now; the link is only a convenience and is not worth another tick of scanning
    except Exception as exc:
      self._log(f"proof not read ({type(exc).__name__}).")
      found = None  # the same: a receipt the provider cannot serve does not keep a confirmed hash at `sent`
    return {"state": "recorded", "chain_time": int(chain_time), "recorded_seen_at": now, "reason": None, "failed_at": None,
            "tx_hash": found["tx_hash"] if found else None, "block": found["block"] if found else None}

  def _settle_row(self, w3, cfg, refs, rows, field, row, now, summary, finalized):
    event = chain_events.get(row["event_type"])
    tag = cfg["FINALITY_TAG"]
    if row["state"] == "failed":  # `resends_exhausted`, read late: a transaction mined after the last resend still records the hash
      chain_time = event.read_back(w3, cfg[event.contract], row["content_hash"], tag)
      updates = self._recorded(w3, cfg, event, row, chain_time, now) if chain_time else {"late_checked_at": now}
      rows[field] = refs.apply(field, row, updates, False)
      summary["settled"] += 1 if chain_time else 0
      return
    receipt = None
    if row.get("mined_block") is None:
      tx_hash, receipt = self._receipt(w3, row)
      if receipt is None and row["state"] == "stored" and row.get("signed_tx") and w3.eth.get_transaction(row["signed_tx"]):
        rows[field] = refs.apply(field, row, {"state": "sent", "tx_hash": row["signed_tx"], "sent_at": now,
                                              "attempts": row.get("attempts", 0) + 1, **self._held(row)}, False)  # the node holds it: it is sent
        return
      if receipt is None:
        return
      if receipt.get("status") != 1:
        rows[field] = self._finish(refs, event, field, row, {"state": "failed", "reason": "reverted"})
        self._error = "reverted"
        summary["failed"] += 1
        return
      row = rows[field] = refs.apply(field, row, {"state": "sent", "tx_hash": tx_hash, "mined_block": receipt.get("blockNumber"),
                                                  "sent_at": row.get("sent_at") or now}, False)
    if finalized is None or row["mined_block"] > finalized:
      return
    chain_time = event.read_back(w3, cfg[event.contract], row["content_hash"], tag)
    if not chain_time:
      # `finalized` is not monotonic on a load-balanced provider: this answer may come from a backend that is behind. The row keeps its
      # block and is read again at the next tick. Only a transaction the node no longer knows, while the contract does not hold the hash
      # even at `latest`, sends it back to the resend rule.
      if not event.read_back(w3, cfg[event.contract], row["content_hash"], "latest") and self._receipt(w3, row)[1] is None:
        rows[field] = refs.apply(field, row, {"mined_block": None}, False)
      return
    rows[field] = self._finish(refs, event, field, row, self._recorded(w3, cfg, event, row, chain_time, now, receipt))
    summary["settled"] += 1

  # -- send --

  @staticmethod
  def _held(row):
    """The nonce and fee of a signed transaction the node turned out to hold: they become the row's own (a broadcast whose answer was lost)."""
    return {"nonce": row["signed_nonce"], "fee": row["signed_fee"]} if row.get("signed_nonce") is not None else {}

  def _forget_signed(self, refs, rows, chunk):
    for field, _ in chunk:
      try:
        rows[field] = refs.apply(field, rows[field], {"signed_tx": None, "signed_at": None, "signed_nonce": None, "signed_fee": None}, False)
      except Exception as exc:
        self._log(f"signed hash not cleared ({type(exc).__name__}).")

  def _due(self, refs, event, field, row, now, summary):
    """Whether the row goes into this tick's transaction: `stored` and ready, or `sent` with no receipt past its backoff. A row that used
    all its resends is `failed` here (and read again late). A row whose hash was signed on another chain than the configured one is left as it is:
    its `chain_id` belongs to that hash and is never overwritten without a new one."""
    if (row.get("chain_id") and row["chain_id"] != get_attestation_config(self.owner)["CHAIN_ID"]
            and (row.get("tx_hash") or row.get("signed_tx"))):
      return False
    if row["state"] == "stored":
      if not event.ready(row):
        return False
      # a broadcast whose answer was lost, still unknown to the node: wait before signing again (the settle step looks it up first)
      return not (row.get("signed_tx") and now - (row.get("signed_at") or 0) < LOOKUP_WAIT_SECONDS)
    if row["state"] != "sent" or row.get("mined_block") is not None:
      return False
    if now - (row.get("sent_at") or 0) < BACKOFF_SECONDS[min(row.get("resends", 0), MAX_RESENDS - 1)]:
      return False
    if row.get("resends", 0) >= MAX_RESENDS:
      self._finish(refs, event, field, row, {"state": "failed", "reason": "resends_exhausted", "failed_at": now})
      summary["failed"] += 1
      return False
    return True

  def _drop_known(self, w3, cfg, refs, rows, event, chunk, now, until=None, replace=False):
    """The rows of `chunk` that still need a transaction. A resend row whose transaction has a receipt is left to the settle step (a mined
    one is marked mined here). A hash the contract already holds at `latest` is not sent again (a no-op transaction costs gas and carries no
    event): its row becomes `sent`, with `mined_block` set to the current head (an upper bound: the hash is final once that block is), and
    settles as `recorded` with the chain time and no transaction link. Returns the rows that go out. `until` (a monotonic time) ends the
    checks: the first row is always checked, so every tick progresses. When the time is up the `stored` rows not yet checked go out with the
    others (the contract skips a known hash, so the check is only a saving). With `replace` every unchecked row goes out too: the replacement
    of a transaction carries at least the hashes of the one it replaces, or the same nonce would displace the unchecked ones."""
    kept, head = [], None
    for index, (field, row) in enumerate(chunk):
      if until is not None and index and time.monotonic() >= until:
        kept.extend((item, rows[item]) for item, _ in chunk[index:] if replace or rows[item]["state"] == "stored")
        break
      row = rows[field]
      if row["state"] == "sent":
        found, receipt = self._receipt(w3, row)
        if receipt is not None:
          if receipt.get("status") == 1:
            rows[field] = refs.apply(field, row, {"tx_hash": found, "mined_block": receipt.get("blockNumber")}, False)
          continue
      if event.read_back(w3, cfg[event.contract], row["content_hash"], "latest"):
        head = int(w3.eth.block_number) if head is None else head
        rows[field] = refs.apply(field, row, {"state": "sent", "mined_block": head, "reason": None, "sent_at": row.get("sent_at") or now}, False)
        continue
      kept.append((field, row))
    return kept

  def _send(self, w3, cfg, refs, rows, now, summary, started=None):
    """Step 3: one transaction for the first type that has anything due. Rows with no receipt past their wait go first, as the replacement
    of their transaction (same nonce, higher fee); else the oldest `stored` rows."""
    for name, event in chain_events.EVENTS.items():
      due = [(field, row) for field, row in rows.items()
             if row["event_type"] == name and self._due(refs, event, field, row, now, summary)]
      if not due:
        continue
      resend = [(field, row) for field, row in due if row["state"] == "sent"]
      if resend:
        lead = resend[0][1].get("tx_hash")  # the rows of one transaction go out again together
        chunk = [(field, row) for field, row in resend if row.get("tx_hash") == lead][:event.batch]
      else:
        chunk = due[:min(event.batch, self._fit.get(name, event.batch))]  # not above the size the cap last refused
      until = None if started is None else started + TICK_BUDGET_SECONDS - SEND_RESERVE_SECONDS
      chunk = self._drop_known(w3, cfg, refs, rows, event, chunk, now, until, bool(resend))
      if not chunk:
        continue
      if started is not None:
        w3 = self._w3(cfg, time.monotonic())  # the signing and the broadcast have a budget of their own: the checks never use it up
      while True:
        try:
          sent = self._broadcast(w3, cfg, refs, rows, event, chunk, now, replace=bool(resend))
        except registry.RegistryError as exc:
          if _code_of(exc) == "over_cost_cap" and len(chunk) > 1 and not resend:
            chunk = chunk[:len(chunk) // 2]  # a smaller batch may fit the cap; a replacement keeps the hashes of its transaction
            self._fit[event.name] = len(chunk)  # kept in memory: a tick cut short by the send budget goes on from here, not from the full batch
            continue
          self._mark_reason(refs, rows, chunk, _code_of(exc))
          raise
        break
      if sent is not None:
        summary["sent"] += len(chunk)
      return

  def _mark_reason(self, refs, rows, chunk, code):
    """A row the send refused (a fee code) stays as it is and says why; written once per code."""
    for field, _ in chunk:
      if rows[field].get("reason") != code:
        try:
          rows[field] = refs.apply(field, rows[field], {"reason": code}, False)
        except Exception as exc:
          self._log(f"reason not written ({type(exc).__name__}).")

  def _broadcast(self, w3, cfg, refs, rows, event, chunk, now, *, replace=False, kept=None):
    """Sign and broadcast the rows of `chunk` as one transaction; the shared send path of the tick and of `record_now`. `sent` and the
    transaction hash are written only after the broadcast answered (a hash, or "already known"). `replace` sends rows that have a nonce again
    at that nonce with a higher fee while the node has not mined it yet; otherwise a fresh nonce. `kept`, a list, receives the signed bytes
    (the gate sends them again). Returns the hash, or None when another node took the nonce (the rows are unchanged and the next signing reads
    a new one). Any other error is raised."""
    from eth_account import Account
    address = cfg[event.contract]
    key = cfg["PRIVATE_KEY"]  # a local: the key is read for this call only
    args = event.batch_args([event.item(row) for _, row in chunk])
    plan = {}
    lead = chunk[0][1]
    if replace and lead.get("nonce") is not None and lead.get("fee") and int(w3.eth.get_transaction_count(Account.from_key(key).address, "latest")) <= lead["nonce"]:
      plan = {"nonce": lead["nonce"], "floor": lead["fee"]}  # still pending: the same call, the same nonce, a higher fee
    quote = {}
    raw, tx_hash, nonce = registry.sign_registry_call(w3, key, address, event.function, args, chain_id=cfg["CHAIN_ID"],
                                                      max_cost_wei=cfg["MAX_TX_COST_WEI"] or None, quote=quote, fees=True, l1=True, **plan)
    if kept is not None:
      kept.append(raw)
    block = int(w3.eth.block_number)
    for field, row in chunk:  # the signed hash is kept before the broadcast: a lost answer is looked up, not sent again every tick
      marks = {"signed_tx": tx_hash, "signed_at": now, "signed_nonce": nonce, "signed_fee": quote["fee"], "chain_id": cfg["CHAIN_ID"]}  # `nonce` and `fee` follow the accepted broadcast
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
      hashes = [item for item in (row.get("hashes") or []) if item != sent_hash] + [sent_hash]
      try:
        rows[field] = refs.apply(field, row, {"state": "sent", "tx_hash": sent_hash, "sent_at": now, "reason": None,
                                              "nonce": nonce, "fee": quote["fee"], "hashes": hashes[-HASHES_KEPT:], "attempts": row.get("attempts", 0) + 1,
                                              "resends": row.get("resends", 0) + (1 if again else 0)}, False)
      except Exception as exc:
        self._log(f"row not written ({type(exc).__name__}).")
    return sent_hash


# --- the plugin-facing interface (functions on the owner plugin, like `sweep_if_due`) ----------------------------------------

_SERVICE_LOCK = threading.Lock()  # the first calls of two threads build one service


def service(owner):
  """The node's service, built on the first use and kept as `owner._chain_service`."""
  found = owner.__dict__.get("_chain_service")
  if found is None:
    with _SERVICE_LOCK:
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
