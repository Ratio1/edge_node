"""RM-141, RM-345: Demo jobs anchored on Base Sepolia, on behalf of the Navigator.

The Navigator's Demo has no node and no wallet; it calls these two endpoints through its one Demo
exit (`lib/demo/edgeBridge.ts`) with the backend token. The edge builds a Demo record (a v2 anchor body
under the pseudo-tenant `demo`, with a random salt, never stored), signs its hash with the node key and
sends it with the `DEMO.ATTESTATION` wallet to that block's registry (`registry.RegistrySink`), never the
live registry or wallet. It never reads a Demo job record: the caller passes the few fields the record
holds, and only a `demo-` job id is accepted.

Endpoints run on the plugin thread, so a submit is handed to one worker thread and answered through
a postponed request. The single worker serialises Demo submits and leaves `SETTLE_SECONDS` between two sends.
A sent (job, event) is kept in CStore (`{instance}:demo:attest`), and a repeat submit answers with that send
instead of anchoring the same event again, after a restart too.
simplicity: a crash between the send and its CStore write lets one repeat send again; revisit if Demo jobs
are ever verified.
"""

import hashlib
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from uuid import uuid4

from ..attestation_v2 import codes
from ..attestation_v2.body import build_body, canonical_bytes, hash_body
from ..attestation_v2.registry import NETWORK_NAMES, build_registry_sink
from ..attestation_v2.sink import SinkDuplicate
from ..constants import RUN_MODE_CONTINUOUS_MONITORING
from .config import get_attestation_config, get_demo_attestation_config

DEMO_JOB_PREFIX = "demo-"
DEMO_CHAIN_ID = 84532  # Base Sepolia: both Demo `NETWORK` values resolve to it
DEMO_ATTESTATION_NETWORK_LABEL = NETWORK_NAMES[DEMO_CHAIN_ID]
DEMO_ATTESTATION_EVENTS = {"start": "launched", "complete": "completed"}
MAX_VULNERABILITY_SCORE = 100
MAX_NODE_COUNT = 0xFFFF
MAX_PENDING = 32
# Under the Navigator's 60 s timeout, so the caller always gets an answer; no send starts after it.
DEADLINE_SECONDS = 45.0


def _error(status_code, error_class, message):
  return {"status": "error", "status_code": status_code, "error_class": error_class, "error": error_class, "detail": message}


def demo_execution_id(job_id):
  """The 8 ASCII characters that stand for a Demo job on chain: a prefix of its sha256."""
  return hashlib.sha256(job_id.encode("utf-8")).hexdigest()[:8]


def _bounded_int(value, maximum):
  try:
    number = int(round(float(value)))
  except (TypeError, ValueError):
    return 0
  return min(max(number, 0), maximum)


def _normalize_tx_hash(tx_hash):
  # The SDK answers `HexBytes.hex()`, which has no `0x` with hexbytes >= 1.0.
  tx_hash = str(tx_hash).strip().lower()
  return tx_hash if tx_hash.startswith("0x") else "0x" + tx_hash


def _classify_submit_error(exc):
  # Only a class leaves the edge: the RPC body and the key never do (the sink keeps only a hint).
  if "insufficient" in str(exc).lower():
    return "insufficient_funds"
  return "submit_failed"


def _demo_sink(owner, cfg):
  """The Demo registry sink, built and checked once per process (worker thread only); raises when unusable."""
  sink = owner.__dict__.get("_demo_attestation_sink")
  if sink is None:
    sink, reason = build_registry_sink(owner, {
      "REGISTRY_ADDRESS": cfg["REGISTRY_ADDRESS"], "CHAIN_ID": DEMO_CHAIN_ID, "RPC_URL": cfg["RPC_URL"],
      "PRIVATE_KEY": cfg["PRIVATE_KEY"]})
    if sink is None:
      raise RuntimeError(reason or "no Demo registry")
    owner._demo_attestation_sink = sink
  return sink


def demo_record_hash(job_id, event, run_mode, node_count, score):
  """The hash of one Demo record (body never stored: a Demo job has nothing to verify it against)."""
  payload = {"job_id": job_id, "run_mode": run_mode, "node_count": node_count,
             **({"vulnerability_score": score} if event == "complete" else {})}
  body = build_body(category=codes.CATEGORY["scan"], event_type=codes.EVENT_TYPE[DEMO_ATTESTATION_EVENTS[event]],
                    item_type=codes.ITEM_TYPE["blackbox"], tenant_id="demo", subject_id=job_id, payload=payload,
                    occurred_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    salt=secrets.token_hex(32))
  return hash_body(canonical_bytes(body))


def _sent_hkey(owner):
  return f"{owner.cfg_instance_id}:demo:attest"


def _sent(owner, job_id, event):
  """The stored send of this Demo (job, event), or None."""
  value = owner.chainstore_hget(hkey=_sent_hkey(owner), key=f"{job_id}:{event}")
  return value if isinstance(value, dict) and value.get("tx_hash") and value.get("record_hash") else None


def _remember_sent(owner, job_id, event, receipt):
  """Store the answer of a send as it was given, so a repeat on any node answers it unchanged."""
  try:
    owner.chainstore_hset(hkey=_sent_hkey(owner), key=f"{job_id}:{event}", value=receipt)
  except Exception as exc:  # the send stands; only a repeat after a restart could send again
    owner.P(f"[DEMO-ATTESTATION] {event} for {job_id} sent but not recorded: {type(exc).__name__}", color='y')


_RECEIPT_FIELDS = ("tx_hash", "execution_id", "record_hash", "network", "signer")


def _receipt(owner, *, tx_hash, execution_id, record_hash):
  return {
    "tx_hash": tx_hash,
    "execution_id": execution_id,
    "record_hash": record_hash,
    "network": DEMO_ATTESTATION_NETWORK_LABEL,
    # The node that signed the attestation; the Demo wallet pays and sends.
    "signer": owner.bc.eth_address,
  }


def _answer(receipt):
  return {"status": "ok", **{name: receipt.get(name) for name in _RECEIPT_FIELDS}}


def _executor(owner):
  executor = owner.__dict__.get("_demo_attestation_executor")
  if executor is None:
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="redmesh-demo-attestation")
    owner._demo_attestation_executor = executor
  return executor


def _pending(owner):
  pending = owner.__dict__.get("_demo_attestation_pending")
  if pending is None:
    pending = {}
    owner._demo_attestation_pending = pending
  return pending


def _run_demo_submit(owner, work):
  """Worker thread: wait out the settle delay, then send with bounded retries."""
  settle = work["settle_seconds"]
  last_error = None
  for attempt in range(1, work["retries"] + 1):
    wait = owner.__dict__.get("_demo_attestation_last_send", 0.0) + settle - time.monotonic()
    if wait > 0:
      time.sleep(wait)
    # The caller has been answered `timeout` by now: a late send would be an orphan transaction.
    if time.monotonic() >= work["deadline"]:
      return {"error_class": "deadline"}
    earlier = _sent(owner, work["job_id"], work["event"])  # a repeat queued behind the first send
    if earlier is not None:
      return earlier
    try:
      tx_hash = _demo_sink(owner, work["cfg"]).send(
        work["record_hash"], codes.CATEGORY["scan"], codes.EVENT_TYPE[DEMO_ATTESTATION_EVENTS[work["event"]]],
        codes.ITEM_TYPE["blackbox"])
    except SinkDuplicate:
      return {"error_class": "already_attested"}
    except Exception as exc:
      last_error = exc
      owner.P(
        f"[DEMO-ATTESTATION] {work['event']} attempt {attempt}/{work['retries']} failed: "
        f"{type(exc).__name__}", color='y')
      # A failed send may still have reached the mempool; space the retry like a send.
      owner._demo_attestation_last_send = time.monotonic()
      continue
    owner._demo_attestation_last_send = time.monotonic()
    if tx_hash:
      receipt = _receipt(owner, tx_hash=_normalize_tx_hash(tx_hash), execution_id=work["execution_id"],
                         record_hash=work["record_hash"])
      _remember_sent(owner, work["job_id"], work["event"], receipt)
      return receipt
  return {"error_class": _classify_submit_error(last_error) if last_error else "submit_failed"}


def _key_material(key):
  key = (key or "").strip().lower()
  return key[2:] if key.startswith("0x") else key


def _shares_the_live_wallet(owner, cfg):
  # Two senders on one wallet would race its nonce outside the Demo worker. Compared without the
  # `0x` prefix and case, which do not change the key.
  demo_key = _key_material(cfg["PRIVATE_KEY"])
  return bool(demo_key) and demo_key == _key_material(get_attestation_config(owner)["PRIVATE_KEY"])


def get_demo_attestation_status(owner):
  """Whether Demo attestation is on and has a key of its own; never the key."""
  cfg = get_demo_attestation_config(owner)
  return {
    "configured": (bool(cfg["ENABLED"] and cfg["PRIVATE_KEY"] and cfg["REGISTRY_ADDRESS"])
                   and not _shares_the_live_wallet(owner, cfg)),
    "network": DEMO_ATTESTATION_NETWORK_LABEL,
    "evm_network": cfg["NETWORK"],
  }


def submit_demo_attestation(owner, *, job_id="", event="", target="", run_mode="", node_count=0,
                            vulnerability_score=0):
  """Validate one Demo attestation and hand it to the worker; a postponed request or an error."""
  cfg = get_demo_attestation_config(owner)
  if not cfg["ENABLED"]:
    return _error(409, "demo_attestation_disabled", "Demo attestation is disabled.")
  if not cfg["PRIVATE_KEY"] or not cfg["REGISTRY_ADDRESS"]:
    return _error(409, "demo_attestation_not_configured", "Demo attestation has no wallet key or registry.")
  if _shares_the_live_wallet(owner, cfg):
    return _error(409, "demo_wallet_shared", "Demo attestation needs a wallet other than the live one.")
  if not isinstance(job_id, str) or not job_id.startswith(DEMO_JOB_PREFIX) or len(job_id) > 128:
    return _error(400, "demo_job_required", "Only a Demo job can be attested here.")
  if not isinstance(event, str) or event not in DEMO_ATTESTATION_EVENTS:
    return _error(400, "invalid_event", "event must be start or complete.")
  pending = _pending(owner)
  if len(pending) >= MAX_PENDING:
    return _error(429, "demo_attestation_busy", "Too many Demo attestations are pending.")

  mode = "CONTINUOUS" if str(run_mode or "").upper() == RUN_MODE_CONTINUOUS_MONITORING else "SINGLEPASS"
  nodes = _bounded_int(node_count, MAX_NODE_COUNT)
  score = _bounded_int(vulnerability_score, MAX_VULNERABILITY_SCORE)
  execution_id = "0x" + demo_execution_id(job_id).encode("ascii").hex()
  earlier = _sent(owner, job_id, event)
  if earlier is not None:  # this event of this job is anchored already: never a second record
    return _answer(earlier)
  record_hash = demo_record_hash(job_id, event, mode, nodes, score)

  owner.P(f"[DEMO-ATTESTATION] Submitting {event} for {job_id}: execution={execution_id}, mode={mode}, "
          f"nodes={nodes}, record={record_hash}")
  pending_id = uuid4().hex
  deadline = time.monotonic() + DEADLINE_SECONDS
  work = {"job_id": job_id, "event": event, "execution_id": execution_id, "record_hash": record_hash, "cfg": cfg, "retries": cfg["RETRIES"],
          "settle_seconds": cfg["SETTLE_SECONDS"], "deadline": deadline}
  pending[pending_id] = {
    "future": _executor(owner).submit(_run_demo_submit, owner, work),
    "deadline": deadline,
    "job_id": job_id,
    "event": event,
    "execution_id": execution_id,
    "record_hash": record_hash,
  }
  return owner.create_postponed_request(
    solver_method=owner.solve_postponed_demo_attestation,
    method_kwargs={"pending_id": pending_id},
  )


def solve_demo_attestation(owner, pending_id):
  """The postponed answer: the tx hash, an error class, or postpone again until the deadline."""
  pending = _pending(owner)
  state = pending.get(pending_id)
  if state is None:
    return _error(410, "demo_attestation_unavailable", "The Demo attestation request is gone.")
  future = state["future"]
  if not future.done():
    if time.monotonic() < state["deadline"]:
      return owner.create_postponed_request(
        solver_method=owner.solve_postponed_demo_attestation,
        method_kwargs={"pending_id": pending_id},
      )
    # A queued submit is dropped; a running one may still land, and the caller records a timeout
    # and does not retry.
    future.cancel()
    pending.pop(pending_id, None)
    return _error(504, "timeout", "The Demo attestation did not finish in time.")
  pending.pop(pending_id, None)
  try:
    outcome = future.result()
  except Exception:
    outcome = {"error_class": "submit_failed"}
  if not outcome.get("tx_hash"):
    owner.P(f"[DEMO-ATTESTATION] {state['event']} for {state['job_id']} failed: {outcome['error_class']}",
            color='y')
    return _error(502, outcome["error_class"], "The Demo attestation was not submitted.")
  owner.P(f"[DEMO-ATTESTATION] {state['event']} for {state['job_id']} sent: {outcome['tx_hash']}", color='g')
  return _answer(outcome)
