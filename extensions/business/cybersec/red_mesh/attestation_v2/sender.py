"""RM-345: the anchor sender. From the plugin tick, one node of the deployment drains the outbox into its registry.

Every node shares the deployment attestation key, so two senders would race for its nonces. One node holds a CStore
lease and sends; the others skip their drain while the lease is live, and take it over once it lapses (that node
stopped). The drain runs on its own thread, so an RPC outage never holds the tick.
simplicity: the lease is read-then-write, not a compare-and-set, so two nodes can both take a lapsed lease in the same
instant; the pending nonce and the registry's duplicate check (`AlreadyAttested`, read before every send) keep that to
a refused or wasted send, never a lost or double anchor; revisit when CStore has a compare-and-set.
"""
import threading
import time

from ..repositories import JobStateRepository
from .outbox import drain
from .registry import build_registry_sink

DRAIN_SECONDS = 15  # between two drains of this node
LEASE_SECONDS = 120  # a sender lease lapses this long after its holder's last drain
SINK_RETRY_SECONDS = 300  # a registry that failed its start check is checked again after this


def _state(owner):
  return owner.__dict__.setdefault("_anchor_sender", {"thread": None, "next": 0.0, "sink": None, "sink_next": 0.0,
                                                      "reason": None})


def _log(owner, text, color="y"):
  if hasattr(owner, "P"):
    owner.P(f"[ATTEST] {text}", color=color)


def hold_lease(owner, now=None):
  """True when this node is the deployment's sender: it held the lease or the lease lapsed, and its renewal reads
  back as its own."""
  now = time.time() if now is None else now
  store = JobStateRepository(owner)
  lease = store.get_sender_lease()
  if isinstance(lease, dict) and lease.get("node") != owner.ee_addr and lease.get("until", 0) > now:
    return False
  store.put_sender_lease({"node": owner.ee_addr, "until": now + LEASE_SECONDS})
  lease = store.get_sender_lease()
  return isinstance(lease, dict) and lease.get("node") == owner.ee_addr


def _still_sender(owner, sink):
  """`keep_going` for one drain: False once the sink went stale or this node lost its lease, renewed every quarter
  lease, so a drain longer than `LEASE_SECONDS` never sends after another node took over."""
  renewed = [time.time()]

  def keep_going():
    if sink.stale:
      return False
    if time.time() - renewed[0] < LEASE_SECONDS / 4:
      return True
    renewed[0] = time.time()
    return hold_lease(owner)
  return keep_going


def _sink(owner, state, cfg):
  """The registry sink, built and checked once; a failed check is logged when its reason changes and retried after
  `SINK_RETRY_SECONDS`. None while there is no usable registry."""
  if state["sink"] is not None or time.time() < state["sink_next"]:
    return state["sink"]
  state["sink_next"] = time.time() + SINK_RETRY_SECONDS
  try:
    sink, reason = build_registry_sink(owner, cfg)
  except Exception as exc:  # RPC down at the check: a transient reason
    sink, reason = None, f"registry check failed: {type(exc).__name__}"
  if reason is not None and reason != state["reason"]:
    _log(owner, f"Anchors stay queued: {reason}")
  elif sink is not None:
    _log(owner, f"Anchor sender ready: registry {cfg['REGISTRY_ADDRESS']} on chain {cfg['CHAIN_ID']}", color="g")
  state["sink"], state["reason"] = sink, reason
  return sink


def drain_once(owner):
  """One drain of the outbox into the registry, when this node is the sender; returns the rows changed. Never raises."""
  from ..services.config import get_attestation_config  # late: the services package imports this one
  try:
    cfg = get_attestation_config(owner)
    if not cfg["REGISTRY_ADDRESS"] or not (cfg["PRIVATE_KEY"] or "").strip():
      return []
    state = _state(owner)
    sink = _sink(owner, state, cfg)
    if sink is None or not hold_lease(owner):
      return []
    changed = drain(owner, sink, _still_sender(owner, sink))
    if sink.stale:  # the registry refused this wallet: check it again on the next drain, which logs the reason
      _log(owner, f"Registry refused the attestation wallet ({sink.stale}): checking the registry again")
      state["sink"], state["sink_next"], state["reason"] = None, 0.0, None
    return changed
  except Exception as exc:
    _log(owner, f"Anchor drain failed: {type(exc).__name__}")
    return []


def sender_tick(owner):
  """From the plugin tick: start one drain on its own thread every `DRAIN_SECONDS`, unless the last is still
  running. Never raises, never waits."""
  state = _state(owner)
  try:
    thread, now = state["thread"], time.time()
    if (thread is not None and thread.is_alive()) or now < state["next"]:
      return
    state["next"] = now + DRAIN_SECONDS
    state["thread"] = threading.Thread(target=drain_once, args=(owner,), name="redmesh-anchor-sender", daemon=True)
    state["thread"].start()
  except Exception as exc:
    _log(owner, f"Anchor sender not started: {type(exc).__name__}")
