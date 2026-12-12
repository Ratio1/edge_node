"""RM-308: the Demo audit trail, on two chains of its own, anchored on Base Sepolia.

The Navigator's Demo has no tenant on the edge, so a Demo trail is never a slice of the deployment chain (contract
`multi-tenant-workspaces.md` §Demo audit trail). It is two chains the Navigator reaches through its one Demo exit
(`lib/demo/edgeBridge.ts`), server to server with the backend token:

- `sample`: the shipped export document `demo_audit/seed_v1.json` (chain id `demo-seed-v1`), read only, whose
  first 40 entries are anchored by real Base Sepolia transactions made once by `tools/demo_audit_seed`. After them
  (RM-311) it holds a mock tail for the three Demo tenants (`tools/demo_audit_seed/mock_tail.py`): on the same chain, in
  no checkpoint, so each of its entries has anchor None ("Not anchored") and carries no transaction.
- `session`: the deployment's own Demo chain `demo:<tenancy namespace>`, appended by Demo actions and checkpointed by
  the Live cutter.

Rules the code below keeps:
- Neither chain shares a key with the deployment chain (`<tenancy namespace>`), and no Live route returns them.
- The wallet, network and registry are the `DEMO` ones, never the `ATTESTATION` ones. The Live cutter, sweep and
  verifiers read the node's Live pins through the owner they are given, so a `DemoChainView` is handed to them in
  place of the node: it is the Demo pins (`cfg_attestation` and `bc` answer with the Demo values, and its own
  `__dict__` keeps the sweep's state apart). Nothing in the Live code reads a Demo value or the reverse.
- `ANCHORING` off means entries are appended and no checkpoint is cut or sent. `DAILY_ANCHOR_CAP` bounds the
  checkpoints cut in any 24 hours, by refusing the cutter's write once the cap is reached.
"""
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..mixins.attestation import _AttestationMixin
from ..tenancy import tenancy_namespace
from ..tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from ..tenancy.adapters.cstore_audit import CstoreAuditStore
from ..tenancy.audit import new_body, request_id as checked_request_id, validate_entry
from ..tenancy.audit_checkpoints import AUDIT_CHECKPOINT_KIND, entry_anchor
from ..tenancy.ports import AuditRequestConflict, AuditStoreError, TenantStoreError
from . import engagement_anchor
from .audit_chain_verify import verify_chain
from .audit_export import FORMAT, VERSION, ExportRefused, check_export, verify_export
from .config import get_attestation_config, get_demo_audit_config
from .demo_attestation import DEMO_ATTESTATION_NETWORK_LABEL

NETWORK_LABEL = "testnet"  # the `network` of every Demo checkpoint row, as `tools/demo_audit_seed` writes it
SAMPLE_CHAIN_ID = "demo-seed-v1"
SESSION_CHAIN_PREFIX = "demo:"
SOURCES = ("sample", "session")
SEED_PATH = SHIPPED_SEED_PATH = Path(__file__).resolve().parent.parent / "demo_audit" / "seed_v1.json"  # a test points `SEED_PATH` at its own
# The shipped sample is immutable: its anchors (transaction hashes, blocks) are listed as the file holds them, so the file
# is pinned. A reshipped seed (`tools/demo_audit_seed`, `mock_tail`) updates this digest with it; a file that differs is `sample_invalid`.
SEED_SHA256 = "af4ec01d4f15fe7ee072a5296df5bb2996c944a00cf6c51f270666f4e433f26f"
APPENDS_PER_MINUTE = 60
# The session chain stays whole in CStore (nothing compacts it) and a verify walks it on the plugin loop thread, so a verify has its own
# budget: past either limit the rest of the chain is `not_checked` and the result is `partial`, never `ok`.
DEMO_VERIFY_MAX_ENTRIES = 10000
DEMO_VERIFY_SECONDS = 2.0
# simplicity: one list call reads the newest this many session entries of the tenant (older ones are not listed; the
# chain keeps them and verify walks them all) and merges them with the sample in memory; revisit when a Demo tenant
# needs paging back past them (60 appends a minute cap it at 3,600 an hour).
MAX_SESSION_SCAN = 5000
# The ids the Navigator mints Demo tenants in (`lib/demo/persona.ts`): the fixed Demo tenant and `..8000-de...` ids.
_DEMO_TENANT = "tn_00000000-0000-4000-8000-0000000000de"
_DEMO_TENANT_PREFIX = "tn_00000000-0000-4000-8000-de"
_SEED_CACHE = {}


def _error(status_code, error):
  return {"success": False, "error": error, "status_code": status_code}


def is_demo_tenant_id(value):
  """Whether `value` is in the Demo range (case-insensitive, as the Navigator's `isDemoTenantId`)."""
  if not isinstance(value, str):
    return False
  tenant = value.lower()
  return tenant == _DEMO_TENANT or tenant.startswith(_DEMO_TENANT_PREFIX)


def is_demo_document(document):
  """Whether an export document is a Demo one: a Demo chain id, a Demo tenant, or any entry in the Demo range."""
  if not isinstance(document, dict):
    return False
  chain_id = document.get("chain_id")
  if isinstance(chain_id, str) and (chain_id == SAMPLE_CHAIN_ID or chain_id.startswith(SESSION_CHAIN_PREFIX)):
    return True
  entries = document.get("entries")
  return (is_demo_tenant_id(document.get("tenant_id"))
          or (isinstance(entries, list) and any(isinstance(entry, dict) and is_demo_tenant_id(entry.get("tenant_id"))
                                                for entry in entries)))


# --- the Demo pins ----------------------------------------------------------------------------------------------------

class _DemoBc:
  """The node's blockchain client with the Demo network in place of the node's own."""

  def __init__(self, bc, network):
    self._bc, self._network = bc, network

  def get_evm_network(self):
    return NETWORK_LABEL  # `testnet` and `devnet` are both Base Sepolia: one label, the seed's, so the sample verifies

  def get_network_data(self, network=None):
    return self._bc.get_network_data(network or self._network)

  def __getattr__(self, name):
    return getattr(self._bc, name)


class DemoChainView(_AttestationMixin):
  """The node as the Demo chain sees it: the Live attestation methods bound to the Demo pins.

  `cfg_attestation` is the Demo registry, wallet and network with the Live cadence and budgets; every other attribute
  (log, clock, CStore) is the node's. `__dict__` is the view's own, so the sweep's caches, the registry check and the
  verifier's caches of the Demo chain never mix with the Live ones.

  The state the Live code keeps on the node as an attribute, and reads back with `getattr`, is declared here as `None`:
  without it the first read falls through `__getattr__` to the Live value (RM-308 review r1 C1: the Live sweep's
  last-run time starved the Demo sweep). A new per-chain attribute of that kind must be added to this list."""

  _last_engagement_anchor_sweep = None  # `engagement_anchor.sweep_if_due`
  _engagement_anchor_skip = None  # `engagement_anchor._note_skip`
  _attestation_failure_code = None  # `_AttestationMixin` submit attempts

  def __init__(self, owner):
    self._owner = owner

  def __getattr__(self, name):
    if name == "_owner":
      raise AttributeError(name)
    return getattr(self._owner, name)

  @property
  def cfg_attestation(self):
    live = get_attestation_config(self._owner)
    demo = get_demo_audit_config(self._owner)
    return {
      **{name: live[name] for name in (
        "MIN_SECONDS_BETWEEN_SUBMITS", "ANCHOR_SWEEP_SECONDS", "ANCHOR_BATCH",
        "ANCHOR_REREAD_SECONDS", "ANCHOR_BUDGET_SECONDS", "ANCHOR_DROP_SECONDS", "ANCHOR_RPC_TIMEOUT",
        "AUDIT_CHECKPOINT_ENTRIES", "AUDIT_CHECKPOINT_SECONDS")},
      "ENABLED": True, "PROOF": "enabled" if demo["REGISTRY_STATE"] == "ok" else "disabled",
      "REGISTRY_ADDRESS": demo["REGISTRY_ADDRESS"], "REGISTRY_DEPLOY_BLOCK": live["REGISTRY_DEPLOY_BLOCK"],  # the one Live reads from: a scan from 0 is capped as partial
      "FACTORY_ADDRESS": "", "DEPLOYMENT_ID_HASH": "",  # unpinned: the Demo registry has no factory pin
      "PRIVATE_KEY": demo["PRIVATE_KEY"], "RETRIES": demo["RETRIES"],
    }

  @property
  def bc(self):
    return _DemoBc(self._owner.bc, get_demo_audit_config(self._owner)["NETWORK"])


def chain_view(owner):
  """The one `DemoChainView` of the node, so its state lives as long as the node's."""
  view = owner.__dict__.get("_demo_audit_view")
  if view is None:
    view = owner._demo_audit_view = DemoChainView(owner)
  return view


# --- the chains -------------------------------------------------------------------------------------------------------

def _session_chain_id(owner):
  namespace = tenancy_namespace(owner)
  if namespace is None:
    raise AuditStoreError("Audit namespace unavailable")
  return SESSION_CHAIN_PREFIX + namespace


def _session(owner):
  chain_id = _session_chain_id(owner)
  view = chain_view(owner)  # the stores keep per-chain state (the row-count warning) on their owner: the view's own
  return CstoreTenantAdministrationStore(view, chain_id), CstoreAuditStore(view, chain_id)


def load_sample():
  """`(document, None)` for the shipped sample, or `(None, reason)`. Checked at load: the export format, the Demo chain
  id, full mode, every entry a valid entry of that chain and in the Demo tenant range. The registry and network pins
  are checked by `check_export` when it is verified. Cached by the file's mtime."""
  try:
    stat = SEED_PATH.stat()
  except OSError:
    return None, "sample_missing"
  key = (str(SEED_PATH), stat.st_mtime_ns, stat.st_size)
  if key not in _SEED_CACHE:
    _SEED_CACHE.clear()
    _SEED_CACHE[key] = _read_sample()
  return _SEED_CACHE[key]


def _read_sample():
  try:
    raw = SEED_PATH.read_bytes()
    document = json.loads(raw.decode("utf-8"))
  except (OSError, ValueError):
    return None, "sample_invalid"
  if SEED_PATH == SHIPPED_SEED_PATH and hashlib.sha256(raw).hexdigest() != SEED_SHA256:
    return None, "sample_invalid"
  if (not isinstance(document, dict) or document.get("format") != FORMAT or document.get("version") != VERSION
      or document.get("chain_id") != SAMPLE_CHAIN_ID or document.get("mode") != "full"
      or document.get("anchor_root") is not None
      or not isinstance(document.get("entries"), list) or not isinstance(document.get("checkpoints"), list)
      or any(not isinstance(row, dict) or type(row.get("seq_to")) is not int for row in document["checkpoints"])):
    return None, "sample_invalid"
  for position, entry in enumerate(document["entries"], start=1):
    try:
      validate_entry(entry, SAMPLE_CHAIN_ID)
    except (AuditStoreError, TypeError, ValueError, AttributeError):
      return None, "sample_invalid"
    if entry["seq"] != position or not is_demo_tenant_id(entry.get("tenant_id")):
      return None, "sample_invalid"
  return document, None


def _sample_rows(document):
  return sorted(document["checkpoints"], key=lambda row: row["seq_to"])


def _gate(owner):
  """`(config, None)` when the Demo trail is on, else `(None, answer)`: `409 demo_audit_disabled`."""
  config = get_demo_audit_config(owner)
  if not config["ACTIVE"]:
    return None, _error(409, "demo_audit_disabled")
  return config, None


# --- the endpoints ----------------------------------------------------------------------------------------------------

def demo_audit_append(owner, *, tenant_id=None, actor=None, action=None, object=None, outcome="allowed", reason=None,
                      request_id=None, payload=None):
  """Append one entry to the `session` chain; `{success, data: {seq, entry_hash, source, replayed}}` or an error."""
  config, refused = _gate(owner)
  if refused:
    return refused
  if not is_demo_tenant_id(tenant_id):
    return _error(400, "demo_tenant_required")
  now = owner.time()
  recent = owner.__dict__.setdefault("_demo_audit_appends", [])
  recent[:] = [moment for moment in recent if 0 <= now - moment < 60]
  if len(recent) >= APPENDS_PER_MINUTE:
    return _error(429, "rate_limited")
  try:
    if (not isinstance(actor, dict) or actor.keys() - {"account_id", "role"} or not isinstance(object, dict)
        or object.keys() != {"kind", "id"} or not isinstance(request_id, str) or not isinstance(action, str)
        or not (payload is None or isinstance(payload, dict))):
      raise AuditStoreError("invalid")
    body = new_body(
      tenant_id=tenant_id, actor={"account_id": actor.get("account_id"), "role": actor.get("role"), "source": "console"},
      action=action, object_kind=object["kind"], object_id=object["id"], outcome=outcome, reason=reason,
      requested_id=checked_request_id(request_id), payload=payload)
  except (AuditStoreError, TypeError, KeyError):
    return _error(400, "invalid_request")
  try:
    _, audit = _session(owner)
    entry = audit.append(body)
    replayed = audit.last_append_replayed
  except AuditRequestConflict:
    return _error(404, "not_found")  # a reused request id with other content, as `record_audit_event`
  except (AuditStoreError, TenantStoreError):
    return _error(503, "audit_append_failed")
  if not replayed:
    recent.append(now)
  return {"success": True, "data": {"seq": entry["seq"], "entry_hash": entry["entry_hash"], "source": "session",
                                    "replayed": replayed}}


def _valid_filters(cursor, limit, source, actor, action, from_ms, to_ms):
  return (type(cursor) is int and cursor >= 0 and type(limit) is int and 1 <= limit <= 500
          and source in (None, *SOURCES) and (actor is None or isinstance(actor, str))
          and (action is None or isinstance(action, str))
          and all(value is None or (type(value) is int and value >= 0) for value in (from_ms, to_ms)))


def _sample_entries(document, tenant_id, actor, action, from_ms, to_ms):
  rows = _sample_rows(document)
  found = []
  for entry in document["entries"]:
    if (entry["tenant_id"] != tenant_id or (actor is not None and entry["actor"]["account_id"] != actor)
        or (action is not None and entry["action"] != action)
        or (from_ms is not None and entry["occurred_at"] < from_ms) or (to_ms is not None and entry["occurred_at"] > to_ms)):
      continue
    found.append({**entry, "source": "sample", "anchor": entry_anchor(entry["seq"], rows)})
  return found


def _session_entries(owner, config, tenant_id, actor, action, from_ms, to_ms):
  store, audit = _session(owner)
  own = audit.own_seqs(tenant_id)  # the tenant's index only: no entry is read
  entries, cursor = [], (own[-MAX_SESSION_SCAN - 1] if len(own) > MAX_SESSION_SCAN else 0)  # start after all but the newest
  while cursor is not None:
    page = audit.list(tenant_id=tenant_id, actor=actor, action=action, from_ms=from_ms, to_ms=to_ms, cursor=cursor, limit=500)
    entries += page["entries"]
    cursor = page["next_cursor"]
  # With anchoring off nothing new is cut, but a checkpoint already recorded stays the anchor of its entries (an entry
  # after the last one reads None: "Not anchored"), so turning the switch off never relabels an anchored entry.
  try:
    rows = list(store.list_audit_checkpoints(audit.namespace)[0].values())
    anchor_of = lambda seq: entry_anchor(seq, rows)
  except Exception as exc:
    owner.P(f"[DEMO-AUDIT] Checkpoints could not be listed: {type(exc).__name__}", color='y')
    anchor_of = lambda seq: "unknown"
  return [{**entry, "source": "session", "anchor": anchor_of(entry["seq"])} for entry in entries]


def demo_audit_list(owner, *, tenant_id=None, source=None, actor=None, action=None, from_ms=None, to_ms=None,
                    cursor=0, limit=100):
  """One page of a Demo tenant's `sample` and `session` entries, oldest first, each with its `source` and `anchor`.
  `cursor` is a position in that merged order (`next_cursor` is None on the last page)."""
  config, refused = _gate(owner)
  if refused:
    return refused
  if not is_demo_tenant_id(tenant_id):
    return _error(400, "demo_tenant_required")
  if not _valid_filters(cursor, limit, source, actor, action, from_ms, to_ms):
    return _error(400, "invalid_request")
  entries = []
  try:
    if source in (None, "sample"):
      document, _ = load_sample()
      if document is not None:
        entries += _sample_entries(document, tenant_id, actor, action, from_ms, to_ms)
    if source in (None, "session"):
      entries += _session_entries(owner, config, tenant_id, actor, action, from_ms, to_ms)
  except (AuditStoreError, TenantStoreError) as exc:
    owner.P(f"[DEMO-AUDIT] List failed: {type(exc).__name__}", color='r')
    return _error(503, "unavailable")  # the page is never partial
  entries.sort(key=lambda item: (item["occurred_at"], item["source"] != "sample", item["seq"]))
  page = entries[cursor:cursor + limit]
  more = cursor + limit < len(entries)
  return {"success": True, "data": {"entries": page, "next_cursor": cursor + limit if more else None,
                                    "proof": "enabled" if config["REGISTRY_STATE"] == "ok" else "disabled",
                                    "anchoring": config["ANCHOR_READY"]}}


def demo_audit_verify(owner, *, source=None):
  """Re-walk one source against the Demo pins: `sample` as an export document, `session` as the chain."""
  _, refused = _gate(owner)
  if refused:
    return refused
  if source not in SOURCES:
    return _error(400, "invalid_request")
  view = chain_view(owner)
  try:
    if source == "sample":
      document, reason = load_sample()
      if document is None:
        return _error(409, reason)
      check_export(view, document)
      result = verify_export(view, document)
    else:
      store, audit = _session(owner)
      result = verify_chain(view, store, audit, walk_budget=(DEMO_VERIFY_MAX_ENTRIES, DEMO_VERIFY_SECONDS))
  except ExportRefused as exc:
    return _error(exc.status_code, exc.error)
  except Exception as exc:
    owner.P(f"[DEMO-AUDIT] Verify failed: {type(exc).__name__}", color='r')
    return _error(503, "unavailable")
  return {"success": True, "data": {**result, "source": source}}


def _cuts_today(store, chain_id, now=None):
  """How many checkpoints of the session chain were cut in the last 24 hours."""
  since = (now or datetime.now(timezone.utc)) - timedelta(hours=24)
  rows = store.list_audit_checkpoints(chain_id)[0].values()
  return sum(1 for row in rows if datetime.fromisoformat(row["cut_at"]) > since)


def demo_audit_status(owner):
  """What the Navigator needs to label the trail; never a key."""
  config = get_demo_audit_config(owner)
  try:
    store, audit = _session(owner)
    cuts = _cuts_today(store, audit.namespace)
  except Exception:
    cuts = None  # the count is unknown, never zero
  return {"success": True, "data": {
    "enabled": config["ACTIVE"], "anchoring": config["ANCHOR_READY"], "network": DEMO_ATTESTATION_NETWORK_LABEL,
    "anchors_today": cuts, "daily_cap": config["DAILY_ANCHOR_CAP"],
    "state": config["STATE"], "anchoring_state": config["ANCHOR_STATE"] if config["ANCHORING"] else "off"}}


# --- the sweep --------------------------------------------------------------------------------------------------------

_CAP_LOCK = threading.Lock()


class _CappedStore:
  """The checkpoint store with the daily cap on the cutter's writes: a new `pending` row (none stored under its ids) is
  refused once the session chain has cut `DAILY_ANCHOR_CAP` in 24 hours. Every other write goes through: the sweep's
  submit and read-back, and the reset of a dropped row, which was counted when it was cut."""

  def __init__(self, store, chain_id, cap):
    self._store, self._chain_id, self._cap = store, chain_id, cap

  def put(self, kind, *ids, record):
    if (kind == AUDIT_CHECKPOINT_KIND and record.get("status") == "pending" and "tx_hash" not in record):
      # simplicity: the lock covers the sweeps of this process only; two nodes sharing a CStore can still both read
      # "one slot left"; revisit when Demo runs on more than one node (the cap is a cost bound of a few cuts)
      with _CAP_LOCK:  # count, check and write as one step, with no count carried over from before another sweep
        if self._store.get(kind, *ids) is None:  # a new cut: a reset or stamp of a row already counted passes
          if _cuts_today(self._store, self._chain_id) >= self._cap:
            raise TenantStoreError("demo_audit_daily_cap")
        return self._store.put(kind, *ids, record=record)
    return self._store.put(kind, *ids, record=record)

  def __getattr__(self, name):
    return getattr(self._store, name)


def sweep_demo_audit(owner):
  """One throttled pass over the session chain: cut and anchor with the Demo wallet. Nothing when `ANCHORING` is off
  or not ready, so no checkpoint is cut or sent then. Never raises."""
  try:
    config = get_demo_audit_config(owner)
    if not config["ANCHOR_READY"]:
      return False
    store, audit = _session(owner)
    capped = _CappedStore(store, audit.namespace, config["DAILY_ANCHOR_CAP"])
    return engagement_anchor.sweep_if_due(chain_view(owner), capped, audit=audit)
  except Exception as exc:
    owner.P(f"[DEMO-AUDIT] Anchor sweep failed ({type(exc).__name__}); retried at the next interval.", color='y')
    return False
