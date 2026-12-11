"""RM-291 phase 3b: the audit export and its verification (contract multi-tenant-workspaces.md §Audit anchoring,
"Export format").

`export_chain` writes one JSON-able document of a range of the deployment chain: every entry as stored in full mode;
in tenant mode the tenant's own entries in full and every other as `{seq, body_hash, entry_hash}`. A range starts at 1
or right after a checkpoint (`anchor_root`, the `entry_hash` of the entry before, with that checkpoint in the list),
ends at the head or at a checkpoint's `seq_to`, and holds at most `MAX_EXPORT_ENTRIES` entries. Without `seq_to` the
export is the largest aligned range from `seq_from`: up to the head when it fits, else up to the last checkpoint end
within the cap (`range_too_large` only when none ends there). The header's `head_seq` says when the last range is
reached. `verify_export` re-walks a document under the same structure checks as the stored chain
(`audit_verify.verify_entries`) and reads each checkpoint's receipt on the node's pinned registry and chain.

Rules the code below keeps:
- The export's `status` is echoed as `anchor_status` for display and never decides a verdict (every row is checked as
  `submitted`). Its `network`, `chain_id_evm`, `registry` and `chain_id_hash` must equal the
  node's pinned values and the header's, or the document is `export_invalid`, before any chain read.
- The expected attester is the node's own pin, never the document's: the address of the configured signing key, the
  one the sweep submits with (`engagement_anchor._Chain.attester`). A receipt whose attestor is another address is
  also accepted when the pinned registry's `attestors(address)` view lists it (`RedMeshRegistry.attestors`); else the
  checkpoint is `wrong_attestor`. The factory's `RegistryCreated` check (RM-291 phase 6) runs when the factory is pinned and fails every row.
- `anchor_root` counts only when the checkpoint that ends at it is in the list, has a `tx_hash`, its `root_hash` is the
  anchor's `entry_hash` and its receipt is `verified`. Without a `tx_hash`, or `not_final`, the result is not ok
  (`checkpoint`, reason `anchor_root_unverified`). A receipt that was not read (the chain is unreachable) leaves the root
  unproven: `partial` with an unavailable segment at the anchor, never ok and never a break (unavailable is not
  tampering). `anchor_root_unproven` (no row ends at the anchor), `anchor_root_mismatch` and a failed check are breaks.
- One row per range: the checkpoint ranges of a document are disjoint, none lies outside `[anchor_root.seq or 1,
  seq_to]`, and no entry lies beyond `seq_to`. A receipt result therefore belongs to exactly one row.
- A tenant document holds, in full, only entries that validate and carry the authorized tenant; the others are
  redacted tuples. The export builder sends a stored row in full only when it validates and its tenant matches; any
  other row goes out as a redacted tuple, with empty hashes when it does not validate (the verifier reports it).
- Integers are exact: the document arrives parsed by Python's JSON reader and is hashed as it is. A float where an
  integer belongs is a malformed entry.
- A document is bounded: `MAX_EXPORT_BYTES` of serialized size, `MAX_EXPORT_ENTRIES` entries and checkpoints. The
  builder refuses a larger document with 413 `export_too_large` before the export is logged; the verifier checks the
  caller's access before it serializes the document to measure it. Results are cached by the document's sha256 for
  `ANCHOR_SWEEP_SECONDS`, and one account may make `EXPORT_CALLS_PER_MINUTE` export and verify-with-export calls a
  minute (429 `rate_limited`).

Accepted limits:
- The size check runs after the plugin framework has parsed the request body: the plugin host sets no body limit of its
  own that this code could read, so the bound on what is read from the wire is the HTTP transport's.
- The rate limit is in memory, per node and per process: a restart resets it, and each node counts on its own.
"""
import hashlib
import json
import time
from datetime import datetime, timezone

from ..tenancy import audit_verify
from ..tenancy.audit import validate_entry, validate_stored_shape
from ..tenancy.audit_checkpoints import MAX_CHECKPOINT_RANGE
from ..tenancy.engagement_anchors import TX_HASH, _ADDRESS, _HEX32
from ..tenancy.ports import AuditStoreError
from . import redmesh_registry as registry
from ..tenancy.adapters.cstore_audit import AuditReadUnavailable
from .audit_chain_verify import _cached, anchors_note, chain_top, factory_check, project_foreign, read_chain_checks
from .config import get_attestation_config

FORMAT = "redmesh.audit-export"
VERSION = 1
MAX_EXPORT_ENTRIES = MAX_CHECKPOINT_RANGE
MAX_EXPORT_BYTES = 8 * 1024 * 1024
EXPORT_CALLS_PER_MINUTE = 6
UNCACHED_SPACING_FACTOR = 3
_monotonic = time.monotonic
def _int(value):
  return type(value) is int


_UNJUDGED = object()  # the slot before an entry could not be read: its link is not judged here
_FIELD_TYPES = {  # every checkpoint field an export carries, and what it must be
  "seq_from": _int, "seq_to": _int, "chain_id_evm": _int, "block": _int,
  "root_hash": lambda value: isinstance(value, str) and _HEX32.fullmatch(value) is not None,
  "chain_id_hash": lambda value: isinstance(value, str) and _HEX32.fullmatch(value) is not None,
  "tx_hash": lambda value: isinstance(value, str) and TX_HASH.fullmatch(value) is not None,
  "registry": lambda value: isinstance(value, str) and _ADDRESS.fullmatch(value) is not None,
  "node": lambda value: isinstance(value, str) and _ADDRESS.fullmatch(value) is not None,
  "attester": lambda value: isinstance(value, str) and _ADDRESS.fullmatch(value) is not None,
  "network": lambda value: isinstance(value, str) and 0 < len(value) <= 64,
  "status": lambda value: isinstance(value, str) and 0 < len(value) <= 32,
}
_FAILED_CHECKS = frozenset({"wrong_registry", "wrong_chain", "no_receipt", "reverted", "no_event", "wrong_attestor",
                            "wrong_range", "wrong_chain_id_hash", "wrong_root", "block_changed", "confirmation_lost",
                            "registry_not_created_by_factory", "factory_pin_invalid"})


class ExportRefused(Exception):
  """A refusal the endpoint answers as `{error, status_code}`."""

  def __init__(self, status_code, error):
    super().__init__(error)
    self.status_code, self.error = status_code, error


def take_call(owner, account_id, count=True):
  """Count one export or verify-with-export call of `account_id`; over the limit it raises 429 `rate_limited`.
  With `count=False` it only checks the limit (a refusal that costs the caller no call, after a cheap early check)."""
  now = owner.time()
  calls = owner.__dict__.setdefault("_audit_export_calls", {}).setdefault(account_id, [])
  calls[:] = [moment for moment in calls if 0 <= now - moment < 60]
  if len(calls) >= EXPORT_CALLS_PER_MINUTE:
    raise ExportRefused(429, "rate_limited")
  if count:
    calls.append(now)


def _intact(chain_id, entry, seq, before):
  """Whether a stored row holds together, whoever owns it: its hashes recompute (`validate_entry`), it sits in its slot,
  its hashes are digests, and its link is the entry before it (`before`, the stored hash of the slot before;
  `_UNJUDGED` when that slot could not be read, which the verifier of the document reports)."""
  try:
    validate_entry(entry, chain_id)
  except (AuditStoreError, TypeError, ValueError, AttributeError):
    return False
  return (entry["seq"] == seq and audit_verify._is_hash(entry["entry_hash"])
          and (entry["prev_hash"] is None or audit_verify._is_hash(entry["prev_hash"]))
          and (before is _UNJUDGED or entry["prev_hash"] == before))


def _empty(seq):
  return {"seq": seq, "body_hash": "", "entry_hash": ""}  # a slot that holds nothing readable: its place stays


def _checkpoint_view(row):
  """The checkpoint as an export carries it: only the fields it lists, each only when it has its type."""
  return {name: row[name] for name, valid in _FIELD_TYPES.items() if name in row and valid(row[name])}


def export_chain(owner, store, audit, *, tenant_id=None, seq_from=None, seq_to=None):
  """The export document of `seq_from..seq_to`. A failing store read raises."""
  audit.read_budget = get_attestation_config(owner)["ANCHOR_BUDGET_SECONDS"]  # the segment reads share the request budget
  raw = audit.raw_head()  # the one read of the head pointer: its check, the range and `head_seq` all use it
  try:
    audit.validate_head(raw)  # the check `head()` applies, on the value just read
  except AuditReadUnavailable:
    raise  # the store could not be read: unavailable, not inconsistent
  except AuditStoreError:
    raise ExportRefused(409, "head_inconsistent") from None  # it read, and it does not validate
  proof = get_attestation_config(owner)["PROOF"]
  rows = []
  if proof != "disabled":
    valid, invalid = store.list_audit_checkpoints(audit.namespace)
    if invalid:
      raise ExportRefused(409, "checkpoint_invalid")  # alignment rests on the list, and no range is trusted past a bad row
    rows = list(valid.values())
  head_seq, top = chain_top(audit, raw, rows)
  if (raw is None and top > 0) or head_seq < top:
    raise ExportRefused(409, "head_inconsistent")  # the verifier's `head_missing` or `head_behind`: never exported
  head = head_seq
  seq_from = 1 if seq_from is None else seq_from
  # past the chain's top there is nothing to export, and the audit_exported entry would move the top
  if not _int(seq_from) or not 1 <= seq_from <= max(head, 1) or (seq_to is not None and (
      not _int(seq_to) or not seq_from - 1 <= seq_to <= head)):
    raise ExportRefused(400, "invalid_range")
  ends = {row["seq_to"] for row in rows}
  anchor = None
  if seq_from > 1:
    anchor = next((row for row in rows if row["seq_to"] == seq_from - 1), None)
    if anchor is None:
      raise ExportRefused(400, "range_not_aligned")  # a range starts at 1 or right after a checkpoint
  if seq_to is None:
    fits = head - seq_from + 1 <= MAX_EXPORT_ENTRIES
    seq_to = head if fits else max((end for end in ends if seq_from <= end < seq_from + MAX_EXPORT_ENTRIES), default=None)
    if seq_to is None:
      raise ExportRefused(400, "range_too_large")  # no checkpoint ends within the cap
  elif seq_to != head and seq_to not in ends:
    raise ExportRefused(400, "range_not_aligned")  # an end below the head is a checkpoint's
  elif seq_to - seq_from + 1 > MAX_EXPORT_ENTRIES:
    raise ExportRefused(400, "range_too_large")
  # RM-291 phase 5: a compacted range comes from its segments; one R1FS cannot return, or that is not the record's, is no export
  bad = audit.bad_segments(seq_from - 1 if anchor is not None else seq_from, seq_to)
  if bad:
    raise ExportRefused(503 if all(status == "unavailable" for _, status in bad) else 409,
                        "segment_unavailable" if all(status == "unavailable" for _, status in bad) else "segment_mismatch")
  before = None  # the stored hash of the slot before the next entry
  if anchor is not None:
    stored = audit.raw_entry(seq_from - 1)
    before = stored.get("entry_hash") if isinstance(stored, dict) else None
    if not audit_verify._is_hash(before):
      raise ExportRefused(503, "unavailable")  # the anchor must be a digest
  entries = []
  for seq in range(seq_from, seq_to + 1):
    entry = audit.raw_entry(seq)
    if not isinstance(entry, dict):
      entries.append(_empty(seq))  # a slot is never left out: positions stay fixed
      before = _UNJUDGED
      continue
    if tenant_id is None:
      try:
        validate_entry(entry, audit.namespace)
        if entry["seq"] != seq:
          raise ValueError("the entry is not the one of its slot")
      except (AuditStoreError, KeyError, TypeError, ValueError, AttributeError):
        entries.append(_empty(seq))  # a row that is no entry of its slot keeps its place: the verification reports it
        before = _UNJUDGED
        continue
    if tenant_id is not None:
      if not _intact(audit.namespace, entry, seq, before):
        entries.append(_empty(seq))  # a broken row never hides behind a projection, whoever owns it
        before = _UNJUDGED
        continue
      if entry.get("tenant_id") != tenant_id:
        entry = project_foreign(audit, entry, seq, link=False)
    before = entry["entry_hash"] if isinstance(entry.get("entry_hash"), str) else _UNJUDGED
    entries.append(entry)
  document = {"format": FORMAT, "version": VERSION, "mode": "full" if tenant_id is None else "tenant",
              "chain_id": audit.namespace, "chain_id_hash": registry.audit_chain_id_hash(audit.namespace).hex(),
              **({"tenant_id": tenant_id} if tenant_id is not None else {}),
              "exported_at": datetime.now(timezone.utc).isoformat(), "seq_from": seq_from, "seq_to": seq_to,
              "head_seq": head, **({"proof": "disabled"} if proof == "disabled" else {})}
  if anchor is not None:
    document["anchor_root"] = {"seq": seq_from - 1, "entry_hash": stored["entry_hash"]}
  document["entries"] = entries
  document["checkpoints"] = [
    _checkpoint_view(row) for row in rows if row["seq_to"] <= seq_to and (row["seq_from"] >= seq_from or row is anchor)]
  if len(json.dumps(document, separators=(",", ":"))) > MAX_EXPORT_BYTES:
    raise ExportRefused(413, "export_too_large")  # as `check_export` measures it: a file that could never be verified
  return document


def check_export(owner, export):
  """Refuse a document that is too large, of another format or version, or not shaped as the contract says, and one
  whose checkpoints disagree with the node's pinned network and chain. The caller has been authorized for the
  document's mode and tenant before this runs (it serializes the document to measure it)."""
  if not isinstance(export, dict):
    raise ExportRefused(400, "export_unsupported")
  try:
    size = len(json.dumps(export, separators=(",", ":")))
  except (TypeError, ValueError, RecursionError):
    raise ExportRefused(400, "export_invalid") from None
  if size > MAX_EXPORT_BYTES:
    raise ExportRefused(413, "export_too_large")
  if export.get("format") != FORMAT or not _int(export.get("version")) or export["version"] != VERSION:
    raise ExportRefused(400, "export_unsupported")
  invalid = ExportRefused(400, "export_invalid")
  chain_id, anchor = export.get("chain_id"), export.get("anchor_root")
  try:
    chain_hash = registry.audit_chain_id_hash(chain_id).hex() if isinstance(chain_id, str) else None
  except UnicodeEncodeError:
    raise invalid from None  # a lone surrogate cannot be hashed
  if (export.get("mode") not in ("full", "tenant") or not isinstance(chain_id, str) or not 1 <= len(chain_id) <= 256
      or export.get("chain_id_hash") != chain_hash
      or (export["mode"] == "tenant" and (not isinstance(export.get("tenant_id"), str) or not export["tenant_id"]))
      or not _int(export.get("seq_from")) or not _int(export.get("seq_to"))
      or not _int(export.get("head_seq")) or export["head_seq"] < export["seq_to"]
      or not isinstance(export.get("exported_at"), str)
      or export.get("proof", "disabled") != "disabled" or (export.get("proof") == "disabled" and export.get("checkpoints"))
      or not isinstance(export.get("entries"), list) or not isinstance(export.get("checkpoints"), list)):
    raise invalid
  if anchor is not None and not (isinstance(anchor, dict) and anchor.keys() == {"seq", "entry_hash"} and _int(anchor["seq"])
                                 and anchor["seq"] >= 1 and isinstance(anchor["entry_hash"], str)
                                 and _HEX32.fullmatch(anchor["entry_hash"])):
    raise invalid
  first = 1 if anchor is None else anchor["seq"] + 1
  seq_to = export["seq_to"]
  if (export["seq_from"] != first or seq_to < first - 1 or seq_to - first + 1 > MAX_EXPORT_ENTRIES
      or len(export["entries"]) != seq_to - first + 1 or len(export["checkpoints"]) > MAX_EXPORT_ENTRIES + 1):
    raise invalid  # one entry per slot from `seq_from` to `seq_to`
  for position, entry in enumerate(export["entries"]):
    if not isinstance(entry, dict) or not _int(entry.get("seq")) or entry["seq"] != first + position:
      raise invalid  # strictly contiguous seqs
    if "body_hash" in entry and entry.keys() != {"seq", "body_hash", "entry_hash"}:
      raise invalid  # a redacted tuple is exactly those three fields
  if export["mode"] == "tenant":
    for entry in export["entries"]:
      if "body_hash" in entry:
        continue
      try:
        validate_stored_shape(entry, chain_id)
      except (AuditStoreError, TypeError, ValueError, AttributeError):
        raise invalid from None
      if entry.get("tenant_id") != export["tenant_id"]:
        raise invalid  # a full entry of the tenant's document is the tenant's own
  rows = export["checkpoints"]
  for row in rows:
    if (not isinstance(row, dict) or not _int(row.get("seq_from")) or not _int(row.get("seq_to"))
        or not 1 <= row["seq_from"] <= row["seq_to"]
        or not isinstance(row.get("root_hash"), str) or not _HEX32.fullmatch(row["root_hash"])
        or row.get("chain_id_hash") != chain_hash
        or not isinstance(row.get("registry"), str) or not isinstance(row.get("network"), str)
        or not _int(row.get("chain_id_evm")) or not isinstance(row.get("status"), str)
        or ("tx_hash" in row and (not isinstance(row["tx_hash"], str) or not TX_HASH.fullmatch(row["tx_hash"])))
        or ("attester" in row and not isinstance(row["attester"], str))
        or ("block" in row and not _int(row["block"]))):
      raise invalid
  if seq_to != export["head_seq"] and seq_to not in {row["seq_to"] for row in rows}:
    raise invalid  # a range ends at the head or at a checkpoint's end
  low, previous = (anchor["seq"] if anchor else 1), 0
  for row in sorted(rows, key=lambda item: (item["seq_to"], item["seq_from"])):
    ends_at_anchor = anchor is not None and row["seq_to"] == anchor["seq"]
    if (not low <= row["seq_to"] <= seq_to or row["seq_from"] <= previous
        or (row["seq_from"] < first and not ends_at_anchor)):
      raise invalid  # outside the range, overlapping or a duplicate
    previous = row["seq_to"]
  if rows:
    try:
      network, chain_evm = owner.bc.get_evm_network(), owner._attestation_expected_chain_id()
    except Exception:
      raise ExportRefused(503, "unavailable") from None
    pinned = str(get_attestation_config(owner)["REGISTRY_ADDRESS"]).lower()
    if any(row["network"] != network or row["chain_id_evm"] != chain_evm or row["registry"].lower() != pinned
           for row in rows):
      raise invalid  # network, chain and registry are the node's pins, with or without a tx_hash


def _pinned_attester(owner):
  """The address the node submits checkpoints with (the sweep's `attester`); empty when it has no usable key."""
  try:
    from eth_account import Account
    key = owner._attestation_get_tenant_private_key()
    return Account.from_key(key).address if key else ""
  except Exception:
    return ""


def verify_export(owner, export):
  """Verify a document that `check_export` accepted; the result is that of `verify_chain`. Cached by the document's
  sha256 and the node's pins (registry, proof setting, attester) for `ANCHOR_SWEEP_SECONDS`. A call that is not served
  from the cache is node-wide: one at a time, and at least `UNCACHED_SPACING_FACTOR * ANCHOR_BUDGET_SECONDS` after the
  last one, whoever asks; otherwise 429 `rate_limited`."""
  config = get_attestation_config(owner)
  pins = [config["REGISTRY_ADDRESS"], config["PROOF"], _pinned_attester(owner), config["FACTORY_ADDRESS"], config["DEPLOYMENT_ID_HASH"], config["FACTORY_STATE"]]
  digest = hashlib.sha256(json.dumps({"export": export, "pins": pins}, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

  def make():
    now = owner.time()
    last = owner.__dict__.get("_audit_export_last_uncached")
    if owner.__dict__.get("_audit_export_running") or (
        last is not None and 0 <= now - last < UNCACHED_SPACING_FACTOR * config["ANCHOR_BUDGET_SECONDS"]):
      raise ExportRefused(429, "rate_limited")
    owner._audit_export_running, owner._audit_export_last_uncached = True, now
    try:
      return _verify(owner, export)
    finally:
      owner._audit_export_running = False

  return _cached(owner.__dict__.setdefault("_audit_export_verify_cache", {}), digest, owner.time(),
                 config["ANCHOR_SWEEP_SECONDS"], make)


def _verify(owner, export):
  started = _monotonic()
  chain_id, mode, anchor = export["chain_id"], export["mode"], export.get("anchor_root")
  attester = _pinned_attester(owner)
  rows = []
  for row in sorted(export["checkpoints"], key=lambda item: (item["seq_to"], item["seq_from"])):
    rows.append({"seq_from": row["seq_from"], "seq_to": row["seq_to"], "root_hash": row["root_hash"],
                 "chain_id_hash": row["chain_id_hash"], "registry": row["registry"], "chain_id_evm": row["chain_id_evm"],
                 "attester": attester, "status": "submitted",  # never the export's own attester or status
                 **({"tx_hash": row["tx_hash"]} if "tx_hash" in row else {}),
                 "exported_status": row["status"] if isinstance(row.get("status"), str) and row["status"] else "unknown"})
  for index, row in enumerate(rows):
    row["index"] = index
  by_row, anchors, unchecked = read_chain_checks(owner, rows, started, attestor_role=True, key=lambda row: row["index"])
  checks = {row["seq_to"]: by_row[row["index"]] for row in rows if row["index"] in by_row}  # each result is its row's
  ending = [row for row in rows if anchor and row["seq_to"] == anchor["seq"]]  # the checkpoint the range starts after
  rest = [row for row in rows if row not in ending]
  problem, verified, unproven = None, False, False
  if anchor:
    if not ending:
      problem = "anchor_root_unproven"
    else:
      check = checks.get(anchor["seq"])
      if ending[0]["root_hash"] != anchor["entry_hash"]:
        problem = "anchor_root_mismatch"
      elif "tx_hash" not in ending[0] or check == "not_final":
        problem = "anchor_root_unverified"  # nothing on chain proves it, or not yet final
      elif check in _FAILED_CHECKS:
        problem = check
      elif check is None:
        unproven = True  # the receipt was not read (the chain is unreachable): not proven, never ok, and no evidence of tampering
      verified = problem is None and check == "verified"
  result = audit_verify.verify_entries(
    export["entries"], chain_id=chain_id, mode=mode, checkpoints=rest, chain_checks=checks, anchor_root=anchor,
    anchor_verified=verified, top=export["seq_to"], anchor_problem=problem, anchor_unproven=unproven)
  result["checkpoints"] = [{**item, "anchor_status": row["exported_status"]} for item, row in zip(result["checkpoints"], rest)]
  if ending:
    check = checks.get(anchor["seq"])
    state = "mismatched" if problem and problem != "anchor_root_unverified" else (
      "not_final" if check == "not_final" else {"verified": "verified", None: "local_only"}.get(check, "not_checked"))
    result["checkpoints"].insert(0, {"seq_from": ending[0]["seq_from"], "seq_to": anchor["seq"], "status": state,
                                     **({"reason": problem} if problem else {}), "anchor_status": ending[0]["exported_status"]})
  note = anchors_note(rows) if any("tx_hash" in row for row in rows) else "the export carries no anchor references"
  return {**result, "chain_id": chain_id, **({"tenant_id": export["tenant_id"]} if mode == "tenant" else {}), "anchors": anchors, "unchecked": unchecked,
          "factory_check": factory_check(owner, anchors), "checked_at": datetime.now(timezone.utc).isoformat(), **({"anchors_note": note} if anchors == "not_checked" else {})}
