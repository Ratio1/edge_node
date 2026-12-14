"""What the audit reads say about the chain (RM-313 Thin V2 WP-5, design 8 and 9).

Per entry: `chain`, null when the entry has no row, else `{state, in_trail, tx_hash?, block?, chain_time?, node?, chain_id?}` (`chain_time` is epoch
seconds). Per page: `chain_status` (`{configured, chain_id?, explorer_tx_url?, chainref_start, delayed, detail?}`; `detail` is for the
platform administrator only) and `attention` (`[{seq, tenant_id, reason, action?}]`), both over the entries of the page, which the caller
already filtered by tenant. A tenant reader learns only that the chain is `delayed`, never why or on which node.
"""
from ...services import audit_chainref, chain_service
from ...services.config import get_attestation_config
from ...tenancy.audit import mask_node_facts, validate_entry

_FUNDS_CODES = ("insufficient_funds", "over_cost_cap", "l1_fee_unavailable")
CHECKS = ("confirmed", "not_found", "hash_mismatch", "unavailable")


def _refs(owner, namespace):
  return audit_chainref.ChainRefs(owner, namespace)


def row_of(refs, entry):
  row = refs.get(audit_chainref.row_field(audit_chainref.EVENT_TYPE, entry["entry_hash"]))
  return row if isinstance(row, dict) else None


def chain_of(row):
  """The per-entry `chain` of a row; None without one."""
  if row is None:
    return None
  out = {"state": row.get("state"), "in_trail": row.get("in_trail") is not False}
  for key in ("tx_hash", "block", "chain_time", "node", "chain_id"):
    if row.get(key) is not None:
      out[key] = row[key]
  return out


def status_of(owner, refs, admin):
  """`chain_status` of the node's namespace: from the config and the nodes' chain status rows. Never raises."""
  cfg = get_attestation_config(owner)
  statuses = []
  try:
    for node in owner.chainstore_hkeys(hkey=refs.status_key) or []:
      value = owner.chainstore_hget(hkey=refs.status_key, key=node)
      if isinstance(value, dict) and value.get("code"):
        statuses.append(value)
  except Exception:
    statuses = []
  status = {"configured": bool(cfg["RECORDING"]), "delayed": bool(statuses)}
  if cfg["CHAIN_ID"]:
    status["chain_id"] = cfg["CHAIN_ID"]
  if cfg["EXPLORER_TX_URL"]:
    status["explorer_tx_url"] = cfg["EXPLORER_TX_URL"]
  try:
    status["chainref_start"] = refs.start()
  except Exception:
    status["chainref_start"] = None
  if admin and statuses:
    latest = max(statuses, key=lambda item: item.get("time") or 0)
    detail = {"reason": latest["code"]}
    if latest.get("node"):
      detail["node"] = latest["node"]
    if isinstance(latest.get("time"), (int, float)):
      detail["time"] = int(latest["time"] * 1000)  # the console reads milliseconds; the node keeps seconds
    if latest["code"] in _FUNDS_CODES:
      detail["funds"] = "empty"
    status["detail"] = detail
  return status


def attention_of(entries, rows, start, recording):
  """Entries of the page that need a person: a failed row, an entry no longer in the trail, or no row at or above the start mark."""
  out = []
  for entry, row in zip(entries, rows):
    if row is None:
      reason = "no_chain_record" if recording and start is not None and entry["seq"] >= start else None
    elif row.get("in_trail") is False:
      reason = "not_in_trail"
    else:
      reason = "failed" if row.get("state") == "failed" else None
    if reason:
      out.append({"seq": entry["seq"], "tenant_id": entry.get("tenant_id"), "reason": reason, "action": entry.get("action"),
                  "entry_hash": entry.get("entry_hash")})
  return out


def split_attention(refs, tenant_id, seen):
  """`not_in_trail` items for the entries the trail check found replaced (the split list): the platform administrator (`tenant_id` None) sees
  all, a tenant reader only its own tenant's. A replaced entry may be on no page, so the list is read apart from the page. Never raises."""
  out = []
  for entry in refs.splits().values():
    if entry["entry_hash"] in seen or (tenant_id is not None and entry.get("tenant_id") != tenant_id):
      continue  # two replaced entries of one seq are two items: the hash tells them apart
    out.append({"seq": entry["seq"], "tenant_id": entry.get("tenant_id"), "reason": "not_in_trail", "action": entry.get("action"),
                "entry_hash": entry["entry_hash"]})
  return out


def decorate(owner, namespace, entries, admin, tenant_id=None):
  """`(entries with their `chain`, chain_status, attention)` for one page of entries. A node that cannot read the rows answers the page
  without them (never an error for a banner). `attention` also names the replaced entries of the split list (those of `tenant_id` for a
  tenant reader)."""
  refs = _refs(owner, namespace)
  try:
    rows = [row_of(refs, entry) for entry in entries]
  except Exception:
    return entries, status_of(owner, refs, admin), []
  status = status_of(owner, refs, admin)
  shown = [{**entry, "chain": chain_of(row)} for entry, row in zip(entries, rows)]
  attention = attention_of(entries, rows, status.get("chainref_start"), status["configured"])
  attention += split_attention(refs, None if admin else tenant_id, {item["entry_hash"] for item in attention if item["reason"] == "not_in_trail"})
  return shown, status, attention


def entry_detail(owner, store, seq, tenant_id, admin):
  """The `get_audit_entry` reply for `seq`, or None when there is no such entry (or it is not the tenant's). The stored data comes back
  as the reader may see it; `chain_check` is the node's own read of the chain for the entry hash, `hash_mismatch` when the stored entry does
  not recompute (the node checks a masked entry too, so the reader is told so)."""
  try:
    entry = store.entry(seq)
  except Exception:
    entry = store.raw_entry(seq)
    if not isinstance(entry, dict):
      return None
    verdict = "hash_mismatch"
  else:
    verdict = None
  if entry is None or (tenant_id is not None and entry.get("tenant_id") != tenant_id):
    return None
  if verdict is None:
    try:
      validate_entry(entry, store.namespace)
    except Exception:
      verdict = "hash_mismatch"
  if verdict is None:
    verdict, _ = chain_service.check(owner, audit_chainref.EVENT_TYPE, entry["entry_hash"])
  if verdict == "hash_mismatch" and not admin:
    # A row that fails validation may carry another tenant's content under this tenant's id: a tenant reader gets nothing derived from it
    # (no entry, node facts, hash, chain row), only the check result and what it sent itself.
    return {"seq": seq, "chain_check": verdict}
  try:
    row = row_of(_refs(owner, store.namespace), entry)
  except Exception:
    row = None
  shown = entry if admin else mask_node_facts(entry)
  detail = {"seq": seq, "entry_hash": entry["entry_hash"], "chain_check": verdict, "chain": chain_of(row)}
  detail["entry"] = shown
  for key in ("node_facts", "node_facts_masked"):
    if key in shown:
      detail[key] = shown[key]
  if shown.get("node_facts_masked"):
    detail["checked_by"] = "node"  # the reader cannot recompute a masked entry; the node did
  return detail


def export_rows(owner, namespace, entries):
  """`{seq: {state, in_trail, tx_hash?, masked?}}` for the entries of an export the caller sees in full and that have a chain row. Never raises."""
  refs = _refs(owner, namespace)
  rows = {}
  try:
    for entry in entries:
      if not (isinstance(entry, dict) and "tenant_id" in entry and isinstance(entry.get("entry_hash"), str)):
        continue
      row = row_of(refs, entry)
      if row is None and not entry.get("node_facts_masked"):
        continue
      shown = chain_of(row) or {}
      rows[str(entry["seq"])] = {**{k: shown[k] for k in ("state", "in_trail", "tx_hash") if k in shown},
                                 **({"masked": True} if entry.get("node_facts_masked") else {})}
  except Exception:
    return {}
  return rows
