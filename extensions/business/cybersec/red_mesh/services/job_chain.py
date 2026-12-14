"""RM-313 Thin V2 (design 7, 17): the job start and end entries, written by the launcher node only.

A job's start and end are ordinary audit entries (`test_started`, `test_ended`; `test_start_requested` for the launch gate). Their
body carries `node_facts` (who took part and from which IP, one source: `node_info`) and the facts V1 sent to the chain as
commitments (mode, node count, engagement, report digest, score). The chain gets only the entry hash, through the chain service
(`audit_entry`): a job entry is sent like any other entry by the hook of `log_audit_event`.

Rules the code below keeps:
- Only `job_specs["launcher"]` writes. A job with no tenant binding writes nothing.
- A write never raises into the job: it returns the entry, or None (logged by the audit writer).
- The request id of an entry is derived from the job id and the action, so a second write of the same entry (a retry after a crash)
  finds the first one and writes no second entry.
- The full node IP is in the stored entry; readers get it masked (`tenancy.audit.mask_node_facts`).
"""
import hashlib
import ipaddress
from uuid import UUID

from ..constants import RUN_MODE_CONTINUOUS_MONITORING
from ..tenancy.audit import validate_entry
from .config import get_attestation_config
from . import audit_chainref, chain_service
from . import redmesh_registry as registry

SOURCE = "node_info"


def ip_obf(ip):
  """The V1 obfuscated form: `0x` + first and last octet in hex; `0x0000` for no IPv4."""
  try:
    parsed = ipaddress.ip_address(str(ip).strip())
  except ValueError:
    return "0x0000"
  if parsed.version != 4:
    return "0x0000"
  octets = str(parsed).split(".")
  return f"0x{int(octets[0]):02x}{int(octets[-1]):02x}"


def _fact(info, node):
  entry = info.get(node) if isinstance(info, dict) else None
  ip = entry.get("ip") if isinstance(entry, dict) else None
  ip = ip if isinstance(ip, str) and ip else None
  return {"node": node, "ip": ip, "ip_obf": ip_obf(ip)}


def node_facts(owner, job_specs, workers=None):
  """`node_facts` of a job: the launcher and the sorted workers, every IP read from `node_info` (the one source that exists at start and
  end for every node). A node with no entry has `ip` null and `0x0000`."""
  reader = getattr(owner, "_read_node_info", None)
  try:
    info = reader() if callable(reader) else None
  except Exception:
    info = None
  workers = job_specs.get("workers") if workers is None else workers
  nodes = sorted(str(node) for node in (workers or {}))
  return {"source": SOURCE, "launcher": _fact(info, str(job_specs.get("launcher") or owner.ee_addr)),
          "workers": [_fact(info, node) for node in nodes]}


def network_label(owner):
  """The network of a V2 event: the configured chain id (`eip155:<id>`), never the V1 label. Empty when recording is off."""
  try:
    chain_id = get_attestation_config(owner)["CHAIN_ID"]
  except Exception:
    chain_id = 0
  return f"eip155:{chain_id}" if chain_id else None


def is_launcher(owner, job_specs):
  return isinstance(job_specs, dict) and bool(job_specs.get("launcher")) and job_specs.get("launcher") == getattr(owner, "ee_addr", None)


def _binding(job_specs):
  binding = job_specs.get("execution_binding") if isinstance(job_specs, dict) else None
  if hasattr(binding, "to_dict"):
    binding = binding.to_dict()
  return binding if isinstance(binding, dict) else {}


def tenant_of(job_specs):
  tenant = _binding(job_specs).get("tenant_id") or (job_specs.get("tenant_id") if isinstance(job_specs, dict) else None)
  return tenant if isinstance(tenant, str) and tenant else None


def request_id(job_id, action):
  """A version 4 UUID derived from the job id and the action: the same entry asked for twice has one request id."""
  digest = hashlib.sha256(f"redmesh.job_entry/1\x00{job_id}\x00{action}".encode("utf-8")).digest()
  return str(UUID(bytes=digest[:16], version=4))


def write_entry(owner, action, job_specs, facts, *, actor="system", outcome="allowed", reason=None, tenant_id=None):
  """Write one job entry (`facts` are the optional body fields besides `node_facts`, which is built here). Returns the stored entry
  (`{..., "_already_decided": bool}`) or None. Launcher only."""
  if not is_launcher(owner, job_specs):
    return None
  tenant_id = tenant_id or tenant_of(job_specs)
  job_id = job_specs.get("job_id")
  if tenant_id is None or not isinstance(job_id, str) or not job_id:
    return None
  node_info = node_facts(owner, job_specs)
  details = {"job_id": job_id, "tenant_id": tenant_id, "actor": actor, "outcome": outcome,
             "audit_request_id": request_id(job_id, action), "change_payload": node_info,
             "entry_facts": {"node_facts": node_info, **facts}}
  if reason is not None:
    details["reason"] = reason
  try:
    entry = owner._log_audit_event(action, details)
  except Exception:
    return None
  return {key: value for key, value in entry.items() if not key.startswith("_")} if isinstance(entry, dict) else None


def start_facts(job_specs):
  """The facts V1 sent at job start: mode, node count, the engagement hash (omitted when the job has none)."""
  facts = {"test_mode": "continuous" if str(job_specs.get("run_mode") or "").upper() == RUN_MODE_CONTINUOUS_MONITORING else "singlepass",
           "node_count": len(job_specs.get("workers") or {})}
  engagement = _binding(job_specs).get("engagement_hash") or job_specs.get("engagement_hash")
  if isinstance(engagement, str) and engagement:
    facts["engagement"] = engagement
  return facts


def write_started(owner, job_specs, *, request_seq=None, actor="system"):
  """`test_started`, written after the job record exists. `request_seq` names the `test_start_requested` entry of the gated case."""
  facts = start_facts(job_specs)
  if request_seq is not None:
    facts["request_seq"] = request_seq
  entry = write_entry(owner, "test_started", job_specs, facts, actor=actor)
  note_entry(owner, job_specs, "test_started", entry)
  return entry


def note_entry(owner, job_specs, name, entry):
  """The pointer `chain_entries[name] = {seq, entry_hash}` on the job record (the chain state is read from the row). With recording off the
  pointer says `audit_only: True`: no row is expected for it, so a verifier may judge that side by its V1 record; a pointer without the
  mark expects a row, and a row that cannot be read is pending, never absent."""
  if isinstance(entry, dict) and isinstance(entry.get("seq"), int) and isinstance(entry.get("entry_hash"), str):
    job_specs.setdefault("chain_entries", {})
    if not isinstance(job_specs["chain_entries"], dict):
      job_specs["chain_entries"] = {}
    pointer = {"seq": entry["seq"], "entry_hash": entry["entry_hash"]}
    if not audit_chainref.recording_on(owner):
      pointer["audit_only"] = True
    job_specs["chain_entries"][name] = pointer


def end_facts(owner, job_specs, workers, score, report_cid, report_bytes=None):
  """The facts V1 sent at test end, now in the entry: mode, node count, pass, score, and the SHA-256 of the report bytes. Raises
  `ValueError` when the report cannot be read: a digest of no report binds nothing."""
  cid = owner._resolve_attestation_report_cid(workers, preferred_cid=report_cid)
  digest = registry.report_sha256(owner._attestation_report_bytes(cid, report_bytes)).hex()
  facts = start_facts(job_specs)
  facts.pop("engagement", None)
  facts.update(job_pass=max(int(job_specs.get("job_pass") or 1), 0), score=max(int(round(float(score or 0))), 0), report_sha256=digest)
  return facts


def write_ended(owner, job_specs, workers, score, report_cid, report_bytes=None):
  """The `test_ended` entry (launcher only), or None: not the launcher, no report to digest, the append failed, or recording is on and the entry
  could not be queued for the chain (the entry stays in the trail; the retry queues it). Idempotent by job id."""
  if not is_launcher(owner, job_specs):
    return None
  try:
    facts = end_facts(owner, job_specs, workers, score, report_cid, report_bytes)
  except Exception:  # no report to digest, or an owner without the report readers; the end entry is never worth a failed job
    return None
  entry = write_entry(owner, "test_ended", job_specs, facts)
  note_entry(owner, job_specs, "test_ended", entry)
  if entry is not None and chain_service.enqueue(owner, audit_chainref.EVENT_TYPE, entry).get("state") == "unqueued":
    return None  # no row: nothing would send the hash, and a job saved as submitted could not be retried (it has no failed row); the retry writes the row
  return entry


# --- the launch gate (design 17) -------------------------------------------------------------------------------------------

GATE_TIMEOUT_SECONDS = 120  # the V1 receipt timeout


def gate_launch(owner, job_specs, *, actor="system", timeout=GATE_TIMEOUT_SECONDS):
  """The launch gate for a launch that requires proof. Writes `test_start_requested` and waits for its hash to be mined
  (`chain_service.record_now`, no finality). Returns `(refusal, request_seq)`: `refusal` is None when the launch may go on, else
  `{error: attestation_failed, reason, detail}` and the launch is refused (no job record, so no worker is dispatched); `request_seq` is the
  seq of the request entry (None when it was not written)."""
  entry = write_entry(owner, "test_start_requested", job_specs, start_facts(job_specs), actor=actor)
  if entry is None:
    return _refusal("audit_unavailable"), None
  result = chain_service.record_now(owner, audit_chainref.EVENT_TYPE, entry, timeout=timeout)
  if result.get("ok"):
    return None, entry["seq"]
  return _refusal(str(result.get("reason") or "rpc_error")), entry["seq"]


def _refusal(reason):
  return {"error": "attestation_failed", "reason": reason,
          "detail": f"Required job-start chain record was not created ({reason})"}


# --- the job's chain, as the job reply shows it ---------------------------------------------------------------------------------

def _row(owner, pointer):
  if not (isinstance(pointer, dict) and isinstance(pointer.get("entry_hash"), str)):
    return None
  return chain_service.status(owner, audit_chainref.row_field(audit_chainref.EVENT_TYPE, pointer["entry_hash"]))


def chain_side(owner, pointer, template=None, chain_id=None, with_time=False):
  """`{state, entry_hash, tx_hash?, explorer_tx_url?, chain_id?, reason?}` of one entry, None without a pointer or a chain row (recording
  off: nothing to show but the entry, which the audit trail holds). `template` and `chain_id` are read when not given. `with_time` adds `chain_time` (epoch seconds, as the audit list entry) when the row has it."""
  if not isinstance(pointer, dict):
    return None
  row = _row(owner, pointer)
  if not row:
    return None
  if template is None and chain_id is None:
    try:
      health = chain_service.health(owner)
      template, chain_id = health.get("explorer_tx_url"), health.get("chain_id")
    except Exception:
      pass
  entry = {"state": row.get("state"), "entry_hash": pointer.get("entry_hash")}
  # The row names the chain it was sent on; the link is the configured one's, so only a row of that chain gets it (a chain change or an old row: no link).
  row_chain = row.get("chain_id")
  for key, value in (("tx_hash", row.get("tx_hash")), ("explorer_tx_url", template if row_chain and row_chain == chain_id else None), ("chain_id", row_chain),
                     ("reason", row.get("reason") if row.get("state") == "failed" else None),
                     ("chain_time", row.get("chain_time") if with_time else None)):
    if value:
      entry[key] = value
  if with_time and isinstance(row.get("in_trail"), bool):
    entry["in_trail"] = row["in_trail"]  # a split displaced a recorded side: the job reply must not look like valid proof
  return entry


def chain_view(owner, job_specs):
  """`{start, end}` for a job with `chain_entries`, else None. Each side is None or `{state, entry_hash, tx_hash?, explorer_tx_url? ({tx} template), chain_id?, reason?, chain_time?, in_trail?}`."""
  pointers = job_specs.get("chain_entries") if isinstance(job_specs, dict) else None
  if not isinstance(pointers, dict):
    return None
  try:
    health = chain_service.health(owner)
    template, chain_id = health.get("explorer_tx_url"), health.get("chain_id")  # the `{tx}` template, as the list entry sends it
  except Exception:
    template = chain_id = None

  def side(name):
    return chain_side(owner, pointers.get(name), template, chain_id, with_time=True)
  return {"start": side("test_started"), "end": side("test_ended")}


def attach_chain(owner, value, depth=0):
  """Add `chain: {start, end}` beside every `chain_entries` in a reply (a job, or a list or page of jobs). Reads rows only; an error
  leaves the reply as it was."""
  try:
    if isinstance(value, dict):
      out = {key: attach_chain(owner, item, depth + 1) if depth < 4 else item for key, item in value.items()}
      if isinstance(value.get("chain_entries"), dict) and "chain" not in out:
        out["chain"] = chain_view(owner, value)
        if (out["chain"] or {}).get("end", {}) and out["chain"]["end"].get("state") == "failed":
          out["attestation_status"], out["attestation_failure_reason"] = "failed", out.get("attestation_failure_reason") or out["chain"]["end"].get("reason") or "chain_failed"
      return out
    if isinstance(value, list) and depth < 4:
      return [attach_chain(owner, item, depth + 1) for item in value]
  except Exception:
    pass
  return value


def end_status(owner, job_specs):
  """`attestation_status` of a V2 job from its end row: `failed` for a failed row or no end entry, else `submitted`."""
  pointer = (job_specs.get("chain_entries") or {}).get("test_ended") if isinstance(job_specs, dict) else None
  row = _row(owner, pointer)
  if row is None:
    return "failed" if pointer is None else "submitted"
  return "failed" if row.get("state") == "failed" else "submitted"


def is_v2(owner, job_specs):
  """Whether a job's chain write goes through the chain service: chain recording is on. The trail entries exist with recording off too,
  but then the chain write is V1. A job is never moved from V1 to V2: one started with recording off does not verify as V2."""
  return audit_chainref.recording_on(owner)


def started_v2(job_specs):
  """Whether the job started on V2: its start entry was written with recording on (a pointer without `audit_only`). No start pointer is V1."""
  pointers = job_specs.get("chain_entries") if isinstance(job_specs, dict) else None
  pointer = pointers.get("test_started") if isinstance(pointers, dict) else None
  return isinstance(pointer, dict) and pointer.get("audit_only") is not True


def retry_version_reason(owner, stub):
  """`recording_mode_changed` when a retry would write the end on another version than the job's start (no V1-to-V2 migration), else None."""
  return "recording_mode_changed" if started_v2(stub) != is_v2(owner, stub) else None


def failed_sides(owner, job_specs):
  """The pointers of a V2 job (`test_started`, `test_ended`) whose chain row is `failed`, as `{name: pointer}`. The job reply shows the end
  as failed from the row, whatever status the stub saved, so the retry decides from the rows too. Never raises."""
  try:
    pointers = job_specs.get("chain_entries") if isinstance(job_specs, dict) else None
    if not isinstance(pointers, dict):
      return {}
    return {name: pointers[name] for name in ("test_started", "test_ended")
            if (_row(owner, pointers.get(name)) or {}).get("state") == "failed"}
  except Exception:
    return {}


def _saved_end(owner, stub):
  """The end entry the job record points to (`chain_entries.test_ended`) when the trail still holds it unchanged for this job, else None."""
  pointer = (stub.get("chain_entries") or {}).get("test_ended") if isinstance(stub.get("chain_entries"), dict) else None
  if not (isinstance(pointer, dict) and isinstance(pointer.get("seq"), int)):
    return None
  try:
    entry = owner._audit_store().raw_entry(pointer["seq"])
    validate_entry(entry, getattr(owner._audit_store(), "namespace", None))
  except Exception:
    return None
  if entry.get("entry_hash") == pointer.get("entry_hash") and entry.get("action") == "test_ended" \
      and entry.get("object") == {"kind": "job", "id": stub.get("job_id")}:
    return entry
  return None


def retry_end(owner, stub, score, report_cid, workers):
  """The retry of a V2 job (launcher, called by `retry_job_attestation`). Every `failed` row of the job, start or end, is queued again; a
  missing end entry is written. Returns `(submitted, reason)`: False when a failed row could not be queued again. Idempotent: one entry per job."""
  pointers = stub.get("chain_entries") if isinstance(stub.get("chain_entries"), dict) else {}
  for pointer in failed_sides(owner, stub).values():
    queued = chain_service.requeue(owner, audit_chainref.row_field(audit_chainref.EVENT_TYPE, pointer["entry_hash"]))
    if not (isinstance(queued, dict) and queued.get("state") == "stored"):
      return False, "submit_failed"
  if _row(owner, pointers.get("test_ended")) is not None:
    return True, None
  entry = _saved_end(owner, stub) or write_ended(owner, stub, workers, score, report_cid)  # a saved entry is queued as it is: a rebuilt one would differ
  if entry is None:
    return False, "submit_failed"
  queued = chain_service.enqueue(owner, audit_chainref.EVENT_TYPE, entry)  # idempotent; the writer hook already queued it
  if queued.get("state") == "unqueued":
    return False, "submit_failed"  # no row: nothing would send the hash, and the next retry must not read this as done
  return True, None


# --- verification of a V2 job (design 17, `verify_attestation`) ----------------------------------------------------------------

_KINDS = (("job_start", "test_started"), ("test", "test_ended"))


def _entry_checks(owner, job_id, name, pointer, record, report_bytes):
  entry = None
  try:
    entry = owner._audit_store().raw_entry(pointer["seq"])
  except Exception:
    entry = None
  entry = entry if isinstance(entry, dict) else None
  checks = {"entry_present": entry is not None}
  if entry is None:
    return entry, checks
  try:
    validate_entry(entry, getattr(owner._audit_store(), "namespace", None))
    recomputes = True
  except Exception:
    recomputes = False
  checks["entry_hash_matches_pointer"] = entry.get("entry_hash") == pointer.get("entry_hash")
  checks["hash_recomputes"] = recomputes
  checks["names_this_job"] = entry.get("object") == {"kind": "job", "id": job_id} and entry.get("action") == name
  if name == "test_ended" and report_bytes is not None:
    checks["report_matches"] = entry.get("report_sha256") == registry.report_sha256(report_bytes).hex()
  return entry, checks


def verify_entries(owner, job_id, job_record, report_bytes=None):
  """`{kind: {ok, checks, chain, reason?}}` for the V2 sides of a job (`chain_entries`). `ok` is True only at `recorded` with the chain read
  at the finality tag matching the row; None (`pending`) while the row is `stored` or `sent`, or the chain cannot be read; False for an
  entry that changed, a report that changed, an entry naming another job, a failed row or a hash the chain does not hold. A test side is never
  True without `report_bytes`: they were loaded and their digest compared (`report_unchecked`, `ok` None, otherwise)."""
  pointers = job_record.get("chain_entries") if isinstance(job_record, dict) else None
  results = {}
  for kind, name in _KINDS:
    pointer = pointers.get(name) if isinstance(pointers, dict) else None
    if not (isinstance(pointer, dict) and isinstance(pointer.get("seq"), int) and isinstance(pointer.get("entry_hash"), str)):
      continue
    _, checks = _entry_checks(owner, job_id, name, pointer, job_record, report_bytes)
    result = {"ok": None, "checks": checks, "source": "chain_entries"}
    broken = next((key for key, held in checks.items() if held is False), None)
    row = _row(owner, pointer)
    state = row.get("state") if row else None
    if not checks["entry_present"]:
      result.update(ok=False, reason="entry_missing")
    elif broken:
      result.update(ok=False, reason=broken)
    elif state == "failed":
      result.update(ok=False, reason="chain_failed")
    elif state == "recorded" and row.get("in_trail") is False:
      result.update(ok=False, reason="not_in_trail")  # the sweep found the slot taken by another entry: a lagging replica may still show the old one
    elif state == "recorded":
      verdict, chain_time = chain_service.check(owner, audit_chainref.EVENT_TYPE, pointer["entry_hash"])
      checks["chain_record"] = verdict
      if verdict == "confirmed" and row.get("chain_time") in (None, chain_time):
        result.update(ok=True)
      elif verdict == "not_found" or verdict == "confirmed":
        result.update(ok=False, reason="not_on_chain" if verdict == "not_found" else "chain_time_mismatch")
      else:
        result.update(reason="chain_unavailable")
    else:
      result.update(reason="pending")
    if kind == "test" and report_bytes is None and result["ok"] is True:
      result.update(ok=None, reason="report_unchecked")  # the end entry is on the chain, but its report was not compared: not a pass
    result["chain"] = {"state": state}
    if kind == "test":
      result["report_bytes_checked"] = report_bytes is not None
    results[kind] = result
  return results


def linkage(results, pointers=None):
  """Linkage by job id: both sides name the job and the start seq is below the end seq. `pointers` is the job's `chain_entries`, where
  the seqs are. A job with no V2 start does not link."""
  start, end = results.get("job_start"), (results.get("test") or {})
  if start is None:
    return {"ok": False, "by": "job_id"}
  seqs = [((pointers or {}).get(name) or {}).get("seq") for name in ("test_started", "test_ended")]
  ordered = not all(type(seq) is int for seq in seqs) or seqs[0] < seqs[1]
  named = lambda side: (side.get("checks") or {}).get("names_this_job")  # an end not written yet has no checks
  return {"ok": bool(start["ok"] is not False and end.get("ok") is not False and named(start) and (not end or named(end)) and ordered), "by": "job_id"}


# --- the engagement's chain (design 13: `engagement_created` and `engagement_revoked` are entries like any other) -----------------

_ENGAGEMENT_ACTIONS = (("engagement_created", "created"), ("engagement_revoked", "revoked"))


def _camel(entry):
  names = {"entry_hash": "entryHash", "tx_hash": "txHash", "explorer_tx_url": "explorerTxUrl", "chain_id": "chainId"}
  return {names.get(key, key): value for key, value in entry.items()}


def engagement_chains(owner, tenant_id, engagement_id=None):
  """`{engagement id: {created, revoked}}` of a tenant's engagements, read from their audit entries and chain rows (camelCase, as the
  tenancy reply). One page of the tenant's newest-first-bounded listing per action (500); an engagement older than that, or with no
  row (recording off), has no side. Never raises."""
  out = {}
  try:
    store = owner._audit_store()
    for action, side in _ENGAGEMENT_ACTIONS:
      for entry in _entries_of(store, tenant_id, action):
        obj = entry.get("object") or {}
        if obj.get("kind") != "engagement" or (engagement_id is not None and obj.get("id") != engagement_id):
          continue
        shown = chain_side(owner, {"seq": entry["seq"], "entry_hash": entry["entry_hash"]})
        if shown:
          out.setdefault(obj["id"], {})[side] = _camel(shown)
  except Exception:
    return out
  return out


LIST_PAGES = 40  # simplicity: 40 pages of 500 entries of one action per tenant; revisit when a tenant has more engagement entries than that


def _entries_of(store, tenant_id, action):
  """Every entry of the tenant for `action`, oldest first, following `next_cursor` page by page (bounded by `LIST_PAGES`)."""
  cursor = 0
  for _ in range(LIST_PAGES):
    page = store.list(tenant_id=tenant_id, action=action, cursor=cursor, limit=500)
    yield from page["entries"]
    cursor = page.get("next_cursor")
    if not cursor:
      return


def attach_engagement_chain(owner, tenant_id, result, engagement_id=None):
  """Add `chain: {created, revoked}` (camelCase, as the tenancy reply) to the engagement(s) of an administration reply. A reply that is
  not a success, or an error while reading, leaves it as it was."""
  try:
    data = result.get("data") if isinstance(result, dict) and result.get("success") else None
    if not isinstance(data, dict):
      return result
    rows = [data["engagement"]] if isinstance(data.get("engagement"), dict) else [r for r in data.get("engagements") or [] if isinstance(r, dict)]
    chains = engagement_chains(owner, tenant_id, engagement_id) if rows else {}
    for row in rows:
      if chains.get(row.get("engagementId")):
        row["chain"] = chains[row["engagementId"]]
  except Exception:
    pass
  return result
