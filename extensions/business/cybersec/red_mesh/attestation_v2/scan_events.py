"""RM-341: scan lifecycle anchors (launched, stopped, completed, reviewer verdict) through the RM-337 outbox.

Owner decision 2026-12-20: every launch and lifecycle step is anchored, no per-launch flag, and the step
never waits for its anchor. A step only records a cheap INTENT (`record_intent`: no IO, no raise). `sweep` runs
from the plugin tick: it builds the body, reads the report from R1FS and writes the anchor, and retries each intent
until its row exists. Every R1FS call and job-record write of a sweep runs on an anchor thread (`_off_tick`), so an
R1FS, relay or CStore peer outage never holds the tick (diag G20): the tick waits at most `SWEEP_WAIT_SECONDS` a pass,
a later pass applies what ended.

Each anchor is a pure function of its event (`outbox.anchor_event`): the event key is `scan:<job id>:<intent key>`
and the event time is the one the intent recorded (a verdict: the time its decision was stored), so a retry, a
restart or a second writer lands on the same row with the same hash.

Durability: launched, stopped and completed intents ride in the job record (`anchor_intents`) the step
already writes, so a restart loses none; the sweep drops an intent from the record once its row exists.
Verdicts are rooted in their review row (R1 kind 13): the decision copies its launch evidence (`attest_owed`), tenant,
launcher and item type onto the row, and the launcher's row sweep (`verdict_sweep`) anchors every owed row from that
copy alone, so a verdict recovered after the job is gone has the same body. A row is overwritten by the next revision
only after its anchor is written (`report_review._decide`). A job launched without a key has no launch evidence, so
its later decisions are not anchored either (no backfill).
A completed intent keeps its pass report pinned: the archive step skips that CID and the sweep unpins it once anchored.
A deployment without an attestation key anchors nothing: the intents wait in the record.

The sweep touches at most `MAX_JOBS_PER_SWEEP` jobs a tick and a cursor walks the rest, so a long job history
cannot stall the plugin tick.
"""
import hashlib
import os
import re
import threading
import time
from datetime import datetime, timezone

from ..repositories import ArtifactRepository, JobStateRepository
from ..tenancy.execution import binding_from_record
from . import codes
from .outbox import anchor_event, attestation_dto, attestation_secret, known_anchor

WEBAPP_SCAN_TYPE = "webapp"
SWEEP_SECONDS = 10
VERDICT_SWEEP_SECONDS = 15
MAX_DISPLAY_CHARS = 64  # longest displayed text (a sha256 hex is 64)
MAX_JOBS_PER_SWEEP = 50  # jobs examined per tick; the cursor resumes after them on the next tick
MAX_VERDICTS_PER_SWEEP = 20  # due verdicts tried per tick (R8); the cursor resumes after them on the next tick
ANCHOR_THREADS = 4  # anchor work (R1FS reads and writes) of requests and sweeps running at once on this node
MAX_SWEEP_THREADS = 2  # of them, held by sweeps: the others stay free for requests
SWEEP_WAIT_SECONDS = 0.25  # the longest one sweep pass waits on its anchor threads; a later pass applies the rest
RETRY_SECONDS, MAX_RETRY_SECONDS = 30, 600  # a failed sweep call waits 30 s, doubled per failure, at most 10 min
FORGET_SECONDS = 2 * MAX_RETRY_SECONDS  # an outcome or retry state of a key no sweep asked for in this long is dropped
WAITING_SECONDS = 60  # a kind refused the retry slot keeps its turn this long after it last asked (sweeps: 10-15 s)

_EVENT_NAMES = {code: name for name, code in codes.EVENT_TYPE.items()}
_ORDER = ("launched", "stopped", "completed", "verdict")
# wire field -> body payload field, per event type (launched has none: its body is the engagement context)
_BODY_FIELDS = {"stopped": {"stopType": "stop_type", "pass": "pass"},
                "completed": {"pass": "pass", "reportSha256": "report_sha256"},
                "verdict": {"pass": "pass", "verdict": "verdict", "revision": "revision"}}


def _event_key(job_id, key):
  return f"scan:{job_id}:{key}"


def _tenant_id(job_specs):
  """The job's tenant, or None when it has no binding or a corrupt one (no anchor of that job can ever be written)."""
  try:
    binding = binding_from_record(job_specs)
  except (ValueError, TypeError):
    return None
  return None if binding is None else binding.to_dict()["tenant_id"]


def anchor_slots(owner):
  """The node's `ANCHOR_THREADS` anchor thread slots, shared by request deadlines and sweeps."""
  return owner.__dict__.setdefault("_anchor_request_slots", threading.BoundedSemaphore(ANCHOR_THREADS))


def _off_tick_state(owner):
  return owner.__dict__.setdefault("_sweep_calls", {"lock": threading.Lock(), "running": {}, "ended": {},
                                                    "retry": {}, "waiting": {}, "turn": {}, "turns": 0})


def _run_off_tick(state, slots, key, work):
  outcome = ("error", RuntimeError("anchor sweep call ended without an answer"))
  try:
    outcome = ("value", work())
  except Exception as exc:  # raised on the pass that takes it
    outcome = ("error", exc)
  finally:
    slots.release()
    with state["lock"]:
      state["running"].pop(key, None)
      state["ended"][key] = (*outcome, time.monotonic())


def _retry_turn(state, key, now):
  """True when the retry key `key` may take the retry slot now: no other sweep kind (`key[0]`: scan, verdict, signed)
  has a due retry waiting that got the slot less recently, so one kind's failing retries never starve another's.
  Else `key`'s kind is noted as waiting, keeping its turn `WAITING_SECONDS` after it last asked."""
  kind, waiting, turn = key[0], state["waiting"], state["turn"]
  for other, asked in list(waiting.items()):
    if now - asked > WAITING_SECONDS:  # that kind stopped asking (its keys settled or left)
      waiting.pop(other)
  if any(other != kind and turn.get(other, -1) < turn.get(kind, -1) for other in waiting):
    waiting[kind] = now
    return False
  return True


def _off_tick(owner, key, work, *, now, until, ok=lambda value: value is not None):
  """Run `work` (R1FS or relay calls) for `key` on an anchor thread; (True, its value) once it has ended, else
  (False, None) and nothing waits beyond `until` (a `time.monotonic()` deadline).

  Not started while a call of `key` runs, while `key` waits after a failure (`ok(value)` false, or an exception,
  raised here), or, fail-fast, when `MAX_SWEEP_THREADS` sweep calls or every anchor slot are busy. Each failure
  doubles the wait from `RETRY_SECONDS` up to `MAX_RETRY_SECONDS` (in memory: a restart retries at once). Keys that
  failed before hold at most `MAX_SWEEP_THREADS - 1` calls, so failing retries never starve a healthy key, and that
  retry slot rotates across sweep kinds (`_retry_turn`), so one kind's retries never starve another's; the sweeps
  try keys in `due_first` order. A thread the OS refuses to start frees its slot (logged once per outage). The
  outcome of a call whose key is never asked again (its work settled it) is dropped by `due_first`."""
  state = _off_tick_state(owner)
  with state["lock"]:
    thread = state["running"].get(key)
    if thread is None and key not in state["ended"]:
      retry = state["retry"]
      if now < retry.get(key, (0,))[0]:
        return False, None
      if key in retry:
        if (len(state["running"]) >= MAX_SWEEP_THREADS
            or sum(running in retry for running in state["running"]) >= MAX_SWEEP_THREADS - 1):
          state["waiting"][key[0]] = now  # due, refused for a busy slot: its kind waits for the retry slot
          return False, None
        if not _retry_turn(state, key, now):
          return False, None
      elif len(state["running"]) >= MAX_SWEEP_THREADS:
        return False, None
      slots = anchor_slots(owner)
      if not slots.acquire(blocking=False):
        return False, None
      thread = threading.Thread(target=_run_off_tick, args=(state, slots, key, work), name="anchor-sweep", daemon=True)
      state["running"][key] = thread
      try:
        thread.start()
        state.pop("start_failed", None)
      except Exception as exc:  # out of threads: free the slot so a later pass can start once the OS recovers
        state["running"].pop(key, None)
        slots.release()
        if not state.get("start_failed"):
          state["start_failed"] = True
          owner.P(f"[ATTESTATION] anchor sweep thread not started: {type(exc).__name__}", color='y')
        return False, None
      if key in retry:  # its kind had its turn
        state["waiting"].pop(key[0], None)
        state["turns"] += 1
        state["turn"][key[0]] = state["turns"]
  if thread is not None:
    thread.join(max(0.0, until - time.monotonic()))
  with state["lock"]:
    if key not in state["ended"]:
      return False, None
    kind, value, _ended = state["ended"].pop(key)
    if kind == "value" and ok(value):
      state["retry"].pop(key, None)
    else:
      failures = state["retry"].get(key, (0, 0))[1] + 1
      state["retry"][key] = (now + min(RETRY_SECONDS * 2 ** (failures - 1), MAX_RETRY_SECONDS), failures,
                             time.monotonic())
  if kind == "error":
    raise value
  return True, value


def due_first(owner, items, keys_of, settled=None):
  """`items` in the order a sweep tries them, an item by the earliest next due time of its `_off_tick` keys
  (`keys_of(item)`): items with a key that never failed first, then by due time, oldest first, so a key that just
  failed goes to the back (stable: ties keep their order).
  Every sweep passes here first: an outcome or a retry state no pass took for `FORGET_SECONDS` is dropped once
  `settled(key)` says its key is no longer owed (its call settled it after the pass stopped waiting, or its job left).
  A key still owed keeps its state however long its cursor lap is, so a failing key backs off. `settled` None (a
  narrowed sweep that does not see every owed key) drops nothing; one of these `items` is never dropped."""
  state = _off_tick_state(owner)
  asked = {key for item in items for key in keys_of(item)}
  stale = time.monotonic() - FORGET_SECONDS
  with state["lock"]:
    for name in ("ended", "retry") if settled is not None else ():
      for key in [key for key, entry in state[name].items()
                  if entry[-1] < stale and key not in asked and settled(key)]:
        state[name].pop(key)
    due = {key: entry[0] for key, entry in state["retry"].items()}
  return sorted(items, key=lambda item: min((due.get(key, 0) for key in keys_of(item)), default=0))


def _iso(epoch):
  return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stored_report_sha256(owner, report_cid):
  """SHA-256 (hex) of the exact pass-report bytes R1FS persisted under `report_cid` (what a verifier fetches).
  Raises when the file cannot be read."""
  with open(owner.r1fs.get_file(report_cid), "rb") as handle:
    return hashlib.sha256(handle.read()).hexdigest()


def stop_view(job_id, event_key):
  """The public face of a stopped row, from its stored key only: `scan:<job>:stopped:<SOFT|HARD|UNKNOWN>:<pass>`.
  A key in any other shape returns None and the row is not shown, so no caller text is ever returned."""
  match = re.fullmatch(re.escape(_event_key(job_id, "stopped:")) + r"(SOFT|HARD|UNKNOWN):(\d{1,9})", event_key)
  if match is None:
    return None
  return {"eventKey": event_key, "stopType": match.group(1), "pass": int(match.group(2))}


def job_anchors(owner, tenant_id, job_id):
  """The scan anchors of one job (launched, stopped, completed, verdict) as wire dicts, in lifecycle order
  (event type, then pass, then revision). One read of the tenant's outbox, filtered by the job's event-key prefix
  and subject; no R1FS read: the display fields are on the row. An owed anchor (no row yet) is not listed.
  An outbox that cannot be read raises.
  """
  rows = JobStateRepository(owner).list_attest(tenant_id)
  prefix = _event_key(job_id, "")
  found = []
  for event_key, row in rows.items():
    if not (event_key.startswith(prefix) and isinstance(row, dict) and row.get("subject_id") == job_id):
      continue
    name = _EVENT_NAMES.get(row.get("event_type"))
    dto = attestation_dto(rows, event_key)
    if name not in _ORDER or dto is None:
      continue
    display = row.get("display")
    created = row.get("created_at")
    display = display if isinstance(display, dict) else {}
    if name == "stopped":  # the key's allowlisted parts only; a key in another shape is not shown
      stop = stop_view(job_id, event_key)
      if stop is None:
        continue
      display = {"stopType": stop["stopType"], "pass": stop["pass"]}
    found.append({"eventType": name, "eventKey": event_key, **dto,
                  **({"createdAt": _iso(created)} if isinstance(created, int) else {}), **display})
  found.sort(key=lambda a: (_ORDER.index(a["eventType"]), a.get("pass") or 0, a.get("revision") or 0, a["eventKey"]))
  return found


def record_intent(owner, job_specs, event_type, *parts, **fields):
  """Note on `job_specs` that one anchor is owed, with the event time; the step's own job-record write persists it.
  No IO, never raises.

  `parts` make the key, so a repeat of the same step (a re-run pass, a second stop of one kind) is one intent and
  keeps the first event time. An untenanted job is skipped (logged): it could never be anchored. A deployment
  without an attestation key records nothing: no intent accumulates and no report stays pinned. A model test is no
  scan: it records nothing (its stop shares the scan's stop path).
  """
  try:
    # Lazy: model_testing -> services -> services.control imports this module, so a top import is a cycle.
    from ..model_testing.constants import is_model_test_job
    if attestation_secret(owner) is None or is_model_test_job(job_specs):
      return
    if _tenant_id(job_specs) is None:
      raise ValueError("job has no tenant binding")
    key = ":".join([event_type, *[str(part) for part in parts]])
    intents = list(job_specs.get("anchor_intents") or [])
    # A malformed entry (D3) is kept for the sweep to drop, never matched: it cannot hide a real intent.
    if not any(_valid_intent(intent) and intent["key"] == key for intent in intents):
      intents.append({"key": key, "event_type": event_type, "at": _iso(int(datetime.now(timezone.utc).timestamp())),
                      **fields})
    job_specs["anchor_intents"] = intents
  except Exception as exc:
    owner.P(f"[ATTESTATION] scan anchor {event_type} not recorded: {type(exc).__name__}", color='y')


def _valid_intent(intent):
  return isinstance(intent, dict) and isinstance(intent.get("key"), str) and isinstance(intent.get("event_type"), str)


def record_launched(owner, job_specs, *, workers, engagement=None):
  engagement = engagement or {}
  record_intent(owner, job_specs, "launched",
                engagement_hash=str(engagement.get("engagement_hash") or ""),
                nodes=sorted(str(address) for address in (workers or {})),
                ips=sorted(str(ip) for ip in engagement.get("declared_source_ips") or []))


STOP_TYPES = ("SOFT", "HARD")


def record_stopped(owner, job_specs, *, stop_type, pass_nr):
  """`stop_type` is caller-supplied text (a soft stop of a running continuous job takes any): only SOFT and HARD are
  recorded, anything else as UNKNOWN, so no caller text reaches an event key, a body or a log row."""
  stop_type = stop_type if stop_type in STOP_TYPES else "UNKNOWN"
  record_intent(owner, job_specs, "stopped", stop_type, pass_nr, stop_type=stop_type, pass_nr=int(pass_nr or 0))


def record_completed(owner, job_specs, *, pass_nr, report_cid):
  record_intent(owner, job_specs, "completed", pass_nr, pass_nr=int(pass_nr or 0), report_cid=str(report_cid))


def _bounded(value):
  """A displayed text is at most `MAX_DISPLAY_CHARS`; the body keeps the full value."""
  return value[:MAX_DISPLAY_CHARS] if isinstance(value, str) else value


def item_type(job_specs):
  return "greybox" if job_specs.get("scan_type") == WEBAPP_SCAN_TYPE else "blackbox"


def anchor_scan_event(owner, job_specs, event_type, payload, *, key, occurred_at):
  """Write one scan anchor; returns its row, or None when it could not be written (logged).

  The tenant is the job's bound tenant; `key` (with the job id) is the event key and `occurred_at` the event time,
  both from the event's own record, so a retry returns the first anchor.
  """
  return _anchor(owner, job_specs.get("job_id"), _tenant_id(job_specs), item_type(job_specs), event_type, payload,
                 key=key, occurred_at=occurred_at)


def _anchor(owner, job_id, tenant_id, item, event_type, payload, *, key, occurred_at):
  try:
    if not job_id or tenant_id is None:
      raise ValueError("job has no tenant binding")
    verdict = event_type == "verdict"
    display = {wire: _bounded(payload[field]) for wire, field in _BODY_FIELDS.get(event_type, {}).items() if field in payload}
    return anchor_event(
      owner, tenant_id=tenant_id, event_key=_event_key(job_id, key), subject_id=job_id,
      category="review" if verdict else "scan", event_type=event_type, item_type=item,
      payload={"job_id": job_id, **payload}, occurred_at=occurred_at, display=display)
  except Exception as exc:  # the sweep retries; the class name only (messages can carry keys)
    owner.P(f"[ATTESTATION] scan anchor {event_type} not queued: {type(exc).__name__}", color='y')
    return None


def _anchor_intent(owner, job_specs, intent):
  """The intent's row, `{}` for a malformed intent (D3: dropped, logged), or None while it stays owed (a well-formed
  kind this version does not know is kept)."""
  if not _valid_intent(intent):
    owner.P(f"[ATTESTATION] malformed scan intent of {job_specs.get('job_id')} dropped", color='y')
    return {}
  event_type, key = intent["event_type"], intent["key"]
  if event_type == "launched":
    payload = {"engagement_hash": intent.get("engagement_hash", ""), "scan_type": str(job_specs.get("scan_type") or ""),
               "nodes": intent.get("nodes", []), "ips": intent.get("ips", [])}
  elif event_type == "stopped":
    payload = {"stop_type": intent["stop_type"], "pass": intent["pass_nr"]}
  elif event_type == "completed":
    try:
      # A purge that failed after deleting the report retries here: its written anchor is answered, never re-hashed.
      tenant_id, event_key = _tenant_id(job_specs), _event_key(job_specs["job_id"], key)
      existing = known_anchor(owner, tenant_id, event_key, JobStateRepository(owner).get_attest(tenant_id, event_key))
      if existing is not None:
        return existing
      report_sha256 = stored_report_sha256(owner, intent["report_cid"])
    except Exception as exc:  # R1FS may recover: the intent stays and the next sweep reads again
      owner.P(f"[ATTESTATION] scan anchor completed not queued: {type(exc).__name__}", color='y')
      return None
    payload = {"pass": intent["pass_nr"], "report_cid": intent["report_cid"], "report_sha256": report_sha256}
  else:
    return None  # a kind a later version records: kept for it
  return anchor_scan_event(owner, job_specs, event_type, payload, key=key, occurred_at=intent["at"])


# Kubo's answer to `pin rm` of a CID it does not pin. R1FS passes it on the local unpin; the relay's HTTP 500 carries
# it, and `raise_on_error=True` puts that body in the error (probed on a dev node, RM-335 slice 6).
_NOT_PINNED = "not pinned or pinned indirectly"


def unpin_report(owner, report_cid, *, artifacts=None, purge=False):
  """Unpin one pass report here and on the relay; True only when R1FS confirms it is no longer pinned (G3, R6).

  A report an earlier pass already unpinned (a crash before its intent was dropped) makes the relay refuse: it
  counts as unpinned only when the relay says "not pinned" and `ipfs pin ls` says so here."""
  try:
    artifacts = artifacts or ArtifactRepository(owner)
    return artifacts.delete(report_cid, show_logs=False, raise_on_error=True, purge=purge) is True
  except Exception as exc:
    if "relay" in str(exc) and _NOT_PINNED in str(exc):
      from ..services.data_maintenance import pinned_locally  # lazy: the services package imports this module
      ipfs_home = getattr(getattr(owner, "r1fs", None), "ipfs_home", None) or os.environ.get("IPFS_PATH")
      if pinned_locally(report_cid, ipfs_home) is False:
        return True
    owner.P(f"[ATTESTATION] pass report {report_cid} not unpinned: {type(exc).__name__}", color='y')
    return False


def verdict_owed(row):
  """R1 kind 13: a decision row owes its verdict anchor iff the decision saw launch evidence (its `attest_owed` copy)."""
  return row.state in ("approved", "rejected") and row.attest_owed is True and bool(row.tenant_id)


def _verdict_key(row):
  return f"verdict:{row.pass_nr}:{row.review_revision}"


def anchor_verdict(owner, row):
  """Write the verdict anchor of one owed decision row from the row's own copy; its row, or None (logged).

  The body names the job, pass, revision and verdict only: a completed anchor may never exist for that pass (a
  monitor completes on its last pass), so the verdict points at none."""
  return _anchor(owner, row.job_id, row.tenant_id, row.item_type or "blackbox", "verdict",
                 {"pass": row.pass_nr, "verdict": row.state, "revision": row.review_revision},
                 key=_verdict_key(row), occurred_at=row.decided_at)


def settle_verdicts(owner, rows):
  """Write the anchor of each owed decision row that has none yet (R3 per row); returns the number still owed."""
  repo = JobStateRepository(owner)
  left = 0
  for row in rows:
    if not verdict_owed(row):
      continue
    event_key = _event_key(row.job_id, _verdict_key(row))
    if known_anchor(owner, row.tenant_id, event_key, repo.get_attest(row.tenant_id, event_key)) is None:
      left += anchor_verdict(owner, row) is None
  return left


def settle(owner, job_specs):
  """Write every scan intent the job owes now, for a purge about to delete their sources (PURGE-1); verdicts settle
  from their rows (`settle_verdicts`). Returns the number still owed; raises when a source cannot be read. Never
  changes the job record."""
  return sum(_anchor_intent(owner, job_specs, intent) is None for intent in job_specs.get("anchor_intents") or [])


def verdict_sweep(owner):
  """The launcher's row sweep (plugin tick, throttled): anchor every owed decision row this node launched, the job
  record present or not, then the pending signed revisions it launched (`report_upload.sweep_pending`). Returns the
  number of verdicts written; never raises. A decision is due when the one outbox listing lacks its row: a listed row
  is not re-put here (R8 cheap; R3 at release confirms it). At most `MAX_VERDICTS_PER_SWEEP` due verdicts are tried
  per tick; a cursor resumes after the last one tried, so a backlog never holds back the signed revisions (R8).
  simplicity: lists the whole review hash each pass; revisit when it outgrows one tick."""
  from ..models.report_review import ReportReviewState  # lazy: models import order
  now = owner.time()
  if now - getattr(owner, "_verdict_sweep_at", 0) < VERDICT_SWEEP_SECONDS:
    return 0
  owner._verdict_sweep_at = now
  until = time.monotonic() + SWEEP_WAIT_SECONDS
  written = 0
  try:
    if attestation_secret(owner) is None:
      return 0
    repo = JobStateRepository(owner)
    rows = owner.chainstore_hgetall(hkey=repo._report_review_hkey) or {}
    owed = []
    for key, value in rows.items():
      if not isinstance(value, dict) or value.get("launcher") != owner.ee_addr:
        continue
      try:  # R8: one malformed row never stops the next
        row = ReportReviewState.from_dict(value)
        if verdict_owed(row):
          owed.append((row, repo.attest_field(row.tenant_id, _event_key(row.job_id, _verdict_key(row)))))
      except Exception as exc:
        owner.P(f"[ATTESTATION] verdict row {key} skipped: {type(exc).__name__}", color='y')
    outbox = repo.list_all_attest() if owed else {}
    due = sorted(((field, row) for row, field in owed if outbox.get(field) is None), key=lambda item: str(item[0]))
    cursor = getattr(owner, "_verdict_sweep_cursor", "")
    due.sort(key=lambda item: str(item[0]) <= cursor)  # R8: the fields after the cursor first, then from the start
    batch = due[:MAX_VERDICTS_PER_SWEEP]
    if batch:
      owner._verdict_sweep_cursor = str(batch[-1][0])
    owed_keys = {("verdict", str(field)) for field, _row in due}
    for field, row in due_first(owner, batch, lambda item: [("verdict", str(item[0]))],
                                settled=lambda key: key[0] == "verdict" and key not in owed_keys):
      done, anchored = _off_tick(owner, ("verdict", str(field)), lambda row=row: anchor_verdict(owner, row),
                                 now=now, until=until)  # never raises
      written += done and anchored is not None
    from ..services.report_upload import sweep_pending  # lazy: the services package imports this module
    sweep_pending(owner, now=now, until=until)
  except Exception as exc:  # CStore read failed: the next sweep retries
    owner.P(f"[ATTESTATION] row sweep failed: {type(exc).__name__}", color='y')
  return written


def sweep(owner):
  """One background pass (the plugin tick calls it, throttled): write every owed anchor of this node's jobs.

  Examines at most `MAX_JOBS_PER_SWEEP` jobs (a cursor walks the history); returns the number of anchors written.
  Does nothing on a deployment without an attestation key. Never raises.
  """
  now = owner.time()
  if now - getattr(owner, "_anchor_sweep_at", 0) < SWEEP_SECONDS:
    return 0
  owner._anchor_sweep_at = now
  until = time.monotonic() + SWEEP_WAIT_SECONDS
  queued = 0
  try:
    if attestation_secret(owner) is None:  # nothing is anchored; no intent was recorded either
      return 0
    repo = JobStateRepository(owner)
    jobs = repo.list_jobs() or {}
    keys = sorted(jobs)
    start = getattr(owner, "_anchor_cursor", 0) % max(len(keys), 1)
    batch = keys[start:start + MAX_JOBS_PER_SWEEP]
    owner._anchor_cursor = start + len(batch)
    owed_keys = {key for job_id in keys for key in _intent_keys(job_id, jobs[job_id])}
    owed_keys |= {("scan", job_id, "malformed") for job_id in keys
                  if isinstance(jobs[job_id], dict) and jobs[job_id].get("anchor_intents")}
    for job_id in due_first(owner, batch, lambda job_id: _intent_keys(job_id, jobs[job_id]),
                            settled=lambda key: key[0] == "scan" and key not in owed_keys):
      try:  # R8: one job that cannot be read or written never stops the next
        queued += _sweep_job(owner, job_id, jobs[job_id], now=now, until=until)
      except Exception as exc:
        owner.P(f"[ATTESTATION] scan anchor sweep of {job_id} failed: {type(exc).__name__}", color='y')
  except Exception as exc:  # CStore read failed: the next sweep retries
    owner.P(f"[ATTESTATION] scan anchor sweep failed: {type(exc).__name__}", color='y')
  return queued


def _settle_intent(owner, job_id, job_specs, intent):
  """Off the tick: the intent's row (`_anchor_intent`), whether a completed one's report was unpinned once written
  for an archived job (None: not tried), and whether the settled intent left the job record (None: it stays).

  R6: a completed intent leaves only once its report is unpinned. Before the archive commits the archive still reads
  the report (and its cleanup keeps owed CIDs pinned); after it, a refused unpin is retried. The next pass answers the
  written row, never a second anchor."""
  row = _anchor_intent(owner, job_specs, intent)
  unpinned = removed = None
  if row and intent["event_type"] == "completed" and job_specs.get("job_cid"):
    unpinned = unpin_report(owner, intent.get("report_cid"))
  if row and (intent["event_type"] != "completed" or unpinned is True):
    removed = _drop_intents(owner, job_id, {intent["key"]})
  return row, unpinned, removed


def _drop_intents(owner, job_id, keys):
  """Off the tick (a CStore write can wait on its peers): remove the intents `keys` and every malformed one (D3) from
  the job record, read again now so an intent a step added meanwhile is kept. True once written or nothing to drop;
  False when the write was refused (stale): the next pass retries, landing on the same rows."""
  with owner.__dict__.setdefault("_anchor_intents_lock", threading.Lock()):  # one rewrite of a record at a time
    repo = JobStateRepository(owner)
    current = repo.get_job(job_id)
    intents = current.get("anchor_intents") if isinstance(current, dict) else None
    if not intents:
      return True
    left = [intent for intent in intents if _valid_intent(intent) and intent["key"] not in keys]
    if len(left) == len(intents):
      return True
    current = {**current, "anchor_intents": left}
    write = getattr(type(owner), "_write_job_record", None)
    if callable(write):  # a stale or refused write keeps the intents; writing them again lands on the same rows
      return write(owner, job_id, current, context="anchor_intents", reject_stale=True) is not None
    repo.put_job(job_id, current)
    return True


def _intent_keys(job_id, job_specs):
  """The `_off_tick` keys of the job's well-formed intents."""
  intents = job_specs.get("anchor_intents") if isinstance(job_specs, dict) else None
  return [("scan", job_id, intent["key"]) for intent in intents or () if _valid_intent(intent)]


def _sweep_job(owner, job_id, job_specs, *, now, until):
  if not isinstance(job_specs, dict) or job_specs.get("launcher") != owner.ee_addr:
    return 0
  if _tenant_id(job_specs) is None:  # never anchorable: skip, noting it once per process
    noted = owner.__dict__.setdefault("_anchor_untenanted_noted", set())
    if job_id not in noted:
      noted.add(job_id)
      owner.P(f"[ATTESTATION] job {job_id} has no tenant binding: scan anchors skipped")
    return 0
  intents = job_specs.get("anchor_intents")
  if not intents:
    return 0
  queued, malformed = 0, False
  snapshot = dict(job_specs)  # what the anchor threads read
  for intent in intents:
    if not _valid_intent(intent):
      _anchor_intent(owner, job_specs, intent)  # D3: logged, dropped off the tick below
      malformed = True
      continue
    try:  # R8: one intent that cannot be anchored (a well-formed one missing a field) never stops the next
      done, outcome = _off_tick(
        owner, ("scan", job_id, intent["key"]), lambda intent=intent: _settle_intent(owner, job_id, snapshot, intent),
        now=now, until=until, ok=lambda outcome: outcome[0] is not None and outcome[1] is not False and outcome[2] is not False)
    except Exception as exc:
      owner.P(f"[ATTESTATION] scan intent of {job_id} not anchored: {type(exc).__name__}", color='y')
      continue
    queued += bool(done and outcome[0])  # written; its thread drops the settled intent (`_settle_intent`)
  if malformed:
    try:
      _off_tick(owner, ("scan", job_id, "malformed"), lambda: _drop_intents(owner, job_id, ()), now=now, until=until,
                ok=lambda dropped: dropped is True)
    except Exception as exc:
      owner.P(f"[ATTESTATION] malformed scan intents of {job_id} not dropped: {type(exc).__name__}", color='y')
  return queued
