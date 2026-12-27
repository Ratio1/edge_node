"""RM-165 stop-all per engagement (contracts/roe-targeting-and-reach.md) and RM-360 (a single-pass job stops when
its engagement ends): what every node does with its engagement row on each `process()` tick. And RM-362: whether
every node of a stopped job has confirmed that its threads exited.

The marker is the engagement's `stop_all_generation`. A job carries the generation it was launched under
(`engagement_stop_generation`, 0 when absent); a higher one on the row halts it. No clock is compared, so a job
launched after a resume is not stopped by the earlier marker. A node reads each engagement at most once per
`STOP_ALL_READ_SECONDS`, keeps the highest generation it saw, and never reads an outage as a stop-all.
"""

from datetime import datetime, timezone

from ..constants import (
  JOB_STATUS_RUNNING, JOB_STATUS_SCHEDULED_FOR_STOP, JOB_STATUS_STOPPED, RUN_MODE_CONTINUOUS_MONITORING,
)
from ..model_testing.constants import MODEL_TEST_JOB_TYPE, MODEL_TEST_PHASE_CANCELED, is_model_test_job
from ..models import WorkerProgress
from ..repositories import JobStateRepository
from . import checkpoint
from .reconciliation import _matched_live_progress, _safe_int, build_stop_info, excused_end

STOP_ALL_REASON = "engagement_stop_all"
STOP_ALL_READ_SECONDS = 15
STOP_ALL_OVERDUE_SECONDS = 60
# How long an engagement row must stay missing before it counts as ended. As long as the grace a real end gets
# (`ENGAGEMENT_END_GRACE_SECONDS`): a halt cannot be undone, and replication after an activation may be slow.
ENGAGEMENT_MISSING_CONFIRM_SECONDS = 300


def _job_repo(owner):
  getter = getattr(type(owner), "_get_job_state_repository", None)
  return getter(owner) if callable(getter) else JobStateRepository(owner)


def _engagement_ref(job_specs):
  binding = job_specs.get("execution_binding") if isinstance(job_specs, dict) else None
  if not isinstance(binding, dict) or not binding.get("tenant_id") or not binding.get("engagement_id"):
    return None
  return binding["tenant_id"], binding["engagement_id"]


def confirmed_end(owner, ref, reason):
  """`reason`, except that `engagement_not_found` stays unknown (None) until reads of this node have found the row
  missing for `ENGAGEMENT_MISSING_CONFIRM_SECONDS`: ChainStore also answers None for a failed read and for a row
  not replicated here yet. A read that finds the row, or a silence as long as the window, starts it over.
  """
  missing = getattr(owner, "_engagement_missing", None)
  if not isinstance(missing, dict):
    missing = owner._engagement_missing = {}
  if reason != "engagement_not_found":
    missing.pop(ref, None)
    return reason
  now = owner.time()
  since, last = missing.get(ref, (now, now))
  if now - last > ENGAGEMENT_MISSING_CONFIRM_SECONDS:
    since = now
  missing[ref] = (since, now)
  return reason if now - since >= ENGAGEMENT_MISSING_CONFIRM_SECONDS else None


def engagement_stop_state(owner, job_specs, *, fresh=False):
  """`{generation, stop_all_at, ended}` of the job's engagement, or None when it cannot be told.

  Cached per engagement for `STOP_ALL_READ_SECONDS` (`fresh` skips the cache). A failed read is not cached, so
  the next tick retries; it answers the last good state, or None.
  """
  ref = _engagement_ref(job_specs)
  if ref is None:
    return None
  reads = getattr(owner, "_engagement_stop_reads", None)
  if not isinstance(reads, dict):
    reads = {}
    owner._engagement_stop_reads = reads
  entry = reads.get(ref)
  now = None
  try:
    now = owner.time()
    if entry is not None and not fresh and now - entry["at"] < STOP_ALL_READ_SECONDS:
      return entry["state"]
    service = getattr(owner, "_execution_service", None)
    state = service().engagement_stop_state(*ref) if callable(service) else None
    if (not isinstance(state, dict) or type(state.get("generation")) is not int
        or not isinstance(state.get("ended"), (str, type(None)))):
      raise ValueError("Invalid engagement stop state")
  except Exception as exc:
    # One line per engagement per read window, not one per job per tick.
    logged = getattr(owner, "_engagement_stop_read_failures", None)
    if not isinstance(logged, dict):
      logged = {}
      owner._engagement_stop_read_failures = logged
    if now is None or now - logged.get(ref, float("-inf")) >= STOP_ALL_READ_SECONDS:
      logged[ref] = now if now is not None else float("-inf")
      owner.P(f"[STOP-ALL] Engagement read for job {job_specs.get('job_id')} unavailable: {type(exc).__name__}",
              color='y')
    return entry["state"] if entry is not None else None
  state = {**state, "ended": confirmed_end(owner, ref, state["ended"])}
  if entry is not None and entry["state"]["generation"] > state["generation"]:
    # A stale row replicated after a newer one does not undo a halt this node saw.
    state = {**state, "generation": entry["state"]["generation"], "stop_all_at": entry["state"]["stop_all_at"]}
  reads[ref] = {"at": now, "state": state}
  return state


def keep_end(owner, job_specs, reason):
  """Keep the first end seen of the job's engagement on the job record, for every later decision and a restarted
  launcher; the caller writes the record."""
  return job_specs.setdefault("engagement_end", {"reason": reason, "at": owner.time()})


def known_end(owner, job_specs):
  """Why the engagement of the job ended, or None. The stored end comes first, then the recent answer: a
  fresh read that fails or misses the row must not hide an end already seen. The caller writes the record."""
  if job_specs.get("engagement_end"):
    return job_specs["engagement_end"]["reason"]
  if excused_end(job_specs):
    return keep_end(owner, job_specs, excused_end(job_specs))["reason"]
  for fresh in (False, True):
    state = engagement_stop_state(owner, job_specs, fresh=fresh)
    if state and state["ended"]:
      return keep_end(owner, job_specs, state["ended"])["reason"]
  return None


def engagement_in_force(owner, job_specs):
  """True only when the engagement row is read now and has not ended; a failed read or a missing row is no answer."""
  try:
    return owner._execution_service().engagement_stop_state(*_engagement_ref(job_specs))["ended"] is None
  except Exception:
    return False


# The reasons an engagement ends (`_end_reason` in tenancy/administration.py, `contract_expired` with RM-358). A node
# report carries one back to the launcher, which accepts no other value.
ENGAGEMENT_END_REASONS = ("engagement_not_found", "engagement_revoked", "engagement_expired", "contract_archived",
                          "contract_expired")


# What a thread's report may carry as `engagement_halt`: it was cut short, and it never goes to the analysis provider.
OPERATOR_STOP_REASON = "operator"
CUT_SHORT_REASONS = (*ENGAGEMENT_END_REASONS, STOP_ALL_REASON, OPERATOR_STOP_REASON, "worker_unreachable", "worker_error")


def cut_short(worker, reason):
  """Stop one worker thread; one that had not finished says in its report that it was cut short (RM-360, RM-362)."""
  state = getattr(worker, "state", None)
  if isinstance(state, dict) and not state.get("done"):
    state.setdefault("engagement_halt", reason if reason in CUT_SHORT_REASONS else OPERATOR_STOP_REASON)
  worker.stop()


def _confirmed(job_specs, node, live_rows):
  """The node's threads of the job exited: its worker entry says so, or its own `:live` row of this pass does."""
  entry = (job_specs.get("workers") or {}).get(node) or {}
  # A node on the code before RM-362 marked its own entry when it served the stop, before its threads exited:
  # finished and canceled with no report is that mark, not a confirmation.
  stop_time_mark = (entry.get("canceled") and not entry.get("report_cid") and not entry.get("terminal_reason")
                    and "model_test_worker_status" not in entry)
  if entry.get("finished") and not stop_time_mark:
    return True
  live, _ = _matched_live_progress(job_specs.get("job_id"), node, _safe_int(job_specs.get("job_pass", 1), 1),
                                   _safe_int(entry.get("assignment_revision", 1), 1), live_rows)
  return bool(live is not None and live.finished)


def stored_report_marker(owner, job_specs):
  """The final checkpoint marker of this node's part of the current pass, or None: it names a report this node stored."""
  entry = (job_specs.get("workers") or {}).get(owner.ee_addr) or {}
  marker = checkpoint.load_final_marker(owner, job_specs.get("job_id"), _safe_int(job_specs.get("job_pass", 1), 1))
  if marker and marker["assignment_revision_seen"] == _safe_int(entry.get("assignment_revision", 1), 1):
    return {"canceled": True, **marker}  # a marker of older code does not say it: a stopped job counts as cut short
  return None


def confirm_idle_node(owner, job_specs):
  """RM-362: this node runs no thread of a STOPPED job but never closed it (it restarted, or never started one), so
  it publishes its finished row here. Call it only when `scan_jobs` does not hold the job. A model test is confirmed
  while its stop is scheduled, and only when `model_test_jobs` does not hold it: its launcher ends it on this row.

  An entry already marked finished is left alone: it is a confirmation, or the stop-time mark of older code.

  A pass whose report was stored before a restart has a final checkpoint marker. When the row does not name that
  report, it is published from the marker: nothing else names the file.
  """
  repo = _job_repo(owner)
  job_id, node = job_specs.get("job_id"), owner.ee_addr
  entry = job_specs["workers"][node]
  model_test = is_model_test_job(job_specs)
  stopping = JOB_STATUS_SCHEDULED_FOR_STOP if model_test else JOB_STATUS_STOPPED
  if job_specs.get("job_status") != stopping or entry.get("finished"):
    return
  key = f"{job_id}:{node}"
  row = repo.get_live_progress(key)
  pass_nr, revision = _safe_int(job_specs.get("job_pass", 1), 1), _safe_int(entry.get("assignment_revision", 1), 1)
  kept = row if isinstance(row, dict) and row.get("pass_nr") == pass_nr else {"phase": "done"}
  marker = None if model_test or kept.get("report_cid") else stored_report_marker(owner, job_specs)
  if marker is None and _confirmed(job_specs, node, {key: row}):
    return
  if row is None and key in (repo.list_live_progress() or {}):
    return  # listed but unreadable: it may name a report, so it is not overwritten
  if (repo.get_job(job_id) or {}).get("job_status") != stopping:
    return  # purged meanwhile: a row now would outlive the job
  now = owner.time()
  if marker is not None:
    kept = {**{name: marker[name] for name in WorkerProgress.__dataclass_fields__ if name in marker},
            "phase": "done", "progress": 100.0}
    # As after a close: when the job is deleted meanwhile, `_maybe_drop_deleted_reports` removes the row and the file.
    owner.completed_jobs_reports[job_id] = {"marker": {}}
    owner._stored_report_cids[job_id] = marker["report_cid"]
  if model_test:
    kept = {"model_test_summary": job_specs.get("model_test_summary"), **kept, "phase": MODEL_TEST_PHASE_CANCELED,
            "scan_type": MODEL_TEST_JOB_TYPE, "job_type": MODEL_TEST_JOB_TYPE, "error_class": entry.get("error_class"),
            # the store refuses a row that does not follow the one it holds
            "progress_sequence": _safe_int((row or {}).get("progress_sequence"), 0) + 1}
  repo.put_live_progress_model({
    **kept, "job_id": job_id, "worker_addr": node, "pass_nr": pass_nr,
    "assignment_revision_seen": revision,
    "finished": True, "canceled": marker is None or marker["canceled"], "updated_at": now, "last_seen_at": now})
  owner.P(f"Confirmed the stop of job {job_id}: this node runs no thread of it")


def silent_model_stop(owner, job_specs, node):
  """The `stop_info` of a model test whose node has shown no progress row since the stop, naming it unconfirmed; None
  while the node still has time to answer (`STOP_ALL_OVERDUE_SECONDS`, none when the record holds no stop time)."""
  timeline = [event for event in job_specs.get("timeline") or [] if isinstance(event, dict)]
  request = next((event for event in reversed(timeline) if event.get("type") == "cancel_requested"), {})
  stopped_at = request.get("date")
  if stopped_at is not None and owner.time() - stopped_at < STOP_ALL_OVERDUE_SECONDS:
    return None
  reason, actor = OPERATOR_STOP_REASON, "user"
  if request.get("actor_type") == "system":
    ended = next((event for event in reversed(timeline) if event.get("type") == "engagement_ended"), {})
    reason, actor = (ended.get("meta") or {}).get("reason") or STOP_ALL_REASON, "system"
  stop_info = build_stop_info(owner, job_specs, reason, actor, live_payloads={})
  if stopped_at is not None:
    stop_info["at"] = datetime.fromtimestamp(stopped_at, tz=timezone.utc).isoformat()
  return {**stop_info, "unconfirmed_nodes": [node]}


def stop_confirmation(job_specs, live_rows, now):
  """RM-362: the answer fields of a STOPPED job; {} for any other job, and for an archive stored without them.

  `stop_confirmed` is true once every assigned node confirmed. `stop_unconfirmed_nodes` names the others
  `STOP_ALL_OVERDUE_SECONDS` after the stop (at once when the record holds no stop time). An archive stub keeps
  the list it was archived with.
  """
  if job_specs.get("job_status") != JOB_STATUS_STOPPED:
    return {}
  stop_info = job_specs.get("stop_info") or {}
  if job_specs.get("job_cid"):
    nodes = stop_info.get("unconfirmed_nodes")
    return {} if nodes is None else {"stop_confirmed": not nodes, "stop_unconfirmed_nodes": nodes}
  waiting = [node for node in job_specs.get("workers") or {} if not _confirmed(job_specs, node, live_rows)]
  try:
    overdue = now - datetime.fromisoformat(stop_info["at"]).timestamp() >= STOP_ALL_OVERDUE_SECONDS
  except (KeyError, TypeError, ValueError):
    overdue = True
  return {"stop_confirmed": not waiting, "stop_unconfirmed_nodes": waiting if overdue else []}


def stop_all_due(job_specs, state):
  """A stop-all newer than the generation the job was launched under; one stored with a wrong type counts as 0, so
  every stop-all covers that job."""
  launched = job_specs.get("engagement_stop_generation")
  return state is not None and state["generation"] > (launched if type(launched) is int else 0)


def halt_reason(job_specs, state):
  """Why this node must halt its threads of the job now, or None."""
  if stop_all_due(job_specs, state):
    return STOP_ALL_REASON
  # RM-360: every single-pass job ends with its window, a revoke or an archived contract; a continuous job's end
  # is the launcher's hard stop (finalization), which every node follows through the STOPPED status.
  if state is not None and state["ended"] and job_specs.get("run_mode") != RUN_MODE_CONTINUOUS_MONITORING:
    return state["ended"]
  return None


def halt_local_engagement_jobs(owner):
  """Every node, every tick: stop this node's own worker threads (scan and model test) of a job whose engagement
  saw a newer stop-all, or whose single-pass engagement ended. No launcher is waited for; each thread exits at its
  next stop check, and the normal close marks this node's entry finished and cancelled (the acknowledgement the
  launcher's `stop_all_overdue` reads). A thread halted for an end carries `engagement_halt` into its report, which
  is how the launcher tells a cut-short pass from a finished one."""
  scan_jobs = getattr(owner, "scan_jobs", None) or {}
  model_jobs = getattr(owner, "model_test_jobs", None) or {}
  for job_id in list(dict.fromkeys([*scan_jobs, *model_jobs])):
    # One bad record must not end the tick: the close and finalize steps after this one still run.
    try:
      _halt_local_job(owner, job_id, scan_jobs, model_jobs)
    except Exception as exc:
      owner.P(f"[STOP-ALL] Halt check for job {job_id} failed: {type(exc).__name__}", color='r')


def _halt_local_job(owner, job_id, scan_jobs, model_jobs):
  raw = _job_repo(owner).get_job(job_id)
  if not raw:
    return
  _, job_specs = owner._normalize_job_record(job_id, raw)
  if job_specs is None:
    return
  reason = halt_reason(job_specs, engagement_stop_state(owner, job_specs))
  if reason is None:
    return
  workers = list((scan_jobs.get(job_id) or {}).values())
  if job_id in model_jobs:
    workers.append(model_jobs[job_id])
  for worker in workers:
    stop_event = getattr(worker, "stop_event", None)
    if stop_event is not None and stop_event.is_set():
      continue
    if reason != STOP_ALL_REASON:
      state = getattr(worker, "state", None)
      if not isinstance(state, dict) or state.get("done"):
        continue  # it finished before the end: its result is whole
    owner.P(f"[STOP-ALL] Halting local worker of job {job_id} ({reason})", color='y')
    cut_short(worker, reason)


def engagement_jobs(owner, tenant_id, engagement_id):
  """The running jobs of one engagement in one tenant, from the job records (never another tenant's)."""
  jobs = []
  for job_key, raw in (_job_repo(owner).list_jobs() or {}).items():
    _, job_specs = owner._normalize_job_record(job_key, raw)
    if job_specs is None or _engagement_ref(job_specs) != (tenant_id, engagement_id):
      continue
    if job_specs.get("job_status") in (JOB_STATUS_RUNNING, JOB_STATUS_SCHEDULED_FOR_STOP):
      jobs.append(job_specs)
  return sorted(jobs, key=lambda job: job.get("job_id") or "")


def serve_stop_all(owner, data):
  """The serving node, after the row write landed: list the jobs the stop covers, audit this call, then stop
  the ones it launched (before the answer). `data` is the administration answer.

  Every serving call writes one audit event with its request id and `replayed`. The audit log is per node and in
  memory, so it cannot be exactly once: a retry shows as a duplicate `replayed: true` event, and nothing is lost
  (a first call whose read-back or serving failed is retried as a replay and audited then).
  """
  from .finalization import stop_for_stop_all  # finalization imports this module
  state = {"generation": data["stopAllGeneration"], "stop_all_at": data["stopAllAt"]}
  # A replay can come after a resume: a job launched since then is not covered by this stop.
  jobs = [job for job in engagement_jobs(owner, data["tenantId"], data["engagementId"]) if stop_all_due(job, state)]
  listed = [{"jobId": job.get("job_id"), "launcher": job.get("launcher"), "jobStatus": job.get("job_status")}
            for job in jobs]
  owner._log_audit_event("engagement_stop_all", {
    "tenant_id": data["tenantId"], "engagement_id": data["engagementId"], "reason": data["stopAllReason"],
    "actor": data["actor"], "job_count": len(listed), "request_id": data["requestId"], "replayed": data["replayed"],
    "confirmed": data.get("confirmed", True)})
  for job in jobs:
    if job.get("launcher") == getattr(owner, "ee_addr", None):
      stop_for_stop_all(owner, job, state)
  return {"engagementId": data["engagementId"], "stopAllAt": data["stopAllAt"], "replayed": data["replayed"],
          "jobs": listed}


def overdue_nodes(owner, job_specs):
  """The participants not confirmed `STOP_ALL_OVERDUE_SECONDS` after the stop-all that stopped this job, once."""
  timeline = job_specs.get("timeline") or []
  stopped = next((event for event in timeline if event.get("type") == "stopped"
                  and (event.get("meta") or {}).get("reason") == STOP_ALL_REASON), None)
  if stopped is None or any(event.get("type") == "stop_all_overdue" for event in timeline):
    return []
  try:
    at = datetime.fromisoformat(stopped["meta"]["stop_all_at"]).timestamp()
  except (KeyError, TypeError, ValueError):
    return []
  if owner.time() - at < STOP_ALL_OVERDUE_SECONDS:
    return []
  binding = job_specs.get("execution_binding") or {}
  live_rows = _job_repo(owner).list_live_progress() or {}
  return [node for node in binding.get("participant_order") or [] if not _confirmed(job_specs, node, live_rows)]

