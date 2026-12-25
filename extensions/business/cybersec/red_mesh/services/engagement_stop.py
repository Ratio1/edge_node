"""RM-165 stop-all per engagement (contracts/roe-targeting-and-reach.md) and RM-360 (a single-pass job stops when
its engagement ends): what every node does with its engagement row on each `process()` tick.

The marker is the engagement's `stop_all_generation`. A job carries the generation it was launched under
(`engagement_stop_generation`, 0 when absent); a higher one on the row halts it. No clock is compared, so a job
launched after a resume is not stopped by the earlier marker. A node reads each engagement at most once per
`STOP_ALL_READ_SECONDS`, keeps the highest generation it saw, and never reads an outage as a stop-all.
"""

from datetime import datetime

from ..constants import JOB_STATUS_RUNNING, JOB_STATUS_SCHEDULED_FOR_STOP, RUN_MODE_CONTINUOUS_MONITORING
from ..repositories import JobStateRepository

STOP_ALL_REASON = "engagement_stop_all"
STOP_ALL_READ_SECONDS = 15
STOP_ALL_OVERDUE_SECONDS = 60


def _job_repo(owner):
  getter = getattr(type(owner), "_get_job_state_repository", None)
  return getter(owner) if callable(getter) else JobStateRepository(owner)


def _engagement_ref(job_specs):
  binding = job_specs.get("execution_binding") if isinstance(job_specs, dict) else None
  if not isinstance(binding, dict) or not binding.get("tenant_id") or not binding.get("engagement_id"):
    return None
  return binding["tenant_id"], binding["engagement_id"]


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
  if entry is not None and entry["state"]["generation"] > state["generation"]:
    # A stale row replicated after a newer one does not undo a halt this node saw.
    state = {**state, "generation": entry["state"]["generation"], "stop_all_at": entry["state"]["stop_all_at"]}
  reads[ref] = {"at": now, "state": state}
  return state


# The reasons an engagement ends (`_end_reason` in tenancy/administration.py, `contract_expired` with RM-358). A node
# report carries one back to the launcher, which accepts no other value.
ENGAGEMENT_END_REASONS = ("engagement_not_found", "engagement_revoked", "engagement_expired", "contract_archived",
                          "contract_expired")


def stop_all_due(job_specs, state):
  return state is not None and state["generation"] > (job_specs.get("engagement_stop_generation") or 0)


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
      state["engagement_halt"] = reason
    owner.P(f"[STOP-ALL] Halting local worker of job {job_id} ({reason})", color='y')
    worker.stop()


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
  """The serving node, after the row write landed: list the engagement's jobs, audit this call, then stop the
  jobs it launched (before the answer). `data` is the administration answer.

  Every serving call writes one audit event with its request id and `replayed`. The audit log is per node and in
  memory, so it cannot be exactly once: a retry shows as a duplicate `replayed: true` event, and nothing is lost
  (a first call whose read-back or serving failed is retried as a replay and audited then).
  """
  from .finalization import stop_for_stop_all  # finalization imports this module
  jobs = engagement_jobs(owner, data["tenantId"], data["engagementId"])
  listed = [{"jobId": job.get("job_id"), "launcher": job.get("launcher"), "jobStatus": job.get("job_status")}
            for job in jobs]
  owner._log_audit_event("engagement_stop_all", {
    "tenant_id": data["tenantId"], "engagement_id": data["engagementId"], "reason": data["stopAllReason"],
    "actor": data["actor"], "job_count": len(listed), "request_id": data["requestId"], "replayed": data["replayed"],
    "confirmed": data.get("confirmed", True)})
  state = {"generation": data["stopAllGeneration"], "stop_all_at": data["stopAllAt"]}
  for job in jobs:
    if job.get("launcher") == getattr(owner, "ee_addr", None) and stop_all_due(job, state):
      stop_for_stop_all(owner, job, state)
  return {"engagementId": data["engagementId"], "stopAllAt": data["stopAllAt"], "replayed": data["replayed"],
          "jobs": listed}


def overdue_nodes(owner, job_specs):
  """The participants still open `STOP_ALL_OVERDUE_SECONDS` after the stop-all that stopped this job, once."""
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
  workers = job_specs.get("workers") or {}
  return [node for node in binding.get("participant_order") or []
          if not (workers.get(node) or {}).get("finished")]

