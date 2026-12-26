import random
import re
import time
from copy import deepcopy
from datetime import datetime
from functools import partial

from ..constants import (
  JOB_STATUS_ANALYZING,
  JOB_STATUS_COLLECTING,
  JOB_STATUS_FINALIZED,
  JOB_STATUS_FINALIZING,
  JOB_STATUS_FAILED,
  JOB_STATUS_RUNNING,
  JOB_STATUS_SCHEDULED_FOR_STOP,
  JOB_STATUS_STOPPED,
  MAX_CONTINUOUS_PASSES,
  RUN_MODE_CONTINUOUS_MONITORING,
  RUN_MODE_SINGLEPASS,
)
from ..credential_redaction import redact_credential_text
from .secrets import job_llm_secrets
from ..mixins.report import get_host_aggregated_report
from ..models import (
  AggregatedScanData,
  PassReport,
  PassReportRef,
  WorkerReportMeta,
  render_legacy_llm_fields,
)
from ..attestation_v2.scan_events import (ATTESTATION_NOT_RECORDABLE, record_completed, record_stopped,
                                          unrecordable_reason)
from ..repositories import ArtifactRepository, JobStateRepository
from ..tenancy.execution import binding_from_record
from ..tenancy.identity import IdentityStoreError
from ..tenancy.ports import TenantStoreError
from .control import _delete_checkpoints, _name_stored_report, stop_monitoring
from .engagement_stop import (
  CUT_SHORT_REASONS, ENGAGEMENT_END_REASONS, OPERATOR_STOP_REASON, STOP_ALL_REASON, cut_short, engagement_in_force,
  engagement_stop_state, keep_end, known_end, overdue_nodes, stop_all_due, stop_confirmation,
)
from .engagement_ledger import port_ranges
from .engagement_ledger_store import EngagementLedgerRecorder
from .config import get_llm_agent_config
from .event_hooks import (
  emit_finding_event as _emit_finding_event,
  emit_lifecycle_event as _emit_lifecycle_event,
)
from .llm_structured import FINAL_LLM_CODES
from .misp_auto_push import enqueue_misp_auto_push, poll_misp_auto_push
from .reconciliation import (
  build_stop_info, claimed_end, excused_end, missing_reports, pending_uploads,
)
from .rulebook_assessment import ensure_rulebook_assessment
from .scan_strategy import coerce_scan_type, get_scan_strategy
from .state_machine import (
  is_intermediate_job_status, is_stopped_and_deleted, is_terminal_job_status, set_job_status,
)


def _job_repo(owner):
  getter = getattr(type(owner), "_get_job_state_repository", None)
  if callable(getter):
    return getter(owner)
  return JobStateRepository(owner)


def _artifact_repo(owner):
  getter = getattr(type(owner), "_get_artifact_repository", None)
  if callable(getter):
    return getter(owner)
  return ArtifactRepository(owner)


def _write_job_record(owner, job_key, job_specs, context):
  """The stored record, or None when nothing was written: the job was deleted since `job_specs` was read.
  simplicity: two store writes, no lock: a deletion that lands between this read and the write is still overwritten;
  revisit when the store can compare and swap."""
  if is_stopped_and_deleted(_job_repo(owner).get_job(job_key)) and not is_stopped_and_deleted(job_specs):
    return None
  write_job_record = getattr(type(owner), "_write_job_record", None)
  if callable(write_job_record):
    return write_job_record(owner, job_key, job_specs, context=context)
  return job_specs


def _owner_method(owner, name):
  method = getattr(type(owner), name, None)
  if callable(method):
    return method.__get__(owner, type(owner))
  method = owner.__dict__.get(name)
  return method if callable(method) else None


def _execution_denial_reason(owner, job_specs, *, operation="current", config=None):
  """Why launcher-side execution is refused, as a short code, or None when it is allowed (RM-221).

  Local report finalization is separate; this checks current bound ownership for effects.
  """
  reason_for = _owner_method(owner, "_execution_denial_reason")
  checker = _owner_method(owner, "_execution_operation_allowed")
  if reason_for is None and checker is None:
    return "forbidden"
  try:
    # RM-108 phase 5: admission never yields a job with no execution_binding, so this reauthorizes
    # against the current stored record unconditionally rather than only for a bound snapshot.
    current = _job_repo(owner).get_job(job_specs["job_id"])
    if not isinstance(current, dict) or _execution_identity(current) != _execution_identity(job_specs):
      return "identity_mismatch"
    if current.get("launcher") != owner.ee_addr:
      return "not_launcher"
    if is_terminal_job_status(current.get("job_status")):
      return "job_terminal"
    if reason_for is None:  # an owner that only answers yes or no
      return None if checker(current, operation=operation, config=config) is True else "forbidden"
    # One reauthorization call: the boolean is derived from the reason, never asked twice.
    reason = reason_for(current, operation=operation, config=config)
    return reason if reason is None or (isinstance(reason, str) and reason) else "forbidden"
  except (IdentityStoreError, TenantStoreError):
    return "store_unavailable"
  except Exception as exc:
    owner.P(f"[EXECUTION] denial check raised {type(exc).__name__}", color='y')
    return "internal_error"


def _execution_operation_allowed(owner, job_specs, *, operation="current", config=None):
  return _execution_denial_reason(owner, job_specs, operation=operation, config=config) is None


def _record_execution_denied(owner, job_specs, *, operation, reason, pass_nr):
  """One `execution_denied` timeline entry and log line per pass and operation (launcher gates only). A held next
  pass gets one per reason, so the timeline names what holds it now."""
  for event in job_specs.get("timeline") or []:
    meta = event.get("meta") if isinstance(event, dict) else None
    if (isinstance(meta, dict) and event.get("type") == "execution_denied"
        and meta.get("operation") == operation and meta.get("pass_nr") == pass_nr
        and (operation != "new_pass" or meta.get("reason") == reason)):
      return
  owner.P(f"[EXECUTION] {job_specs.get('job_id')} pass {pass_nr}: {operation} refused ({reason})", color='y')
  owner._emit_timeline_event(
    job_specs, "execution_denied", f"Execution refused for {operation}: {reason}",
    actor_type="system", meta={"operation": operation, "reason": reason, "pass_nr": pass_nr},
  )


_ANALYSIS_DENIED_MESSAGE = "Automatic analysis execution unavailable"


class _AnalysisDenied(RuntimeError):
  pass


def _llm_failure_reason(owner):
  """Why the last structured narrative failed, from the issues the provider path recorded."""
  validation = getattr(owner, "_last_structured_llm_validation", None)
  errors = validation.get("errors") if isinstance(validation, dict) else None
  if not errors:
    return "provider_error"  # the call itself raised before any validation ran
  for error in errors:
    if error.get("code") in FINAL_LLM_CODES:
      return error["code"]
    if error.get("code") == "llm_call_failed":
      # The authority check runs inside the provider call (before_provider_call); its raise lands here.
      return ("execution_authority_denied"
              if _ANALYSIS_DENIED_MESSAGE in str(error.get("message")) else "provider_error")
  if any(error.get("code") == "empty_response" for error in errors):
    return "provider_error"
  return "validation_failed"


def _check_execution(owner, job_specs, *, operation, pass_nr, config=None):
  """The denial reason, or None when allowed; a denial is recorded on the job timeline."""
  reason = _execution_denial_reason(owner, job_specs, config=config)
  if reason is not None:
    _record_execution_denied(owner, job_specs, operation=operation, reason=reason, pass_nr=pass_nr)
  return reason


def _execution_identity(job_specs):
  for field, default, minimum in (("job_pass", 1, 1), ("job_revision", 0, 0)):
    value = job_specs.get(field, default)
    if type(value) is not int or value < minimum:
      raise ValueError("Invalid execution revision")
  return (
    job_specs.get("job_id"), job_specs.get("launcher"), job_specs.get("job_pass", 1),
    job_specs.get("job_revision", 0), binding_from_record(job_specs),
  )


def _check_automatic_analysis_authority(owner, job_specs):
  if not _execution_operation_allowed(owner, job_specs):
    raise RuntimeError(_ANALYSIS_DENIED_MESSAGE)


def emit_finding_event(owner, job_specs, **kwargs):
  if _execution_operation_allowed(owner, job_specs):
    return _emit_finding_event(owner, job_specs, **kwargs)


def emit_lifecycle_event(owner, job_specs, **kwargs):
  if _execution_operation_allowed(owner, job_specs):
    return _emit_lifecycle_event(owner, job_specs, **kwargs)


# RM-095: how often a running continuous pass re-reads its engagement. Before a new pass the
# engagement is always read.
ENGAGEMENT_RECHECK_SECONDS = 60
# RM-360: how long the launcher waits, after it first sees a single-pass job's engagement ended, for the halted
# nodes to report. Then it hard-stops the job without their results (a node that cannot read the store, or is gone).
ENGAGEMENT_END_GRACE_SECONDS = 300
# RM-360: how long after the first try the pass report of a job whose engagement ended is still tried. Then the job
# ends STOPPED without one.
ENGAGEMENT_END_COLLECT_SECONDS = 300
# How many times a pass is still tried after that. Each try is stored before its reads, so a launcher that exits in
# one gets the next, and a read that always ends the launcher cannot repeat for ever.
ENGAGEMENT_END_FINAL_TRIES = 3
# How long after the first try, and how often, a saved worker report of a single pass that cannot be read is retried
# before the pass is finalized without it. Slow reads or a restart can use up that time, so the reads must also have
# failed this many times.
REPORT_READ_RETRY_SECONDS = 240
REPORT_READ_MIN_FAILURES = 2
REPORT_READ_RETRY_INTERVAL_SECONDS = 30
# The stops by hand: both keep the partial report of the pass they cut short.
HAND_STOP_REASONS = (OPERATOR_STOP_REASON, STOP_ALL_REASON)
# The stops because one node failed: the reports of the other nodes are kept the same way.
NODE_STOP_REASONS = ("worker_error", "worker_unreachable")
# How long the pass of a job stopped for one of these waits for the reports of its halted nodes: as long as after an
# engagement's end. The stop and its confirmation do not wait for it.
STOPPED_PASS_GRACE_SECONDS = ENGAGEMENT_END_GRACE_SECONDS
# A job stopped longer ago than this keeps the record it has, so an upgrade does not archive old stopped jobs.
# simplicity: a launcher that was down for a day after the stop builds no pass; revisit when that happens.
STOPPED_PASS_MAX_AGE_SECONDS = 86400
# Why a continuous pass was cut short when a node's report is missing and nothing stops the job: the next pass runs.
REPORT_MISSING = "report_missing"


def _reports_settled(job_specs, workers):
  """Every report that can still come is in: all of them, or, once collecting started, whatever was saved. A worker
  given up or excused at the engagement's end says so too: a node that does not know `collecting` drops it when it
  rewrites the record (the deletion of engagement data does)."""
  if job_specs.get("collecting") or any(worker.get("canceled") or worker.get("engagement_end")
                                        for worker in workers.values()):
    return all(worker.get("finished") for worker in workers.values())
  return _all_workers_finished_with_reports(workers)


def _start_collecting(owner, job_specs, *, restart=False):
  """Count one try at the pass report in `collecting`; the caller stores it before the reads. The clock is on the
  record, so neither a restart nor a report that reads in between starts it over; `restart` does (the analysis ran)."""
  now, state = owner.time(), job_specs.get("collecting")
  if not state or restart:
    state = {"since": now, "tries": 0}
  if now - state["since"] >= ENGAGEMENT_END_COLLECT_SECONDS:
    state["tries"] += 1
  job_specs["collecting"] = state
  # Each try drops a stored end that the row, read now, shows as lifted; a failed read drops nothing. So one failed
  # read at the bound does not bring the old end back. The first read also replaces the cached answer `known_end` uses.
  if (job_specs.get("engagement_end") and _all_workers_finished_with_reports(job_specs.get("workers"))
      and (engagement_stop_state(owner, job_specs, fresh=True) or {"ended": True})["ended"] is None
      and engagement_in_force(owner, job_specs)):
    del job_specs["engagement_end"]


def _collecting_is_over(owner, job_specs):
  """The bound passed and the engagement has ended, or the job was stopped by hand. While the engagement is in force a
  store outage is waited out: its end always comes, so the job ends too. A stored end can be out of date: the engagement
  was extended after it."""
  return ((job_specs.get("collecting") or {}).get("tries", 0) >= ENGAGEMENT_END_FINAL_TRIES
          and (job_specs.get("job_status") == JOB_STATUS_STOPPED
               or (known_end(owner, job_specs) is not None
                   and (excused_end(job_specs) is not None or not engagement_in_force(owner, job_specs)))))


def _keeps_stopped_pass(job_specs):
  """The stop cut a pass short whose saved reports are kept: a stop by hand, or a node that failed or is unreachable."""
  return (job_specs.get("stop_info") or {}).get("reason") in (*HAND_STOP_REASONS, *NODE_STOP_REASONS)


def _stopped_pass(owner, job_specs):
  """What is due for the pass that a stop of `_keeps_stopped_pass` cut short: `wait` for the reports of its nodes, longer
  than the grace only while one retries its upload, `build` its pass report, or None (it has one, no report was saved,
  or it was given up)."""
  stop_info = job_specs.get("stop_info") or {}
  if (job_specs.get("job_status") != JOB_STATUS_STOPPED or not _keeps_stopped_pass(job_specs)
      or job_specs.get("job_cid") or stop_info.get("pass_report_unavailable")
      or job_specs.get("next_pass_at")  # stopped between two passes: the last one has ended
      or _current_pass_ref(job_specs) is not None
      # `stop_and_delete_job` stored the stop and purges the job, or left it for another purge
      or is_stopped_and_deleted(job_specs)):
    return None
  try:
    age = owner.time() - datetime.fromisoformat(stop_info["at"]).timestamp()
  except (KeyError, TypeError, ValueError):
    return None
  if age >= STOPPED_PASS_MAX_AGE_SECONDS:
    return None
  workers = job_specs["workers"].values()
  saved = [bool(worker.get("report_cid") or worker.get("result")) for worker in workers]
  # a node that names an error has no report to come; `{"finished": True}` alone does not say so
  settled = all(has or worker.get("terminal_reason") for has, worker in zip(saved, workers))
  if not settled and (age < STOPPED_PASS_GRACE_SECONDS
                      or pending_uploads(owner, job_specs, _job_repo(owner).list_live_progress() or {})):
    return "wait"
  return "build" if any(saved) else None


def _read_reports(owner, job_id, workers):
  """The worker reports, each read from storage once: one that was read is kept in memory until the pass is finished,
  so a later failed read does not lose it. The caller gets a copy: aggregation changes the reports in place, and the
  pass can come round again (after the analysis, or a failed write)."""
  cache = getattr(owner, "_collected_reports", None)
  if not isinstance(cache, dict):
    cache = owner._collected_reports = {}
  for other in [key for key in cache if key != job_id and _job_repo(owner).get_job(key) is None]:
    del cache[other]  # purged while its reports were collected
  kept = cache.setdefault(job_id, {})
  identity = {node: worker.get("report_cid") for node, worker in workers.items()}
  unread = {node: worker for node, worker in workers.items() if not identity[node] or (node, identity[node]) not in kept}
  read = owner._collect_node_reports(unread) if unread else {}
  kept.update({(node, identity[node]): report for node, report in read.items() if identity[node]})
  return {node: deepcopy(kept[(node, identity[node])]) if (node, identity[node]) in kept else read[node]
          for node in workers if node in read or (node, identity[node]) in kept}


def _drop_collecting(job_specs):
  """The pass is finished: what was only kept to build it leaves the record."""
  job_specs.pop("collecting", None)
  job_specs.pop("engagement_end", None)


def _name_missing_reports(job_specs):
  """`stop_info` names the nodes whose report the job ends without, as they are now. Once the pass is stored,
  `_stop_settled` reads them from it."""
  job_specs["stop_info"].pop("missing_reports", None)
  if missing := missing_reports(job_specs):
    job_specs["stop_info"]["missing_reports"] = missing


def _record_pass_gap(owner, job_specs):
  """A pass of a job that goes on ends without some reports: its timeline names the nodes, and the CIDs nothing else
  names once the next pass resets the workers."""
  missing, job_pass = missing_reports(job_specs), job_specs.get("job_pass", 1)
  owner._emit_timeline_event(
    job_specs, "pass_aborted",
    f"Pass {job_pass} cut short: no report from {', '.join(entry['node'] for entry in missing)}",
    actor_type="system", meta={"pass_nr": job_pass, "abort_reason_class": REPORT_MISSING, "missing_reports": missing})


def _pass_gaps(job_specs):
  """The `pass_aborted` events of `_record_pass_gap`."""
  return [event for event in job_specs.get("timeline") or []
          if event.get("type") == "pass_aborted" and (event.get("meta") or {}).get("missing_reports")]


def _name_pass_gaps(job_specs, last_pass=None):
  """`stop_info` names the reports the stored passes lack; True when that changed it. For the last pass they are read
  from `last_pass`, its stored report: a late report changes the worker entry, not the pass. Without a readable one the
  nodes already named stay."""
  stop_info, gaps = job_specs.get("stop_info") or {}, _pass_gaps(job_specs)
  before = stop_info.get("missing_reports") or []
  named = list(before)
  in_pass = last_pass.get("worker_reports") if isinstance(last_pass, dict) else None
  if isinstance(in_pass, dict):
    named = [{"node": node, "report_cid": worker.get("report_cid")}
             for node, worker in (job_specs.get("workers") or {}).items()
             if isinstance(worker, dict) and node not in in_pass]
    gaps = [event for event in gaps if event["meta"].get("pass_nr") != job_specs.get("job_pass", 1)]
  for event in gaps:
    named += [entry for entry in event["meta"]["missing_reports"] if entry not in named]
  if named == before:
    return False
  job_specs["stop_info"] = {key: value for key, value in stop_info.items() if key != "missing_reports"}
  if named:
    job_specs["stop_info"]["missing_reports"] = named
  return True


def _name_unavailable_pass(job_specs, workers):
  job_specs["stop_info"]["pass_report_unavailable"] = True
  job_specs["stop_info"]["partial_reports"] = [
    {"report_cid": worker["report_cid"]} for worker in workers.values() if worker.get("report_cid")]


def _end_without_pass_report(owner, job_key, job_specs, workers, reason):
  """The bound of collecting a pass: STOPPED anyway, or for `REPORT_MISSING` on to the next pass. With no stored pass
  report the record says so and keeps the saved worker reports' CIDs, which a purge reads."""
  job_id, job_pass = job_specs.get("job_id"), job_specs.get("job_pass", 1)
  stored = _current_pass_ref(job_specs) is not None
  if not stored:
    job_specs["collecting"] = {**(job_specs.get("collecting") or {}), "left_out": list(workers)}
    _record_skipped_ledger_pass(owner, job_specs, job_id=job_id, pass_nr=job_pass, date_completed=owner.time())
  goes_on = reason == REPORT_MISSING
  if goes_on:
    _record_pass_gap(owner, job_specs)
    set_job_status(job_specs, JOB_STATUS_FINALIZING)
  _finish_pass(
    owner, job_key, job_specs, workers=workers,
    job_config=(owner._get_job_config(job_specs, resolve_secrets=False) or {}) if goes_on else {},
    abort_state=_cut_short_state(reason, job_specs), pass_date_started=None, pass_date_completed=owner.time(),
    pass_window_egress_ips=[], pass_window_report_refs={},
    stop_scheduled=goes_on and _stop_scheduled(job_specs, job_specs.get("job_status")), report_unreadable=not stored)


def _stop_if_engagement_ended(owner, job_specs, *, due):
  """Hard-stop a job whose engagement has ended; True when it was stopped.

  RM-360: a single-pass job gets `ENGAGEMENT_END_GRACE_SECONDS` first, so that the pass can finalize with what
  its halted workers produced (`_finish_pass`). After the grace, a scan job with a saved worker report is not
  stopped here: its missing workers are given up, and the caller finalizes the pass from the saved reports.

  RM-095 (owner, 2026-09-28): the engagement ends at `valid_until` or on a revoke, and the job
  stops then, mid-pass included, the way an operator's HARD stop does. Passes finalized before
  the stop keep their reports. RM-108 phase 5: admission never yields a job with no engagement, so
  this check always applies to an admitted job; `_engagement_end_reason` still returns None rather
  than raising if a record is somehow missing one.
  """
  check = getattr(owner, "_engagement_end_reason", None)
  if not callable(check):
    return False
  job_id = job_specs.get("job_id")
  # Per job: when it was last checked, so a running pass is polled at most once a minute.
  checks = getattr(owner, "_engagement_checks", None)
  if not isinstance(checks, dict):
    checks = {}
    owner._engagement_checks = checks
  entry = checks.setdefault(job_id, {"at": float("-inf")})
  now = owner.time()
  single_scan = job_specs.get("run_mode") != RUN_MODE_CONTINUOUS_MONITORING and job_specs.get("job_type") != "model_test"
  if single_scan and not job_specs.get("engagement_end"):
    # cached: the stop-all check just read it
    seen = excused_end(job_specs) or (engagement_stop_state(owner, job_specs) or {}).get("ended")
    if seen:
      keep_end(owner, job_specs, seen)
      _write_job_record(owner, job_id, job_specs, context="engagement_end")
  if not due and now - entry["at"] < ENGAGEMENT_RECHECK_SECONDS:
    return False
  entry["at"] = now
  # Fail-safe: one job whose config or engagement cannot be read must not break the loop for the
  # others, and never reads as an ended engagement.
  try:
    # RM-107: a schema-2 binding names its engagement, so the check needs no config read (an R1FS
    # outage then never lets a pass start after the engagement ended).
    binding = job_specs.get("execution_binding")
    engagement_id = binding.get("engagement_id") if isinstance(binding, dict) else None
    if not engagement_id:
      return False
    reason = check(job_specs)
  except Exception as exc:
    owner.P(f"[ENGAGEMENT] Engagement check for job {job_id} unavailable: {exc}", color='y')
    return False
  if single_scan:
    stored = job_specs.get("engagement_end")
    if reason and not stored:
      keep_end(owner, job_specs, reason)
      _write_job_record(owner, job_id, job_specs, context="engagement_end")
    elif stored and not reason and not excused_end(job_specs) and engagement_in_force(owner, job_specs):
      job_specs.pop("engagement_end")
      _write_job_record(owner, job_id, job_specs, context="engagement_end")
    elif stored:
      reason = stored["reason"]  # an engagement that cannot be read now, or an excused worker: the end stays
  if reason is None:
    entry.pop("ended_at", None)  # the grace belongs to one end: a later one gets all of it
    return False
  if (job_specs.get("run_mode") != RUN_MODE_CONTINUOUS_MONITORING
      and now - entry.setdefault("ended_at", now) < ENGAGEMENT_END_GRACE_SECONDS):
    return False
  if single_scan and pending_uploads(owner, job_specs, _job_repo(owner).list_live_progress(), now):
    return False
  if (job_specs.get("run_mode") != RUN_MODE_CONTINUOUS_MONITORING and job_specs.get("job_type") != "model_test"
      and any(worker.get("report_cid") for worker in job_specs["workers"].values())):
    for thread in (getattr(owner, "scan_jobs", None) or {}).get(job_id, {}).values():
      cut_short(thread, reason)
    _name_stored_report(owner, job_id, job_specs)
    _delete_checkpoints(owner, job_id)  # as a hard stop does (RM-201)
    for worker in job_specs["workers"].values():
      # finished, canceled and without a report: `stop_confirmation` keeps naming the node unconfirmed
      if not worker.get("finished"):
        worker["finished"] = worker["canceled"] = True
    keep_end(owner, job_specs, reason)  # stored with the caller's next write
    return False
  owner._emit_timeline_event(
    job_specs, "engagement_ended", f"Engagement ended ({reason}): job stopped",
    actor_type="system", meta={"engagement_id": engagement_id, "reason": reason},
  )
  result = stop_monitoring(owner, job_id, "HARD", checked_job=job_specs, stop_info=(reason, "system"))
  if not isinstance(result, dict) or result.get("error"):
    return False
  checks.pop(job_id, None)
  (getattr(owner, "_pass_holds", None) or {}).pop(job_id, None)
  if job_specs.get("run_mode") == RUN_MODE_CONTINUOUS_MONITORING:
    event, label = "continuous_stopped_engagement_ended", "CONTINUOUS"
  else:
    event = "job_stopped_engagement_ended"
    label = "MODEL-TEST" if job_specs.get("job_type") == "model_test" else "SINGLE-PASS"
  owner._log_audit_event(event, {
    "job_id": job_id, "engagement_id": engagement_id, "reason": reason, "pass_nr": job_specs.get("job_pass", 1),
  })
  owner.P(f"[{label}] Job {job_id} stopped: its engagement ended ({reason})", color='y')
  return True


_STOPS_BEFORE_NEXT_PASS = {
  "ip_changed": ("continuous_stopped_node_ip_changed", "a node's IP changed"),
  "engagement_replaced": ("continuous_stopped_engagement_replaced", "its engagement was replaced"),
}


def _stop_before_next_pass(owner, job_specs, reason):
  """RM-343 (owner, 2026-12-20), RM-359: a continuous job whose node's IP left its contract, or whose engagement was
  replaced, finishes the current pass and is hard-stopped before the next; the `stopped` event's meta carries
  `reason`. True when it was stopped."""
  job_id = job_specs.get("job_id")
  result = stop_monitoring(owner, job_id, "HARD", checked_job=job_specs, system_meta={"reason": reason},
                           stop_info=(reason, "system"))
  if not isinstance(result, dict) or result.get("error"):
    return False
  (getattr(owner, "_pass_holds", None) or {}).pop(job_id, None)
  event, cause = _STOPS_BEFORE_NEXT_PASS[reason]
  owner._log_audit_event(event, {"job_id": job_id, "reason": reason, "pass_nr": job_specs.get("job_pass", 1)})
  owner.P(f"[CONTINUOUS] Job {job_id} stopped before its next pass: {cause}", color='y')
  return True


def stop_for_stop_all(owner, job_specs, state):
  """RM-165 stop-all, launcher side: hard-stop the job as an operator's HARD stop does, with the `stopped`
  event's reason `engagement_stop_all`. True when it was stopped."""
  job_id = job_specs.get("job_id")
  result = stop_monitoring(owner, job_id, "HARD", checked_job=job_specs,
                           system_meta={"reason": STOP_ALL_REASON, "stop_all_at": state["stop_all_at"]},
                           stop_info=(STOP_ALL_REASON, "system"))
  if not isinstance(result, dict) or result.get("error"):
    return False
  binding = job_specs.get("execution_binding") or {}
  owner._log_audit_event("job_stopped_engagement_stop_all", {
    "job_id": job_id, "engagement_id": binding.get("engagement_id"), "generation": state["generation"]})
  owner.P(f"[STOP-ALL] Job {job_id} stopped: its engagement was stopped", color='y')
  return True


def _stop_if_stop_all(owner, job_specs, *, fresh):
  """A newer stop-all on the engagement row hard-stops any job; True when it was stopped. An ended engagement is
  not a hard stop here: the nodes halt their own threads and the pass finalizes (RM-360)."""
  state = engagement_stop_state(owner, job_specs, fresh=fresh)
  return stop_all_due(job_specs, state) and stop_for_stop_all(owner, job_specs, state)


def _record_stop_all_overdue(owner, job_key, job_specs):
  """RM-165: one `stop_all_overdue` event naming the participants still open 60 s after the stop-all."""
  if job_specs.get("job_cid"):
    return
  nodes = overdue_nodes(owner, job_specs)
  if nodes:
    owner._emit_timeline_event(job_specs, "stop_all_overdue", "Stop-all not acknowledged by every node",
                               meta={"nodes": nodes})
    _write_job_record(owner, job_key, job_specs, context="stop_all_overdue")


def _stop_settled(owner, job_key, job_specs):
  """RM-362: True when this job may be archived. An archive drops the workers and their `:live` rows, so a stopped
  job waits until every node confirmed or the limit passed, and keeps the nodes still unconfirmed in `stop_info`,
  with the partial reports only those rows name, so that a purge finds them."""
  if job_specs.get("job_status") != JOB_STATUS_STOPPED:
    return True
  live_rows = _job_repo(owner).list_live_progress() or {}
  if pending_uploads(owner, job_specs, live_rows):
    return False  # an archive drops the row that will name the report
  state = stop_confirmation(job_specs, live_rows, owner.time())
  if not state["stop_confirmed"] and not state["stop_unconfirmed_nodes"]:
    return False
  ref = _current_pass_ref(job_specs)
  renamed = _name_pass_gaps(job_specs, _artifact_repo(owner).get_pass_report(ref.get("report_cid")) if ref else None)
  stored = job_specs.get("stop_info") or {}
  partial = [{"report_cid": row["report_cid"]} for key, row in sorted(live_rows.items())
             if str(key).startswith(f"{job_specs.get('job_id')}:") and isinstance(row, dict) and row.get("report_cid")]
  if not ref:  # no pass report names them either
    partial += [{"report_cid": worker["report_cid"]} for worker in job_specs["workers"].values()
                if worker.get("report_cid") and {"report_cid": worker["report_cid"]} not in partial]
  settled = {**stored, "unconfirmed_nodes": state["stop_unconfirmed_nodes"], **({"partial_reports": partial} if partial else {})}
  if settled != stored or renamed:  # an archive build that is retried does not rewrite the record every tick
    job_specs["stop_info"] = settled
    if _write_job_record(owner, job_key, job_specs, context="stop_confirmation") is None:
      return False
  return not is_stopped_and_deleted(_job_repo(owner).get_job(job_key))


def _archive_stopped(owner, job_key, job_specs):
  """Archive a job that ended STOPPED, once its nodes confirmed or the limit passed. Until then the terminal branch of
  `maybe_finalize_pass` retries it. The build clears the `:live` rows once the archive is stored, and not before: a
  row may hold the only CID of a late report."""
  if _stop_settled(owner, job_key, job_specs):
    owner._build_job_archive(job_key, job_specs)


def _overtaken(job_specs, stopped_pass):
  """The answer of a write that a purge (None) or a stop stored meanwhile (the stopped record) refused. The next tick
  builds the pass of the stopped job."""
  return job_specs is None or (not stopped_pass and job_specs.get("job_status") == JOB_STATUS_STOPPED)


def _deleted_meanwhile(owner, job_key, pass_ref, aggregated_report_cid):
  """True when the job was deleted while its pass was built. The files of the pass are removed, unless the record that
  waits for another purge names them; when the removal fails, it does from now on."""
  stored, row_gone = _job_repo(owner).get_job(job_key), _owner_method(owner, "_job_record_deleted")
  if not is_stopped_and_deleted(stored) and not (stored is None and row_gone and row_gone(job_key)):
    return False
  if stored is None or _current_pass_ref(stored) is None:
    # The pass report last, and only after the other one while a record is left: a purge reads the other CID from it.
    artifacts = _artifact_repo(owner)
    removed = all(artifacts.delete(cid, purge=True) or stored is None
                  for cid in (aggregated_report_cid, pass_ref["report_cid"]) if cid)
    if stored is not None and not removed:
      stored.setdefault("pass_reports", []).append(pass_ref)
      _write_job_record(owner, job_key, stored, context="deleted_pass")
  return True


def stopped_pass_waits(owner, job_specs):
  """True while the pass that a stop cut short waits for the reports of its nodes."""
  return _stopped_pass(owner, job_specs) == "wait"


def awaits_late_reports(owner, job_specs):
  """True while the launcher still copies the `:live` rows of a STOPPED job to its record: a node saves its partial
  report after the stop. An archived or deleted job, one that has every report, and one stopped more than a day ago
  (or by a version that stored no stop time) are left as they are."""
  if (job_specs.get("job_status") != JOB_STATUS_STOPPED or job_specs.get("job_type") == "model_test"
      or job_specs.get("job_cid") or is_stopped_and_deleted(job_specs)):
    return False
  try:
    age = owner.time() - datetime.fromisoformat(job_specs["stop_info"]["at"]).timestamp()
  except (KeyError, TypeError, ValueError):
    return False
  workers = job_specs.get("workers")
  return age < STOPPED_PASS_MAX_AGE_SECONDS and isinstance(workers, dict) and any(
    isinstance(worker, dict) and not worker.get("canceled") and not worker.get("report_cid")
    for worker in workers.values())


def late_report_rows(owner, job_specs, live_rows):
  """The `:live` rows to copy to a job: all of them, but for a STOPPED job only those that name a report. A row that
  names an error instead tells a waiting pass that no report comes; it is copied once, and not after the wait."""
  if job_specs.get("job_status") != JOB_STATUS_STOPPED:
    return live_rows
  waits, rows = stopped_pass_waits(owner, job_specs), {}
  for node, worker in job_specs["workers"].items():
    key = f"{job_specs.get('job_id')}:{node}"
    row = (live_rows or {}).get(key)
    if isinstance(row, dict) and isinstance(worker, dict) and (
        row.get("report_cid") or (waits and not worker.get("terminal_reason"))):
      rows[key] = row
  return rows


def _all_workers_finished_with_reports(workers):
  if not isinstance(workers, dict) or not workers:
    return False
  for worker in workers.values():
    if not isinstance(worker, dict):
      return False
    if not worker.get("finished") or not worker.get("report_cid"):
      return False
  return True


def _current_pass_ref(job_specs):
  """The stored `PassReportRef` dict of the current pass, or None."""
  job_pass = job_specs.get("job_pass", 1)
  return next((ref for ref in job_specs.get("pass_reports") or []
               if isinstance(ref, dict) and ref.get("pass_nr") == job_pass), None)


def _is_stale_intermediate_recovery_candidate(job_specs, workers, job_status, next_pass_at):
  if not is_intermediate_job_status(job_status):
    return False
  if job_specs.get("job_cid"):
    return False
  # A current pass that already has its report is not re-run (it would store a second report);
  # an earlier pass's report does not block the current pass (I-268).
  if _current_pass_ref(job_specs) is not None:
    return False
  if next_pass_at is not None:
    return False
  return _reports_settled(job_specs, workers)


def _record_stale_intermediate_recovery(owner, job_specs, previous_status, worker_count):
  job_id = job_specs.get("job_id")
  pass_nr = job_specs.get("job_pass", 1)
  launcher = job_specs.get("launcher")
  owner.P(
    "[STUCK RECOVERY] launcher retrying stale intermediate job "
    f"job_id={job_id} launcher={launcher} previous_status={previous_status} "
    f"pass={pass_nr} workers={worker_count}",
    color='y',
  )
  log_audit_event = getattr(owner, "_log_audit_event", None)
  if callable(log_audit_event):
    log_audit_event("stale_intermediate_finalization_recovery", {
      "job_id": job_id,
      "launcher": launcher,
      "previous_status": previous_status,
      "pass_nr": pass_nr,
      "worker_count": worker_count,
    })


def _stop_scheduled(job_specs, job_status):
  """A soft stop is due: the status says so, or its timeline entry is pending. The entry survives the
  COLLECTING and FINALIZING writes that replace the status, and a job is stopped once it acts on it."""
  return job_status == JOB_STATUS_SCHEDULED_FOR_STOP or any(
    isinstance(event, dict) and event.get("type") == "scheduled_for_stop"
    for event in job_specs.get("timeline") or [])


def _resume_finalizing_tail(owner, job_key, job_specs, workers, ref):
  """I-268: finish a pass whose launcher exited after the FINALIZING write (pass report stored, no
  archive). The steps after that write run from the stored artifacts: the pass is not scored, stored,
  attested or announced again. Retried at most once a minute; audited once per job."""
  job_id = job_specs.get("job_id")
  job_pass = job_specs.get("job_pass", 1)
  retries = getattr(owner, "_finalizing_recovery", None)
  if not isinstance(retries, dict):
    retries = owner._finalizing_recovery = {}
  last = retries.get(job_id)
  if last is not None and owner.time() - last < ENGAGEMENT_RECHECK_SECONDS:
    return
  retries[job_id] = owner.time()
  if last is None:
    owner.P(f"[STUCK RECOVERY] {job_id} is FINALIZING with pass {job_pass} stored — resuming finalization",
            color='y')
    log_audit_event = getattr(owner, "_log_audit_event", None)
    if callable(log_audit_event):
      log_audit_event("stale_finalizing_recovery", {
        "job_id": job_id, "launcher": job_specs.get("launcher"),
        "run_mode": job_specs.get("run_mode", RUN_MODE_SINGLEPASS), "pass_nr": job_pass})
  artifacts = _artifact_repo(owner)
  stored = artifacts.get_pass_report(ref.get("report_cid"))
  aggregated_cid = stored.get("aggregated_report_cid") if isinstance(stored, dict) else None
  aggregated = artifacts.get_json(aggregated_cid) if aggregated_cid else None
  collecting = job_specs.get("collecting") or {}
  included = {node: worker for node, worker in workers.items() if node not in (collecting.get("left_out") or [])}
  node_reports = _read_reports(owner, job_id, included) if isinstance(aggregated, dict) else None
  if not isinstance(aggregated, dict) or set(node_reports) != set(included):
    # Not finished on a guess: an unreadable report (one worker's is enough) could hide an aborted
    # pass or a ledger range. Retried next minute.
    owner.P(f"[STUCK RECOVERY] {job_id} pass {job_pass} artifacts unreadable — retrying later", color='y')
    _start_collecting(owner, job_specs)
    _write_job_record(owner, job_key, job_specs, context="resume_finalizing")
    return
  job_config = owner._get_job_config(job_specs, resolve_secrets=False) or {}
  cut = collecting.get("reason")
  abort_state = _cut_short_state(cut, job_specs) if cut else _pass_abort_state(aggregated, node_reports)
  date_completed = stored.get("date_completed") or owner.time()
  job_specs = _ensure_rulebook_assessment_after_pass(owner, job_specs, job_id=job_id, pass_nr=job_pass)
  if not ref.get("pass_changes_cid"):
    job_specs = _record_engagement_ledger_after_pass(
      owner, job_key, job_specs, artifacts, job_id=job_id, pass_nr=job_pass,
      pass_report_cid=ref.get("report_cid"), node_reports=node_reports, workers=workers,
      date_completed=date_completed, flat_findings=stored.get("findings") or [], aggregated=aggregated,
      pass_metrics=stored.get("scan_metrics"), abort_state=abort_state, job_config=job_config,
    )
  _finish_pass(
    owner, job_key, job_specs, workers=workers, job_config=job_config, abort_state=abort_state,
    pass_date_started=stored.get("date_started"), pass_date_completed=date_completed,
    pass_window_egress_ips=[meta.get("node_ip") for meta in (stored.get("worker_reports") or {}).values()
                            if isinstance(meta, dict) and meta.get("node_ip")],
    pass_window_report_refs={"pass_report_cid": ref.get("report_cid"), "aggregated_report_cid": aggregated_cid},
    stop_scheduled=_stop_scheduled(job_specs, job_specs.get("job_status")),
  )


def _automatic_analysis_report_identity(workers):
  return tuple(sorted(
    (str(address), str(worker.get("report_cid") or ""))
    for address, worker in (workers or {}).items()
    if isinstance(worker, dict)
  ))


def _automatic_analysis_state_matches(job_specs, state):
  if not isinstance(job_specs, dict) or not isinstance(state, dict):
    return False
  if state.get("execution_identity") is not None:
    try:
      if _execution_identity(job_specs) != state["execution_identity"]:
        return False
    except (ValueError, TypeError):
      return False
  return (
    job_specs.get("job_id") == state.get("job_id")
    and job_specs.get("job_pass", 1) == state.get("pass_nr")
    and _automatic_analysis_report_identity(job_specs.get("workers"))
      == state.get("report_identity")
  )


def _poll_automatic_analysis(owner, all_jobs):
  """Yield while automatic model work runs, then return its single result."""
  state = owner.__dict__.get("_automatic_analysis_state")
  if not isinstance(state, dict):
    return None, False

  current_job = None
  for job_key, job_specs in all_jobs.items():
    normalized_key, normalized = owner._normalize_job_record(job_key, job_specs)
    if normalized_key is None:
      continue
    if isinstance(normalized, dict) and normalized.get("job_id") == state.get("job_id"):
      current_job = normalized
      break

  future = state.get("future")
  invalidated = (
    not _automatic_analysis_state_matches(current_job, state)
    or is_terminal_job_status((current_job or {}).get("job_status"))
    or (state.get("execution_identity") is not None
        and not _execution_operation_allowed(owner, current_job))
  )
  if invalidated:
    state["discard_result"] = True
    if future is not None:
      future.cancel()

  if future is None:
    owner._automatic_analysis_state = None
    return None, False
  if not future.done():
    return None, True
  if state.get("discard_result"):
    try:
      future.result()
    except Exception:
      pass
    owner._automatic_analysis_state = None
    return None, False

  try:
    sections = future.result()
  except Exception as exc:
    owner.P(
      f"Structured LLM call raised for job {state.get('job_id')}: {exc}",
      color='y',
    )
    sections = None
    failed, reason = True, "provider_error"
  else:
    failed = bool(getattr(owner, "_last_structured_llm_failed", None))
    reason = _llm_failure_reason(owner) if failed else None
  owner._automatic_analysis_state = None
  return {
    "state": state,
    "sections": sections,
    "failed": failed,
    "reason": reason,
  }, False


def _mark_job_failed(owner, job_key, job_specs, *, job_id, pass_nr, failure_class, message, meta=None):
  job_specs["failure_class"] = failure_class
  job_specs["failure_message"] = message
  if missing_reports(job_specs):
    job_specs["stop_info"] = {**build_stop_info(owner, job_specs, "worker_error", "system"), "progress": None,
                              **({"reason": reason} if (reason := (job_specs.get("collecting") or {}).get("reason")) else {})}
  _drop_collecting(job_specs)
  set_job_status(job_specs, JOB_STATUS_FAILED)
  owner._emit_timeline_event(
    job_specs,
    failure_class,
    message,
    actor_type="system",
    meta={"pass_nr": pass_nr, "failure_class": failure_class, **(meta or {})},
  )
  emit_lifecycle_event(
    owner,
    job_specs,
    event_type="redmesh.job.failed",
    event_action="failed",
    event_outcome="failure",
    pass_nr=pass_nr,
  )
  _write_job_record(owner, job_key, job_specs, context=failure_class)
  owner._build_job_archive(job_key, job_specs)
  owner._clear_live_progress(job_id, list((job_specs.get("workers") or {}).keys()))


def _pass_abort_state(aggregated, node_reports):
  """
  The graybox abort state of a pass, or None when no worker aborted.

  `empty` is True when the abort left nothing tested: no worker attempted a
  probe. The graybox worker records `aborted` on its report when a safety
  gate (preflight, authorization, authentication, session refresh) raises
  GrayboxAbort; before this the launcher never read it, so a scan that
  failed to log in finalized as a completed job with a risk score computed
  from its own "Scan aborted" finding. The rule keys on the abort plus the
  probe count, not on the reason class, so a future degraded mode that runs
  anonymous scenarios after a failed login (RM-060) still counts as a scan.

  RM-360, RM-362: a worker halted by an engagement end or a stop makes the pass an abort too, never an empty
  one, and `engagement_halt` carries the reason.
  """
  halted = next((report["engagement_halt"] for report in (node_reports or {}).values()
                 if isinstance(report, dict) and report.get("engagement_halt") in CUT_SHORT_REASONS), None)
  if halted:
    return _cut_short_state(halted)
  if not isinstance(aggregated, dict) or not aggregated.get("aborted"):
    return None
  probes_attempted = 0
  for report in (node_reports or {}).values():
    metrics = report.get("scan_metrics") if isinstance(report, dict) else None
    if isinstance(metrics, dict):
      probes_attempted += int(metrics.get("probes_attempted") or 0)
  return {
    "aborted": True,
    "abort_reason": str(aggregated.get("abort_reason") or ""),
    "abort_phase": str(aggregated.get("abort_phase") or ""),
    "abort_reason_class": str(aggregated.get("abort_reason_class") or "unknown"),
    "empty": probes_attempted == 0,
  }


def _cut_short_state(reason, job_specs=None):
  """The abort state of a pass that the engagement's end (RM-360) or a stop (RM-362) cut short. `REPORT_MISSING` names
  the nodes and carries no `engagement_halt`: it does not end the job."""
  if reason == REPORT_MISSING:
    nodes = ", ".join(entry["node"] for entry in missing_reports(job_specs))
    return {"aborted": True, "abort_reason": f"run cut short (no report from {nodes})", "abort_phase": "scan",
            "abort_reason_class": REPORT_MISSING, "empty": False}
  return {"aborted": True, "abort_reason": f"run cut short ({reason})", "abort_phase": "scan",
          "abort_reason_class": "engagement_ended" if reason in ENGAGEMENT_END_REASONS else "stopped", "empty": False, "engagement_halt": reason}


_ABORT_REASON_MAX_CHARS = 240
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _abort_reason_text(reason):
  """
  The abort reason as it may be printed on the job record, the timeline, the
  archive, the PDF and the console.

  The worker composes it from strings it controls, but two callers embed an
  exception text or the operator's target URL, and in the mesh it arrives
  from another node's report. Same treatment as the LLM boundary gives a
  finding's text (`llm_input_builder._sanitize`): credential redaction,
  control bytes stripped, a hard cap.
  """
  text = redact_credential_text(str(reason or ""))
  text = " ".join(_CONTROL_CHARS_RE.sub(" ", text).split())
  return text[:_ABORT_REASON_MAX_CHARS] or "no reason recorded"


def _ensure_rulebook_assessment_after_pass(owner, job_specs, *, job_id, pass_nr):
  try:
    result = ensure_rulebook_assessment(owner, job_id, pass_nr=pass_nr)
  except Exception as exc:
    owner.P(f"[NIS2] Rulebook assessment ensure failed for job {job_id} pass {pass_nr}: {exc}", color='y')
    return job_specs

  if not isinstance(result, dict) or result.get("status") != "ok":
    error = result.get("error") if isinstance(result, dict) else "unknown_error"
    owner.P(f"[NIS2] Rulebook assessment not generated for job {job_id} pass {pass_nr}: {error}", color='y')
    return job_specs

  owner.P(
    f"[NIS2] Rulebook assessment ready for job {job_id} pass {pass_nr}: "
    f"{result.get('artifact_cid') or 'cached'}"
  )
  refreshed = owner._get_job_from_cstore(job_id)
  return refreshed if isinstance(refreshed, dict) else job_specs


def _record_skipped_ledger_pass(owner, job_specs, *, job_id, pass_nr, date_completed):
  """RM-121: a pass left without a stored pass report still gets a `skipped` ledger entry, so the
  job's later passes are folded. Non-fatal."""
  try:
    recorder = EngagementLedgerRecorder.for_job(owner, job_specs)
    if recorder is not None:
      recorder.record_skipped(job_id=job_id, pass_nr=pass_nr, date_completed=date_completed)
  except Exception as exc:
    owner.P(f"[LEDGER] Skipped entry for job {job_id} pass {pass_nr} not written ({type(exc).__name__})",
            color='y')


def _completed_port_ranges(node_reports, workers):
  """The port runs of the workers whose report the pass collected: the worker's own port list when it
  has one (comparison mode slices are not contiguous), else its `[start_port, end_port]`."""
  ranges = []
  for address, report in (node_reports or {}).items():
    if not isinstance(report, dict):
      continue
    entry = (workers or {}).get(address) or {}
    ports = report.get("target_ports") or entry.get("target_ports")
    if ports:
      ranges.extend(port_ranges(ports))
    else:
      ranges.append([int(report.get("start_port") or 0), int(report.get("end_port") or 0)])
  return ranges


def _record_engagement_ledger_after_pass(owner, job_key, job_specs, artifacts, *, job_id, pass_nr,
                                         pass_report_cid, node_reports, workers, **facts):
  """RM-121: the engagement finding ledger's post-pass hook (launcher only, every pass, non-fatal).

  Stores the pass-changes artifact, puts its CID on the pass's `PassReportRef`, then writes the
  asset's pass entry and folds (`continuous-monitoring.md` §2.1). A failure is logged and leaves a
  `skipped` entry when the pass has none yet; the pass and the job go on.
  """
  recorder = None
  try:
    recorder = EngagementLedgerRecorder.for_job(owner, job_specs)
    if recorder is None:
      return job_specs
    completed_ranges = _completed_port_ranges(node_reports, workers)
    changes_cid = recorder.store_pass_changes(
      artifacts, job_id=job_id, pass_nr=pass_nr, pass_report_cid=pass_report_cid,
      completed_ranges=completed_ranges, **facts)
    refs = job_specs.get("pass_reports") or []
    for index, ref in enumerate(refs):
      if ref.get("pass_nr") == pass_nr and ref.get("report_cid") == pass_report_cid:
        refs[index] = PassReportRef.from_dict({**ref, "pass_changes_cid": changes_cid}).to_dict()
    written = _write_job_record(owner, job_key, job_specs, context="finalize_engagement_ledger")
    if written is not None:  # None: the write was not confirmed; the job record keeps the pass as it was
      job_specs = written
    recorder.record_pass(
      artifacts, job_id=job_id, pass_nr=pass_nr, date_completed=facts["date_completed"],
      pass_report_cid=pass_report_cid, pass_changes_cid=changes_cid)
  except Exception as exc:
    owner.P(f"[LEDGER] Engagement ledger not updated for job {job_id} pass {pass_nr} ({type(exc).__name__})",
            color='y')
    try:
      if recorder is not None:
        recorder.record_skipped(job_id=job_id, pass_nr=pass_nr, date_completed=facts.get("date_completed"))
    except Exception as skipped_exc:
      owner.P(f"[LEDGER] Skipped entry for job {job_id} pass {pass_nr} not written ({type(skipped_exc).__name__})",
              color='y')
  return job_specs


def _finish_pass(owner, job_key, job_specs, *, workers, job_config, abort_state,
                 pass_date_started, pass_date_completed, pass_window_egress_ips, pass_window_report_refs,
                 stop_scheduled, report_unreadable=False):
  """The steps after a pass's FINALIZING write and its ledger hook: the run-mode end state (FINALIZED,
  STOPPED, FAILED scan_aborted, or RUNNING with the next pass due), its events and the archive. Shared by
  the uninterrupted pass and the resume of a pass whose launcher exited after that write (I-268).
  The pass of a job that is already STOPPED only completes the record: the stop wrote its reason, events and anchor."""
  job_id = job_specs.get("job_id")
  job_pass = job_specs.get("job_pass", 1)
  run_mode = job_specs.get("run_mode", RUN_MODE_SINGLEPASS)
  empty_abort = bool(abort_state and abort_state["empty"])
  # RM-165: a partial abort (a CIDR host that failed) finishes the job; the event says the scan was not clean.
  partial_meta = ({"meta": {"aborted": True, "abort_phase": abort_state["abort_phase"],
                            "abort_reason_class": abort_state["abort_reason_class"]}}
                  if abort_state and not empty_abort else {})
  halted = (abort_state or {}).get("engagement_halt")
  (getattr(owner, "_collected_reports", None) or {}).pop(job_id, None)
  if job_specs.get("job_status") == JOB_STATUS_STOPPED:
    _name_missing_reports(job_specs)
    _drop_collecting(job_specs)
    if report_unreadable:
      _name_unavailable_pass(job_specs, workers)
    if _write_job_record(owner, job_key, job_specs, context="stopped_pass") is None:
      return  # purged meanwhile
    if job_specs.get("pass_reports"):
      _archive_stopped(owner, job_key, job_specs)
    if not report_unreadable:
      enqueue_misp_auto_push(owner, job_specs, job_pass)
    return
  if empty_abort and job_pass <= 1:
    phase = abort_state["abort_phase"] or "unknown"
    _mark_job_failed(
      owner, job_key, job_specs, job_id=job_id, pass_nr=job_pass,
      failure_class="scan_aborted",
      message=f"Scan aborted during {phase}: {_abort_reason_text(abort_state['abort_reason'])}",
      meta={"abort_phase": phase, "abort_reason_class": abort_state["abort_reason_class"]},
    )
    return
  if empty_abort:
    # A monitor whose target was unreachable for one pass is not a failed
    # job; the pass says so and the schedule continues.
    owner._emit_timeline_event(
      job_specs,
      "pass_aborted",
      f"Pass {job_pass} aborted during {abort_state['abort_phase'] or 'unknown'}: "
      f"{_abort_reason_text(abort_state['abort_reason'])}",
      actor_type="system",
      meta={
        "pass_nr": job_pass,
        "abort_phase": abort_state["abort_phase"],
        "abort_reason_class": abort_state["abort_reason_class"],
      },
    )

  if not halted:
    _drop_collecting(job_specs)
  if halted:
    # RM-360: the engagement ended while the pass ran. Its partial report is kept; the job ends STOPPED.
    # RM-362: or a stop this launcher has not seen yet halted the nodes; it is recorded as what it was.
    engagement_ended = halted in ENGAGEMENT_END_REASONS
    actor = "user" if halted == OPERATOR_STOP_REASON else "system"
    job_specs["stop_info"] = build_stop_info(owner, job_specs, halted, actor)
    _drop_collecting(job_specs)
    job_specs["stop_info"]["progress"] = None  # the closed workers read 100%, the run was cut short
    if report_unreadable:
      _name_unavailable_pass(job_specs, workers)
    set_job_status(job_specs, JOB_STATUS_STOPPED)
    engagement_id = (job_specs.get("execution_binding") or {}).get("engagement_id")
    if engagement_ended:
      owner._emit_timeline_event(
        job_specs, "engagement_ended", f"Engagement ended ({halted}): job stopped",
        actor_type="system", meta={"engagement_id": engagement_id, "reason": halted})
    record_stopped(owner, job_specs, stop_type="HARD", pass_nr=job_pass)
    emit_lifecycle_event(
      owner,
      job_specs,
      event_type="redmesh.job.stopped",
      event_action="stopped",
      event_outcome="success",
      pass_nr=job_pass,
      started_at=pass_date_started,
      actual_end_at=pass_date_completed,
      expected_egress_ips=pass_window_egress_ips,
      report_refs=pass_window_report_refs,
    )
    owner._emit_timeline_event(job_specs, "stopped", "Job stopped", actor_type=actor, meta={"reason": halted})
    audit_event = ("job_stopped_engagement_ended" if engagement_ended
                   else "job_stopped_engagement_stop_all" if halted == STOP_ALL_REASON else "scan_stopped")
    if _write_job_record(owner, job_key, job_specs, context="finalize_terminal") is None:
      return  # deleted meanwhile
    owner._log_audit_event(audit_event, {  # after the write: a tick that repeats this tail audits once
      "job_id": job_id, "engagement_id": engagement_id, "reason": halted, "pass_nr": job_pass})
    if report_unreadable:  # nothing to archive: the record keeps the worker reports, as a hard stop does
      return
    _archive_stopped(owner, job_key, job_specs)
    enqueue_misp_auto_push(owner, job_specs, job_pass)
    return

  if run_mode == RUN_MODE_SINGLEPASS or stop_scheduled or job_pass >= MAX_CONTINUOUS_PASSES:
    if (pass_window_report_refs.get("pass_report_cid")
        and not any(event["meta"].get("pass_nr") == job_pass for event in _pass_gaps(job_specs))):
      record_completed(owner, job_specs, pass_nr=job_pass, report_cid=pass_window_report_refs["pass_report_cid"])  # RM-341: last pass; intent only, the tick anchors it
    elif not stop_scheduled:  # a pass that lacks a report never ends the job as complete; a soft stop anchored itself
      record_stopped(owner, job_specs, stop_type="HARD", pass_nr=job_pass)

  if run_mode == RUN_MODE_SINGLEPASS:
    set_job_status(job_specs, JOB_STATUS_FINALIZED)
    owner._emit_timeline_event(job_specs, "scan_completed", "Scan completed", **partial_meta)
    owner.P(f"[SINGLEPASS] Job {job_id} complete. Status set to FINALIZED.")
    owner._emit_timeline_event(job_specs, "finalized", "Job finalized")
    # End state first: a failed archive build leaves it, not FINALIZING, so the terminal archive
    # retry takes over and this tail (and its stop events) does not run again (I-268).
    if _write_job_record(owner, job_key, job_specs, context="finalize_terminal") is None:
      return  # deleted meanwhile
    owner._build_job_archive(job_key, job_specs)
    enqueue_misp_auto_push(owner, job_specs, job_pass)
    owner._clear_live_progress(job_id, list(workers.keys()))
    return

  if stop_scheduled:
    job_specs["stop_info"] = build_stop_info(owner, job_specs, "soft_stop", "user", completed_pass=True)
    if abort_state or report_unreadable:  # an aborted pass, empty or partial, did not finish: no 100%
      job_specs["stop_info"]["progress"] = None
    set_job_status(job_specs, JOB_STATUS_STOPPED)
    owner._emit_timeline_event(job_specs, "scan_completed", f"Scan completed (pass {job_pass})", **partial_meta)
    emit_lifecycle_event(
      owner,
      job_specs,
      event_type="redmesh.job.stopped",
      event_action="stopped",
      event_outcome="success",
      pass_nr=job_pass,
      started_at=pass_date_started,
      actual_end_at=pass_date_completed,
      expected_egress_ips=pass_window_egress_ips,
      report_refs=pass_window_report_refs,
    )
    owner.P(f"[CONTINUOUS] Pass {job_pass} complete for job {job_id}. Status set to STOPPED (soft stop was scheduled)")
    owner._emit_timeline_event(job_specs, "stopped", "Job stopped")
    # End state first: a failed archive build leaves it, not FINALIZING, so the terminal archive
    # retry takes over and this tail (and its stop events) does not run again (I-268).
    if _write_job_record(owner, job_key, job_specs, context="finalize_terminal") is None:
      return  # deleted meanwhile
    _archive_stopped(owner, job_key, job_specs)
    enqueue_misp_auto_push(owner, job_specs, job_pass)
    return

  if job_pass >= MAX_CONTINUOUS_PASSES:
    job_specs["stop_info"] = build_stop_info(owner, job_specs, "max_passes", "system", completed_pass=True)
    if abort_state:  # an aborted pass, empty or partial, did not finish: no 100%
      job_specs["stop_info"]["progress"] = None
    set_job_status(job_specs, JOB_STATUS_STOPPED)
    owner._emit_timeline_event(job_specs, "scan_completed", f"Scan completed (pass {job_pass})", **partial_meta)
    emit_lifecycle_event(
      owner,
      job_specs,
      event_type="redmesh.job.stopped",
      event_action="stopped",
      event_outcome="success",
      pass_nr=job_pass,
      started_at=pass_date_started,
      actual_end_at=pass_date_completed,
      expected_egress_ips=pass_window_egress_ips,
      report_refs=pass_window_report_refs,
    )
    owner._emit_timeline_event(
      job_specs,
      "pass_cap_reached",
      f"Maximum continuous passes reached ({MAX_CONTINUOUS_PASSES})",
      meta={"pass_nr": job_pass, "max_continuous_passes": MAX_CONTINUOUS_PASSES},
    )
    owner._log_audit_event("continuous_pass_cap_reached", {
      "job_id": job_id,
      "pass_nr": job_pass,
      "max_continuous_passes": MAX_CONTINUOUS_PASSES,
    })
    owner.P(
      f"[CONTINUOUS] Pass {job_pass} complete for job {job_id}. "
      f"Status set to STOPPED (max {MAX_CONTINUOUS_PASSES} passes reached)"
    )
    owner._emit_timeline_event(job_specs, "stopped", "Job stopped")
    # End state first: a failed archive build leaves it, not FINALIZING, so the terminal archive
    # retry takes over and this tail (and its stop events) does not run again (I-268).
    if _write_job_record(owner, job_key, job_specs, context="finalize_terminal") is None:
      return  # deleted meanwhile
    _archive_stopped(owner, job_key, job_specs)
    enqueue_misp_auto_push(owner, job_specs, job_pass)
    return

  set_job_status(job_specs, JOB_STATUS_RUNNING)
  interval = job_config.get("monitor_interval", owner.cfg_monitor_interval)
  jitter = random.uniform(0, owner.cfg_monitor_jitter)
  job_specs["next_pass_at"] = owner.time() + interval + jitter
  owner._emit_timeline_event(job_specs, "pass_completed", f"Pass {job_pass} completed")

  owner.P(f"[CONTINUOUS] Pass {job_pass} complete for job {job_id}. Next pass in {interval}s (+{jitter:.1f}s jitter)")
  _write_job_record(owner, job_key, job_specs, context="continuous_next_pass")
  if not report_unreadable:
    enqueue_misp_auto_push(owner, job_specs, job_pass)
  owner._clear_live_progress(job_id, list(workers.keys()))

  owner.completed_jobs_reports.pop(job_id, None)
  if job_id in owner.lst_completed_jobs:
    owner.lst_completed_jobs.remove(job_id)


_SECRET_READ_RETRY_SECONDS = 60


def _pass_llm_secrets(owner, job_id, job_pass, job_specs, job_config):
  """`job_llm_secrets`, not repeated for a short time after a scan pass's secrets could not be read: the read
  blocks the plugin loop, and the pass can come round again at once."""
  failed = getattr(owner, "_llm_secret_read_failures", None)
  if not isinstance(failed, dict):
    failed = owner._llm_secret_read_failures = {}
  failed_at = failed.get((job_id, job_pass))
  if failed_at is not None and time.monotonic() - failed_at < _SECRET_READ_RETRY_SECONDS:
    return None
  secrets = job_llm_secrets(owner, job_id, job_specs, job_config)
  if secrets is None:
    failed[(job_id, job_pass)] = time.monotonic()
  else:
    failed.pop((job_id, job_pass), None)
  return secrets


def maybe_finalize_pass(owner):
  """
  Launcher finalizes completed passes and orchestrates continuous monitoring.
  """
  # RM-139: merge finished automatic MISP pushes first, before the job list is read and whatever
  # the analysis slot says, so no loop write below can start from a record without the merge.
  poll_misp_auto_push(owner)
  all_jobs = _job_repo(owner).list_jobs()
  artifacts = _artifact_repo(owner)
  automatic_completion, should_yield = _poll_automatic_analysis(
    owner,
    all_jobs,
  )
  if should_yield:
    return

  for job_key, job_specs in all_jobs.items():
    normalized_key, job_specs = owner._normalize_job_record(job_key, job_specs)
    if normalized_key is None:
      continue
    if job_specs.get("job_type") == "model_test":
      # RM-360: a model test has no pass to finalize here, only the same hard stop after the grace, which asks its
      # node to cancel.
      if (job_specs.get("launcher") == owner.ee_addr and job_specs.get("job_status") == JOB_STATUS_RUNNING
          and not all(w.get("finished") for w in (job_specs.get("workers") or {}).values())):
        _stop_if_engagement_ended(owner, job_specs, due=False)
      continue

    is_launcher = job_specs.get("launcher") == owner.ee_addr
    if not is_launcher:
      continue

    workers = job_specs.get("workers", {})
    if not workers:
      continue

    run_mode = job_specs.get("run_mode", RUN_MODE_SINGLEPASS)
    job_status = job_specs.get("job_status", JOB_STATUS_RUNNING)
    all_finished = all(w.get("finished") for w in workers.values())
    next_pass_at = job_specs.get("next_pass_at")
    job_pass = job_specs.get("job_pass", 1)
    job_id = job_specs.get("job_id")
    resumed_automatic_analysis = (
      isinstance(automatic_completion, dict)
      and _automatic_analysis_state_matches(
        job_specs,
        automatic_completion.get("state"),
      )
    )
    if resumed_automatic_analysis:
      if job_status != JOB_STATUS_SCHEDULED_FOR_STOP:
        job_status = automatic_completion["state"]["job_status"]
    elif isinstance(automatic_completion, dict):
      continue
    stopped_pass = _stopped_pass(owner, job_specs)
    if is_terminal_job_status(job_status):  # first: neither the wait for the reports nor the pass delays it
      _record_stop_all_overdue(owner, job_key, job_specs)
    if stopped_pass == "wait":
      named = job_specs["stop_info"].get("missing_reports")
      _name_missing_reports(job_specs)  # a report saved straight to the record since the stop
      if job_specs["stop_info"].get("missing_reports") != named:
        _write_job_record(owner, job_key, job_specs, context="stopped_pass_wait")
      continue
    if stopped_pass:
      if not (job_specs.get("collecting") or {}).get("stopped"):  # the tries before the stop do not count
        job_specs["collecting"] = {"since": owner.time(), "tries": 0, "stopped": True}
      if job_specs["collecting"].get("retry_at", float("-inf")) > owner.time():
        continue
    if is_terminal_job_status(job_status) and not stopped_pass:
      (getattr(owner, "_collected_reports", None) or {}).pop(job_id, None)  # stopped while its reports were collected
      if is_stopped_and_deleted(job_specs):
        continue
      if (job_status == JOB_STATUS_STOPPED and not job_specs.get("job_cid") and not job_specs.get("pass_reports")
          and _name_pass_gaps(job_specs)):  # no archive follows that would name them
        _write_job_record(owner, job_key, job_specs, context="pass_gaps")
      if (not job_specs.get("job_cid") and job_specs.get("pass_reports")
          and _stop_settled(owner, job_key, job_specs)):
        owner.P(f"[STUCK RECOVERY] {job_id} is {job_status} but has no job_cid — retrying archive build", color='y')
        owner._build_job_archive(job_id, job_specs)
      continue
    if _collecting_is_over(owner, job_specs):
      _end_without_pass_report(owner, job_key, job_specs, workers,
                               job_specs["stop_info"]["reason"] if stopped_pass else known_end(owner, job_specs))
      continue
    all_finished = all_finished or bool(stopped_pass)  # the stop gave up on the rest
    if is_intermediate_job_status(job_status) and not resumed_automatic_analysis:
      ref = _current_pass_ref(job_specs)
      if (job_status == JOB_STATUS_FINALIZING and ref is not None and not job_specs.get("job_cid")
          and next_pass_at is None and _reports_settled(job_specs, workers)):
        _resume_finalizing_tail(owner, job_key, job_specs, workers, ref)
        continue
      if not _is_stale_intermediate_recovery_candidate(job_specs, workers, job_status, next_pass_at):
        continue
      if (job_specs.get("collecting") or {}).get("retry_at", float("-inf")) > owner.time():
        continue
      _record_stale_intermediate_recovery(owner, job_specs, job_status, len(workers))
      set_job_status(job_specs, JOB_STATUS_COLLECTING)
      job_status = job_specs.get("job_status", JOB_STATUS_COLLECTING)

    new_pass_due = bool(all_finished and next_pass_at and owner.time() >= next_pass_at)
    # RM-165 stop-all (any run mode): read fresh before a pass would finalize, so a pass whose nodes halted before
    # this node's cached read saw why ends STOPPED, not completed. A pass whose workers all finished normally is
    # never halted: it finalizes and keeps its report.
    finished_clean = stopped_pass or (all_finished and next_pass_at is None
                                      and not any(worker.get("canceled") for worker in workers.values()))
    if not finished_clean and _stop_if_stop_all(owner, job_specs, fresh=all_finished and next_pass_at is None):
      continue
    if (run_mode == RUN_MODE_CONTINUOUS_MONITORING and not (all_finished and next_pass_at is None)
        # RM-248: a held pass is checked on the running-pass cadence, not on every tick.
        and _stop_if_engagement_ended(owner, job_specs, due=new_pass_due and job_id not in (
          getattr(owner, "_pass_holds", None) or {}))):
      continue
    # RM-360: a running single-pass job re-checks its engagement's window, revocation and contract on the
    # running-pass cadence, and hard-stops when its workers outlast the grace after the end.
    if (run_mode != RUN_MODE_CONTINUOUS_MONITORING and not all_finished):
      if _stop_if_engagement_ended(owner, job_specs, due=False):
        continue
      all_finished = all(w.get("finished") for w in workers.values())  # RM-360: the grace gave up on the rest

    if all_finished and next_pass_at is None:
      if (job_specs.get("collecting") or {}).get("retry_at", float("-inf")) > owner.time():
        continue  # a continuous job waits outside COLLECTING
      pass_date_started = owner._get_timeline_date(job_specs, "pass_started") or owner._get_timeline_date(job_specs, "created")
      pass_date_completed = (
        automatic_completion["state"]["pass_date_completed"]
        if resumed_automatic_analysis else owner.time()
      )

      _start_collecting(owner, job_specs, restart=resumed_automatic_analysis)
      if not stopped_pass:  # STOPPED is final: its pass is built without leaving it
        set_job_status(job_specs, JOB_STATUS_COLLECTING)
      job_specs = _write_job_record(owner, job_key, job_specs, context="finalize_collecting")
      if _overtaken(job_specs, stopped_pass):
        continue

      # Retain completed/partial reports even when new execution is denied.
      # Provider work and external emissions each require their own fresh check.
      node_reports = _read_reports(owner, job_id, workers)
      left_out = [node for node in workers if node not in node_reports]
      job_specs["collecting"].update(left_out=left_out, reason=None)
      cut = job_specs["stop_info"]["reason"] if stopped_pass else None
      if left_out:
        # A pass that lacks a node's report never ends as complete: the report may be the one that says the run was
        # cut short. A continuous job goes on after it, unless its end is known.
        collecting, now = job_specs["collecting"], owner.time()
        unread = [node for node in left_out if workers[node].get("report_cid")]
        collecting["failures"] = collecting.get("failures", 0) + bool(unread)
        waiting = bool(unread) and (now - collecting["since"] < REPORT_READ_RETRY_SECONDS or (
          collecting["failures"] < REPORT_READ_MIN_FAILURES and collecting["tries"] < ENGAGEMENT_END_FINAL_TRIES))
        halted = (_pass_abort_state({}, node_reports) or {}).get("engagement_halt")
        cut = cut or known_end(owner, job_specs) or claimed_end(owner, job_specs) or halted or (
          REPORT_MISSING if run_mode == RUN_MODE_CONTINUOUS_MONITORING else "worker_error")
        collecting.pop("retry_at", None)
        collecting.update({"retry_at": now + REPORT_READ_RETRY_INTERVAL_SECONDS} if waiting else {"reason": cut})
        if unread:
          owner.P(f"[FINALIZE] {job_id} saved reports unreadable for {unread}: "
                  f"{'retrying later' if waiting else 'finalizing without them'}", color='y')
        if waiting and not stopped_pass and run_mode == RUN_MODE_CONTINUOUS_MONITORING:  # COLLECTING refuses a soft stop, for minutes here
          job_specs["job_status"] = (
            JOB_STATUS_SCHEDULED_FOR_STOP if _stop_scheduled(job_specs, job_status) else JOB_STATUS_RUNNING)
        job_specs = _write_job_record(owner, job_key, job_specs, context="unread_reports")
        if waiting or _overtaken(job_specs, stopped_pass):
          continue
        if not node_reports:
          _end_without_pass_report(owner, job_key, job_specs, workers, cut)
          continue
      worker_finding_summaries = {
        addr: owner._summarize_worker_findings(report)
        for addr, report in node_reports.items()
      }
      # Audit #4: resolve the worker class from scan_type so
      # graybox-specific aggregation fields (graybox_results,
      # completed_tests, aborted/abort_reason/abort_phase) merge
      # across multiple graybox workers instead of being dropped
      # by the default network-worker rules.
      scan_type_raw = job_specs.get("scan_type")
      try:
        strategy = get_scan_strategy(coerce_scan_type(scan_type_raw))
        worker_cls = strategy.worker_cls
      except Exception:
        worker_cls = None
      aggregated = (
        get_host_aggregated_report(owner, node_reports, worker_cls=worker_cls)
        if node_reports else {}
      )
      if node_reports:
        owner.P(
          f"[FINALIZE] {job_id} pass {job_pass} aggregating as "
          f"{scan_type_raw or 'network'} via "
          f"{worker_cls.__name__ if worker_cls else 'default'} "
          f"({len(node_reports)} worker reports)"
        )
        if not aggregated:
          _record_skipped_ledger_pass(
            owner, job_specs, job_id=job_id, pass_nr=job_pass, date_completed=pass_date_completed)
          owner._collected_reports.pop(job_id, None)
          if stopped_pass:
            _end_without_pass_report(owner, job_key, job_specs, workers, cut)
            continue
          _mark_job_failed(
            owner, job_key, job_specs, job_id=job_id, pass_nr=job_pass,
            failure_class="report_aggregation_failed",
            message="Worker reports could not be merged into a pass report",
          )
          continue

      risk_score = 0
      flat_findings = []
      host_triage = {}
      risk_result = None
      abort_state = _pass_abort_state(aggregated, node_reports)
      if cut:
        abort_state = _cut_short_state(cut, job_specs)
      empty_abort = bool(abort_state and abort_state["empty"])
      if aggregated:
        # The host triage map (report-findings.md §Triage): a closed finding leaves this pass's score and a
        # confirmed possible one is scored certain. A failed read scores as if nothing were triaged.
        try:
          host_triage = _job_repo(owner).list_triage_for_record(job_specs)
        except Exception as exc:
          owner.P(f"[FINALIZE] {job_id} host triage unavailable: {type(exc).__name__}", color='y')
          host_triage = {}
        risk_result, flat_findings = owner._compute_risk_and_findings(aggregated, host_triage)
        risk_score = risk_result["score"]
        if empty_abort:
          # Nothing was tested, so there is nothing to score. The flat findings
          # are kept: the "Scan aborted" record is the evidence of why.
          risk_score = 0
          risk_result = None
          owner.P(
            f"[ABORT] {job_id} pass {job_pass} aborted during "
            f"{abort_state['abort_phase'] or 'unknown'} with no probe attempted; "
            "no risk score and no analysis",
            color='y',
          )
        # A monitor's headline score stays at its last scored pass; only the
        # pass record says this one tested nothing.
        if not (empty_abort and job_pass > 1):
          job_specs["risk_score"] = risk_score
        owner.P(f"Risk score for job {job_id} pass {job_pass}: {risk_score}/100")

      job_config = owner._get_job_config(job_specs, resolve_secrets=False)
      llm_cfg = get_llm_agent_config(owner)
      llm_text = None
      summary_text = None
      llm_report_sections = None
      structured_llm_failed = None
      llm_failure_reason = None
      analysis_denial = _execution_denial_reason(owner, job_specs, config=job_config)
      if empty_abort or cut or (abort_state or {}).get("engagement_halt"):
        # No analysis of a scan that tested nothing. RM-360, RM-362: nor of a pass cut short (the engagement's
        # end, a stop or a worker failure), whose collected data must not go to the provider.
        pass
      elif llm_cfg["ENABLED"] and aggregated and analysis_denial is not None:
        structured_llm_failed = True
        llm_failure_reason = "execution_authority_denied"
        _record_execution_denied(
          owner, job_specs, operation="llm_analysis", reason=analysis_denial, pass_nr=job_pass)
      elif llm_cfg["ENABLED"] and aggregated:
        if resumed_automatic_analysis:
          llm_report_sections = automatic_completion["sections"]
          structured_llm_failed = automatic_completion["failed"]
          llm_failure_reason = automatic_completion.get("reason") or "provider_error"
        elif (job_secrets := _pass_llm_secrets(owner, job_id, job_pass, job_specs, job_config)) is None:
          # Unmasked passwords must not reach the model. The scan report is stored without the analysis.
          structured_llm_failed = True
          llm_failure_reason = "job_secrets_unavailable"
        else:
          set_job_status(job_specs, JOB_STATUS_ANALYZING)
          # Every report was read: the tries before that do not count when the engagement ends during the analysis.
          job_specs["collecting"] = {"since": owner.time(), "tries": 0}
          job_specs = _write_job_record(owner, job_key, job_specs, context="finalize_analyzing")
          if job_specs is None:  # refused: the job was purged meanwhile
            continue
          try:
            if _check_execution(
              owner, job_specs, operation="llm_analysis", pass_nr=job_pass, config=job_config,
            ) is not None:
              raise _AnalysisDenied(_ANALYSIS_DENIED_MESSAGE)
            executor = owner._get_manual_analysis_executor()
            # RM-108 phase 5: _execution_operation_allowed above already required a binding.
            provider_options = {
              "before_provider_call": partial(
                _check_automatic_analysis_authority, owner, deepcopy(job_specs),
              ),
            }
            # HTTP work yields with PostponedRequest. Automatic work has no
            # request to postpone, so process() yields by checking this future
            # on later turns.
            future = executor.submit(
              owner._run_structured_report_sections,
              job_id=job_id,
              findings=flat_findings,
              triage=host_triage,  # the live host map: closes and confirms findings for the analysis only
              aggregated_report=aggregated,
              engagement=(
                job_config.get("engagement")
                if isinstance(job_config, dict) else None
              ),
              **provider_options,
              **({"job_secrets": job_secrets} if job_secrets else {}),
            )
            owner._automatic_analysis_state = {
              "job_id": job_id,
              "pass_nr": job_pass,
              "report_identity": _automatic_analysis_report_identity(workers),
              "job_status": job_status,
              "pass_date_completed": pass_date_completed,
              "future": future,
              "discard_result": False,
              "execution_identity": _execution_identity(job_specs),
            }
            return
          except Exception as exc:
            owner._automatic_analysis_state = None
            owner.P(
              f"Structured LLM call raised for job {job_id}: {exc}",
              color='y',
            )
            structured_llm_failed = True
            llm_failure_reason = (
              "execution_authority_denied" if isinstance(exc, _AnalysisDenied) else "provider_error")

        if llm_report_sections and not structured_llm_failed:
          llm_text, summary_text = render_legacy_llm_fields(llm_report_sections)

      llm_failed = True if (llm_cfg["ENABLED"] and structured_llm_failed) else None
      if llm_failed:
        owner._emit_timeline_event(
          job_specs, "llm_failed",
          f"LLM analysis unavailable for pass {job_pass}",
          meta={"pass_nr": job_pass, "reason": llm_failure_reason or "provider_error"}
        )

      worker_metas = {}
      for addr, report in node_reports.items():
        nr_findings, finding_counts, finding_signatures = worker_finding_summaries[addr]
        worker_metas[addr] = WorkerReportMeta(
          report_cid=workers[addr].get("report_cid", ""),
          start_port=report.get("start_port", 0),
          end_port=report.get("end_port", 0),
          ports_scanned=report.get("ports_scanned", 0),
          open_ports=report.get("open_ports", []),
          nr_findings=nr_findings,
          node_ip=report.get("node_ip", ""),
          country=(report.get("country_code") or "").upper(),
          finding_counts=finding_counts,
          finding_signatures=finding_signatures,
          response_evidence=report.get("response_evidence"),
        ).to_dict()

      aggregated_report_cid = None
      if aggregated:
        aggregated_data = AggregatedScanData.from_dict(aggregated).to_dict()
        aggregated_report_cid = artifacts.put_json(aggregated_data, show_logs=False)
        if not aggregated_report_cid:
          owner.P(f"Failed to store aggregated report for pass {job_pass} in R1FS", color='r')
          _record_skipped_ledger_pass(
            owner, job_specs, job_id=job_id, pass_nr=job_pass, date_completed=pass_date_completed)
          continue

      stop_scheduled = _stop_scheduled(job_specs, job_status)

      worker_scan_metrics = {}
      for addr, report in node_reports.items():
        if report.get("scan_metrics"):
          entry = {"scan_metrics": report["scan_metrics"]}
          if report.get("thread_scan_metrics"):
            entry["threads"] = report["thread_scan_metrics"]
          worker_scan_metrics[addr] = entry
      node_metrics = [e["scan_metrics"] for e in worker_scan_metrics.values()]
      pass_metrics = None
      if node_metrics:
        pass_metrics = node_metrics[0] if len(node_metrics) == 1 else owner._merge_worker_metrics(node_metrics)

      if llm_report_sections is not None and _check_execution(
        owner, job_specs, operation="llm_analysis", pass_nr=job_pass, config=job_config,
      ) is not None:
        llm_report_sections = llm_text = summary_text = None
        llm_failed = True
        llm_failure_reason = "execution_authority_denied"

      pass_report = PassReport(
        pass_nr=job_pass,
        date_started=pass_date_started,
        date_completed=pass_date_completed,
        duration=round(pass_date_completed - pass_date_started, 2) if pass_date_started else 0,
        aggregated_report_cid=aggregated_report_cid or "",
        worker_reports=worker_metas,
        risk_score=risk_score,
        risk_breakdown=risk_result["breakdown"] if risk_result else None,
        llm_analysis=llm_text,
        quick_summary=summary_text,
        llm_failed=llm_failed,
        llm_failure_reason=llm_failure_reason if llm_failed else None,
        llm_report_sections=llm_report_sections,
        findings=flat_findings if flat_findings else None,
        scan_metrics=pass_metrics,
        worker_scan_metrics=worker_scan_metrics if worker_scan_metrics else None,
        **({k: abort_state[k] for k in ("aborted", "abort_reason", "abort_phase", "abort_reason_class")}
           if abort_state else {}),
      )

      pass_report_cid = artifacts.put_pass_report(pass_report, show_logs=False)
      if not pass_report_cid:
        owner.P(f"Failed to store pass report for pass {job_pass} in R1FS", color='r')
        _record_skipped_ledger_pass(
          owner, job_specs, job_id=job_id, pass_nr=job_pass, date_completed=pass_date_completed)
        continue

      job_specs.setdefault("pass_reports", []).append(
        PassReportRef(job_pass, pass_report_cid, risk_score).to_dict()
      )
      pass_window_report_refs = {"pass_report_cid": pass_report_cid}
      if aggregated_report_cid:
        pass_window_report_refs["aggregated_report_cid"] = aggregated_report_cid
      pass_window_egress_ips = [
        meta.get("node_ip") for meta in worker_metas.values()
        if meta.get("node_ip")
      ]
      emit_lifecycle_event(
        owner,
        job_specs,
        event_type="redmesh.job.pass_completed",
        event_action="pass_completed",
        event_outcome="success",
        pass_nr=job_pass,
        started_at=pass_date_started,
        actual_end_at=pass_date_completed,
        expected_egress_ips=pass_window_egress_ips,
        report_refs=pass_window_report_refs,
      )
      for finding in flat_findings or []:
        emit_finding_event(
          owner,
          job_specs,
          finding=finding,
          event_action="created",
          pass_nr=job_pass,
        )

      if cut == REPORT_MISSING:
        _record_pass_gap(owner, job_specs)
      if stopped_pass:  # with the report, so that a launcher that exits here has nothing left but the archive
        _name_missing_reports(job_specs)
      else:
        set_job_status(job_specs, JOB_STATUS_FINALIZING)
      pass_ref = job_specs["pass_reports"][-1]
      job_specs = _write_job_record(owner, job_key, job_specs, context="finalize_finalizing")
      if (job_specs is not None and not job_specs.get("job_cid") and not is_stopped_and_deleted(job_specs)
          and _current_pass_ref(job_specs) is None):
        # A stop stored meanwhile is final and came back instead: the finished pass goes on that record.
        job_specs.setdefault("pass_reports", []).append(pass_ref)
        job_specs = _write_job_record(owner, job_key, job_specs, context="finalize_finalizing")
      if (_deleted_meanwhile(owner, job_key, pass_ref, aggregated_report_cid)
          or job_specs is None or job_specs.get("job_cid")):
        continue
      job_specs = _ensure_rulebook_assessment_after_pass(owner, job_specs, job_id=job_id, pass_nr=job_pass)
      job_specs = _record_engagement_ledger_after_pass(
        owner, job_key, job_specs, artifacts, job_id=job_id, pass_nr=job_pass,
        pass_report_cid=pass_report_cid, node_reports=node_reports, workers=workers,
        date_completed=pass_date_completed,
        flat_findings=flat_findings, aggregated=aggregated, pass_metrics=pass_metrics,
        abort_state=abort_state, job_config=job_config,
      )

      _finish_pass(
        owner, job_key, job_specs, workers=workers, job_config=job_config, abort_state=abort_state,
        pass_date_started=pass_date_started,
        pass_date_completed=pass_date_completed, pass_window_egress_ips=pass_window_egress_ips,
        pass_window_report_refs=pass_window_report_refs, stop_scheduled=stop_scheduled,
      )

    elif run_mode == RUN_MODE_CONTINUOUS_MONITORING and all_finished and _stop_scheduled(job_specs, job_status):
      # A soft stop between two passes, held or not, has no pass to wait for: the stored one was the last. Its report
      # says whether it aborted; `empty` is False because an empty abort was announced when the pass ended.
      ref = _current_pass_ref(job_specs)
      report = artifacts.get_pass_report(ref.get("report_cid")) if ref is not None else None
      readable = isinstance(report, dict)
      abort_state = {
        "aborted": True, "empty": False, "abort_reason": report.get("abort_reason") or "",
        "abort_phase": report.get("abort_phase") or "",
        "abort_reason_class": report.get("abort_reason_class") or "unknown",
      } if readable and report.get("aborted") else None
      (getattr(owner, "_pass_holds", None) or {}).pop(job_id, None)
      job_specs["next_pass_at"] = None
      _finish_pass(
        owner, job_key, job_specs, workers=workers, job_config={}, abort_state=abort_state,
        pass_date_started=None, pass_date_completed=owner.time(), pass_window_egress_ips=[],
        pass_window_report_refs={"pass_report_cid": ref.get("report_cid")} if ref is not None else {},
        stop_scheduled=True, report_unreadable=not readable)

    elif run_mode == RUN_MODE_CONTINUOUS_MONITORING and all_finished and next_pass_at and owner.time() >= next_pass_at:
      job_config = owner._get_job_config(job_specs, resolve_secrets=False)
      # RM-248: a pass held for a suspension is re-checked at most once a minute, like a running pass.
      holds = getattr(owner, "_pass_holds", None)
      if not isinstance(holds, dict):
        holds = owner._pass_holds = {}
      if owner.time() - holds.get(job_id, float("-inf")) < ENGAGEMENT_RECHECK_SECONDS:
        continue
      denial = _execution_denial_reason(owner, job_specs, operation="new_pass", config=job_config)
      holds.pop(job_id, None)
      if denial is None and unrecordable_reason(owner):
        denial = ATTESTATION_NOT_RECORDABLE
      if denial is not None:
        # RM-248: a suspended engagement holds the next pass (the job is neither stopped nor failed);
        # the first held tick leaves one timeline entry, and the pass starts after the resume.
        # RM-358: a contract whose term has not started holds it the same way, until the start date.
        # RM-367: so does a pass whose anchor cannot be recorded, until the registry address is set.
        # So does a tenant row without the engagement's contract, until the newer row is restored.
        if denial in ("engagement_suspended", "contract_not_yet_effective", "contract_unmatched",
                      ATTESTATION_NOT_RECORDABLE):
          holds[job_id] = owner.time()
          held = len(job_specs.get("timeline") or [])
          _record_execution_denied(owner, job_specs, operation="new_pass", reason=denial, pass_nr=job_pass)
          if len(job_specs["timeline"]) > held:
            _write_job_record(owner, job_key, job_specs, context="continuous_hold")
        elif denial in _STOPS_BEFORE_NEXT_PASS:
          _stop_before_next_pass(owner, job_specs, denial)  # owner Q2: the pass just ended; no further pass
        continue
      job_specs["job_pass"] = job_pass + 1
      job_specs["next_pass_at"] = None
      owner._emit_timeline_event(job_specs, "pass_started", f"Pass {job_pass + 1} started")

      for addr in workers:
        workers[addr]["finished"] = False
        workers[addr]["canceled"] = False  # RM-362: a canceled entry is refused at launch and skipped by reconciliation
        workers[addr]["result"] = None
        workers[addr]["report_cid"] = None

      _write_job_record(owner, job_key, job_specs, context="continuous_restart")
      owner.P(f"[CONTINUOUS] Starting pass {job_pass + 1} for job {job_id}")
