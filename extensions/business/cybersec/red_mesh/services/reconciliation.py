import time as _time
from datetime import datetime, timezone

from ..attestation_v2.scan_events import record_stopped
from ..constants import JOB_STATUS_STOPPED, RUN_MODE_CONTINUOUS_MONITORING
from ..models import WorkerProgress
from .config import resolve_config_block

DEFAULT_LIVE_HSYNC_INTERVAL_SECONDS = 90.0

DEFAULT_DISTRIBUTED_JOB_RECONCILIATION_CONFIG = {
  "STARTUP_TIMEOUT": 180.0,
  "STALE_TIMEOUT": 120.0,
  "STALE_GRACE": 90.0,
  "MAX_REANNOUNCE_ATTEMPTS": 3,
  "LIVE_HSYNC_ENABLED": True,
  "LIVE_HSYNC_INTERVAL_SECONDS": DEFAULT_LIVE_HSYNC_INTERVAL_SECONDS,
  "LIVE_HSYNC_TIMEOUT": 3.0,
  "LIVE_HSYNC_MAX_PEERS_PER_TICK": 6,
  "LIVE_HSYNC_FALLBACK_DEFAULT_PEERS": True,
}

# When a node tries again to store a report, in seconds after its first try began; a try that takes longer delays the
# next one. The last try comes after the launcher's wait for an unreadable report (`REPORT_READ_RETRY_SECONDS`), so an
# outage that one survives does not lose the upload.
REPORT_UPLOAD_RETRY_AT = (15, 45, 105, 195, 300)
# How long both sides wait for such a report at most, each on its own clock: the last try plus the time it may take.
# Then it is a failed upload.
REPORT_UPLOAD_WAIT_SECONDS = 420


def _safe_int(value, default):
  try:
    return int(value)
  except (TypeError, ValueError):
    return default


def _safe_float(value, default=None):
  try:
    return float(value)
  except (TypeError, ValueError):
    return default


def _safe_bool(value, default=False):
  if isinstance(value, bool):
    return value
  if value is None:
    return default
  if isinstance(value, str):
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
      return True
    if normalized in {"0", "false", "no", "off", ""}:
      return False
    return default
  return bool(value)


def get_distributed_job_reconciliation_config(owner):
  """Return normalized distributed-job reconciliation config."""
  def _normalize(merged, defaults):
    startup_timeout = _safe_float(
      merged.get("STARTUP_TIMEOUT"),
      defaults["STARTUP_TIMEOUT"],
    )
    if startup_timeout is None or startup_timeout <= 0:
      startup_timeout = defaults["STARTUP_TIMEOUT"]

    stale_timeout = _safe_float(
      merged.get("STALE_TIMEOUT"),
      defaults["STALE_TIMEOUT"],
    )
    if stale_timeout is None or stale_timeout <= 0:
      stale_timeout = defaults["STALE_TIMEOUT"]

    stale_grace = _safe_float(
      merged.get("STALE_GRACE"),
      defaults["STALE_GRACE"],
    )
    if stale_grace is None or stale_grace < 0:
      stale_grace = defaults["STALE_GRACE"]

    max_reannounce_attempts = _safe_int(
      merged.get("MAX_REANNOUNCE_ATTEMPTS"),
      defaults["MAX_REANNOUNCE_ATTEMPTS"],
    )
    if max_reannounce_attempts < 0:
      max_reannounce_attempts = defaults["MAX_REANNOUNCE_ATTEMPTS"]

    live_hsync_interval = _safe_float(
      merged.get("LIVE_HSYNC_INTERVAL_SECONDS"),
      defaults["LIVE_HSYNC_INTERVAL_SECONDS"],
    )
    if live_hsync_interval is None or live_hsync_interval <= 0:
      live_hsync_interval = defaults["LIVE_HSYNC_INTERVAL_SECONDS"]

    live_hsync_timeout = _safe_float(
      merged.get("LIVE_HSYNC_TIMEOUT"),
      defaults["LIVE_HSYNC_TIMEOUT"],
    )
    if live_hsync_timeout is None or live_hsync_timeout <= 0:
      live_hsync_timeout = defaults["LIVE_HSYNC_TIMEOUT"]

    live_hsync_max_peers = _safe_int(
      merged.get("LIVE_HSYNC_MAX_PEERS_PER_TICK"),
      defaults["LIVE_HSYNC_MAX_PEERS_PER_TICK"],
    )
    if live_hsync_max_peers <= 0:
      live_hsync_max_peers = defaults["LIVE_HSYNC_MAX_PEERS_PER_TICK"]

    return {
      "STARTUP_TIMEOUT": startup_timeout,
      "STALE_TIMEOUT": stale_timeout,
      "STALE_GRACE": stale_grace,
      "MAX_REANNOUNCE_ATTEMPTS": max_reannounce_attempts,
      "LIVE_HSYNC_ENABLED": _safe_bool(
        merged.get("LIVE_HSYNC_ENABLED"),
        defaults["LIVE_HSYNC_ENABLED"],
      ),
      "LIVE_HSYNC_INTERVAL_SECONDS": live_hsync_interval,
      "LIVE_HSYNC_TIMEOUT": live_hsync_timeout,
      "LIVE_HSYNC_MAX_PEERS_PER_TICK": live_hsync_max_peers,
      "LIVE_HSYNC_FALLBACK_DEFAULT_PEERS": _safe_bool(
        merged.get("LIVE_HSYNC_FALLBACK_DEFAULT_PEERS"),
        defaults["LIVE_HSYNC_FALLBACK_DEFAULT_PEERS"],
      ),
    }

  return resolve_config_block(
    owner,
    "DISTRIBUTED_JOB_RECONCILIATION",
    DEFAULT_DISTRIBUTED_JOB_RECONCILIATION_CONFIG,
    normalizer=_normalize,
  )


def _matched_live_progress(job_id, worker_addr, pass_nr, assignment_revision, live_payloads):
  key = f"{job_id}:{worker_addr}"
  payload = (live_payloads or {}).get(key)
  if not isinstance(payload, dict):
    return None, None
  try:
    live = WorkerProgress.from_dict(payload)
  except (KeyError, TypeError, ValueError):
    return None, "malformed_live"
  if live.job_id != job_id:
    return None, "job_mismatch"
  if live.pass_nr != pass_nr:
    return None, "pass_mismatch"
  if live.assignment_revision_seen != assignment_revision:
    return None, "revision_mismatch"
  return live, None


def finished_row(job_specs, node, payload):
  """The live row `payload` of this node when it says that the node finished this pass at this assignment revision, else
  None. The row of a scan that names no report, no error and no upload in retry (an older node's) does not say how it
  ended, and the launcher does not use it."""
  job_id = job_specs.get("job_id")
  entry = (job_specs.get("workers") or {}).get(node) or {}
  row, _ = _matched_live_progress(
    job_id, node, _safe_int(job_specs.get("job_pass", 1), 1), _safe_int(entry.get("assignment_revision", 1), 1),
    {f"{job_id}:{node}": payload})
  if row is None or not row.finished:
    return None
  told = (job_specs.get("job_type") == "model_test" or row.report_cid or row.error_class
          or _safe_float(row.upload_pending_since) is not None)
  return row if told else None


def _job_repo(owner):
  getter = getattr(owner, "_get_job_state_repository", None)
  if callable(getter):
    return getter()
  return getattr(owner, "_job_state_repository", None)


def _stats_inc(stats, key, amount=1):
  if isinstance(stats, dict):
    stats[key] = int(stats.get(key, 0) or 0) + amount


def _stats_inc_once(stats, key, identity):
  if not isinstance(stats, dict):
    return
  seen_key = f"_seen_{key}"
  seen = stats.setdefault(seen_key, set())
  if identity in seen:
    return
  seen.add(identity)
  _stats_inc(stats, key)


def _upload_wait(owner, node, live, now):
  """`(waited, silent)` for a node that finished and still tries to store its report: the seconds since this launcher
  first saw that, and since the row last changed. None when it tries none. Both are on this launcher's clock, as the
  clock of the node can be minutes off.

  simplicity: in memory only, so a launcher that restarts begins both again; a node that lives gives up by itself.
  Revisit when launchers restart so often that a job of a dead node does not end."""
  seen = vars(owner).setdefault("_upload_waits", {})
  key = (live.job_id, node, live.pass_nr, live.assignment_revision_seen)
  if (now is None or not live.finished or live.report_cid or live.error_class
      or _safe_float(live.upload_pending_since) is None):
    seen.pop(key, None)
    return None
  if seen and key not in seen:  # drop those of deleted jobs: neither listed nor readable, in a listing that has this job
    listed = owner.chainstore_hkeys(hkey=owner.cfg_instance_id) or []
    for gone in [old for old in seen if live.job_id in listed and old[0] not in listed
                 and _job_repo(owner).get_job(old[0]) is None]:
      del seen[gone]
  first, sign, changed = seen.get(key, (now, None, now))
  if live.last_seen_at != sign:
    changed = now
  seen[key] = (first, live.last_seen_at, changed)
  return now - first, now - changed


def pending_uploads(owner, job_specs, live_payloads, now=None):
  """The nodes of this pass that still retry their upload. The job takes no final state before they succeed or give
  up. A node that went silent is not waited for here: the bound for a node that is gone applies."""
  now = owner.time() if now is None else now
  silent_after = get_distributed_job_reconciliation_config(owner)["STALE_TIMEOUT"]
  nodes = []
  for node, entry in (job_specs.get("workers") or {}).items():
    live, _ = _matched_live_progress(
      job_specs.get("job_id"), node, _safe_int(job_specs.get("job_pass", 1), 1),
      _safe_int((entry or {}).get("assignment_revision", 1), 1), live_payloads)
    wait = _upload_wait(owner, node, live, now) if live is not None else None
    if wait and wait[0] < REPORT_UPLOAD_WAIT_SECONDS and wait[1] <= silent_after:
      nodes.append(node)
  return nodes


def missing_reports(job_specs):
  """`[{node, report_cid}]` of the nodes whose report the job ends without: those that saved none (`report_cid` None),
  and those the pass report was built without (`collecting.left_out`)."""
  if job_specs.get("job_type") == "model_test":
    return []
  left_out = (job_specs.get("collecting") or {}).get("left_out") or []
  return [{"node": node, "report_cid": worker.get("report_cid")}
          for node, worker in (job_specs.get("workers") or {}).items() if isinstance(worker, dict)
          and (node in left_out or not (worker.get("report_cid") or worker.get("result")))]


def excused_end(job_specs):
  """The engagement end for which a worker without a stored report was excused, or None. It is on that worker's entry,
  so it outlives a record rewritten by a node that does not know `engagement_end`, and an engagement that reads as in
  force again: the pass still lacks that report."""
  return next((worker["engagement_end"] for worker in (job_specs.get("workers") or {}).values()
               if isinstance(worker, dict) and worker.get("engagement_end")), None)


# A node that ran its part and has no stored report (`_close_job`); any other error class is a failed launch.
_REPORT_NOT_STORED = ("report_storage_failed", "report_unavailable")


def _upload_failure_end(owner, job_specs, live, error_class):
  """What to store on the entry of a node whose upload failed on a single-pass scan whose engagement ended: the end
  this launcher knows, or the one only the node saw. None for any other job or error, for a job that already records
  why it stopped, and when no end is known."""
  if (error_class not in _REPORT_NOT_STORED or "stop_info" in job_specs or job_specs.get("job_type") == "model_test"
      or job_specs.get("run_mode") == RUN_MODE_CONTINUOUS_MONITORING):
    return None
  from .engagement_stop import ENGAGEMENT_END_REASONS, known_end  # it imports this module
  ended = known_end(owner, job_specs)
  if ended:
    return {"engagement_end": ended}
  return {"claimed_end": live.engagement_halt} if live.engagement_halt in ENGAGEMENT_END_REASONS else None


def claimed_end(owner, job_specs):
  """The engagement end that only a node without a stored report saw, or None. It decides nothing before the pass is
  finished, and not even then while this launcher reads the engagement as in force."""
  claim = next((worker["claimed_end"] for worker in (job_specs.get("workers") or {}).values()
                if isinstance(worker, dict) and worker.get("claimed_end")), None)
  if claim is None:
    return None
  from .engagement_stop import engagement_in_force  # it imports this module
  return None if engagement_in_force(owner, job_specs) else claim


def reconcile_workers_from_live(owner, job_id, *, live_payloads=None, now=None, stats=None):
  """
  Repair launcher-owned durable worker completion state from ``:live`` rows.

  This helper intentionally copies only the terminal fields required for
  finalization. Runtime progress stays in the worker-owned live namespace.
  """
  repo = _job_repo(owner)
  if repo is None:
    return False

  raw = repo.get_job(job_id)
  if not isinstance(raw, dict) or raw.get("job_cid"):
    return False

  normalizer = getattr(owner, "_normalize_job_record", None)
  if callable(normalizer):
    normalized_key, job_specs = normalizer(job_id, raw)
  else:
    normalized_key, job_specs = job_id, raw
  if normalized_key is None or not isinstance(job_specs, dict):
    return False
  if job_specs.get("job_cid"):
    return False
  if job_specs.get("launcher") != getattr(owner, "ee_addr", None):
    return False

  workers = job_specs.get("workers") or {}
  if not isinstance(workers, dict) or not workers:
    return False

  if live_payloads is None:
    live_payloads = repo.list_live_progress() or {}

  pass_nr = _safe_int(job_specs.get("job_pass", 1), 1)
  changed_workers = []
  if now is None:
    now = _safe_float(owner.time(), None) if callable(getattr(owner, "time", None)) else None
  uploading = pending_uploads(owner, job_specs, live_payloads, now) if now is not None else []

  for worker_addr, worker_entry in workers.items():
    if not isinstance(worker_entry, dict):
      continue
    if worker_entry.get("canceled"):
      continue
    if worker_entry.get("terminal_reason") == "unreachable":
      continue
    if worker_entry.get("finished") and worker_entry.get("report_cid"):
      continue

    assignment_revision = _safe_int(worker_entry.get("assignment_revision", 1), 1)
    live, ignored_reason = _matched_live_progress(
      job_specs.get("job_id"),
      worker_addr,
      pass_nr,
      assignment_revision,
      live_payloads,
    )
    if live is None:
      if ignored_reason == "pass_mismatch":
        _stats_inc_once(stats, "ignored_stale_pass", (job_id, worker_addr))
      elif ignored_reason == "revision_mismatch":
        _stats_inc_once(stats, "ignored_revision", (job_id, worker_addr))
      continue
    if not live.finished:
      continue
    if not live.report_cid:
      overdue = (_upload_wait(owner, worker_addr, live, now) or (0,))[0] >= REPORT_UPLOAD_WAIT_SECONDS
      error_class = live.error_class or ("report_storage_failed" if overdue else None)
      if not error_class or uploading:  # an error ends the job: not before the other uploads are settled
        _stats_inc_once(stats, "ignored_no_report_cid", (job_id, worker_addr))
        continue
      worker_entry["finished"] = True
      worker_entry["terminal_reason"] = error_class
      worker_entry["error_class"] = error_class
      worker_entry["result"] = None
      ended = _upload_failure_end(owner, job_specs, live, error_class)
      if ended:
        # not a worker error: the pass keeps what the other nodes saved
        worker_entry.update(canceled=True, **ended)
        changed_workers.append(worker_addr)
        continue
      job_specs["job_status"] = JOB_STATUS_STOPPED
      if live.canceled:
        worker_entry["canceled"] = True
      record_stopped(owner, job_specs, stop_type="HARD", pass_nr=pass_nr)  # rides in the write below
      if "stop_info" not in job_specs:
        job_specs["stop_info"] = build_stop_info(owner, job_specs, "worker_error", "system", live_payloads=live_payloads)
      changed_workers.append(worker_addr)
      continue

    if not worker_entry.get("report_cid"):
      worker_entry["report_cid"] = live.report_cid
    worker_entry["finished"] = True
    worker_entry["result"] = None
    if live.canceled:  # RM-362: a halted pass must not read as one that finished clean
      worker_entry["canceled"] = True
    changed_workers.append(worker_addr)

  if not changed_workers:
    return False

  # A report that arrives after the stop is no longer missing.
  stop_info = job_specs.get("stop_info")
  if isinstance(stop_info, dict) and stop_info.get("missing_reports"):
    stop_info["missing_reports"] = [
      entry for entry in stop_info["missing_reports"]
      if entry["node"] not in changed_workers or not workers[entry["node"]].get("report_cid")]

  emit = getattr(owner, "_emit_timeline_event", None)
  if callable(emit):
    emit(
      job_specs,
      "reconciled",
      "Reconciled missing worker completion from live state",
      actor_type="system",
      meta={
        "workers": changed_workers,
        "pass_nr": pass_nr,
        "source": "live",
      },
    )

  writer = getattr(owner, "_write_job_record", None)
  if callable(writer):
    writer(normalized_key, job_specs, context="reconcile_from_live")
  else:
    repo.put_job(normalized_key, job_specs)
  _stats_inc(stats, "changed_workers", len(changed_workers))
  return True


def reconcile_job_workers(owner, job_specs, *, live_payloads=None, now=None):
  """
  Merge launcher-owned worker assignments with worker-owned :live state.

  Returned worker entries always include launcher assignment metadata and a
  derived ``worker_state``. Matched ``:live`` payloads are folded into the
  same per-worker dict so API consumers and launcher logic interpret state
  through one canonical path.
  """
  if not isinstance(job_specs, dict):
    return {}

  job_id = job_specs.get("job_id")
  pass_nr = _safe_int(job_specs.get("job_pass", 1), 1)
  workers = job_specs.get("workers") or {}
  live_payloads = live_payloads or {}
  stale_timeout = get_distributed_job_reconciliation_config(owner)["STALE_TIMEOUT"]
  if now is None:
    time_fn = getattr(owner, "time", None)
    if callable(time_fn):
      now = _safe_float(time_fn(), None)

  reconciled = {}
  for worker_addr, raw_worker_entry in workers.items():
    worker_entry = dict(raw_worker_entry or {})
    assignment_revision = _safe_int(worker_entry.get("assignment_revision", 1), 1)
    live, ignored_reason = _matched_live_progress(
      job_id,
      worker_addr,
      pass_nr,
      assignment_revision,
      live_payloads,
    )

    state = "unseen"
    if worker_entry.get("terminal_reason") == "unreachable":
      state = "unreachable"
    elif worker_entry.get("finished"):
      state = "failed" if worker_entry.get("error") else "finished"
    elif live is not None:
      if live.error:
        state = "failed"
      elif live.finished:
        state = "finished"
      else:
        last_seen_at = _safe_float(live.last_seen_at, _safe_float(live.updated_at, None))
        if now is not None and last_seen_at is not None and now - last_seen_at > stale_timeout:
          state = "stale"
        elif live.started_at:
          state = "started" if _safe_float(live.progress, 0.0) <= 0 else "active"

    payload = dict(worker_entry)
    payload["worker_addr"] = worker_addr
    payload["pass_nr"] = pass_nr
    payload["assignment_revision"] = assignment_revision
    payload["worker_state"] = state

    if live is not None:
      payload.update(live.to_dict())
    elif ignored_reason:
      payload["ignored_live_reason"] = ignored_reason
      if ignored_reason == "malformed_live" and hasattr(owner, "P"):
        owner.P(
          f"[LIVE] Ignoring malformed live payload for job_id={job_id} worker={worker_addr}",
          color='y',
        )

    reconciled[worker_addr] = payload
  return reconciled


def build_stop_info(owner, job_specs, reason, actor, *, completed_pass=False, live_payloads=None):
  """RM-269 K: `{reason, actor, at, progress}` for a job stopped now; the caller stores it on the job record.

  `progress` is the mean of the per-worker progress `get_job_progress` serves (live samples only), taken at
  stop time; null when no worker has a sample. `missing_reports` is there when a node's report is missing. A stop after a completed pass (`soft_stop`, `max_passes`) is 100.
  """
  progress = 100.0 if completed_pass else None
  if not completed_pass:
    try:
      if live_payloads is None:
        live_payloads = _job_repo(owner).list_live_progress() or {}
      values = [
        float(w["progress"]) for w in reconcile_job_workers(owner, job_specs, live_payloads=live_payloads).values()
        if isinstance(w.get("progress"), (int, float)) and not isinstance(w.get("progress"), bool)
      ]
      progress = round(sum(values) / len(values), 1) if values else None
    except Exception:
      progress = None  # the stop is recorded without a percentage rather than failing the stop
  time_fn = getattr(owner, "time", None)
  now = _safe_float(time_fn(), None) if callable(time_fn) else None
  missing = missing_reports(job_specs)
  return {
    "reason": reason,
    "actor": actor,
    "at": datetime.fromtimestamp(_time.time() if now is None else now, tz=timezone.utc).isoformat(),
    "progress": progress,
    **({"missing_reports": missing} if missing else {}),
  }
