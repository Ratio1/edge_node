import json
from contextlib import ExitStack, contextmanager

from ..constants import (
  JOB_STATUS_RUNNING,
  JOB_STATUS_SCHEDULED_FOR_STOP,
  JOB_STATUS_STOPPED,
  RUN_MODE_CONTINUOUS_MONITORING,
)
from ..model_testing.constants import (
  MODEL_TEST_ERROR_CANCELED_BY_USER,
  is_model_test_job,
  selected_model_test_worker_addr,
)
from ..attestation_v2 import scan_events
from ..attestation_v2.outbox import attestation_secret, known_anchor
from ..attestation_v2.scan_events import record_stopped
from ..repositories import ArtifactRepository, JobStateRepository
from ..tenancy import tenancy_namespace
from ..tenancy.effects import EffectState
from . import checkpoint
from .engagement_stop import OPERATOR_STOP_REASON, cut_short, stored_report_marker
from .event_hooks import emit_lifecycle_event
from .secrets import collect_secret_refs_from_job_config
from .reconciliation import build_stop_info
from .report_upload import (_anchor_row, delete_job_signed_reports, forget_confirmed_hashes, report_rows_readable,
                            signed_report_cids, unlisted_signed_rows, unreleased_none_rows)
from .state_machine import JOB_STATUS_TRANSITIONS, STOP_AND_DELETE_LABEL, can_transition_job_status, is_terminal_job_status, set_job_status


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


def _write_job_record(owner, job_id, job_specs, context):
  write_job_record = getattr(type(owner), "_write_job_record", None)
  if callable(write_job_record):
    return write_job_record(owner, job_id, job_specs, context=context)
  _job_repo(owner).put_job(job_id, job_specs)
  return job_specs


def _store_stop(owner, job_id, job_specs, context, *, announce):
  """Store the stop, then tell the SOC (`announce`). False when the record does not hold it (a refused write answers
  None or the stored terminal record): the SOC is told nothing and the caller must not answer success."""
  written = _write_job_record(owner, job_id, job_specs, context=context)
  if not isinstance(written, dict) or written.get("job_status") != job_specs["job_status"]:
    return False
  stored = _job_repo(owner).get_job(job_id)  # the writer answers its own payload also when the store took nothing
  if not isinstance(stored, dict) or stored.get("job_status") != written.get("job_status"):
    return False
  # Another node may have gone on from the stored stop: a later revision, or the archive stub, which has none.
  if not stored.get("job_cid") and (stored.get("job_revision") or 0) < (written.get("job_revision") or 0):
    return False
  if announce:
    soc_status = job_specs.get("soc_event_status")
    emit_lifecycle_event(
      owner,
      job_specs,
      event_type="redmesh.job.stopped",
      event_action="stopped",
      event_outcome="success",
      pass_nr=job_specs.get("job_pass"),
    )
    if job_specs.get("soc_event_status") != soc_status:
      _write_job_record(owner, job_id, job_specs, context=context)
  return True


def _stop_not_stored():
  return {"error": "unavailable", "detail": "The stop could not be stored.", "status_code": 503}


def _delete_job_record(owner, job_id):
  delete_job_record = getattr(type(owner), "_delete_job_record", None)
  """The tombstone write's answer: `True` only when it was confirmed."""
  if callable(delete_job_record):
    return delete_job_record(owner, job_id)
  return _job_repo(owner).delete_job(job_id)


def _owed_anchors_written(owner, job_id, job_specs, signed_rows):
  """PURGE-1 settle (R5b): write every anchor the job owes (its scan intents when the record is there, each signed
  revision even when it is not), then require the release check (R3) for each.
  True when its sources may go. Without an attestation key an operator's explicit delete proceeds: the signed
  revisions it drops were never promised an anchor (logged). Any failure is False: nothing is deleted, the caller retries."""
  if attestation_secret(owner) is None:
    if signed_rows:
      owner.P(f"[PURGE] no attestation key: {len(signed_rows)} never-keyed signed-report anchor(s) of {job_id} dropped")
    return True
  try:
    if isinstance(job_specs, dict) and scan_events._tenant_id(job_specs) is not None:
      if scan_events.settle(owner, {**job_specs, "job_id": job_id}):
        return False
    store = _job_repo(owner)
    for key, row in signed_rows.items():
      tenant_id = _anchor_row(owner, row)["tenant_id"]
      if known_anchor(owner, tenant_id, key, store.get_attest(tenant_id, key)) is None:
        return False
    return True
  except Exception as exc:  # noqa: BLE001 - fail closed: the sources stay
    owner.P(f"[PURGE] Owed anchors of {job_id} not written: {type(exc).__name__}", color='r')
    return False


class AnchorsOwed(Exception):
  """PURGE-1: an anchor the job owes could not be written, so none of its sources may be deleted."""


class JobRecordUnread(AnchorsOwed):
  """The record of a job that was just read or listed, or one of its signed rows, reads None: what it owes and names is
  unknown."""


def _failed_reads(owner, hkey, keys):
  """Which of these fields that read None are still listed: their read failed, since the store drops a deleted field
  from the listing. All of them when the listing fails."""
  if not keys:
    return []
  try:
    listed = owner.chainstore_hkeys(hkey=hkey)
    return [key for key in keys if key in listed]
  except Exception:  # noqa: BLE001 - in doubt the row is there
    return list(keys)


def _unread_rows(owner, hkey, rows, job_id):
  """The job's rows of a listed hash whose read failed: they may name files."""
  return _failed_reads(owner, hkey, [key for key, row in rows.items() if row is None and str(key).startswith(f"{job_id}:")])


@contextmanager
def deleting_job_sources(owner, job_id, job_hint=None):
  """PURGE-1 choke point (R5a): every deletion of a job's rows and files (its record, the anchor sources, report review
  rows and audit, signed-report rows, R1FS reports) runs inside this block -- purge, stop-and-delete, purge-all, force
  purge and data-maintenance cleanup.

  It holds the lock of every write that creates one (rulebook reviews, signed reports, report hashes, report review
  decisions), so none lands mid-delete. It reads the job record and its signed rows once, then writes every anchor they
  owe; when one cannot be written, or a signed row reads None with no released anchor (`unreleased_none_rows`, tenant
  from the record or else `job_hint`, the force purge's payload), it raises `AnchorsOwed` before the block runs, so
  nothing is deleted. A signed row whose read failed raises `JobRecordUnread`: it is the only pointer to its PDF. A
  review hash or row that cannot be read raises `ReviewRowsUnlisted`, also before the block: the
  deletes tombstone rows that can hold a file's only pointer. It yields `(job record or None, settled signed rows)`: collect from these, never from an earlier
  snapshot."""
  from .rulebook_assessment import _submission_lock, list_rulebook_profiles

  with ExitStack() as stack:
    for profile in sorted(list_rulebook_profiles(), key=lambda item: item["profile_id"]):
      stack.enter_context(_submission_lock(owner, job_id, profile["profile_id"]))
    for scope in ("report_signed", "report_hash", "report_review"):
      stack.enter_context(_submission_lock(owner, job_id, scope))
    job = _job_repo(owner).get_job(job_id)
    if job is None and isinstance(job_hint, dict):
      # A listed job whose record reads None here: a failed getter or a gone record, unknown. Settling without the
      # record would skip its scan intents, so nothing is deleted (R5a).
      raise JobRecordUnread(job_id)
    try:
      rows = owner.chainstore_hgetall(hkey=f"{owner.cfg_instance_id}:report_signed")
    except Exception as exc:  # noqa: BLE001 - no read, no settle: the sources stay
      raise AnchorsOwed(job_id) from exc
    if not isinstance(rows, dict):
      raise AnchorsOwed(job_id)
    signed = {key: row for key, row in rows.items() if str(key).startswith(f"{job_id}:") and row is not None}
    # simplicity: no record and no hint (data maintenance of a purged job's orphans) skips this check, as before the
    # move here; revisit when a None signed row can outlive its job record without a completed purge.
    tenant_job = job if isinstance(job, dict) else job_hint
    erased = _erased_signed_keys(owner, job_id)
    if isinstance(tenant_job, dict) and unreleased_none_rows(owner, rows, job_id, tenant_job, erased):
      raise AnchorsOwed(job_id)
    if isinstance(tenant_job, dict) and set(_unread_rows(owner, f"{owner.cfg_instance_id}:report_signed", rows, job_id)) - erased:
      raise JobRecordUnread(job_id)  # the row is the only pointer to its PDF, with or without an anchor
    if not _owed_anchors_written(owner, job_id, job if isinstance(job, dict) else None, signed):
      raise AnchorsOwed(job_id)
    _job_review_rows(owner, job_id)
    yield (job if isinstance(job, dict) else None), signed


def source_row_released(owner, job_id, hkey, field, value):
  """R3 at the tombstone, for a row read after `deleting_job_sources` listed the job's sources (data-maintenance
  cleanup): a job record or signed revision the guard read as None was never settled there. True when
  the row sources no owed anchor or its anchors are written; False keeps the row."""
  base = owner.cfg_instance_id
  if hkey == base:
    return _owed_anchors_written(owner, job_id, value if isinstance(value, dict) else None, {})
  if hkey == f"{base}:report_signed":
    return _owed_anchors_written(owner, job_id, None, {field: value})
  return True


def _erased_signed_keys(owner, job_id):
  """Signed keys an earlier run of this job's purge tombstoned (its progress row `erased`); none when unreadable."""
  try:
    stored = owner.chainstore_hget(hkey=f"{owner.cfg_instance_id}:purge_progress", key=job_id)
  except Exception:  # noqa: BLE001 - no read, no release: the check stays fail closed
    return set()
  erased = stored.get("erased") if isinstance(stored, dict) else None
  return {key for key in erased if isinstance(key, str)} if isinstance(erased, list) else set()


class ReviewRowsUnlisted(Exception):
  """The review hash, or a decision row listed in it, could not be read: nothing proves which files the job has.
  `readable` holds the rows that could be read."""

  def __init__(self, job_id, readable=()):
    super().__init__(job_id)
    self.readable = readable


def _job_review_rows(owner, job_id):
  """The job's decision rows from one successful listing of the review hash, else `ReviewRowsUnlisted`. A row that
  does not parse is skipped."""
  from ..models.report_review import ReportReviewState
  try:
    rows = owner.chainstore_hgetall(hkey=_job_repo(owner)._report_review_hkey)
  except Exception as exc:  # noqa: BLE001 - no read, no delete: the rows stay
    raise ReviewRowsUnlisted(job_id) from exc
  if not isinstance(rows, dict):
    raise ReviewRowsUnlisted(job_id)
  found = []
  for key, row in rows.items():
    if str(key).startswith(f"{job_id}:") and isinstance(row, dict):
      try:
        found.append(ReportReviewState.from_dict(row))
      except (KeyError, ValueError):
        continue
  if _unread_rows(owner, _job_repo(owner)._report_review_hkey, rows, job_id):  # it may name a reviewed PDF
    raise ReviewRowsUnlisted(job_id, found)
  return found


def _name_stored_report(owner, job_id, job_specs):
  """A node that restarted may know its stored report only from the final checkpoint marker: the job record names it
  before a stop deletes that marker. Logged, never raised."""
  entry = (job_specs.get("workers") or {}).get(owner.ee_addr)
  if not isinstance(entry, dict) or entry.get("report_cid") or owner.scan_jobs.get(job_id):
    return
  try:
    if marker := stored_report_marker(owner, job_specs):
      entry.update(finished=True, report_cid=marker["report_cid"], canceled=marker["canceled"])
  except Exception as exc:
    owner.P(f"Could not read the final marker of job {job_id}: {type(exc).__name__}", color='y')


def _delete_checkpoints(owner, job_id):
  """RM-201: drop every local worker checkpoint of a stopped job; a failure is logged, never raised."""
  try:
    checkpoint.delete_job(owner, job_id)
  except Exception as exc:
    owner.P(f"Could not delete checkpoints of job {job_id}: {exc}", color='y')


# The report lists of a `stop_info`, and of the meta of a `pass_aborted` event.
_REPORT_LISTS = ("partial_reports", "missing_reports")


def _report_entries(holder, key):
  entries = holder.get(key) if isinstance(holder, dict) else None
  return [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []


def stop_and_delete_job(owner, job_id: str, *, checked_job=None, snapshot_mode=None, ledger=None):
  """
  Stop a running job, mark it stopped, then delegate to purge_job
  for full R1FS + CStore cleanup.

  `checked_job` is the admitted snapshot (RM-026 I1b B9); an internal caller supplies none and
  keeps the legacy read.
  """
  raw_job_specs = checked_job if checked_job is not None else _job_repo(owner).get_job(job_id)
  job_specs = None
  if isinstance(raw_job_specs, dict):
    _, job_specs = owner._normalize_job_record(job_id, raw_job_specs)
    # RM-108 phase 5: a stored-but-refused record (foreign key, no launcher) is refused before any
    # side effect -- it is not the same as no record at all, which the branch below treats as
    # already-stopped success.
    if job_specs is None:
      return {"error": "job_not_found", "detail": "Job not found", "job_id": job_id}

  local_workers = owner.scan_jobs.get(job_id)
  if local_workers:
    owner.P(f"Stopping and deleting job {job_id}.")
    for local_worker_id, job in local_workers.items():
      owner.P(f"Stopping job {job_id} on local worker {local_worker_id}.")
      cut_short(job, OPERATOR_STOP_REASON)
  if isinstance(job_specs, dict):
    _name_stored_report(owner, job_id, job_specs)
    # Contract 4 before the first irreversible act. Everything below -- worker cancellation, the
    # SOC lifecycle event, the record write -- is unrecoverable by the caller.
    if ledger is not None:
      ledger.checkpoint()
    local_model_worker = getattr(owner, "model_test_jobs", {}).get(job_id) if is_model_test_job(job_specs) else None
    if local_model_worker:
      local_model_worker.stop()  # an ended job too: a test failed at the hard cap may still run its thread
    status = job_specs.get("job_status")
    if is_terminal_job_status(status) and not can_transition_job_status(status, JOB_STATUS_STOPPED):  # ended: no stop
      return purge_job(owner, job_id, known_job=job_specs, ledger=ledger)
    # Only this node's own entry, and only when no thread of the job runs here (RM-362): a stopped thread stays in
    # `scan_jobs` or `model_test_jobs` until it exits, and its close step confirms the stop. The other workers stop on
    # their next poll and report it themselves.
    worker_entry = (job_specs.get("workers") or {}).get(owner.ee_addr)
    if worker_entry is not None and not worker_entry.get("finished") and not (local_workers or local_model_worker):
      worker_entry["finished"] = True
      if is_model_test_job(job_specs):
        worker_entry["canceled"] = True
        worker_entry["cancel_requested"] = True
        worker_entry["error_class"] = MODEL_TEST_ERROR_CANCELED_BY_USER
    previous = job_specs.get("stop_info")
    job_specs["stop_info"] = build_stop_info(owner, job_specs, "operator", "user")
    for key in _REPORT_LISTS:  # a second stop keeps them: the purge below may find those CIDs nowhere else
      if kept := _report_entries(previous, key):
        job_specs["stop_info"][key] = kept + [e for e in _report_entries(job_specs["stop_info"], key) if e not in kept]
    stopping = job_specs.get("job_status") != JOB_STATUS_STOPPED
    set_job_status(job_specs, JOB_STATUS_STOPPED)
    if stopping:  # PURGE-1: a transition to STOPPED is owed a HARD anchor; the purge below writes it before deleting the job
      record_stopped(owner, job_specs, stop_type="HARD", pass_nr=job_specs.get("job_pass", 1))
    owner._emit_timeline_event(job_specs, "stopped", STOP_AND_DELETE_LABEL, actor_type="user")
    if not _store_stop(owner, job_id, job_specs, "stop_and_delete", announce=True):
      return _stop_not_stored()
    _delete_checkpoints(owner, job_id)  # only now: until the stop is stored, the marker may be all that names a report
    # The stop is stored (other nodes' workers follow on their next poll) and the SOC has been told.
    # A later raise inside the purge must not reach the caller as "nothing happened" -- a retry would
    # stop an already-stopped job and deliver a second stop event.
    if ledger is not None:
      ledger.record(EffectState.DELIVERED)
  else:
    if not _failed_reads(owner, owner.cfg_instance_id, [job_id]):  # a record that is there may lack the marker's report
      _delete_checkpoints(owner, job_id)
    owner._log_audit_event("scan_stopped", {"job_id": job_id})
    return {"status": "success", "job_id": job_id, "cids_deleted": 0, "cids_total": 0}

  owner._log_audit_event("scan_stopped", {"job_id": job_id})
  # Keep internal control flow on the module implementation, below the public API boundary.
  # The snapshot is deliberately NOT forwarded: the record was just rewritten by the stop above, so
  # the admitted copy is stale here and the purge must read the current one. The ledger is
  # forwarded, because what it records survives that re-read.
  return purge_job(owner, job_id, known_job=job_specs, ledger=ledger)


def purge_job(owner, job_id: str, *, checked_job=None, snapshot_mode=None, ledger=None, known_job=None):
  """Purge one job inside `deleting_job_sources` (PURGE-1): no anchor source is written or lost meanwhile.

  `checked_job` is the admitted snapshot (RM-026 I1b B9): it admitted the request, but the purge collects from the
  record read under the lock (R5a). `ledger` marks the point past which the deletion is irreversible, so a later
  failure cannot be reported as "nothing happened". `known_job` is the record the caller has just read or listed: when
  it reads None now, the read may have failed, so the purge answers partial and deletes nothing. Never collected from.
  """
  try:
    with deleting_job_sources(owner, job_id, known_job) as (raw, signed_rows):
      return _purge_job_locked(owner, job_id, raw, signed_rows, ledger=ledger)
  except JobRecordUnread:
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": 0,
      "cids_failed": 0,
      "error_code": "purge_artifacts_unreadable",
      "detail": "A signed-report row or the job record could not be read; the job's R1FS files and records were kept for a retry.",
    }
  except AnchorsOwed:
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": 0,
      "cids_failed": 0,
      "error_code": "attestation_failed",
      "detail": "Owed anchors could not be written; the job's R1FS files and records were kept for a retry.",
    }
  except ReviewRowsUnlisted:
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": 0,
      "cids_failed": 1,
      "error_code": "purge_artifact_delete_failed",
      "detail": "Report review rows could not be read; the job's R1FS files and records were kept for a retry.",
    }


def _purge_job_locked(owner, job_id: str, raw, signed_rows, *, ledger=None):
  """
  Purge a job: delete all R1FS artifacts, clean up live progress keys,
  then tombstone the CStore entry. `raw` and `signed_rows` are the settled reads of `deleting_job_sources`.
  """
  if raw is None:
    return {"status": "error", "error_code": "job_not_found", "job_id": job_id, "detail": f"Job {job_id} not found."}
  _, job_specs = owner._normalize_job_record(job_id, raw)
  if job_specs is None:
    return {"status": "error", "error_code": "job_not_found", "job_id": job_id, "detail": f"Job {job_id} not found."}

  workers = job_specs.get("workers", {})
  if not is_terminal_job_status(job_specs.get("job_status")):
    return {"status": "error", "error_code": "job_running", "detail": "Cannot purge a running job. Stop it first."}
  _name_stored_report(owner, job_id, job_specs)

  cids = set()
  evidence_cids = set()
  unreadable_reports = set()

  def _track(cid, source):
    if cid and isinstance(cid, str) and cid not in cids:
      cids.add(cid)
      owner.P(f"[PURGE] Collected CID {cid} from {source}")

  _track(job_specs.get("job_config_cid"), "job_specs.job_config_cid")
  artifacts = _artifact_repo(owner)
  unreadable = []
  try:
    job_config = artifacts.get_job_config(job_specs) if job_specs.get("job_config_cid") else {}
  except Exception as e:
    owner.P(f"[PURGE] Failed to fetch job config: {e}", color='r')
    job_config = None
  if isinstance(job_config, dict):
    for secret_ref in collect_secret_refs_from_job_config(job_config):
        _track(secret_ref, "job_config.secret_ref")
  else:
    # Its secret refs are R1FS payloads too; skipping them would orphan them.
    unreadable.append(("job_config", job_specs.get("job_config_cid")))
  job_cid = job_specs.get("job_cid")
  records = [job_specs]  # the job record and its archive: both can name reports in `stop_info` and the timeline
  if job_cid:
    _track(job_cid, "job_specs.job_cid")
    try:
      archive = artifacts.get_json(job_cid)
      if isinstance(archive, dict):
        records.append(archive)
        owner.P(f"[PURGE] Archive fetched OK, {len(archive.get('passes', []))} passes")
        for pi, pass_data in enumerate(archive.get("passes", [])):
          _track(pass_data.get("aggregated_report_cid"), f"archive.passes[{pi}].aggregated_report_cid")
          for addr, wr in (pass_data.get("worker_reports") or {}).items():
            if isinstance(wr, dict):
              _track(wr.get("report_cid"), f"archive.passes[{pi}].worker_reports[{addr}].report_cid")
              evidence_cids.update(_graybox_evidence_cids(artifacts, wr.get("report_cid"), unreadable_reports))
      else:
        owner.P(f"[PURGE] Archive fetch returned non-dict: {type(archive)}", color='y')
        unreadable.append(("archive", job_cid))
    except Exception as e:
      owner.P(f"[PURGE] Failed to fetch archive {job_cid}: {e}", color='r')
      unreadable.append(("archive", job_cid))

  for addr, w in workers.items():
    _track(w.get("report_cid"), f"workers[{addr}].report_cid")
    evidence_cids.update(_graybox_evidence_cids(artifacts, w.get("report_cid"), unreadable_reports))
  # A hard-stopped job is never written with its workers' reports: only their live rows, deleted below, name them.
  live_rows = _job_repo(owner).list_live_progress()
  live_rows = live_rows if isinstance(live_rows, dict) else {}
  unreadable += [("live_row", key) for key in _unread_rows(owner, f"{owner.cfg_instance_id}:live", live_rows, job_id)]
  for key, row in live_rows.items():
    if str(key).startswith(f"{job_id}:") and isinstance(row, dict):
      _track(row.get("report_cid"), f"live[{key}].report_cid")
      evidence_cids.update(_graybox_evidence_cids(artifacts, row.get("report_cid"), unreadable_reports))
  # RM-362: the archive cleared the rows, and a pass or a job can end without a report that only these lists name.
  holders = [record.get("stop_info") for record in records] + [
    event.get("meta") for record in records for event in record.get("timeline") or []
    if isinstance(event, dict) and event.get("type") == "pass_aborted"]
  for named in [entry for holder in holders for key in _REPORT_LISTS for entry in _report_entries(holder, key)]:
    _track(named.get("report_cid"), "stop_info or pass_aborted report list")
    evidence_cids.update(_graybox_evidence_cids(artifacts, named.get("report_cid"), unreadable_reports))
  # An archived job keeps its pass report pinned for the completed anchor; the archive stub names it only here.
  for intent in job_specs.get("anchor_intents") or []:
    if isinstance(intent, dict):
      _track(intent.get("report_cid"), "anchor_intents.report_cid")

  rulebook_assessments = job_specs.get("rulebook_assessments")
  if isinstance(rulebook_assessments, dict):
    for profile_id, meta in rulebook_assessments.items():
      if isinstance(meta, dict):
        _track(meta.get("artifact_cid"), f"rulebook_assessments[{profile_id}].artifact_cid")
        for hi, historical in enumerate(meta.get("history") or []):
          if isinstance(historical, dict):
            _track(historical.get("artifact_cid"), f"rulebook_assessments[{profile_id}].history[{hi}].artifact_cid")

  submission_hkey = f"{owner.cfg_instance_id}:rulebook_review:submissions"
  submission_key_prefix = f"{job_id}:"
  all_submission_rows = owner.chainstore_hgetall(hkey=submission_hkey) or {}
  formal_submission_cids = set()
  if isinstance(all_submission_rows, dict):
    unreadable += [("submission_row", key) for key in _unread_rows(owner, submission_hkey, all_submission_rows, job_id)]
    for key, registry in all_submission_rows.items():
      if not isinstance(key, str) or not key.startswith(submission_key_prefix) or not isinstance(registry, dict):
        continue
      for reference in registry.get("submissions") or []:
        if isinstance(reference, dict) and isinstance(reference.get("cid"), str) and reference.get("cid"):
          formal_submission_cids.add(reference["cid"])
          _track(reference["cid"], f"rulebook_review_submissions[{key}].submissions")
      pending = registry.get("pending")
      if isinstance(pending, dict) and isinstance(pending.get("cid"), str) and pending.get("cid"):
        formal_submission_cids.add(pending["cid"])
        _track(pending["cid"], f"rulebook_review_submissions[{key}].pending")

    other_job_cids = set()
    for key, registry in all_submission_rows.items():
      if not isinstance(key, str) or key.startswith(submission_key_prefix) or not isinstance(registry, dict):
        continue
      for reference in registry.get("submissions") or []:
        if isinstance(reference, dict) and isinstance(reference.get("cid"), str) and reference.get("cid"):
          other_job_cids.add(reference["cid"])
      pending = registry.get("pending")
      if isinstance(pending, dict) and isinstance(pending.get("cid"), str) and pending.get("cid"):
        other_job_cids.add(pending["cid"])
    all_jobs = _job_repo(owner).list_jobs() or {}
    if isinstance(all_jobs, dict):
      for other_job_id, other_payload in all_jobs.items():
        if other_job_id != job_id and isinstance(other_payload, dict):
          other_job_cids.update(_collect_cids_from_raw(other_payload))
    shared_cids = formal_submission_cids & other_job_cids
    if shared_cids:
      owner.P(f"[PURGE] Shared submission CIDs retained: {sorted(shared_cids)}", color='r')
      return {
        "status": "partial",
        "job_id": job_id,
        "cids_deleted": 0,
        "cids_failed": len(shared_cids),
        "cids_total": len(cids),
        "error_code": "submission_artifacts_shared",
        "detail": "Submission artifacts are referenced by another job; CStore was kept for retry.",
      }

  try:
    signed_cids = [*signed_report_cids(signed_rows), *(row.reviewed_cid for row in _job_review_rows(owner, job_id) if row.reviewed_cid)]
  except Exception as exc:  # noqa: BLE001 - the rows stay with their pointers; the purge is retried
    owner.P(f"[PURGE] Could not list signed reports of {job_id}: {type(exc).__name__}. CStore kept.", color='r')
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": 0,
      "cids_failed": 1,
      "cids_total": len(cids),
      "error_code": "purge_artifact_delete_failed",
      "detail": "Signed-report files could not be listed. Retry purge later.",
    }
  for signed_cid in signed_cids:
    _track(signed_cid, "report_signed.cid")

  for ri, ref in enumerate(job_specs.get("pass_reports", [])):
    report_cid = ref.get("report_cid")
    if report_cid:
      _track(report_cid, f"pass_reports[{ri}].report_cid")
      try:
        pass_data = artifacts.get_pass_report(report_cid)
        if isinstance(pass_data, dict):
          _track(pass_data.get("aggregated_report_cid"), f"pass_reports[{ri}]->aggregated_report_cid")
          for addr, wr in (pass_data.get("worker_reports") or {}).items():
            if isinstance(wr, dict):
              _track(wr.get("report_cid"), f"pass_reports[{ri}]->worker_reports[{addr}].report_cid")
              evidence_cids.update(_graybox_evidence_cids(artifacts, wr.get("report_cid"), unreadable_reports))
        else:
          owner.P(f"[PURGE] Pass report fetch returned non-dict: {type(pass_data)}", color='y')
          unreadable.append(("pass_report", report_cid))
      except Exception as e:
        owner.P(f"[PURGE] Failed to fetch pass report {report_cid}: {e}", color='r')
        unreadable.append(("pass_report", report_cid))

  # A retry after a partial delete (RM-273): the record is written only after this gate passed, so the
  # stored "cids" hold every child of every parent they list. A parent named there that is unreadable now
  # was deleted (or the run stopped mid-delete), not lost; its children are already in the set.
  progress_hkey = f"{owner.cfg_instance_id}:purge_progress"
  stored = owner.chainstore_hget(hkey=progress_hkey, key=job_id)
  stored = stored if isinstance(stored, dict) else {}
  done = {cid for cid in stored.get("deleted") or () if isinstance(cid, str)}
  known = {cid for cid in stored.get("cids") or () if isinstance(cid, str)}
  erased = {key for key in stored.get("erased") or () if isinstance(key, str)}
  cids.update(known)
  unreadable = [(kind, cid) for kind, cid in unreadable if cid not in known]

  for evidence_cid in sorted(evidence_cids):
    _track(evidence_cid, "graybox evidence raw_evidence_cid")
  # An unreadable own report keeps its CID: its evidence blobs cannot be listed, so deleting it would orphan them.
  cids -= unreadable_reports
  if unreadable_reports:
    owner.P(f"[PURGE] Keeping unreadable report CIDs {sorted(unreadable_reports)}.", color='r')

  owner.P(f"[PURGE] Total CIDs collected: {len(cids)}: {sorted(cids)}")

  # An unreadable archive or pass report hides its child CIDs. Deleting the parent would orphan them,
  # so keep every CID and the job record until the artifacts can be read.
  if unreadable:
    owner.P(f"[PURGE] Unreadable artifacts, nothing deleted: {unreadable}", color='r')
    counts = {}
    for kind, _ in unreadable:
      counts[kind] = counts.get(kind, 0) + 1
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": 0,
      "cids_failed": 0,
      "cids_total": len(cids),
      # Contract 7: counts by kind only; the CIDs stay in the log above.
      "unreadable": counts,
      "error_code": "purge_artifacts_unreadable",
      "detail": "Unreadable artifacts or records; the job's R1FS files and records were kept for a retry.",
    }

  deleted, failed = 0, 0
  # Contract 4 at the last seam before anything is destroyed: re-admit the requester, so an account
  # deactivated or a binding changed mid-purge does not get the effect. `record` alone does not run
  # the checkpoint callback -- only `checkpoint` does.
  if ledger is not None and cids:
    ledger.checkpoint()
  # R1FS deletion acknowledges local/relay unpin and garbage-collection requests.
  # The relay sweep can take up to 24 hours, and reading here can rehydrate the CID.
  def _save_progress():
    progress = {"cids": sorted(cids), "deleted": sorted(done)}
    if erased:
      progress["erased"] = sorted(erased)
    return owner.chainstore_hset(hkey=progress_hkey, key=job_id, value=progress)

  def _record_erased(keys):
    erased.update(keys)
    if _save_progress() is not True and keys:  # an unrecorded marker: a keyed retry could not tell the tombstones apart
      raise RuntimeError("erased marker unconfirmed")

  if cids - done:
    _save_progress()
  for cid in cids - done:
    try:
      success = artifacts.delete(cid, show_logs=True, raise_on_error=False, purge=True)
      if success:
        deleted += 1
        done.add(cid)
        # Irreversible. A later raise must not reach the caller as "nothing happened".
        if ledger is not None:
          ledger.record(EffectState.DELIVERED)
        owner.P(f"[PURGE] Deleted CID {cid}")
        try:
          _save_progress()
        except Exception as e:
          owner.P(f"[PURGE] Could not record progress after deleting {cid}: {e}", color='r')
      else:
        failed += 1
        owner.P(f"[PURGE] delete_file returned False for CID {cid}", color='r')
    except Exception as e:
      owner.P(f"[PURGE] Failed to delete CID {cid}: {e}", color='r')
      failed += 1

  if failed > 0:
    owner.P(f"Purge incomplete: {failed}/{len(cids)} CIDs failed. CStore kept.", color='r')
    _save_progress()
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": deleted,
      "cids_failed": failed,
      "cids_total": len(cids),
      "error_code": "purge_artifact_delete_failed",
      "detail": "Some R1FS artifacts could not be deleted. Retry purge later.",
    }

  all_live = _job_repo(owner).list_live_progress()
  if isinstance(all_live, dict):
    prefix = f"{job_id}:"
    if _unread_rows(owner, f"{owner.cfg_instance_id}:live", all_live, job_id) or any(
        str(key).startswith(prefix) and isinstance(row, dict) and row.get("report_cid")
        and row["report_cid"] not in cids | unreadable_reports for key, row in all_live.items()):
      owner.P(f"Purge incomplete: a row of {job_id} names a new report or could not be read. CStore kept.", color='r')
      return {
        "status": "partial",
        "job_id": job_id,
        "cids_deleted": deleted,
        "cids_failed": 1,
        "cids_total": len(cids),
        "error_code": "purge_artifact_delete_failed",
        "detail": "A progress row names a new report or could not be read. Retry purge later.",
      }
    for key in all_live:
      if key.startswith(prefix):
        _job_repo(owner).delete_live_progress(key)

  # Host-scoped triage outlives any one job (report-findings.md §Triage): only legacy job-keyed rows go.
  _job_repo(owner).legacy_delete_job_triage(job_id)
  _job_repo(owner).delete_job_rulebook_reviews(job_id)
  reviews_unread = False
  try:
    reviews = _job_review_rows(owner, job_id)
  except ReviewRowsUnlisted as exc:
    reviews, reviews_unread = exc.readable, True
  _job_repo(owner).delete_job_report_review(job_id, [_job_repo(owner).report_review_key(row.job_id, row.pass_nr) for row in reviews])
  if reviews_unread:  # the job record stays, so the purge is retried and the other rows go with it
    owner.P(f"Purge incomplete: review rows of {job_id} could not be read. CStore kept.", color='r')
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": deleted,
      "cids_failed": 1,
      "cids_total": len(cids),
      "error_code": "purge_artifact_delete_failed",
      "detail": "Report review rows could not be read. Retry purge later.",
    }
  rows_state = delete_job_signed_reports(owner, job_id, signed_cids, _record_erased)
  if rows_state != "gone":
    # Never success: the job record stays, so the purge is retried and the rows go with it.
    owner.P(f"Purge incomplete: signed-report rows of {job_id} not confirmed deleted ({rows_state}). CStore kept.", color='r')
    _save_progress()
    partial = {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": deleted,
      "cids_failed": 1,
      "cids_total": len(cids),
      "error_code": "purge_artifact_delete_failed",
      "detail": "Signed-report rows could not be deleted. Retry purge later.",
    }
    if rows_state == "unobservable":
      partial["tombstone_peer_unconfirmed"] = True
    return partial
  # A record written since it was read (the launcher's archive), or one that cannot be read now, can name files this
  # purge never saw: keep it.
  current = _job_repo(owner).get_job(job_id)
  if current is None:
    changed = bool(_failed_reads(owner, owner.cfg_instance_id, [job_id]))
  else:
    changed = isinstance(current, dict) and any(
      (current.get(key) or 0) != (raw.get(key) or 0) for key in ("job_revision", "job_cid"))
  if changed or _delete_job_record(owner, job_id) is not True:
    # The job survives its tombstoned signed rows: `erased` stays, so the retry counts them released.
    owner.P(f"Purge incomplete: job record of {job_id} not confirmed deleted. Progress kept.", color='r')
    return {
      "status": "partial",
      "job_id": job_id,
      "cids_deleted": deleted,
      "cids_failed": 1,
      "cids_total": len(cids),
      "error_code": "purge_artifact_delete_failed",
      "detail": "The job record could not be deleted. Retry purge later.",
    }
  owner.chainstore_hset(hkey=progress_hkey, key=job_id, value=None)
  _delete_checkpoints(owner, job_id)

  owner.P(f"Purged job {job_id}: {deleted}/{len(cids)} CIDs deleted.")
  owner._log_audit_event("job_purged", {"job_id": job_id, "cids_deleted": deleted, "cids_total": len(cids)})

  result = {"status": "success", "job_id": job_id, "cids_deleted": deleted, "cids_total": len(cids)}
  if unreadable_reports:
    result["kept_unreadable_reports"] = sorted(unreadable_reports)
  return result


def _graybox_evidence_cids(artifacts, report_cid, unreadable=None):
  """CIDs of the graybox evidence blobs a worker report's findings point at.

  Evidence CIDs are unique per job (the blob embeds the job id and is
  encrypted), so a job's own report lists everything to delete. A report that
  cannot be read lists nothing: its CID goes into ``unreadable`` so the caller
  keeps it rather than orphaning evidence it can no longer enumerate.
  """
  found = set()
  if not report_cid or not isinstance(report_cid, str):
    return found
  try:
    report = artifacts.get_json(report_cid)
  except Exception:
    report = None
  if report is None:
    if unreadable is not None:
      unreadable.add(report_cid)
    return found
  return _evidence_cids_in(report)


def release_unstored_evidence(owner, reports):
  """A scan that ends after its job was deleted stores no report, so nothing else will name its evidence files."""
  artifacts = _artifact_repo(owner)
  for cid in set().union(*(_evidence_cids_in(report) for report in reports)):
    artifacts.delete(cid, purge=True)


def _evidence_cids_in(report):
  found = set()
  results = report.get("graybox_results") if isinstance(report, dict) else None
  for probes in (results or {}).values():
    for probe_data in (probes.values() if isinstance(probes, dict) else ()):
      for finding in (probe_data.get("findings") if isinstance(probe_data, dict) else None) or ():
        for artifact in (finding.get("evidence_artifacts") if isinstance(finding, dict) else None) or ():
          cid = artifact.get("raw_evidence_cid") if isinstance(artifact, dict) else None
          if isinstance(cid, str) and cid:
            found.add(cid)
  return found


def _report_cids_in(payload):
  """Every value under a `report_cid` key in a raw job record."""
  if isinstance(payload, dict):
    for key, value in payload.items():
      if key == "report_cid" and isinstance(value, str) and value:
        yield value
      else:
        yield from _report_cids_in(value)
  elif isinstance(payload, (list, tuple)):
    for item in payload:
      yield from _report_cids_in(item)


def _collect_cids_from_raw(payload, skip=()):
  """Walk a raw CStore payload and yield every value stored under a `*_cid` key not named in `skip`."""
  if isinstance(payload, dict):
    for key, value in payload.items():
      if isinstance(key, str) and key.endswith("_cid") and isinstance(value, str) and value:
        if key not in skip:
          yield value
      else:
        yield from _collect_cids_from_raw(value, skip)
  elif isinstance(payload, (list, tuple)):
    for item in payload:
      yield from _collect_cids_from_raw(item, skip)


def _collect_rulebook_submission_cids(payload):
  if not isinstance(payload, dict):
    return set()
  cids = {
    reference.get("cid")
    for reference in payload.get("submissions") or []
    if isinstance(reference, dict) and isinstance(reference.get("cid"), str) and reference.get("cid")
  }
  pending = payload.get("pending")
  if isinstance(pending, dict) and isinstance(pending.get("cid"), str) and pending.get("cid"):
    cids.add(pending["cid"])
  return cids


def _force_purge_job(owner, job_id, raw_payload, errors):
  try:
    with deleting_job_sources(owner, job_id, raw_payload) as (raw, signed_rows):
      return _force_purge_job_locked(owner, job_id, raw if raw is not None else raw_payload, signed_rows, errors)
  except AnchorsOwed:
    errors.append({"job_id": job_id, "scope": owner.cfg_instance_id, "error": "purge_item_failed",
                   "detail": "attestation_failed"})
    return 0, 1
  except ReviewRowsUnlisted:
    errors.append({"job_id": job_id, "scope": owner.cfg_instance_id, "error": "purge_item_failed",
                   "detail": "purge_artifact_delete_failed"})
    return 0, 1


def _force_purge_job_locked(owner, job_id, raw_payload, signed_rows, errors):
  """
  Best-effort wipe of a job whose record could not be parsed/purged by
  ``stop_and_delete_job``. Returns (cids_deleted, cids_failed).

  Scans the raw payload for ``*_cid`` fields and attempts R1FS deletion.
  Formal submission pointers remain retryable unless R1FS acknowledges deletion;
  other legacy artifacts retain the existing best-effort force-wipe behavior.
  """
  # RM-121: a pass's engagement-ledger artifact belongs to the engagement asset, not the job: a job
  # purge never deletes it (tenant delete does, continuous-monitoring.md §2.1).
  cids = {c for c in _collect_cids_from_raw(raw_payload, skip=("pass_changes_cid",)) if isinstance(c, str)}
  try:
    signed_cids = set(signed_report_cids(signed_rows))  # a refused delete keeps their rows: nothing else names the file
  except Exception as exc:  # noqa: BLE001 - the job stays for a retry; the other jobs go on
    errors.append({"job_id": job_id, "scope": f"{owner.cfg_instance_id}:report_signed", "error": "purge_item_failed",
                   "detail": type(exc).__name__})
    owner.P(f"[PURGE_ALL_FORCE] Could not read signed reports for {job_id}; retaining rows.", color='r')
    return 0, 1
  cids.update(signed_cids)
  submission_hkey = f"{owner.cfg_instance_id}:rulebook_review:submissions"
  try:
    submission_rows = owner.chainstore_hgetall(hkey=submission_hkey) or {}
  except Exception as exc:
    errors.append({"job_id": job_id, "scope": submission_hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
    owner.P(f"[PURGE_ALL_FORCE] Could not inspect submission registry for {job_id}; retaining rows.", color='r')
    return 0, 1
  if not isinstance(submission_rows, dict):
    errors.append({"job_id": job_id, "scope": submission_hkey, "error": "purge_item_failed", "detail": "unexpected non-dict submission registry"})
    owner.P(f"[PURGE_ALL_FORCE] Invalid submission registry for {job_id}; retaining rows.", color='r')
    return 0, 1
  shared_submission_cids = set()
  job_submission_cids = set()
  prefix = f"{job_id}:"
  other_submission_cids = set()
  for key, registry in submission_rows.items():
    if isinstance(key, str) and key.startswith(prefix):
      job_submission_cids.update(_collect_rulebook_submission_cids(registry))
    elif isinstance(key, str):
      other_submission_cids.update(_collect_rulebook_submission_cids(registry))
  shared_submission_cids = job_submission_cids & other_submission_cids
  if job_submission_cids:
    try:
      all_jobs = _job_repo(owner).list_jobs() or {}
      if not isinstance(all_jobs, dict):
        raise TypeError("unexpected non-dict job registry")
      for other_job_id, other_payload in all_jobs.items():
        if other_job_id != job_id and isinstance(other_payload, dict):
          other_submission_cids.update(_collect_cids_from_raw(other_payload))
      shared_submission_cids = job_submission_cids & other_submission_cids
    except Exception as exc:
      errors.append({"job_id": job_id, "scope": owner.cfg_instance_id, "error": "purge_item_failed", "detail": type(exc).__name__})
      owner.P(f"[PURGE_ALL_FORCE] Could not inspect shared CID references for {job_id}; retaining rows.", color='r')
      return 0, len(job_submission_cids)
  cids.update(job_submission_cids - shared_submission_cids)
  progress_hkey = f"{owner.cfg_instance_id}:purge_progress"
  recorded, keep_progress = set(), False
  progress_unread = False
  try:
    stored = owner.chainstore_hget(hkey=progress_hkey, key=job_id)
  except Exception:
    stored, keep_progress, progress_unread = None, True, True
  if isinstance(stored, dict):  # children of parents an earlier purge already deleted (RM-273)
    gone = set(stored.get("deleted") or ())
    recorded = {c for c in stored.get("cids") or () if isinstance(c, str) and c not in gone}
    cids.update(recorded)
  cids.difference_update(shared_submission_cids)
  force_artifacts = _artifact_repo(owner)
  unreadable_reports = set()
  pass_reports = set(_report_cids_in(raw_payload))
  for report_cid in pass_reports:
    cids.update(_graybox_evidence_cids(force_artifacts, report_cid, unreadable_reports))
  if unreadable_reports:
    cids -= unreadable_reports
    errors.append({"job_id": job_id, "scope": "r1fs",
                   "error": "purge_item_failed", "detail": f"kept unreadable reports: {sorted(unreadable_reports)}"})
  cids = sorted(cids)
  cids_deleted = 0
  cids_failed = len(shared_submission_cids)
  if shared_submission_cids:
    errors.append({
      "job_id": job_id,
      "scope": submission_hkey,
      "error": "purge_item_failed", "detail": f"retained shared submission CIDs: {sorted(shared_submission_cids)}",
    })
  artifacts = _artifact_repo(owner)
  failed_submission_cids = set(shared_submission_cids)
  for cid in cids:
    try:
      if cid in pass_reports or cid in signed_cids:  # R6: an already-unpinned report counts as deleted only per the probe
        success = scan_events.unpin_report(owner, cid, artifacts=artifacts, purge=True)
      else:
        success = artifacts.delete(cid, show_logs=True, raise_on_error=False, purge=True)
      if success:
        cids_deleted += 1
        owner.P(f"[PURGE_ALL_FORCE] Deleted CID {cid} for {job_id}")
      else:
        cids_failed += 1
        keep_progress = keep_progress or cid in recorded
        if cid in job_submission_cids or cid in signed_cids or cid in pass_reports:
          failed_submission_cids.add(cid)
        owner.P(f"[PURGE_ALL_FORCE] delete returned False for CID {cid} ({job_id})", color='y')
    except Exception as exc:
      cids_failed += 1
      keep_progress = keep_progress or cid in recorded
      if cid in job_submission_cids or cid in signed_cids or cid in pass_reports:
        failed_submission_cids.add(cid)
      owner.P(f"[PURGE_ALL_FORCE] Failed to delete CID {cid} ({job_id}): {exc}", color='r')
      errors.append({"job_id": job_id, "scope": "r1fs", "error": "purge_item_failed", "detail": type(exc).__name__})

  if failed_submission_cids:
    owner.P(
      f"[PURGE_ALL_FORCE] Retaining CStore rows for {job_id}; formal submission or pass-report CIDs require retry.",
      color='r',
    )
    return cids_deleted, cids_failed

  cfg_instance_id = owner.cfg_instance_id
  prefix = f"{job_id}:"
  report_rows_failed = False
  report_rows_tombstoned = set()
  forget_confirmed_hashes(job_id)

  for hkey in (
    f"{cfg_instance_id}:live",
    f"{cfg_instance_id}:triage",
    f"{cfg_instance_id}:triage:audit",
    f"{cfg_instance_id}:rulebook_review",
    f"{cfg_instance_id}:rulebook_review:audit",
    f"{cfg_instance_id}:rulebook_review:submissions",
    f"{cfg_instance_id}:report_signed",
    f"{cfg_instance_id}:report_hash",
  ):
    try:
      rows = owner.chainstore_hgetall(hkey=hkey)
    except Exception as exc:
      errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
      report_rows_failed = report_rows_failed or hkey.endswith((":report_signed", ":report_hash"))
      continue
    if not isinstance(rows, dict):
      if hkey.endswith((":report_signed", ":report_hash")):  # a failed read is no evidence the rows are gone
        errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": "unreadable"})
        report_rows_failed = True
      continue
    if hkey.endswith(":report_signed") and unlisted_signed_rows(rows, job_id, signed_cids):
      # A live row whose file was not collected (its getter failed at the listing): its pointer is the only one.
      errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": "uncollected_cid"})
      report_rows_failed = True
      continue
    signed_keys = [key for key in rows if isinstance(key, str) and key.startswith(prefix)]
    if hkey.endswith(":report_signed") and signed_keys:
      # Recorded before the tombstones, so a retry after a stop below counts them released (`unreleased_none_rows`).
      try:
        if progress_unread:
          raise RuntimeError("purge progress unreadable")
        marker = stored if isinstance(stored, dict) else {"cids": [], "deleted": []}
        if owner.chainstore_hset(hkey=progress_hkey, key=job_id,
                                 value={**marker, "erased": sorted({*(marker.get("erased") or ()), *signed_keys})}) is not True:
          raise RuntimeError("erased marker unconfirmed")
      except Exception as exc:
        errors.append({"job_id": job_id, "scope": progress_hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
        report_rows_failed = True
        continue
    for key in list(rows):
      if isinstance(key, str) and key.startswith(prefix):
        try:
          if hkey.endswith((":report_signed", ":report_hash")):
            report_rows_tombstoned.add((hkey, key))
          if owner.chainstore_hset(hkey=hkey, key=key, value=None) is not True and hkey.endswith((":report_signed", ":report_hash")):
            # An unconfirmed tombstone of a report row: the job record stays so the purge is retried.
            errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": "unconfirmed"})
            report_rows_failed = True
        except Exception as exc:
          errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
          report_rows_failed = report_rows_failed or hkey.endswith((":report_signed", ":report_hash"))

  if not report_rows_failed and report_rows_tombstoned and report_rows_readable(owner, job_id, report_rows_tombstoned) != "gone":
    # A tombstone `True` is local: a row that still reads back, or cannot be read, is not a delete.
    errors.append({"job_id": job_id, "scope": "report_rows", "error": "purge_item_failed", "detail": "tombstone_peer_unconfirmed"})
    report_rows_failed = True

  if report_rows_failed:
    return cids_deleted, cids_failed + 1

  # The progress row is the only pointer to a recorded child whose parent is gone: keep it until those
  # children are deleted, so a later purge-all can retry them.
  # An unconfirmed job tombstone keeps it too: its `erased` marker releases the tombstoned signed rows on the retry.
  for hkey in (cfg_instance_id,) if keep_progress else (cfg_instance_id, progress_hkey):
    try:
      if owner.chainstore_hset(hkey=hkey, key=job_id, value=None) is not True:
        errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": "unconfirmed"})
        if hkey == cfg_instance_id:  # a failed job: purge-all's sweeps keep its progress row
          return cids_deleted, cids_failed + 1
    except Exception as exc:
      errors.append({"job_id": job_id, "scope": hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
      if hkey == cfg_instance_id:
        return cids_deleted, cids_failed + 1

  owner.P(f"[PURGE_ALL_FORCE] Force-purged {job_id}: {cids_deleted}/{len(cids)} CIDs deleted.")
  return cids_deleted, cids_failed


def purge_all_jobs(owner, *, checked_jobs=None, snapshot_mode=None, ledger=None, tenant_id=None):
  """
  Purge every RedMesh job on this edge node: stop running jobs, delete all
  R1FS artifacts, tombstone CStore records, and sweep orphan rows in the
  live progress / triage / triage audit hashes. When all jobs purge cleanly,
  also clear integration status rows that point at now-deleted job activity.

  Records that cannot be parsed by the current schema (legacy structures)
  are force-tombstoned via :func:`_force_purge_job` with best-effort R1FS
  cleanup.

  Preserves the single-job partial-failure contract for parseable records:
  any job whose purge returned ``partial`` keeps its CStore rows intact so
  the operator can retry artifact deletion later.

  `tenant_id`: the tenant the purge was admitted for. Its host triage is deleted even when it has no job
  left (a single-job purge keeps host triage, so the last job can be gone while the records stay).
  """
  # The admitted enumeration when one was supplied (RM-026 I1b B9). This is what scopes a
  # Super-Tenant Admin's "purge everything" to their own tenant rather than the whole node.
  raw_jobs = (_job_repo(owner).list_jobs() or {}) if checked_jobs is None else checked_jobs
  # RM-026 I1b B9. Every sweep below must operate on an ALLOWLIST of the ids this call was admitted
  # to, never on "everything not known to have failed". `checked_jobs` scopes the per-job loop to
  # one tenant, and rows belonging to another tenant are therefore never enumerated, never marked
  # failed, and -- under the old exemption -- always deleted. A Super-Tenant Admin scoped to tenant
  # A could destroy tenant B's rows, job records and R1FS submission artifacts, reported as
  # `status: "success"` with the victims absent from `outcomes`.
  # `None` keeps the legacy whole-node behaviour for an internal caller.
  swept_ids = None if checked_jobs is None else {
    job_id for job_id in raw_jobs if isinstance(job_id, str)}

  def _in_scope(job_id):
    """A row may be swept only when this call was admitted to its job and that job did not fail."""
    if job_id in failed_job_ids:
      return False
    return swept_ids is None or job_id in swept_ids
  job_entries = [(jid, payload) for jid, payload in raw_jobs.items() if isinstance(jid, str) and isinstance(payload, dict)]

  jobs_total = len(job_entries)
  jobs_succeeded = 0
  jobs_failed = 0
  jobs_force_purged = 0
  cids_deleted = 0
  cids_failed = 0
  host_triage_failed = False
  failed_job_ids = set()
  errors = []
  # RM-026 I1b B9, owner decision: a mixed batch reports the partial, and the per-item outcome is
  # explicit and attributable -- never an aggregate count. The counters below stay for
  # compatibility, but after an irreversible delete the only question an operator has is *which*
  # jobs are gone, and a count cannot answer it.
  outcomes = []

  def _outcome(job_id, outcome, *, cids_deleted=0, cids_failed=0, message=""):
    row = {"job_id": job_id, "outcome": outcome,
           "cids_deleted": int(cids_deleted or 0), "cids_failed": int(cids_failed or 0)}
    if message:
      row["error"] = f"purge_{outcome}"
      row["detail"] = str(message)
    outcomes.append(row)

  for job_id, raw_payload in job_entries:
    raw_status = raw_payload.get("job_status")
    use_direct_purge = is_terminal_job_status(raw_status)
    try:
      if use_direct_purge:
        result = purge_job(owner, job_id, known_job=raw_payload)
      elif (record := _job_repo(owner).get_job(job_id)) is None:  # it was listed: the read failed, or it just went
        result = {"error_code": "job_running", "detail": "The job record could not be read; the job was not purged."}
      else:  # handed on: a second read could fail and answer "nothing to delete"
        result = stop_and_delete_job(owner, job_id, checked_job=record)
    except Exception as exc:
      if raw_status in JOB_STATUS_TRANSITIONS and not use_direct_purge:
        result = {"error_code": "job_running", "detail": type(exc).__name__}  # maybe not stopped: refused below
      else:
        owner.P(f"[PURGE_ALL] stop_and_delete_job({job_id}) raised: {exc}; falling back to force-purge.", color='y')
        errors.append({"job_id": job_id, "error": "purge_item_failed", "detail": type(exc).__name__})
        fc_deleted, fc_failed = _force_purge_job(owner, job_id, raw_payload, errors)
        cids_deleted += fc_deleted
        cids_failed += fc_failed
        jobs_failed += 1
        jobs_force_purged += 1
        if fc_failed:
          failed_job_ids.add(job_id)
        _outcome(job_id, "force_purged", cids_deleted=fc_deleted, cids_failed=fc_failed,
                 message=f"{type(exc).__name__}")
        continue

    if not isinstance(result, dict):
      errors.append({"job_id": job_id, "error": "purge_item_failed", "detail": f"unexpected non-dict response: {type(result).__name__}"})
      fc_deleted, fc_failed = _force_purge_job(owner, job_id, raw_payload, errors)
      cids_deleted += fc_deleted
      cids_failed += fc_failed
      jobs_failed += 1
      jobs_force_purged += 1
      if fc_failed:
        failed_job_ids.add(job_id)
      _outcome(job_id, "force_purged", cids_deleted=fc_deleted, cids_failed=fc_failed,
               message="unexpected purge response")
      continue

    if result.get("error_code") == "job_running" or result.get("error") == "unavailable":
      # Still running, or its stop was not stored: never force-purged. The operator retries.
      jobs_failed += 1
      failed_job_ids.add(job_id)
      message = result.get("detail")
      errors.append({"job_id": job_id, "error": "purge_item_failed", "detail": message})
      _outcome(job_id, "refused", message=message)
      continue

    status = result.get("status")
    cids_deleted += int(result.get("cids_deleted", 0) or 0)
    cids_failed += int(result.get("cids_failed", 0) or 0)

    item_deleted = int(result.get("cids_deleted", 0) or 0)
    item_failed = int(result.get("cids_failed", 0) or 0)
    if status == "success":
      jobs_succeeded += 1
      _outcome(job_id, "purged", cids_deleted=item_deleted, cids_failed=item_failed)
    elif status == "partial":
      jobs_failed += 1
      failed_job_ids.add(job_id)
      message = result.get("detail") or "purge returned status='partial'"
      errors.append({"job_id": job_id, "error": "purge_item_failed", "detail": message})
      # "retained", not "failed": a partial purge deliberately keeps the CStore rows so the
      # operator can retry artifact deletion, which is a different state from a force-wipe.
      _outcome(job_id, "retained", cids_deleted=item_deleted, cids_failed=item_failed,
               message=message)
    else:
      errors.append({
        "job_id": job_id,
        "error": "purge_item_failed", "detail": result.get("detail") or f"purge returned status={status!r}",
      })
      fc_deleted, fc_failed = _force_purge_job(owner, job_id, raw_payload, errors)
      cids_deleted += fc_deleted
      cids_failed += fc_failed
      jobs_failed += 1
      jobs_force_purged += 1
      if fc_failed:
        failed_job_ids.add(job_id)
      _outcome(job_id, "force_purged", cids_deleted=fc_deleted, cids_failed=fc_failed,
               message=f"purge returned status={status!r}")

  cfg_instance_id = owner.cfg_instance_id
  live_hkey = f"{cfg_instance_id}:live"
  triage_hkey = f"{cfg_instance_id}:triage"
  triage_audit_hkey = f"{cfg_instance_id}:triage:audit"
  rulebook_review_hkey = f"{cfg_instance_id}:rulebook_review"
  rulebook_review_audit_hkey = f"{cfg_instance_id}:rulebook_review:audit"
  rulebook_review_submissions_hkey = f"{cfg_instance_id}:rulebook_review:submissions"
  integrations_hkey = f"{cfg_instance_id}:integrations"

  def _job_id_from_compound_key(key):
    if not isinstance(key, str):
      return None
    return key.split(":", 1)[0]

  def _sweep_hash(hkey, expected_value_types):
    rows_deleted = 0
    rows = owner.chainstore_hgetall(hkey=hkey)
    if not isinstance(rows, dict):
      return rows_deleted
    for key, value in list(rows.items()):
      if not isinstance(key, str):
        continue
      if expected_value_types is not None and not isinstance(value, expected_value_types):
        continue
      job_id_prefix = _job_id_from_compound_key(key)
      # An unattributable row (no parsable job id) is swept only on a whole-node purge; under a
      # tenant scope it cannot be shown to belong to the admitted tenant, so it is left alone.
      if job_id_prefix:
        if not _in_scope(job_id_prefix):
          continue
      elif swept_ids is not None:
        continue
      try:
        owner.chainstore_hset(hkey=hkey, key=key, value=None)
        rows_deleted += 1
      except Exception as exc:
        owner.P(f"[PURGE_ALL] failed to tombstone {hkey}/{key}: {exc}", color='r')
        errors.append({"job_id": job_id_prefix or "", "scope": hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
    return rows_deleted

  def _host_triage_tenants():
    """Tenants whose host triage this call may delete: those of the admitted jobs' bindings and, for a
    whole-node purge only, every tenant the tenancy store names (their jobs may be gone while the records stay)."""
    tenants = {tenant_id} if isinstance(tenant_id, str) and tenant_id.strip() else set()
    for payload in raw_jobs.values():
      binding = payload.get("execution_binding") if isinstance(payload, dict) else None
      tenant = binding.get("tenant_id") if isinstance(binding, dict) else None
      if isinstance(tenant, str) and tenant.strip():
        tenants.add(tenant)
    namespace = tenancy_namespace(owner)
    if swept_ids is None and namespace is not None:
      tenancy_hkey = json.dumps(["redmesh", "tenancy", 1, namespace], separators=(",", ":"))
      try:
        rows = owner.chainstore_hgetall(hkey=tenancy_hkey)
      except Exception as exc:
        errors.append({"job_id": "", "scope": tenancy_hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
        rows = None
      for field, value in (rows.items() if isinstance(rows, dict) else ()):
        try:
          decoded = json.loads(field)
        except (TypeError, ValueError):
          continue
        if (value is not None and isinstance(decoded, list) and len(decoded) == 3 and decoded[0] == "tenant"
            and decoded[1] == namespace and isinstance(decoded[2], str)):
          tenants.add(decoded[2])
    return tenants

  def _sweep_host_triage():
    """Whole-purge only: host-scoped records are no job's, so a purge of jobs keeps them; this is the wipe.

    Skipped while any job failed to purge, as the integration status sweep is, so a retry finds them intact.
    """
    nonlocal host_triage_failed
    if jobs_failed or cids_failed:
      return
    from .triage import _unfinished_writes

    repo = _job_repo(owner)
    unfinished = _unfinished_writes(owner)
    for tenant in sorted(_host_triage_tenants()):
      try:
        hkeys = (repo.host_triage_hkey(tenant), repo.host_triage_audit_hkey(tenant))
      except ValueError:
        continue
      swept = True
      for hkey in hkeys:
        try:
          rows = owner.chainstore_hgetall(hkey=hkey)
          refused = [key for key, value in list((rows or {}).items())
                     if value is not None and owner.chainstore_hset(hkey=hkey, key=key, value=None) is not True]
          if refused:  # the store did not confirm the delete: the rows may still be readable
            swept = False
            errors.append({"job_id": "", "scope": hkey, "error": "purge_item_failed", "detail": "delete_not_confirmed"})
        except Exception as exc:
          swept = False
          errors.append({"job_id": "", "scope": hkey, "error": "purge_item_failed", "detail": type(exc).__name__})
      if not swept:
        host_triage_failed = True
      else:
        # This launcher's unfinished triage changes of the tenant go too, or a retry would write them back.
        for key in [key for key in list(unfinished) if key[0] == tenant]:  # a snapshot: other hosts' writes may add
          unfinished.pop(key, None)

  def _sweep_submission_hash():
    nonlocal cids_deleted, cids_failed

    from .rulebook_assessment import _submission_lock, list_rulebook_profiles

    try:
      initial_rows = owner.chainstore_hgetall(hkey=rulebook_review_submissions_hkey)
    except Exception as exc:
      cids_failed += 1
      failed_job_ids.update(raw_jobs)
      errors.append({
        "job_id": "",
        "scope": rulebook_review_submissions_hkey,
        "error": "purge_item_failed", "detail": type(exc).__name__,
      })
      return 0
    if not isinstance(initial_rows, dict):
      cids_failed += 1
      failed_job_ids.update(raw_jobs)
      errors.append({
        "job_id": "",
        "scope": rulebook_review_submissions_hkey,
        "error": "purge_item_failed", "detail": "unexpected non-dict submission registry",
      })
      return 0

    initial_keys = list(initial_rows)
    lock_targets = set()
    for key in initial_keys:
      job_id_prefix = _job_id_from_compound_key(key)
      if job_id_prefix and isinstance(key, str) and ":" in key:
        lock_targets.add((job_id_prefix, key.split(":", 1)[1]))
    profile_ids = {
      profile["profile_id"]
      for profile in list_rulebook_profiles()
      if isinstance(profile, dict) and isinstance(profile.get("profile_id"), str)
    }
    for failed_job_id in failed_job_ids:
      for profile_id in profile_ids:
        lock_targets.add((failed_job_id, profile_id))

    rows_deleted = 0
    deletion_results = {}
    artifacts = _artifact_repo(owner)
    with ExitStack() as stack:
      for lock_job_id, lock_profile_id in sorted(lock_targets):
        stack.enter_context(_submission_lock(owner, lock_job_id, lock_profile_id))
      try:
        rows = owner.chainstore_hgetall(hkey=rulebook_review_submissions_hkey)
      except Exception as exc:
        cids_failed += 1
        failed_job_ids.update(raw_jobs)
        errors.append({
          "job_id": "",
          "scope": rulebook_review_submissions_hkey,
          "error": "purge_item_failed", "detail": type(exc).__name__,
        })
        return 0
      if not isinstance(rows, dict):
        cids_failed += 1
        failed_job_ids.update(raw_jobs)
        errors.append({
          "job_id": "",
          "scope": rulebook_review_submissions_hkey,
          "error": "purge_item_failed", "detail": "unexpected non-dict submission registry",
        })
        return 0

      protected_cids = set()
      for failed_job_id in failed_job_ids:
        raw_failed_job = raw_jobs.get(failed_job_id)
        if isinstance(raw_failed_job, dict):
          protected_cids.update(_collect_cids_from_raw(raw_failed_job))
      for key, value in rows.items():
        # Protect the CIDs of every row this call may not sweep -- a failed job, and under a tenant
        # scope any row belonging to another tenant. Protecting only failures would delete an
        # artifact shared with a tenant whose rows were never enumerated.
        row_job_id = _job_id_from_compound_key(key)
        if not row_job_id or not _in_scope(row_job_id):
          protected_cids.update(_collect_rulebook_submission_cids(value))

      for key in initial_keys:
        value = rows.get(key)
        job_id_prefix = _job_id_from_compound_key(key)
        if not job_id_prefix or not _in_scope(job_id_prefix) or not isinstance(value, dict):
          continue
        row_cids = _collect_rulebook_submission_cids(value)
        shared_cids = row_cids & protected_cids
        if shared_cids:
          failed_job_ids.add(job_id_prefix)
          cids_failed += len(shared_cids)
          errors.append({
            "job_id": job_id_prefix,
            "scope": rulebook_review_submissions_hkey,
            "error": "purge_item_failed", "detail": f"retained orphan registry with shared CIDs: {sorted(shared_cids)}",
          })
          continue

        row_failed = False
        for cid in sorted(row_cids):
          success = deletion_results.get(cid)
          if success is None:
            try:
              success = artifacts.delete(cid, show_logs=True, raise_on_error=False, purge=True)
            except Exception as exc:
              success = False
              errors.append({
                "job_id": job_id_prefix,
                "scope": "r1fs",
                "error": "purge_item_failed", "detail": type(exc).__name__,
              })
            deletion_results[cid] = success
            if success:
              cids_deleted += 1
            else:
              cids_failed += 1
          if not success:
            row_failed = True
        if row_failed:
          failed_job_ids.add(job_id_prefix)
          errors.append({
            "job_id": job_id_prefix,
            "scope": rulebook_review_submissions_hkey,
            "error": "purge_item_failed", "detail": "orphan submission CID deletion was not acknowledged",
          })
          continue
        try:
          owner.chainstore_hset(hkey=rulebook_review_submissions_hkey, key=key, value=None)
          rows_deleted += 1
        except Exception as exc:
          errors.append({
            "job_id": job_id_prefix,
            "scope": rulebook_review_submissions_hkey,
            "error": "purge_item_failed", "detail": type(exc).__name__,
          })
    return rows_deleted

  _sweep_hash(live_hkey, dict)
  _sweep_hash(triage_hkey, dict)
  _sweep_hash(triage_audit_hkey, list)
  _sweep_host_triage()
  _sweep_hash(rulebook_review_hkey, dict)
  _sweep_hash(rulebook_review_audit_hkey, list)
  _sweep_hash(f"{cfg_instance_id}:purge_progress", dict)
  _sweep_submission_hash()
  integration_status_rows_deleted = 0
  if jobs_failed == 0 and cids_failed == 0:
    integration_status_rows_deleted = _sweep_hash(integrations_hkey, dict)

  status = "success" if jobs_failed == 0 and cids_failed == 0 and not host_triage_failed else "partial"

  owner._log_audit_event("all_data_purged", {
    "jobs_total": jobs_total,
    "jobs_succeeded": jobs_succeeded,
    "jobs_failed": jobs_failed,
    "jobs_force_purged": jobs_force_purged,
    "cids_deleted": cids_deleted,
    "cids_failed": cids_failed,
    "integration_status_rows_deleted": integration_status_rows_deleted,
  })
  owner.P(
    f"[PURGE_ALL] {jobs_succeeded}/{jobs_total} jobs purged "
    f"({jobs_force_purged} force-wiped), {cids_deleted} CIDs deleted, {cids_failed} CIDs failed, "
    f"{integration_status_rows_deleted} integration status rows deleted."
  )

  return {
    "status": status,
    **({"error_code": "purge_partial"} if status == "partial" else {}),
    "jobs_total": jobs_total,
    "jobs_succeeded": jobs_succeeded,
    "jobs_failed": jobs_failed,
    "jobs_force_purged": jobs_force_purged,
    "cids_deleted": cids_deleted,
    "cids_failed": cids_failed,
    "integration_status_rows_deleted": integration_status_rows_deleted,
    "outcomes": outcomes,
    "errors": errors,
  }


def stop_monitoring(owner, job_id: str, stop_type: str = "SOFT", *, checked_job=None, **kwargs):
  """RM-335 A2: one stop at a time per job. Under the `stop` lock the stored record, not the admitted snapshot, supplies
  `anchor_intents` and `job_status`, so a second stop from one snapshot keeps the first stop's intent and a stop after a
  stored `STOPPED` is refused as terminal. A failed re-read answers 503 before any side effect."""
  from .rulebook_assessment import _submission_lock

  with _submission_lock(owner, job_id, "stop"):
    if checked_job is not None:
      stored = _job_repo(owner).get_job(job_id)
      if not isinstance(stored, dict):
        return {"error": "unavailable", "detail": "Job record could not be read.", "status_code": 503}
      checked_job["anchor_intents"] = list(stored.get("anchor_intents") or [])
      checked_job["job_status"] = stored.get("job_status")
    return _stop_monitoring_locked(owner, job_id, stop_type, checked_job=checked_job, **kwargs)


def _stop_monitoring_locked(owner, job_id: str, stop_type: str = "SOFT", *, checked_job=None, ledger=None, system_meta=None,
                            stop_info=None):
  """
  Stop a job (any run mode with HARD stop, continuous-only for SOFT stop).

  `checked_job` is the admitted snapshot (RM-026 I1b B10). It is already normalized, so this does
  not re-read or re-normalize the record. `ledger` records the stop once it is persisted; an
  internal caller supplies neither and keeps the legacy behaviour. `system_meta` (RM-165 stop-all) makes
  the `stopped` event a system one carrying that meta (its `reason`). `stop_info` (RM-269 K) is `(reason, actor)` of
  a system stop (engagement end, stop-all); it defaults to the operator's.
  """
  if checked_job is None:
    raw_job_specs = _job_repo(owner).get_job(job_id)
    if not raw_job_specs:
      return {"error": "job_not_found", "detail": "Job not found", "job_id": job_id}
    _, job_specs = owner._normalize_job_record(job_id, raw_job_specs)
    if job_specs is None:
      return {"error": "job_not_found", "detail": "Job not found", "job_id": job_id}
  else:
    job_specs = checked_job
  stop_type = str(stop_type).upper()
  is_continuous = job_specs.get("run_mode") == RUN_MODE_CONTINUOUS_MONITORING
  # A job that already ended has nothing to stop. Refused with its own code (a monitor that stopped
  # on a worker failure is the live case); left to set_job_status it raised, and the effect seam
  # reported the invalid transition as `unavailable`, inviting a retry that can never succeed.
  if is_terminal_job_status(job_specs.get("job_status")):
    return {
      "error": "job_not_running",
      "detail": f"Job is already {job_specs.get('job_status')}.",
      "status_code": 409,
      "job_id": job_id,
      "job_status": job_specs.get("job_status"),
    }
  # Contract 4 before anything irreversible. An earlier revision checkpointed after the workers
  # were already cancelled and the SOC notified, which is too late to be a control.
  if ledger is not None:
    ledger.checkpoint()

  if stop_type != "HARD" and not is_continuous:
    return {"error": "soft_stop_unsupported", "detail": "SOFT stop is only supported for CONTINUOUS_MONITORING jobs", "job_id": job_id}

  passes_completed = job_specs.get("job_pass", 1)

  if stop_type == "HARD":
    if is_model_test_job(job_specs):
      selected_worker = selected_model_test_worker_addr(job_specs)
      if selected_worker:
        worker_entry = job_specs.setdefault("workers", {}).setdefault(selected_worker, {})
        worker_entry["cancel_requested"] = True
        worker_entry["error_class"] = MODEL_TEST_ERROR_CANCELED_BY_USER
        worker_entry["model_test_worker_status"] = "cancel_requested"
      job_specs["model_test_summary"] = {
        **dict(job_specs.get("model_test_summary") or {}),
        "overall_status": "cancel_requested",
        "error_class": MODEL_TEST_ERROR_CANCELED_BY_USER,
      }
      local_model_worker = getattr(owner, "model_test_jobs", {}).get(job_id)
      if local_model_worker:
        owner.P(f"Stopping model-test job {job_id} on local worker {selected_worker}.")
        local_model_worker.stop()
      set_job_status(job_specs, JOB_STATUS_SCHEDULED_FOR_STOP)
      owner._emit_timeline_event(job_specs, "cancel_requested", "Model test cancellation requested", actor_type=(stop_info or ("operator", "user"))[1])
    else:
      # RM-362: the threads stay in `scan_jobs`, so this node is confirmed by `_close_job` as every other node is.
      local_workers = owner.scan_jobs.get(job_id)
      for local_worker_id, job in (local_workers or {}).items():
        owner.P(f"Stopping job {job_id} on local worker {local_worker_id}.")
        cut_short(job, (stop_info or ("operator",))[0])
      _name_stored_report(owner, job_id, job_specs)

      worker_entry = (job_specs.get("workers") or {}).get(owner.ee_addr)
      if worker_entry is not None and not local_workers:  # no thread of this job here: nothing left to wait for
        worker_entry["finished"] = True

      job_specs["stop_info"] = build_stop_info(owner, job_specs, *(stop_info or ("operator", "user")))
      set_job_status(job_specs, JOB_STATUS_STOPPED)
      owner._emit_timeline_event(job_specs, "stopped", "Stop requested", actor_type="system" if system_meta else "user",
                                 meta=system_meta)
    owner.P(f"Hard stop for job {job_id} after {passes_completed} passes")
  else:
    set_job_status(job_specs, JOB_STATUS_SCHEDULED_FOR_STOP)
    owner._emit_timeline_event(job_specs, "scheduled_for_stop", "Stop scheduled", actor_type="user")
    owner.P(f"[CONTINUOUS] Soft stop scheduled for job {job_id} (will stop after current pass)")

  record_stopped(owner, job_specs, stop_type=stop_type, pass_nr=passes_completed)  # RM-341: intent only, the tick anchors it
  if not _store_stop(owner, job_id, job_specs, "stop_monitoring", announce=stop_type == "HARD"):
    return _stop_not_stored()
  if stop_type == "HARD":  # after the stop is stored: until then the marker may be all that names a report
    _delete_checkpoints(owner, job_id)
  if ledger is not None:
    # DELIVERED, not PERSISTED: by this point a HARD stop has already cancelled the workers and
    # emitted redmesh.job.stopped to the SOC. Reporting a merely persisted effect would invite a
    # retry that stops an already-stopped job and delivers a second stop event.
    ledger.record(EffectState.DELIVERED if stop_type == "HARD" else EffectState.PERSISTED)

  return {
    "job_status": job_specs["job_status"],
    "stop_type": stop_type,
    "job_id": job_id,
    "passes_completed": passes_completed,
    "pass_reports": job_specs.get("pass_reports", []),
  }
