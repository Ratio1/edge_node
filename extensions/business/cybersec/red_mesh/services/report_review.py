"""Report review: a per-pass verdict on a job's report (RM-088, contract 2.0.0).

RM-064 made the PDF's Final label require a reviewer. This is that reviewer: a
named account approves or rejects the report for the job's latest scan pass. A
pass without a verdict is `pending`. Approve is gated: where the job has a NIS2
readiness assessment, the NIS2 review for the same pass must be submitted
first, and every reason approve is refused is named (`approve_blocked`).

It mirrors the rulebook review's admission (the endpoints run through
`_read_operation` / `_review_operation`), server-derived actor, revision fence,
lock, audit row and audit event, and deliberately not its submission machinery:
no draft, no R1FS snapshot, no pending registry, no idempotency key. One row per
pass in its own chainstore hash, never on the job record and never in the archive.
Contract: `docs/resources/redmesh/contracts/report-review.md` (project-red-mesh).
"""
from __future__ import annotations

import base64
from dataclasses import replace

from ..models.report_review import (
  REPORT_REVIEW_CONTRACT_VERSION,
  ReportReviewAuditEntry,
  ReportReviewState,
)
from ..tenancy.administration import AdministrationDenied
from ..tenancy.effects import EffectState
from ..tenancy.identity import canonical_account_id
from ..tenancy.job_artifacts import checked_job_snapshot, validate_snapshot_mode
from .rulebook_assessment import (
  _job_repo,
  current_rulebook_submission,
  reviewable_job,
  _owner_time,
  _safe_text,
  _submission_lock,
  _utc_timestamp,
)
from .scan_guards import reject_model_test_for_scan_operation


_UNSET = object()
_LOCK_SCOPE = "report_review"

EVENT_APPROVED = "report_review_approved"
EVENT_REJECTED = "report_review_rejected"
EVENT_REVIEWED_UPLOADED = "report_review_file_uploaded"


def _error(code, job_id, message, *, retryable=False, **extra):
  return {
    "status": "error",
    "error": code,
    "job_id": job_id,
    "review_contract_version": REPORT_REVIEW_CONTRACT_VERSION,
    "detail": message,
    "retryable": retryable,
    **extra,
  }


def _latest_pass_nr(job_specs):
  """The newest completed pass on the job record; 1 when nothing says otherwise.

  Read from the record rather than the archive so a read never opens an
  artifact. A finalized record is the pruned `CStoreJobFinalized`, which
  carries `pass_count` and no `pass_reports`; `pass_reports` is read for a
  record that still has them. Today nothing takes a FINALIZED job back to
  RUNNING, so on a real job this value is frozen and a newer pass only appears
  once a re-run path exists (contract §State model).
  """
  numbers = []
  for entry in job_specs.get("pass_reports") or []:
    if isinstance(entry, dict):
      try:
        numbers.append(int(entry.get("pass_nr")))
      except (TypeError, ValueError):
        continue
  if numbers:
    return max(numbers)
  try:
    value = int(job_specs.get("pass_count"))
  except (TypeError, ValueError):
    return 1
  return value if value > 0 else 1


def _validated_expected_revision(value, job_id):
  message = "expected_review_revision must be a non-negative integer."
  if value is None:
    return None, _error("review_revision_conflict", job_id, "expected_review_revision is required.")
  try:
    revision = int(value)
  except (TypeError, ValueError):
    return None, _error("review_revision_conflict", job_id, message)
  if revision < 0:
    return None, _error("review_revision_conflict", job_id, message)
  return revision, None


def approve_blocked_reasons(owner, job_id, job_specs, nis2=_UNSET):
  """Every reason the latest pass cannot be approved; empty means approvable (contract §Approve gate).

  `nis2` is `current_rulebook_submission`'s answer when the caller already has it.
  """
  if not reviewable_job(job_specs):
    return [{"code": "job_not_finalized", "detail": {"job_status": job_specs.get("job_status")}}]
  if nis2 is _UNSET:
    nis2 = current_rulebook_submission(owner, job_id, job_specs)
  if nis2 is None:
    return []
  latest = _latest_pass_nr(job_specs)
  submission = nis2["submission"]
  if submission is None:
    return [{"code": "nis2_review_not_submitted",
             "detail": {"profile_id": nis2["profile_id"], "pass_nr": latest}}]
  if submission["pass_nr"] < latest:
    return [{"code": "nis2_submission_stale",
             "detail": {"profile_id": nis2["profile_id"], "submitted_pass_nr": submission["pass_nr"],
                        "latest_pass_nr": latest}}]
  return []


def _reopened(review, nis2, blocked):
  """Why an approval no longer counts, or None (owner decision, RM-088).

  An approval rests on the NIS2 submission that was current when it was given.
  When NIS2 is in play and the gate now blocks, or the current submission is not
  the one recorded, the approval is reopened: a derived state, never stored.
  Rejections are not NIS2-gated and are never reopened.
  """
  if review is None or review.state != "approved" or nis2 is None:
    return None
  recorded = review.nis2_submission_ref or None
  current = nis2["submission"]
  if (
    not blocked and current and recorded
    and current["revision"] == recorded["revision"] and current["cid"] == recorded["cid"]
  ):
    return None
  return {
    "review": _public(review),
    "code": "nis2_review_changed",
    "detail": {
      "approved_submission_revision": recorded["revision"] if recorded else None,
      "current_submission_revision": current["revision"] if current else None,
    },
  }


def _effective(owner, job_id, job_specs, review):
  """`(review_status, approve_blocked, reopened)` for the latest pass's row."""
  finalized = reviewable_job(job_specs)
  nis2 = current_rulebook_submission(owner, job_id, job_specs) if finalized else None
  blocked = approve_blocked_reasons(owner, job_id, job_specs, nis2)
  reopened = _reopened(review, nis2, blocked)
  if reopened is not None:
    status = "reopened"
  elif review is not None:
    status = review.state
  else:
    status = "pending" if finalized else None
  return status, blocked, reopened


# The response shape of a decision row: the storage copies (`attest_owed`, `tenant_id`, `launcher`, `item_type`) stay on the node.
_PUBLIC_FIELDS = ("job_id", "pass_nr", "state", "review_revision", "reviewer", "note", "decided_at", "nis2_submission_ref",
                  "contract_version", "reviewer_name", "reviewer_signature", "reviewer_org", "self_approved")


def _public(review):
  row = review.to_dict()
  return {key: row[key] for key in _PUBLIC_FIELDS if key in row}


def _reviewed_document(review):
  """`{"reviewedDocument": {...}}` when the stored decision carries the reviewer's signed PDF, else nothing (never the CID)."""
  if review is None or not review.reviewed_sha256:
    return {}
  return {"reviewedDocument": {"sha256": review.reviewed_sha256, "filename": review.reviewed_filename,
                               "size": review.reviewed_size, "uploadedAt": review.reviewed_at}}


def _view(owner, job_id, job_specs, rows):
  """The one read shape: the latest pass's verdict, the gate, and earlier passes as history."""
  latest_pass_nr = _latest_pass_nr(job_specs)
  review = rows.get(latest_pass_nr)
  review_status, blocked, reopened = _effective(owner, job_id, job_specs, review)
  return {
    "status": "ok",
    "job_id": job_id,
    "review_contract_version": REPORT_REVIEW_CONTRACT_VERSION,
    "review_status": review_status,
    **_reviewed_document(review),
    "latest_pass_nr": latest_pass_nr,
    # A reopened approval is shown under `reopened`, not as the verdict; the
    # fence still follows the stored row's revision.
    "review": _public(review) if review is not None and reopened is None else None,
    "review_revision": review.review_revision if review is not None else 0,
    "can_approve": not blocked,
    "approve_blocked": blocked,
    "reopened": reopened,
    "history": [_public(rows[nr]) for nr in sorted(rows, reverse=True) if nr != latest_pass_nr],
  }


def _job_for(owner, job_id, checked_job, snapshot_mode, *, checked_raise):
  """The job record, from the admitted snapshot when the caller was admitted."""
  checked = checked_job is not _UNSET
  validate_snapshot_mode(snapshot_mode, snapshot_supplied=checked)
  job_specs = (checked_job_snapshot(checked_job, job_id, snapshot_mode=snapshot_mode)
               if checked else owner._get_job_from_cstore(job_id))
  if not isinstance(job_specs, dict):
    return None, _error("job_not_found", job_id, "Job not found.")
  unsupported = reject_model_test_for_scan_operation(job_specs, job_id, _LOCK_SCOPE)
  if unsupported:
    if checked and checked_raise:
      raise AdministrationDenied(400, "unsupported_job_type")
    return None, {**unsupported, "error": "model_test_not_supported"}
  return job_specs, None


def _attestation_unavailable(job_id):
  return {**_error("attestation_unavailable", job_id, "The attestation state could not be read. Retry.", retryable=True),
          "success": False, "status_code": 503}


def _anchor_copy(owner, repo, job_id, job_specs):
  """R1 kind 13: the verdict's anchor context, copied onto the decision row so its anchor needs no job record.

  `attest_owed` is True on a `launched` intent in the record, or on the launch row in a successful listing of the
  outbox; False only when that listing lacks it (or there is no key or tenant). None when the listing failed or the
  launch field reads None: nothing proves absence, so the caller answers 503."""
  from ..attestation_v2 import scan_events  # lazy: scan_events imports the services package
  from ..attestation_v2.outbox import attestation_secret
  copy = {"tenant_id": scan_events._tenant_id(job_specs), "launcher": job_specs.get("launcher") or None,
          "item_type": scan_events.item_type(job_specs)}
  if attestation_secret(owner) is None or copy["tenant_id"] is None:
    return {**copy, "attest_owed": False}
  if any(isinstance(intent, dict) and intent.get("event_type") == "launched"
         for intent in job_specs.get("anchor_intents") or []):
    return {**copy, "attest_owed": True}
  listing = owner.chainstore_hgetall(hkey=repo.attest_hkey())
  field = repo.attest_field(copy["tenant_id"], f"scan:{job_id}:launched")
  if not isinstance(listing, dict) or (field in listing and listing[field] is None):
    return None
  return {**copy, "attest_owed": field in listing}


def _replayed(owner, repo, job_id, job_specs, rows, review):
  """G11: a replay or a retry of the request that wrote `review` re-puts that row and its audit entry, confirmed,
  so a crash between the two is repaired before the caller is told it landed."""
  repo.put_report_review(review)
  _append_audit(repo, review, _event_for(review.state), review.decided_at)
  result = _view(owner, job_id, job_specs, rows)
  result["idempotent_replay"] = True
  return result


def _unsupported(job_id):
  return _error("review_contract_unsupported", job_id,
                "Report review contract version is not supported by this backend.")


def get_report_review(owner, job_id, *, checked_job=_UNSET, snapshot_mode="tenant_bound"):
  job_specs, err = _job_for(owner, job_id, checked_job, snapshot_mode, checked_raise=True)
  if err:
    return err
  try:
    rows = _job_repo(owner).list_job_report_review_models(job_id, _latest_pass_nr(job_specs))
  except ValueError:
    if checked_job is not _UNSET:
      # `_read_operation` does not project through `_public_review_result`, so
      # a dict with an `error` key would be collapsed by the read guard; the
      # rulebook read raises the same denial here.
      raise AdministrationDenied(503, "review_contract_unsupported")
    return _unsupported(job_id)
  return _view(owner, job_id, job_specs, rows)


def _admit_mutation(owner, job_id, expected_review_revision, actor, checked_job, snapshot_mode):
  expected, err = _validated_expected_revision(expected_review_revision, job_id)
  if err:
    return None, None, None, err
  # The actor is the admitted account id, already canonical; validating it
  # rather than passing it through `_safe_text` keeps an id that happens to
  # look like an IP or a token (`10.0.0.1`, 32 hex chars) from being stored as
  # a pseudonym and printed as such in C.5.
  signer = canonical_account_id(actor)
  if not signer:
    return None, None, None, _error("invalid_review_actor", job_id,
                                    "A server-derived review actor is required.")
  job_specs, err = _job_for(owner, job_id, checked_job, snapshot_mode, checked_raise=False)
  if err:
    return None, None, None, err
  if not reviewable_job(job_specs):
    return None, None, None, _error("job_not_finalized", job_id,
                                    "Only a finalized job's report can be reviewed.",
                                    job_status=job_specs.get("job_status"))
  return expected, signer, job_specs, None


def _append_audit(repo, state, event_type, timestamp):
  repo.append_report_review_audit(ReportReviewAuditEntry(
    job_id=state.job_id,
    event_type=event_type,
    state=state.state,
    reviewer=state.reviewer,
    note=state.note,
    review_revision=state.review_revision,
    pass_nr=state.pass_nr,
    timestamp=timestamp,
  ))


def _event_for(verdict):
  return EVENT_APPROVED if verdict == "approved" else EVENT_REJECTED


def _write(owner, repo, state, event_type, ledger):
  if ledger is not None:
    # Revalidate right before the write, then record it: the put and the audit
    # append are not atomic, so a failure between them must never read "no trace".
    ledger.checkpoint()
  payload = repo.put_report_review(state)
  if ledger is not None:
    ledger.record(EffectState.PERSISTED)
  _append_audit(repo, state, event_type, _utc_timestamp(_owner_time(owner)))
  if hasattr(owner, "_log_audit_event"):
    owner._log_audit_event(event_type, {
      "job_id": state.job_id,
      "state": state.state,
      "review_revision": state.review_revision,
      "pass_nr": state.pass_nr,
    })
  return payload


def _decide(owner, job_id, verdict, *, expected_review_revision, note, actor,
            checked_job, snapshot_mode, ledger, reviewer, reviewed=None, documents=None):
  """Write `verdict` for the latest pass under the fence; shared by approve and reject.

  `reviewer` is the actor's profile as of now (`{full_name, signature, organization}`, the plugin
  reads it). Required: an empty `full_name` refuses with `reviewer_profile_incomplete` and the row
  stores it as the snapshot, with `self_approved`. `None` (tests only) skips the gate and the
  snapshot: the row reads as one written before RM-155.

  `reviewed` (RM-345, optional): the reviewer's validated signed PDF (a `ValidatedDocument`); it is filed in R1FS through
  `documents` and the row keeps its pointer. A replay of an earlier request writes nothing, so it files nothing."""
  hmac_secret = str(getattr(owner, "cfg_instance_id", "") or "redmesh-report-review")
  safe_note = _safe_text(note or "", hmac_secret=hmac_secret, max_len=1000).strip()
  if verdict == "rejected" and not safe_note:
    return _error("note_required", job_id, "A rejection needs a note saying why.")
  expected, signer, job_specs, err = _admit_mutation(
    owner, job_id, expected_review_revision, actor, checked_job, snapshot_mode)
  if err:
    return err
  if reviewer is not None and not reviewer.get("full_name"):
    return _error("reviewer_profile_incomplete", job_id,
                  "Save your full name in your profile before approving or rejecting a report.")
  from .control import _foreign_launcher_error  # local: control imports report_upload, which imports this module
  foreign = _foreign_launcher_error(owner, job_id, job_specs, "decide")  # R10: only the launcher writes a job's verdicts
  if foreign:
    return foreign
  from ..attestation_v2.scan_events import settle_verdicts  # lazy: scan_events imports the services package
  with _submission_lock(owner, job_id, _LOCK_SCOPE):
    repo = _job_repo(owner)
    fresh = owner._get_job_from_cstore(job_id)
    if fresh is None:  # a purge (it holds this lock, PURGE-1) deleted the job meanwhile
      return _error("job_not_found", job_id, "Job not found.")
    latest = _latest_pass_nr(job_specs)
    try:
      rows = repo.list_job_report_review_models(job_id, latest)
    except ValueError:
      return _unsupported(job_id)
    review = rows.get(latest)
    if review is None:  # A3: revision 0 only when a successful listing lacks the row
      listed = owner.chainstore_hgetall(hkey=repo._report_review_hkey)
      if not isinstance(listed, dict) or repo.report_review_key(job_id, latest) in listed:
        return _attestation_unavailable(job_id)
    current = review.review_revision if review is not None else 0
    if (review is not None and expected == current - 1 and review.reviewer == signer and review.state == verdict
        and review.note == safe_note):
      return _replayed(owner, repo, job_id, job_specs, rows, review)  # the original request, retried
    if expected != current:
      return _error("review_revision_conflict", job_id,
                    "The report review changed. Reload before deciding.",
                    current_review_revision=current)
    submission_ref = ""
    reopened = None
    if verdict == "approved":
      nis2 = current_rulebook_submission(owner, job_id, job_specs)
      blocked = approve_blocked_reasons(owner, job_id, job_specs, nis2)
      if blocked:
        return _error("approve_blocked", job_id, "The report cannot be approved yet.",
                      approve_blocked=blocked)
      if nis2 is not None:
        submission_ref = {"profile_id": nis2["profile_id"], "revision": nis2["submission"]["revision"],
                          "cid": nis2["submission"]["cid"]}
      reopened = _reopened(review, nis2, blocked)
    # Approving a reopened approval writes a fresh one against the current submission.
    if review is not None and review.state == verdict and reopened is None:
      return _replayed(owner, repo, job_id, job_specs, rows, review)
    copy = _anchor_copy(owner, repo, job_id, fresh if isinstance(fresh, dict) else job_specs)
    if copy is None:
      return _attestation_unavailable(job_id)
    # R2: row N is overwritten by N+1 only after N's anchor passes R3 (the row is its only source).
    if review is not None and settle_verdicts(owner, [review]):
      return _attestation_unavailable(job_id)
    decided_at = _utc_timestamp(_owner_time(owner))
    file = ({**_file_reviewed(documents, reviewed, job_id, latest, decided_at), "reviewed_on_verdict": True}
            if reviewed is not None else {})
    state = ReportReviewState(
      job_id=job_id,
      pass_nr=latest,
      state=verdict,
      review_revision=current + 1,
      reviewer=signer,
      note=safe_note,
      decided_at=decided_at,
      nis2_submission_ref=submission_ref,
      **_snapshot(reviewer, signer, job_specs),
      **copy,
      **file,
    )
    # simplicity: a write that fails may have landed, so its file is kept (an orphan pin at worst); revisit when a failed write reports its outcome.
    _write(owner, repo, state, _event_for(verdict), ledger)
    if review is not None and review.reviewed_cid and review.reviewed_cid != state.reviewed_cid:
      _drop_file(documents, review.reviewed_cid)  # the overwritten decision's file: nothing names it now
    rows[latest] = state
    return _view(owner, job_id, job_specs, rows)


def _file_reviewed(documents, document, job_id, pass_nr, decided_at):
  """File the reviewer's signed PDF in R1FS; the row fields that name it."""
  cid = documents.put({"kind": "redmesh_reviewed_report", "job_id": job_id, "pass_nr": pass_nr,
                       "sha256": document.sha256_hex, "filename": document.filename, "mime": document.mime,
                       "size_bytes": document.size_bytes, "content_b64": base64.b64encode(document.raw).decode("ascii")})
  return {"reviewed_cid": cid, "reviewed_sha256": document.sha256_hex, "reviewed_filename": document.filename,
          "reviewed_size": document.size_bytes, "reviewed_at": decided_at}


def upload_reviewed_report(owner, job_id, document, *, expected_review_revision=None, actor="", checked_job=_UNSET,
                           snapshot_mode="tenant_bound", ledger=None, documents):
  """RM-345: attach the reviewer's signed PDF (a validated document) to the latest pass's verdict, after it.

  Refused with `review_required` while the pass has no verdict. A second upload replaces the first (the latest wins;
  the earlier file is unpinned, its anchor stays); the same bytes again is a replay. The file anchors as its own row
  (`scan_events.anchor_reviewed`, swept like a verdict). `expected_review_revision` is optional: given, it must be
  the decision's current revision."""
  expected, signer, job_specs, err = _admit_mutation(
    owner, job_id, 0 if expected_review_revision is None else expected_review_revision, actor, checked_job, snapshot_mode)
  if err:
    return err
  from .control import _foreign_launcher_error  # local: control imports report_upload, which imports this module
  foreign = _foreign_launcher_error(owner, job_id, job_specs, "decide")
  if foreign:
    return foreign
  from ..attestation_v2.scan_events import settle_verdicts  # lazy: scan_events imports the services package
  with _submission_lock(owner, job_id, _LOCK_SCOPE):
    repo = _job_repo(owner)
    if owner._get_job_from_cstore(job_id) is None:  # a purge (it holds this lock) deleted the job meanwhile
      return _error("job_not_found", job_id, "Job not found.")
    latest = _latest_pass_nr(job_specs)
    try:
      rows = repo.list_job_report_review_models(job_id, latest)
    except ValueError:
      return _unsupported(job_id)
    review = rows.get(latest)
    if review is None:
      listed = owner.chainstore_hgetall(hkey=repo._report_review_hkey)
      if not isinstance(listed, dict) or repo.report_review_key(job_id, latest) in listed:
        return _attestation_unavailable(job_id)
      return _error("review_required", job_id, "The report needs a verdict before the reviewed PDF is uploaded.")
    if expected_review_revision is not None and expected != review.review_revision:
      return _error("review_revision_conflict", job_id, "The report review changed. Reload before uploading.",
                    current_review_revision=review.review_revision)
    if review.reviewed_sha256 == document.sha256_hex:
      result = _view(owner, job_id, job_specs, rows)
      result["idempotent_replay"] = True
      return result
    if settle_verdicts(owner, [review]):  # the file it replaces keeps its anchor: written before the row moves on
      return _attestation_unavailable(job_id)
    state = replace(review, **_file_reviewed(documents, document, job_id, latest, _utc_timestamp(_owner_time(owner))),
                    reviewed_on_verdict=False)
    _write(owner, repo, state, EVENT_REVIEWED_UPLOADED, ledger)
    _drop_file(documents, review.reviewed_cid)
    rows[latest] = state
    return _view(owner, job_id, job_specs, rows)


def _drop_file(documents, cid):
  if documents is None or not cid:
    return
  try:
    documents.delete(cid)
  except Exception:  # noqa: BLE001 - best effort: the decision stands
    pass


def _snapshot(reviewer, signer, job_specs):
  """The row's reviewer fields: the profile as of this decision, and whether the signer launched the scan."""
  if reviewer is None:
    return {}
  binding = job_specs.get("execution_binding")
  launcher = binding.get("actor_id") if isinstance(binding, dict) else None
  return {"reviewer_name": reviewer["full_name"], "reviewer_signature": reviewer["signature"],
          "reviewer_org": reviewer["organization"], "self_approved": launcher == signer}


def approve_report(owner, job_id, *, expected_review_revision=None, note="", actor="",
                   checked_job=_UNSET, snapshot_mode="tenant_bound", ledger=None, reviewer,
                   reviewed=None, documents=None):
  """Approve the report for the latest pass. Refused with `approve_blocked` while the gate says no.

  An approve over an existing approval at the current revision is a replay and
  writes nothing.
  """
  return _decide(owner, job_id, "approved", expected_review_revision=expected_review_revision,
                 note=note, actor=actor, checked_job=checked_job, snapshot_mode=snapshot_mode,
                 ledger=ledger, reviewer=reviewer, reviewed=reviewed, documents=documents)


def reject_report(owner, job_id, *, expected_review_revision=None, note="", actor="",
                  checked_job=_UNSET, snapshot_mode="tenant_bound", ledger=None, reviewer,
                  reviewed=None, documents=None):
  """Reject the report for the latest pass; the note saying why is required."""
  return _decide(owner, job_id, "rejected", expected_review_revision=expected_review_revision,
                 note=note, actor=actor, checked_job=checked_job, snapshot_mode=snapshot_mode,
                 ledger=ledger, reviewer=reviewer, reviewed=reviewed, documents=documents)


def review_summaries(owner, jobs):
  """`{job_id: summary | None}` for the jobs list: one keyed read per listed job.

  Keyed reads, not a hash enumeration: a tenant-scoped list must only touch
  the rows of the jobs it was admitted to. An approved row also reads its NIS2
  basis (keyed) so the list shows `reopened` exactly when the job page does.

  A finalized scan job gets `{review_status, pass_nr, reviewer, decided_at}` for
  its latest pass; anything else (not finalized, model test) gets `None`. An
  unreadable row lists as `pending` rather than failing the whole list.
  """
  repo = _job_repo(owner)
  summaries = {}
  for job_id, job_specs in jobs.items():
    if (
      not isinstance(job_specs, dict)
      or not reviewable_job(job_specs)
      or reject_model_test_for_scan_operation(job_specs, job_id, _LOCK_SCOPE)
    ):
      summaries[job_id] = None
      continue
    latest = _latest_pass_nr(job_specs)
    summary = {"review_status": "pending", "pass_nr": latest, "reviewer": "", "decided_at": "", "reviewed": False,
               "reviewedAt": ""}
    try:
      review = repo.get_report_review_model(job_id, latest)
    except ValueError:
      review = None
    if review is not None:
      status = review.state
      if status == "approved":
        # Only an approval can be reopened; its NIS2 basis is two more keyed reads.
        status, _, _ = _effective(owner, job_id, job_specs, review)
      summary.update(review_status=status, reviewer=review.reviewer, decided_at=review.decided_at,
                     reviewed=bool(review.reviewed_sha256), reviewedAt=review.reviewed_at or "")  # RM-345: the reviewer's signed PDF is in
    summaries[job_id] = summary
  return summaries
