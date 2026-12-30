"""RM-340: the signed assessment report. A reviewer downloads the report, signs it offline and uploads it back.

Download hashes (`record_report_hash`): the browser reports the SHA-256 of every plain report it
generated; the index maps it to job and pass. Upload (`check_upload`, `store_signed_report`): the
file must pass the RM-338 signature check; job and pass then come from the file itself, never from the
caller, in this order (all sources are read, any two that disagree refuse `report_identity_conflict`):
  1. `generated_hash`: the original revision (the bytes up to a `%%EOF`) matches a recorded hash;
  2. `metadata`: the `RedMesh*` Info/XMP keys of the original revision;
  3. `printed_id`: the footer line `RedMesh report <job> · pass <n>` on the first pages.
The cover QR is never an identity source: a redacted copy keeps its `?pass=`.
Each accepted upload is the next revision of its pass, stored in R1FS and never returned by CID.
Design: `docs/resources/redmesh/design/findings/report-review.md`.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import re
import subprocess
import threading
import time
from pathlib import Path

from ..attestation_v2 import anchor_event
from ..attestation_v2.body import link_hash
from ..attestation_v2.outbox import MISMATCH, attestation_secret, content_mismatch, known_anchor
from .authorization_upload import AuthorizationUploadError, validate_document
from .pdf_signature import MAX_PDF_BYTES, NOT_PDF, SignatureRefused, log_refusal, verify_signed_document
from .report_review import _job_for, _latest_pass_nr
from .rulebook_assessment import _job_repo, _owner_time, _submission_lock, _utc_timestamp, reviewable_job
from ..report_identify import DEADLINE_SECONDS, PYPDF_STREAM_CAP, _Refused, _candidates, _metadata_pair, _printed_pairs, _pypdf_limits, run_child  # noqa: F401  (the tests read the last four here)
from ..tenancy.effects import EffectState
from ..tenancy.identity import canonical_account_id

HASH_LIMIT = 50  # recorded hashes per pass
SWEEP_LIMIT = 20  # pending revisions anchored per sweep
LIST_SWEEP_LIMIT = 1  # a list waits on at most one anchor (peer timeouts add up; Navigator aborts at 120 s); the next list takes the next
KIND = "redmesh_signed_report"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ANCHORING = set()  # revision keys being anchored by this process; a second anchor of one skips
_SETTLED = {}  # revision guard -> the `queued` status this process wrote and saw confirmed; any other `queued` row is due again (a restart empties this)
_ANCHORING_GUARD = threading.Lock()  # guards both sets; cleared per job on purge
_CONFIRMED_HASHES = set()  # (hkey, key, sha256) of hash rows whose write was confirmed. simplicity: per process; a restart writes a known hash once more; revisit when RM-344 moves writes to the drain
_UNCONFIRMED_ROWS = {}  # (hkey, key) -> revision row this process wrote and the peers did not confirm. simplicity: per process; after a restart a retry reports the local row
_UNREGISTERED = set()  # (hkey, key, sha256) whose registration answered 503 here: never attributed until a registration is confirmed
_CHILD = Path(__file__).parents[1] / "report_identify.py"  # a script path, replaced in tests; red_mesh has no package init


_STATUS = {"report_job_unknown": 404, "report_pass_unknown": 404, "report_not_found": 404, "report_file_unavailable": 503,
           "report_identity_conflict": 409, "report_job_mismatch": 409, "report_hash_conflict": 409,
           "report_hash_limit": 409, "report_request_id_conflict": 409, "job_not_finalized": 409, "too_large": 413}


def refusal(code, status=None):
  """The typed denial the framework passes through: `{"success": False, "error", "status_code"}`."""
  return {"success": False, "error": code, "status_code": status or _STATUS.get(code, 400)}


def _hkeys(owner):
  return f"{owner.cfg_instance_id}:report_hash", f"{owner.cfg_instance_id}:report_signed"


def _pass_known(job_specs, pass_nr):
  return isinstance(pass_nr, int) and not isinstance(pass_nr, bool) and 1 <= pass_nr <= _latest_pass_nr(job_specs)


# -- download hashes ---------------------------------------------------------------------------

def _confirmed_hashes(owner, hkey, key, entries, wanted, timeout=None):
  """The subset of `wanted` hashes of this row that is confirmed: seen so by this process, else the row is written once
  more (the write is idempotent, one attempt; `timeout` seconds when given bound the row-lock wait and the write
  together) and the answer is the confirmation.
  Confirmation is per hash: a sibling hash that is unconfirmed does not hide a confirmed one. A hash whose
  registration answered 503 in this process is never confirmed here: the caller was told it did not register, and
  `_UNREGISTERED` is read under the lock that registration holds. A restart empties both sets."""
  def split():
    live = {sha for sha in wanted if (hkey, str(key), sha) not in _UNREGISTERED}
    return live, {sha for sha in live if (hkey, str(key), sha) in _CONFIRMED_HASHES}
  live, settled = split()
  if settled == live:
    return settled
  job_id = str(key).rpartition(":")[0]
  lock = _submission_lock(owner, job_id, "report_hash")
  deadline = None if timeout is None else time.monotonic() + timeout
  with contextlib.ExitStack() as held:
    if timeout is None:
      held.enter_context(lock)
    elif timeout > 0 and lock.acquire(timeout=timeout):  # a busy lock inside a bounded call: the row stays unconfirmed
      held.callback(lock.release)
    else:
      return settled
    live, settled = split()  # read again: a registration that failed while this waited is now known
    if settled == live:
      return settled
    # The purge holds this lock: read again, so a job or row purged since the caller's read is not written back.
    current = owner.chainstore_hget(hkey=hkey, key=key)
    if not isinstance(owner._get_job_from_cstore(job_id), dict) or current != entries:
      return settled
    if deadline is not None and deadline - time.monotonic() <= 0:
      return settled
    limits = {} if deadline is None else {"timeout": deadline - time.monotonic(), "max_retries": 0}
    if owner.chainstore_hset(hkey=hkey, key=key, value=entries, **limits) is not True:
      return settled
    _CONFIRMED_HASHES.update((hkey, str(key), entry.get("sha256")) for entry in entries
                             if isinstance(entry, dict) and (hkey, str(key), entry.get("sha256")) not in _UNREGISTERED)
  return live


def hash_index(owner, tenant_id, raw=None):
  """`{sha256: (job_id, pass_nr)}` of this tenant's recorded hashes, no peer wait. With `raw` (an upload), only the
  hashes of that file's `%%EOF` candidates, and never one whose registration answered 503 in this process: it neither
  attributes nor vetoes. A hash found here is attributed only after `_matched_download` confirms it.

  simplicity: one hgetall per upload or record; revisit when recorded passes pass a few thousand."""
  hkey = _hkeys(owner)[0]
  rows = owner.chainstore_hgetall(hkey=hkey) or {}
  index = {}
  wanted = None if raw is None else {hashlib.sha256(raw[:stop]).hexdigest() for stop in _candidates(raw)}
  for key, entries in rows.items():
    job_id, _, pass_nr = str(key).rpartition(":")
    if not isinstance(entries, list) or not pass_nr.isdigit():
      continue
    index.update({entry.get("sha256"): (job_id, int(pass_nr)) for entry in entries if isinstance(entry, dict)
                  and entry.get("tenant_id") == tenant_id and (wanted is None or entry.get("sha256") in wanted)
                  and (raw is None or (hkey, str(key), entry.get("sha256")) not in _UNREGISTERED)})
  return index


def record_report_hash(owner, job_id, pass_nr, sha256, *, checked_job, actor, tenant_id):
  """Record the browser-reported hash of a downloaded plain report. `{"recorded": True}` or a typed refusal."""
  if not isinstance(sha256, str) or not _SHA256.match(sha256) or isinstance(pass_nr, bool) or not isinstance(pass_nr, int):
    return refusal("report_hash_invalid")
  job_specs, refused = _job_for(owner, job_id, checked_job, "tenant_bound", checked_raise=False)
  if refused:
    return refusal(refused["error"])
  if not _pass_known(job_specs, pass_nr):
    return refusal("report_pass_unknown")
  with _submission_lock(owner, job_id, "report_hash"):
    # The purge holds this lock too: a job purged since admission must not get a hash row.
    if not isinstance(owner._get_job_from_cstore(job_id), dict):
      return refusal("report_job_unknown")
    hkey, key = _hkeys(owner)[0], f"{job_id}:{pass_nr}"
    entries = owner.chainstore_hget(hkey=hkey, key=key)
    entries = list(entries) if isinstance(entries, list) else []
    known = hash_index(owner, tenant_id).get(sha256)
    if known not in (None, (job_id, pass_nr)):
      return refusal("report_hash_conflict")
    if known is None:
      if len(entries) >= HASH_LIMIT:
        return refusal("report_hash_limit")
      entries.append({"sha256": sha256, "tenant_id": tenant_id, "actor": canonical_account_id(actor) or actor,
                      "at": _utc_timestamp(_owner_time(owner))})
    confirmed = (hkey, key, sha256)
    if known is None or confirmed not in _CONFIRMED_HASHES:
      # A known entry may be only local (an earlier write timed out on the peers): write it again before answering.
      if owner.chainstore_hset(hkey=hkey, key=key, value=entries) is not True:
        _UNREGISTERED.add(confirmed)
        return refusal("unavailable", 503)  # unconfirmed: never answer recorded
      _UNREGISTERED.discard(confirmed)
      _CONFIRMED_HASHES.add(confirmed)
  return {"status": "ok", "recorded": True}


# -- identification ----------------------------------------------------------------------------

def identify_report(raw, timeout=None):
  """`report_identify` as a child process with one hard wall-clock bound: 20 MB, 8 `%%EOF` candidates, the first
  3 pages, pypdf decode caps, and `DEADLINE_SECONDS` for the whole child lifetime, start-up included. The
  child is killed at the deadline (`report_identify_timeout`); a child that fails or prints anything but
  its one JSON line is `report_unidentified`. `timeout` (seconds) replaces the bound when the caller shares one budget."""
  try:
    outcome = run_child(_CHILD, raw, timeout or DEADLINE_SECONDS)
  except subprocess.TimeoutExpired:
    raise _Refused("report_identify_timeout") from None
  if "ok" in outcome:
    return outcome["ok"]
  raise _Refused(outcome.get("refused", "report_unidentified"))


def decide_identity(embedded, rows, raw=b""):
  """The one identification rule. `embedded`: the file's own identity dict (metadata or printed id) or None. `rows`:
  `(job_id, pass_nr, confirmed, stop)` per recorded prefix hash that matches the file. Only confirmed rows count: none ->
  the embedded id decides (or `report_unidentified`); all agree with each other and the embedded id -> that
  identity (`generated_hash`); any disagreement -> `report_identity_conflict`. Unconfirmed rows never attribute or veto."""
  confirmed = [row for row in rows if row[2]]
  pairs = {row[:2] for row in confirmed}
  if embedded:
    pairs.add((embedded["job_id"], embedded["pass_nr"]))
  if len(pairs) > 1:
    raise _Refused("report_identity_conflict")
  if not confirmed:
    if embedded:
      return embedded
    raise _Refused("report_unidentified")
  job_id, pass_nr, _, stop = confirmed[0]
  return {"job_id": job_id, "pass_nr": pass_nr, "identified_by": "generated_hash",
          "unchanged": raw.count(b"%%EOF", stop) == 1}


def _refused_before_check(cause):
  """An upload refused outside the signature check, its cause logged as the check logs its own."""
  log_refusal(cause)
  return refusal(cause)


def check_reviewed(raw_b64, filename):
  """RM-345: validate the reviewer's signed PDF as an upload is (PDF, size, signature): the document or a typed refusal
  dict. It is stored with the verdict, so its identity is the decision's pass, never read from the file."""
  try:
    document = validate_document(filename, raw_b64, accepted=("application/pdf",))
    if document.size_bytes > MAX_PDF_BYTES:
      return _refused_before_check("too_large")
    return verify_signed_document(document)[1]
  except AuthorizationUploadError as exc:
    return _refused_before_check(NOT_PDF if exc.code == "bad_mime" else exc.code)
  except SignatureRefused as exc:
    return refusal(exc.error, exc.status_code)


def check_upload(raw_b64, filename, hash_index_reader, confirm=None):  # the reader takes the file's bytes
  """Validate, gate and identify one upload: `(document, signers, identity)` or a typed refusal dict. The file's own
  id is read once (`identify_report` with no index); the recorded prefix hashes it matches are confirmed
  (`confirm(raw, identity, timeout)`, which may wait on the peers) and `decide_identity` decides over all of them.
  One monotonic deadline of `DEADLINE_SECONDS` covers everything: each identification and each confirmation gets what
  is left (none left: refused as timeout, or unconfirmed). Rows already confirmed in memory are evaluated first (`confirm`
  with timeout 0 never waits), so cold rows cannot use up the window of a confirmed one. Confirmations stop half a budget
  before the deadline."""
  try:
    document = validate_document(filename, raw_b64, accepted=("application/pdf",))
    if document.size_bytes > MAX_PDF_BYTES:
      return _refused_before_check("too_large")
    signers, document = verify_signed_document(document)
    signed = document.signed_part  # RM-410: nothing appended after the signatures names or matches a report
    deadline = time.monotonic() + DEADLINE_SECONDS
    index = hash_index_reader(signed)
    matched = {}  # row -> {prefix hash: stop} of the prefixes that name it
    for stop in _candidates(signed):
      digest = hashlib.sha256(signed[:stop]).hexdigest()
      row = index.get(digest)
      if row is not None:
        matched.setdefault(tuple(row), {}).setdefault(digest, stop)
    left = deadline - time.monotonic()
    if left <= 0:
      raise _Refused("report_identify_timeout")
    try:
      embedded = identify_report(signed, left)
    except _Refused as exc:
      if exc.code != "report_unidentified":
        raise
      embedded = None
    known = {row: set(hashes) if not confirm else set() for row, hashes in matched.items()}  # row -> its confirmed prefix hashes
    if confirm:
      def ask(row, timeout):  # `confirm` answers the confirmed prefix hashes (a bare True: every matched one)
        answer = confirm(signed, {"job_id": row[0], "pass_nr": row[1]}, timeout)
        return set(matched[row]) if answer is True else {digest for digest in (answer or ()) if digest in matched[row]}
      for row in matched:  # rows this process already knows confirmed: no wait, no budget, so they always count
        known[row] = ask(row, 0)
      for row in matched:
        if not known[row]:
          left = deadline - DEADLINE_SECONDS / 2 - time.monotonic()
          known[row] = ask(row, left) if left > 0 else set()
    # `unchanged` reads the earliest confirmed prefix only: an unconfirmed earlier prefix never decides it
    rows = [(row[0], row[1], bool(known[row]), min((matched[row][d] for d in known[row]), default=0)) for row in matched]
    return document, signers, decide_identity(embedded, rows, signed)
  except AuthorizationUploadError as exc:
    return _refused_before_check(NOT_PDF if exc.code == "bad_mime" else exc.code)
  except SignatureRefused as exc:
    return refusal(exc.error, exc.status_code)
  except _Refused as exc:
    return _refused_before_check(exc.code)


# -- storage -----------------------------------------------------------------------------------

def _job_rows(owner, job_id):
  rows = owner.chainstore_hgetall(hkey=_hkeys(owner)[1]) or {}
  return [row for key, row in rows.items() if str(key).startswith(f"{job_id}:") and isinstance(row, dict)]


def _revisions(owner, job_id, pass_nr):
  return sorted((row for row in _job_rows(owner, job_id) if row.get("pass_nr") == pass_nr),
                key=lambda row: row["revision"])


def _next_revision(owner, job_id, pass_nr, existing):
  """G19: one past every revision ever written, tombstones included: `chainstore_hkeys` lists a tombstoned field, so a
  revision a partial purge cleared (its outbox key still names the old PDF) is never handed to a new file."""
  prefix = f"{job_id}:{pass_nr}:"
  listed = [key[len(prefix):] for key in owner.chainstore_hkeys(hkey=_hkeys(owner)[1]) or [] if str(key).startswith(prefix)]
  return max([*(int(rev) for rev in listed if rev.isdigit()), *(row["revision"] for row in existing)], default=0) + 1


def _confirmed_downloads(owner, raw, job_id, pass_nr, tenant_id, timeout=None):
  """Every confirmed recorded-hash entry (`sha256`, `actor`, `at`) of this file's prefixes, in recorded order. `timeout`
  bounds the one re-confirm write."""
  hkey, key = _hkeys(owner)[0], f"{job_id}:{pass_nr}"
  entries = owner.chainstore_hget(hkey=hkey, key=key)
  if not isinstance(entries, list):
    return []
  hashes = {hashlib.sha256(raw[:stop]).hexdigest() for stop in _candidates(raw)}
  mine = [entry for entry in entries if isinstance(entry, dict) and entry.get("tenant_id") == tenant_id and entry.get("sha256") in hashes]
  confirmed = _confirmed_hashes(owner, hkey, key, entries, [entry["sha256"] for entry in mine], timeout) if mine else set()
  return [entry for entry in mine if entry["sha256"] in confirmed]  # an unconfirmed registration attributes nothing


def _matched_download(owner, raw, job_id, pass_nr, tenant_id, timeout=None):
  """The first confirmed recorded-hash entry (`actor`, `at`) whose hash is this file's original revision, else None."""
  return next(iter(_confirmed_downloads(owner, raw, job_id, pass_nr, tenant_id, timeout)), None)


_PUBLIC_FIELDS = ("job_id", "pass_nr", "revision", "sha256", "size_bytes", "filename", "signers", "uploaded_by",
                  "uploaded_at", "identified_by", "unchanged", "download_recorded", "matched_by", "matched_at",
                  "anchor_state", "changed_after_signing")


def _live_anchor_states(owner, tenant_id, listed):
  """The listed revisions with a `queued` state replaced by where the anchor is now (`sent`, `anchored`, `failed`).

  The stored `anchor_state` is the one the upload saw and is not written again when the drain sends the row, so the
  console would show `queued` for an anchor that landed. One outbox read; a failed read leaves the stored state."""
  if not any(row.get("anchor_state") == "queued" for row in listed):
    return listed
  from ..repositories import JobStateRepository
  try:
    anchors = JobStateRepository(owner).list_attest(tenant_id)
  except Exception:  # noqa: BLE001 - listing never fails on the anchor
    return listed
  def live(row):
    if row.get("anchor_state") != "queued":
      return row
    anchor = anchors.get(f"{row['job_id']}:{row['pass_nr']}:{row['revision']}")
    status = anchor.get("status") if isinstance(anchor, dict) else None
    return {**row, "anchor_state": status} if status in ("sent", "anchored", "failed") else row
  return [live(row) for row in listed]


def _public(row):
  """A revision as the console sees it, allowlisted: never the CID, the replay key, the tenant or the launcher node."""
  public = {key: row[key] for key in _PUBLIC_FIELDS if key in row}
  public.setdefault("anchor_state", "pending")  # a row accepted before the anchor has none
  return public


def store_signed_report(owner, documents, *, job_id, checked_job, identity, document, signers, actor,
                        tenant_id, request_id, ledger=None):
  """File one verified, identified upload as the next revision of its pass; a retry with the same request id is a replay.

  Order: R1FS file, then the revision row (`anchor_state: pending`), then the anchor (`_anchor_row`; a failure
  leaves the row pending for the sweep and never fails the upload). A row
  that fails with an error deletes the file again; an unconfirmed write keeps it (the row may have landed) and
  answers 503, so the retry with the same request id replays the row or files the same content again."""
  pass_nr = identity["pass_nr"]
  job_specs, refused = _job_for(owner, job_id, checked_job, "tenant_bound", checked_raise=False)
  if refused:
    return refusal(refused["error"])
  if not reviewable_job(job_specs):
    return refusal("job_not_finalized")
  if not _pass_known(job_specs, pass_nr):
    return refusal("report_pass_unknown")
  signer = canonical_account_id(actor)
  if not signer:
    return refusal("invalid_review_actor")
  with _submission_lock(owner, job_id, "report_signed"):
    # The purge holds this lock too: a job purged while this upload waited must not get a file or a row.
    if not isinstance(owner._get_job_from_cstore(job_id), dict):
      return refusal("report_job_unknown")
    replayed = next((row for row in _job_rows(owner, job_id)
                     if request_id and request_id in (row.get("request_id"), *row.get("request_ids", ())) and row.get("tenant_id") == tenant_id), None)
    if replayed and replayed.get("uploaded_by") != signer:  # a request id replays only for the account that first used it
      return refusal("report_request_id_conflict")
    if replayed and replayed.get("sha256") != document.sha256_hex:  # RM-410: an id never answers for another file
      return refusal("report_request_id_conflict")
    same = None if replayed else next((row for row in _revisions(owner, job_id, pass_nr)
                                       if row.get("tenant_id") == tenant_id and row.get("sha256") == document.sha256_hex), None)
    duplicate, bound = same is not None, False
    if duplicate:  # byte-identical to any stored revision (a lost retry id): answer that revision, no new revision or anchor
      replayed = same
      # simplicity: only the uploader's own new id is bound (a row holds no per-id actor); revisit when ids of other accounts must replay too
      bound = bool(request_id) and same.get("uploaded_by") == signer and request_id not in (same.get("request_id"), *same.get("request_ids", ()))
      if bound:  # the new id replays this revision and refuses other accounts, like a first upload's id
        replayed = {**same, "request_ids": [*same.get("request_ids", ()), request_id]}
    if replayed:
      if _file_bytes(documents, replayed) is None:  # a row without its file is not a filed revision
        return refusal("report_file_unavailable")
      # A retry writes only what is new: a new request id, or a row this process wrote and the peers did not confirm
      # (answered 200 only once confirmed). Any other row may be older than the stored one.
      rkey = (_hkeys(owner)[1], f"{job_id}:{replayed['pass_nr']}:{replayed['revision']}")
      write = bound or _unanchored(replayed) == _UNCONFIRMED_ROWS.get(rkey)
      if write:
        _UNCONFIRMED_ROWS[rkey] = _unanchored(replayed)
        if owner.chainstore_hset(hkey=rkey[0], key=rkey[1], value=replayed) is not True:
          return refusal("unavailable", 503)
        del _UNCONFIRMED_ROWS[rkey]
      row = replayed
    else:
      existing = _revisions(owner, job_id, pass_nr)
      matched = (_matched_download(owner, document.signed_part, job_id, pass_nr, tenant_id)
                 if identity["identified_by"] == "generated_hash" else None)
      revision = _next_revision(owner, job_id, pass_nr, existing)
      row = {"tenant_id": tenant_id, "job_id": job_id, "pass_nr": pass_nr, "revision": revision,
             "sha256": document.sha256_hex, "size_bytes": document.size_bytes, "filename": document.filename,
             "signers": signers, "uploaded_by": signer, "uploaded_at": _utc_timestamp(_owner_time(owner)),
             "identified_by": identity["identified_by"], "unchanged": identity["unchanged"],
             "download_recorded": matched is not None, "request_id": request_id or "", "anchor_state": "pending",
             "launcher": job_specs.get("launcher")}
      if document.changed_after_signing:
        row["changed_after_signing"] = True
      if matched:
        row.update(matched_by=matched.get("actor"), matched_at=matched.get("at"))
      envelope = {"kind": KIND, "job_id": job_id, "pass_nr": pass_nr, "sha256": document.sha256_hex,
                  "filename": document.filename, "mime": document.mime, "size_bytes": document.size_bytes,
                  "content_b64": base64.b64encode(document.raw).decode("ascii"),
                  "changed_after_signing": document.changed_after_signing}
      filed = {row["cid"] for row in _job_rows(owner, job_id) if isinstance(row.get("cid"), str)}  # read before the put: the store may be down when the write fails
      if ledger is not None:
        ledger.checkpoint()
      row["cid"] = documents.put(envelope)
      rkey = (_hkeys(owner)[1], f"{job_id}:{pass_nr}:{revision}")
      try:
        _UNCONFIRMED_ROWS[rkey] = _unanchored(row)
        if owner.chainstore_hset(hkey=rkey[0], key=rkey[1], value=row) is not True:
          return refusal("unavailable", 503)  # the row may be live on a peer: keep the file
        del _UNCONFIRMED_ROWS[rkey]
      except Exception:
        try:
          if row["cid"] not in filed:  # equal content may share a CID with a filed revision
            documents.delete(row["cid"])
        except Exception:  # noqa: BLE001 - the original failure is the one to raise
          pass
        raise
      if ledger is not None:
        ledger.record(EffectState.PERSISTED)
      if hasattr(owner, "_log_audit_event"):
        owner._log_audit_event("signed_report_stored", {"job_id": job_id, "pass_nr": pass_nr, "revision": revision})
  if not replayed or write:  # a pure replay leaves a pending anchor to the sweep: anchoring writes the row
    row = _anchor_row(owner, row)  # outside the lock: the anchor may wait on the network
  return {"status": "ok", **({"idempotent_replay": True} if replayed else {}), **_public(row),
          "changed_after_signing": document.changed_after_signing, **({"unchanged": True} if duplicate or request_id in row.get("request_ids", ()) else {})}  # an alias id always answered a re-upload of the same bytes


def _unanchored(row):
  """The row without its anchor state, which the anchor may move between an upload and its retry."""
  return {key: value for key, value in row.items() if key != "anchor_state"}


def _anchor_row(owner, row):
  """Hand one `pending` revision to `anchor_event` (once: `event_key` is the revision key) and record the outbox
  status on the row. Returns the row as it stands; any failure leaves it `pending`. The job lock is held only to
  read and to write, never across the anchor's network calls; the write re-checks the row, so a purge that ran
  meanwhile is not undone and a racing anchor is not overwritten."""
  hkey, key = _hkeys(owner)[1], f"{row['job_id']}:{row['pass_nr']}:{row['revision']}"
  guard = (hkey, row["tenant_id"], key)
  with _ANCHORING_GUARD:
    if guard in _ANCHORING:
      return row  # another thread is anchoring this revision; the row stays as it is
    _ANCHORING.add(guard)
  try:
    return _anchor_guarded(owner, row, hkey, key, guard)
  finally:
    with _ANCHORING_GUARD:
      _ANCHORING.discard(guard)


def _due(row, guard):
  """A revision to anchor: `pending`, or `queued` without a confirmed write seen by this process (a write that timed
  out, or one before a restart, may have reached only this node). `anchor_event` is idempotent, so a re-check is safe."""
  state = row.get("anchor_state", "pending")
  with _ANCHORING_GUARD:
    if _SETTLED.get(guard) != state:
      _SETTLED.pop(guard, None)  # the row moved on
    return state == "pending" or (state == "queued" and guard not in _SETTLED)


def _due_or_skip(row, guard):
  """`_due` for the row sweep: a malformed row (a non-scalar tenant id cannot key the guard) is skipped, never raised,
  so it does not block the healthy rows of the tick (R8)."""
  try:
    return _due(row, guard)
  except TypeError:
    return False


def _anchor_guarded(owner, row, hkey, key, guard):
  try:
    with _submission_lock(owner, row["job_id"], "report_signed"):
      current = owner.chainstore_hget(hkey=hkey, key=key)
    if not isinstance(current, dict) or not _due(current, guard) or current.get("tenant_id") != row["tenant_id"]:
      return current if isinstance(current, dict) else row
    anchored = anchor_event(
      owner, tenant_id=row["tenant_id"], subject_id=key, event_key=key, category="signed_report",  # contract §5: the report id
      event_type="uploaded", item_type="assessment_report", occurred_at=row["uploaded_at"],
      payload={"job_id": row["job_id"], "pass_nr": row["pass_nr"], "file_sha256": row["sha256"],
               # the fingerprints only, as agreements: the subject (it may name a person) stays in the file
               "signer": [{"fingerprint": signer.get("fingerprint")} for signer in row.get("signers") or ()],
               "link_hash": link_hash(row["tenant_id"], row["job_id"], str(row["pass_nr"]))},
      display={"pass": row["pass_nr"], "revision": row["revision"]})
    if anchored is None:  # no attestation key on this deployment: the revision stays pending
      return current
    with _submission_lock(owner, row["job_id"], "report_signed"):
      current = owner.chainstore_hget(hkey=hkey, key=key)
      if not isinstance(current, dict):
        return row  # purged meanwhile: never re-create the row
      if not _due(current, guard):
        return current
      # Another node may have filed another PDF as this revision (no CStore compare-and-set): an anchor that names
      # another file than the stored row is recorded as `mismatch`, so no read shows it as this file's anchor.
      updated = {**current, "anchor_state": MISMATCH if content_mismatch(owner, anchored, current.get("sha256"))
                 else anchored["status"]}
      if owner.chainstore_hset(hkey=hkey, key=key, value=updated) is True:
        _UNCONFIRMED_ROWS.pop((hkey, key), None)  # the whole row is confirmed now
        if updated["anchor_state"] == "queued":
          with _ANCHORING_GUARD:
            _SETTLED[guard] = "queued"
        return updated
      # Unconfirmed: this node may hold the new state, and no second confirmation wait may follow. The row stays
      # unsettled, so the sweep re-checks it (also after a restart) until a write is confirmed.
  except Exception as exc:  # noqa: BLE001 - the upload stands; the sweep retries
    if hasattr(owner, "P"):
      owner.P(f"signed report anchor deferred: {type(exc).__name__}", color="r")
  return row


def sweep_pending(owner, tenant_id=None, job_id=None, limit=SWEEP_LIMIT, *, now=None, until=None):
  """Anchor up to `limit` of the tenant's due revisions (one job when named). A row without `anchor_state` (accepted
  before the anchor) counts as pending. Without `tenant_id` (the launcher's row sweep, R7): every tenant's `pending`
  revisions this node launched; a `queued` row was written after its anchor was confirmed, so it is not re-put (R8).
  A cursor resumes after the last revision tried, so a revision that always fails never holds back the next (R8). A
  one-job sweep (a list's heal) keeps its own cursor, so a list between two background sweeps never rewinds theirs.
  Safe to repeat or race: `anchor_event` is idempotent per revision key and each row is re-read under its job lock.
  Each anchor runs on an anchor thread (`scan_events._run_due`): the caller (the plugin tick, or a list's heal on the
  request loop) waits until `until` at most, default `SWEEP_WAIT_SECONDS` from now; a later sweep applies the rest."""
  from ..attestation_v2.scan_events import SWEEP_WAIT_SECONDS, _drop_unowed, _owe, _run_due  # lazy: scan_events imports services
  now = _owner_time(owner) if now is None else now
  until = time.monotonic() + SWEEP_WAIT_SECONDS if until is None else until
  hkey = _hkeys(owner)[1]
  rows = owner.chainstore_hgetall(hkey=hkey) or {}
  due = sorted((str(key), row) for key, row in rows.items() if isinstance(row, dict)
               and (row.get("tenant_id") == tenant_id if tenant_id is not None
                    else row.get("launcher") == owner.ee_addr and row.get("anchor_state", "pending") == "pending")
               and _due_or_skip(row, (hkey, row.get("tenant_id"), str(key)))
               and (job_id is None or row.get("job_id") == job_id))
  cursor_name = "_signed_sweep_cursor" if job_id is None else "_signed_list_cursor"
  cursor = getattr(owner, cursor_name, "")
  due.sort(key=lambda item: item[0] <= cursor)  # stable: the keys after the cursor first, then from the start
  batch = due[:limit]
  if batch:
    setattr(owner, cursor_name, batch[-1][0])
  owed_keys = {("signed", hkey, key) for key, _row in due}
  forget = None if tenant_id is not None or job_id is not None else (  # a narrowed sweep does not see every owed row
    lambda key: key[:2] == ("signed", hkey) and key not in owed_keys)
  if forget is not None:
    _drop_unowed(owner, forget)
  for key, row in batch:
    _owe(owner, ("signed", hkey, key), lambda row=row: _anchor_row(owner, row), now=now,
         ok=lambda result: result.get("anchor_state", "pending") != "pending")
  return _run_due(owner, now=now, until=until, limit=limit)


def list_signed_reports(owner, job_id, *, tenant_id, heal=False):
  """Every revision of the job's signed reports, newest pass first; the caller's tenant's rows only.
  With `heal` (a caller who may upload) pending revisions are anchored first, on any node. Otherwise the list is a pure
  read."""
  if heal:
    try:
      sweep_pending(owner, tenant_id, job_id, LIST_SWEEP_LIMIT)
    except Exception as exc:  # noqa: BLE001 - listing never fails on the anchor
      if hasattr(owner, "P"):
        owner.P(f"signed report sweep failed: {type(exc).__name__}", color="r")
  mine = _live_anchor_states(owner, tenant_id, [_public(row) for row in _job_rows(owner, job_id) if row.get("tenant_id") == tenant_id])
  reviewed = {pass_nr: _has_reviewed(owner, job_id, pass_nr) for pass_nr in {row["pass_nr"] for row in mine}}
  mine = [{**row, "hasReviewed": reviewed[row["pass_nr"]]} for row in mine]  # RM-345: the console shows "Original" before any download
  return {"status": "ok", "job_id": job_id,
          "signed_reports": sorted(mine, key=lambda r: (-r["pass_nr"], -r["revision"]))}


def signed_report_files(owner, tenant_id):
  """`{revision key: sha256}` of the tenant's signed report revisions (a revision key is its anchor's event key)."""
  rows = owner.chainstore_hgetall(hkey=_hkeys(owner)[1]) or {}
  return {str(key): row["sha256"] for key, row in rows.items()
          if isinstance(row, dict) and row.get("tenant_id") == tenant_id and isinstance(row.get("sha256"), str)}


def _file_bytes(documents, row):
  """The stored envelope of a revision (or any `{cid, sha256}`) when it is there and re-hashes to the sha256, else None."""
  envelope = documents.get(row["cid"])
  try:
    raw = base64.b64decode(envelope.get("content_b64") or "", validate=True) if envelope else b""
  except ValueError:
    raw = b""
  return envelope if hashlib.sha256(raw).hexdigest() == row["sha256"] else None


def _reviewed_row(owner, job_id, pass_nr):
  """The pass's decision row, or None (also for a row of an unsupported contract version)."""
  try:
    return _job_repo(owner).get_report_review_model(job_id, pass_nr)
  except ValueError:
    return None


def _has_reviewed(owner, job_id, pass_nr):
  review = _reviewed_row(owner, job_id, pass_nr)
  return bool(review and review.reviewed_cid)


def read_signed_report(owner, documents, job_id, pass_nr, revision, *, tenant_id, variant="reviewed"):
  """The stored file of one revision (the latest of the pass when `revision` is None), re-hashed on the way out.

  RM-345: `variant` `reviewed` (default) serves the reviewer's signed PDF of the pass's decision when it has one, else
  the original; `original` always the client-signed revision. `variant` (the one served) and `hasReviewed` say which."""
  if variant not in ("reviewed", "original"):
    return refusal("invalid_variant")
  mine = [row for row in _job_rows(owner, job_id) if row.get("tenant_id") == tenant_id]
  if pass_nr is None:  # omitted: the latest pass that has a revision
    pass_nr = max((row["pass_nr"] for row in mine), default=None)
  rows = sorted((row for row in mine if row.get("pass_nr") == pass_nr), key=lambda row: row["revision"])
  row = next((r for r in reversed(rows) if revision is None or r["revision"] == revision), None)
  if row is None:
    return refusal("report_not_found")
  review = _reviewed_row(owner, job_id, pass_nr)
  has_reviewed = bool(review and review.reviewed_cid)
  if variant == "reviewed" and has_reviewed:
    envelope = _file_bytes(documents, {"cid": review.reviewed_cid, "sha256": review.reviewed_sha256})
    if envelope is None:
      return refusal("report_file_unavailable")
    original = {key: value for key, value in _public(row).items() if key != "changed_after_signing"}  # not this file's
    return {"status": "ok", **original, **({"changed_after_signing": True} if review.reviewed_changed_after_signing else {}),
            "sha256": review.reviewed_sha256, "size_bytes": review.reviewed_size,
            "filename": review.reviewed_filename, "variant": "reviewed", "hasReviewed": True,
            "content_b64": envelope["content_b64"]}
  envelope = _file_bytes(documents, row)
  if envelope is None:
    return refusal("report_file_unavailable")
  return {"status": "ok", **_public(row), "variant": "original", "hasReviewed": has_reviewed,
          "content_b64": envelope["content_b64"]}


def signed_report_cids(rows):
  """The R1FS files of a job's settled signed rows (`deleting_job_sources`), for the purge: a revision written after
  the settle is not collected. Raises `ValueError` when a row names no file: the purge then keeps the row and its
  pointer (answers partial) instead of dropping them with the PDF still stored."""
  if not all(isinstance(row, dict) and isinstance(row.get("cid"), str) for row in rows.values()):
    raise ValueError("signed report row without a cid")
  return [row["cid"] for row in rows.values()]


def report_rows_readable(owner, job_id, tombstoned=()):
  """After a tombstone: `"readable"` when a row of the job still reads back, `"unobservable"` when the rows cannot
  be read, else `"gone"`. A tombstone `True` is a local deletion, so the peers are asked through a read. A `None`
  value counts as gone only for a `(hkey, key)` in `tombstoned` (this purge wrote it): a getter that failed also
  reads `None`, so any other `None` is unobservable."""
  for hkey in _hkeys(owner):
    try:
      rows = owner.chainstore_hgetall(hkey=hkey)
    except Exception:  # noqa: BLE001 - the read is the evidence; a failure is no evidence
      return "unobservable"
    if not isinstance(rows, dict):  # None is a failed read, not an empty hash
      return "unobservable"
    for key, value in rows.items():
      if str(key).startswith(f"{job_id}:"):
        if value is not None:
          return "readable"
        if (hkey, key) not in tombstoned:  # a tombstone keeps its key
          return "unobservable"
  return "gone"


def unlisted_signed_rows(rows, job_id, cids):
  """Keys of the job's live signed rows whose file the purge did not collect: tombstoning one would drop the only
  pointer to a PDF that stays in R1FS (a getter that failed at the listing and recovered since)."""
  return [key for key, row in rows.items() if str(key).startswith(f"{job_id}:") and row is not None
          and not (isinstance(row, dict) and row.get("cid") in cids)]


def unreleased_none_rows(owner, rows, job_id, job, erased=()):
  """Keys of the job's signed rows listed with a None value (a getter that failed, or an earlier tombstone) whose anchor
  has no release evidence (R3) in the job's tenant: tombstoning one could drop the only source of an owed anchor and the
  only pointer to its PDF. A key in `erased` was tombstoned by an earlier run of this job's purge (its progress row):
  released, so a purge that stopped after it terminates on retry. Without an attestation key nothing is owed. Any read
  failure keeps them all (fail closed)."""
  keys = [key for key, row in rows.items() if str(key).startswith(f"{job_id}:") and row is None and key not in erased]
  if not keys or attestation_secret(owner) is None:
    return []
  from ..attestation_v2 import scan_events  # lazy: scan_events imports the services package
  from ..repositories import JobStateRepository
  tenant_id = scan_events._tenant_id(job) if isinstance(job, dict) else None
  if tenant_id is None:  # the record is gone: a live sibling row's copy
    tenant_id = next((row.get("tenant_id") for key, row in rows.items()
                      if str(key).startswith(f"{job_id}:") and isinstance(row, dict) and row.get("tenant_id")), None)
  if tenant_id is None:
    return keys
  try:
    store = JobStateRepository(owner)
    return [key for key in keys if known_anchor(owner, tenant_id, key, store.get_attest(tenant_id, key)) is None]
  except Exception:  # noqa: BLE001 - no read, no evidence: the rows stay
    return keys


def forget_confirmed_hashes(job_id):
  """Drop the confirmed-write cache of a purged job, so a restored row is written to the peers again."""
  for hashes in (_CONFIRMED_HASHES, _UNREGISTERED):
    hashes.difference_update({entry for entry in list(hashes) if entry[1].startswith(f"{job_id}:")})


def delete_job_signed_reports(owner, job_id, cids=(), on_erase=None):
  """Drop a job's revision rows and hash index rows (the files go through the purge's CID set `cids`).
  `"gone"` only when every tombstone was confirmed and a read back shows no row; `"failed"` when a tombstone was
  not confirmed, a row still reads, a live row names a file the purge did not collect (nothing is tombstoned then),
  or `on_erase(keys)` raised; `"unobservable"` when the read back cannot see the rows. `on_erase` records the signed
  keys before their tombstones are written (`unreleased_none_rows` `erased`). The owed-anchor check of rows reading
  None runs before any deletion, in `control.deleting_job_sources`."""
  confirmed, tombstoned = True, set()
  forget_confirmed_hashes(job_id)
  with _ANCHORING_GUARD:
    for guard in [g for g in _SETTLED if g[2].startswith(f"{job_id}:")]:
      del _SETTLED[guard]
  for hkey in _hkeys(owner):
    rows = owner.chainstore_hgetall(hkey=hkey)
    if not isinstance(rows, dict):
      return "unobservable"
    if hkey == _hkeys(owner)[1]:
      if unlisted_signed_rows(rows, job_id, set(cids)):
        return "failed"
      if on_erase is not None:
        try:
          on_erase([key for key in rows if str(key).startswith(f"{job_id}:")])
        except Exception:  # noqa: BLE001 - unrecorded, a later keyed purge could not tell the tombstone from a failed getter
          return "failed"
    for key in list(rows):
      if str(key).startswith(f"{job_id}:"):  # a `None` key too: a failed getter reads the same, so the write makes it ours
        tombstoned.add((hkey, key))
        confirmed = owner.chainstore_hset(hkey=hkey, key=key, value=None) is True and confirmed
  if not confirmed:
    return "failed"
  after = report_rows_readable(owner, job_id, tombstoned) if tombstoned else "gone"
  return {"readable": "failed"}.get(after, after)


__all__ = ["check_reviewed", "check_upload", "delete_job_signed_reports", "forget_confirmed_hashes", "list_signed_reports", "read_signed_report",
           "record_report_hash", "report_rows_readable", "signed_report_cids", "store_signed_report", "sweep_pending", "unlisted_signed_rows",
           "unreleased_none_rows"]
