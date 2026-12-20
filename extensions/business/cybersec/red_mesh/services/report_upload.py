"""RM-340: the signed assessment report. A reviewer downloads the report, signs it offline and uploads it back.

Download hashes (`record_report_hash`): the browser reports the SHA-256 of every plain report it
generated; the index maps it to job and pass. Upload (`identify_report`, `store_signed_report`): the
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
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from .authorization_upload import AuthorizationUploadError, validate_document
from .pdf_signature import MAX_PDF_BYTES, NOT_PDF, SignatureRefused, verify_signed_pdf
from .report_review import _job_for, _latest_pass_nr
from .rulebook_assessment import _owner_time, _submission_lock, _utc_timestamp, reviewable_job
from ..report_identify import DEADLINE_SECONDS, PYPDF_STREAM_CAP, _Refused, _candidates, _metadata_pair, _printed_pairs, _pypdf_limits  # noqa: F401  (the tests read the last four here)
from ..tenancy.effects import EffectState
from ..tenancy.identity import canonical_account_id

HASH_LIMIT = 50  # recorded hashes per pass
KIND = "redmesh_signed_report"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_CHILD = Path(__file__).parents[1] / "report_identify.py"  # a script path, replaced in tests; red_mesh has no package init


_STATUS = {"report_job_unknown": 404, "report_pass_unknown": 404, "report_not_found": 404, "report_file_unavailable": 503,
           "report_identity_conflict": 409, "report_job_mismatch": 409, "report_hash_conflict": 409,
           "report_hash_limit": 409, "job_not_finalized": 409}


def refusal(code, status=None):
  """The typed denial the framework passes through: `{"success": False, "error", "status_code"}`."""
  return {"success": False, "error": code, "status_code": status or _STATUS.get(code, 400)}


def _hkeys(owner):
  return f"{owner.cfg_instance_id}:report_hash", f"{owner.cfg_instance_id}:report_signed"


def _pass_known(job_specs, pass_nr):
  return isinstance(pass_nr, int) and not isinstance(pass_nr, bool) and 1 <= pass_nr <= _latest_pass_nr(job_specs)


# -- download hashes ---------------------------------------------------------------------------

def hash_index(owner, tenant_id):
  """`{sha256: (job_id, pass_nr)}` of this tenant's recorded hashes.

  simplicity: one hgetall per upload or record; revisit when recorded passes pass a few thousand."""
  rows = owner.chainstore_hgetall(hkey=_hkeys(owner)[0]) or {}
  index = {}
  for key, entries in rows.items():
    job_id, _, pass_nr = str(key).rpartition(":")
    for entry in entries if isinstance(entries, list) else ():
      if isinstance(entry, dict) and entry.get("tenant_id") == tenant_id and pass_nr.isdigit():
        index[entry.get("sha256")] = (job_id, int(pass_nr))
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
      owner.chainstore_hset(hkey=hkey, key=key, value=entries)
  return {"status": "ok", "recorded": True}


# -- identification ----------------------------------------------------------------------------

def identify_report(raw, hash_index):
  """`report_identify` as a child process with one hard wall-clock bound: 20 MB, 8 `%%EOF` candidates, the first
  3 pages, pypdf decode caps, and `DEADLINE_SECONDS` for the whole child lifetime, start-up included. The
  child is killed at the deadline (`report_identify_timeout`); a child that fails or prints anything but
  its one JSON line is `report_unidentified`."""
  try:
    done = subprocess.run([sys.executable, "-I", str(_CHILD)], capture_output=True, timeout=DEADLINE_SECONDS,
                          input=json.dumps(hash_index).encode() + b"\n" + raw)
    outcome = json.loads(done.stdout) if done.returncode == 0 else {}
  except subprocess.TimeoutExpired:
    raise _Refused("report_identify_timeout") from None
  except ValueError:  # unparsable output
    outcome = {}
  if "ok" in outcome:
    return outcome["ok"]
  raise _Refused(outcome.get("refused", "report_unidentified"))


def check_upload(raw_b64, filename, hash_index_reader):
  """Validate, gate and identify one upload: `(document, signers, identity)` or a typed refusal dict."""
  try:
    document = validate_document(filename, raw_b64, accepted=("application/pdf",))
    if document.size_bytes > MAX_PDF_BYTES:
      return refusal("too_large")
    signers = verify_signed_pdf(document.raw)
    return document, signers, identify_report(document.raw, hash_index_reader())
  except AuthorizationUploadError as exc:
    return refusal(NOT_PDF if exc.code == "bad_mime" else exc.code)
  except SignatureRefused as exc:
    return refusal(exc.error, exc.status_code)
  except _Refused as exc:
    return refusal(exc.code)


# -- storage -----------------------------------------------------------------------------------

def _job_rows(owner, job_id):
  rows = owner.chainstore_hgetall(hkey=_hkeys(owner)[1]) or {}
  return [row for key, row in rows.items() if str(key).startswith(f"{job_id}:") and isinstance(row, dict)]


def _revisions(owner, job_id, pass_nr):
  return sorted((row for row in _job_rows(owner, job_id) if row.get("pass_nr") == pass_nr),
                key=lambda row: row["revision"])


def _matched_download(owner, raw, job_id, pass_nr, tenant_id):
  """The recorded-hash entry (`actor`, `at`) whose hash is this file's original revision, else None."""
  entries = owner.chainstore_hget(hkey=_hkeys(owner)[0], key=f"{job_id}:{pass_nr}")
  hashes = {hashlib.sha256(raw[:stop]).hexdigest() for stop in _candidates(raw)}
  return next((entry for entry in entries if isinstance(entry, dict) and entry.get("tenant_id") == tenant_id
               and entry.get("sha256") in hashes), None) if isinstance(entries, list) else None


def _public(row):
  """A revision as the console sees it: never the CID or the replay key."""
  return {key: value for key, value in row.items() if key not in ("cid", "request_id", "tenant_id")}


def store_signed_report(owner, documents, *, job_id, checked_job, identity, document, signers, actor,
                        tenant_id, request_id, ledger=None):
  """File one verified, identified upload as the next revision of its pass; a retry with the same request id is a replay.

  Order: R1FS file, then the revision row (`anchor_state: pending`; the anchor is a later phase). A row
  that cannot be written deletes the file again, so a retry leaves no orphan."""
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
    for row in _job_rows(owner, job_id):
      if request_id and row.get("request_id") == request_id and row.get("tenant_id") == tenant_id:
        return {"status": "ok", "idempotent_replay": True, **_public(row)}
    existing = _revisions(owner, job_id, pass_nr)
    matched = (_matched_download(owner, document.raw, job_id, pass_nr, tenant_id)
               if identity["identified_by"] == "generated_hash" else None)
    revision = existing[-1]["revision"] + 1 if existing else 1
    row = {"tenant_id": tenant_id, "job_id": job_id, "pass_nr": pass_nr, "revision": revision,
           "sha256": document.sha256_hex, "size_bytes": document.size_bytes, "filename": document.filename,
           "signers": signers, "uploaded_by": signer, "uploaded_at": _utc_timestamp(_owner_time(owner)),
           "identified_by": identity["identified_by"], "unchanged": identity["unchanged"],
           "download_recorded": matched is not None, "request_id": request_id or "", "anchor_state": "pending"}
    if matched:
      row.update(matched_by=matched.get("actor"), matched_at=matched.get("at"))
    envelope = {"kind": KIND, "job_id": job_id, "pass_nr": pass_nr, "sha256": document.sha256_hex,
                "filename": document.filename, "mime": document.mime, "size_bytes": document.size_bytes,
                "content_b64": base64.b64encode(document.raw).decode("ascii")}
    filed = set(signed_report_cids(owner, job_id))  # read before the put: the store may be down when the write fails
    if ledger is not None:
      ledger.checkpoint()
    row["cid"] = documents.put(envelope)
    try:
      owner.chainstore_hset(hkey=_hkeys(owner)[1], key=f"{job_id}:{pass_nr}:{revision}", value=row)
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
  return {"status": "ok", **_public(row)}


def list_signed_reports(owner, job_id, *, tenant_id):
  """Every revision of the job's signed reports, newest pass first; the caller's tenant's rows only."""
  mine = [_public(row) for row in _job_rows(owner, job_id) if row.get("tenant_id") == tenant_id]
  return {"status": "ok", "job_id": job_id,
          "signed_reports": sorted(mine, key=lambda r: (-r["pass_nr"], -r["revision"]))}


def read_signed_report(owner, documents, job_id, pass_nr, revision, *, tenant_id):
  """The stored file of one revision (the latest of the pass when `revision` is None), re-hashed on the way out."""
  rows = [row for row in _revisions(owner, job_id, pass_nr) if row.get("tenant_id") == tenant_id]
  row = next((r for r in reversed(rows) if revision is None or r["revision"] == revision), None)
  if row is None:
    return refusal("report_not_found")
  envelope = documents.get(row["cid"])
  try:
    raw = base64.b64decode(envelope.get("content_b64") or "", validate=True) if envelope else b""
  except ValueError:
    raw = b""
  if hashlib.sha256(raw).hexdigest() != row["sha256"]:
    return refusal("report_file_unavailable")
  return {"status": "ok", **_public(row), "content_b64": envelope["content_b64"]}


def signed_report_cids(owner, job_id):
  """The R1FS files of a job's signed reports, for the purge."""
  return [row["cid"] for row in _job_rows(owner, job_id) if isinstance(row.get("cid"), str)]


def delete_job_signed_reports(owner, job_id):
  """Drop a job's revision rows and hash index rows (the files go through the purge's CID set)."""
  for hkey in _hkeys(owner):
    for key in list((owner.chainstore_hgetall(hkey=hkey) or {})):
      if str(key).startswith(f"{job_id}:"):
        owner.chainstore_hset(hkey=hkey, key=key, value=None)


__all__ = ["check_upload", "delete_job_signed_reports", "list_signed_reports", "read_signed_report",
           "record_report_hash", "signed_report_cids", "store_signed_report"]
