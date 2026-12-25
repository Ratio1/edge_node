"""I-503: release this node's copies of files that any node deleted.

A delete unpins only on its own node and on the relay; every node that added or read the file still holds it. Each
delete is listed in CStore (`repositories.artifacts.released_hkey`), and every node's tick unpins what it holds.
"""
import os

from ..repositories.artifacts import released_hkey
from ..repositories.cstore import JobStateRepository

# simplicity: the list only grows and hsync sends all of it, on the plugin loop; revisit when it nears a CStore
# snapshot's size or the timeout below starts to fire.
RELEASE_INTERVAL = 600
HSYNC_TIMEOUT = 3


def _strings(payload):
  if isinstance(payload, str):
    yield payload
  elif isinstance(payload, dict):
    for value in payload.values():
      yield from _strings(value)
  elif isinstance(payload, (list, tuple)):
    for value in payload:
      yield from _strings(value)


def _in_use(owner, released):
  """Every value a live job's record or report rows hold.

  A node that was offline during a purge keeps the purged job's record and rows (hsync skips tombstones), so a
  record whose own config or archive is listed is a purged job's and protects nothing.
  simplicity: only CIDs named in CStore are protected, not those named inside a stored file; revisit when two jobs
  can share a file that only another file names.
  """
  repo = JobStateRepository(owner)
  jobs = owner.chainstore_hgetall(hkey=repo._jobs_hkey) or {}
  live = {
    job_id: record for job_id, record in jobs.items()
    if isinstance(record, dict) and not {record.get("job_config_cid"), record.get("job_cid")} & released
  }
  used = set(_strings(live))
  for hkey in (f"{owner.cfg_instance_id}:report_signed", repo._report_review_hkey,
               repo._rulebook_review_hkey, repo._rulebook_review_submissions_hkey):
    for key, row in (owner.chainstore_hgetall(hkey=hkey) or {}).items():
      if str(key).split(":")[0] in live:
        used.update(_strings(row))
  return used


def release_deleted_files(owner):
  """At warmup, then every RELEASE_INTERVAL: unpin and remove the listed files this node holds. Never raises.

  The list itself is the state: a file fetched again is released again.
  """
  try:
    now = owner.time()
    if now - getattr(owner, "_r1fs_release_at", float("-inf")) < RELEASE_INTERVAL:
      return
    owner._r1fs_release_at = now
    hkey = released_hkey(owner)
    try:
      # How an offline node learns the rows. The merge only adds or overwrites fields of this one hash, whose rows
      # are never deleted; it takes one peer's snapshot, so a stale peer is made up for on a later pass.
      owner.chainstore_hsync(hkey=hkey, timeout=HSYNC_TIMEOUT)
    except Exception as exc:
      owner.P(f"[R1FS-RELEASE] hsync failed: {exc}", color='y')
    released = set(owner.chainstore_hgetall(hkey=hkey) or {})
    if not released:
      return
    held = set(owner.r1fs.list_pins())
    folder = owner.r1fs.download_folder
    if os.path.isdir(folder):
      held.update(os.listdir(folder))
    held &= released
    if not held:
      return
    done = 0
    for cid in held - _in_use(owner, released):
      done += owner.r1fs.delete_file(cid, unpin_remote=False, cleanup_local_files=True, show_logs=False) is True
    if done:
      owner.r1fs.garbage_collect(show_logs=False)
      owner.P(f"[R1FS-RELEASE] released {done} deleted files")
  except Exception as exc:
    owner.P(f"[R1FS-RELEASE] failed: {type(exc).__name__}: {exc}", color='y')
