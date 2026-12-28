import json
import os
import time

from ..models import JobArchive, JobConfig, PassReport


def json_document(payload):
  """I-286: `payload` as the JSON document R1FS stores. R1FS writes with sorted keys, which fails on an integer
  port key beside a string one (`80` beside `161/udp` or `443/<vhost>`); JSON keys are strings either way, so the
  round trip changes nothing a reader sees. A payload JSON cannot hold goes unchanged, for R1FS to refuse."""
  try:
    return json.loads(json.dumps(payload))
  except (TypeError, ValueError):
    return payload


# Kubo's answer to `pin rm` of a CID it does not pin. R1FS passes it on the local unpin; the relay's HTTP 500 carries
# it, and `raise_on_error=True` puts that body in the error (probed on a dev node, RM-335 slice 6).
_NOT_PINNED = "not pinned or pinned indirectly"


def released_hkey(owner):
  """I-503: every CID deleted through the repository, so the other nodes release their copies
  (`services.r1fs_release`). Rows are never removed: hsync skips tombstones, and an offline node must still see them."""
  return f"{owner.cfg_instance_id}:r1fs_released"


def _coerce_job_config_dict(payload):
  raw = dict(payload or {})
  raw.setdefault("target", raw.get("target_url", ""))
  raw.setdefault("start_port", 0)
  raw.setdefault("end_port", 0)
  return raw


class ArtifactRepository:
  """Repository for durable RedMesh artifacts stored in R1FS."""

  def __init__(self, owner):
    self.owner = owner

  def get_json(self, cid, *, secret=None, timeout=None, show_logs=None):
    if not cid:
      return None
    kwargs = {} if timeout is None else {"timeout": timeout}
    if show_logs is not None:
      kwargs["show_logs"] = show_logs
    if secret:
      return self.owner.r1fs.get_json(cid, secret=secret, **kwargs)
    return self.owner.r1fs.get_json(cid, **kwargs)

  def put_json(self, payload, *, show_logs=False, secret=None):
    payload = json_document(payload)
    if secret:
      return self.owner.r1fs.add_json(payload, show_logs=show_logs, secret=secret)
    return self.owner.r1fs.add_json(payload, show_logs=show_logs)

  def delete(self, cid, *, show_logs=False, raise_on_error=False, purge=False):
    """Unpin here and on the relay, and list the CID for the other nodes (I-503). True only when both are done: an
    unconfirmed listing still unpins (a rollback must not leave its file pinned) and fails, so it is retried."""
    if not cid:
      return False
    try:
      listed = self.owner.chainstore_hset(
        hkey=released_hkey(self.owner), key=cid,
        value={"ts": time.time(), "by": getattr(self.owner, "ee_addr", None)}) is True
    except Exception:
      listed = False
    if not listed:  # no CID unless logs are on: a secret's reference stays out of the log
      self.owner.P(f"[R1FS] delete{f' of {cid}' if show_logs else ''} not listed for the other nodes", color='y')
    options = {"show_logs": show_logs}
    if purge:
      options.update(run_gc=True, cleanup_local_files=True)
    try:
      # raise_on_error: only the error says why the relay refused.
      deleted = self.owner.r1fs.delete_file(
        cid, raise_on_error=True, **({"unpin_remote": True} if purge else {}), **options)
    except Exception as exc:
      if not self._already_unpinned(cid, exc):
        if raise_on_error:
          raise
        self.owner.P(f"[R1FS] delete{f' of {cid}' if show_logs else ''} failed: {type(exc).__name__}", color='y')
        return False
      try:
        self.owner.r1fs.delete_file(cid, unpin_remote=False, **options)  # the cleanup the refusal skipped
      except Exception:
        pass  # listed: the release tick takes what is left
      deleted = True
    if not listed and raise_on_error:
      raise RuntimeError(f"delete of {cid} not listed for the other nodes")
    return deleted if listed else False

  def _already_unpinned(self, cid, exc):
    """The relay holds no pin to remove and `ipfs pin ls` says this node holds none either."""
    if "relay" not in str(exc) or _NOT_PINNED not in str(exc):
      return False
    from ..services.data_maintenance import pinned_locally  # lazy: the services package imports this module
    ipfs_home = getattr(getattr(self.owner, "r1fs", None), "ipfs_home", None) or os.environ.get("IPFS_PATH")
    return pinned_locally(cid, ipfs_home) is False

  def get_job_config(self, job_specs):
    return self.get_json((job_specs or {}).get("job_config_cid"))

  def get_job_config_model(self, job_specs):
    payload = self.get_job_config(job_specs)
    if not isinstance(payload, dict):
      return None
    return JobConfig.from_dict(_coerce_job_config_dict(payload))

  def put_job_config(self, job_config, *, show_logs=False):
    if isinstance(job_config, JobConfig):
      payload = job_config.to_dict()
    else:
      if isinstance(job_config, dict) and job_config.get("job_type") == "model_test":
        from ..model_testing.artifacts import ModelTestArtifactRepository

        return ModelTestArtifactRepository(self.owner).put_job_config(
          job_config,
          show_logs=show_logs,
        )
      payload = JobConfig.from_dict(_coerce_job_config_dict(job_config)).to_dict()
    return self.put_json(payload, show_logs=show_logs)

  def get_pass_report(self, report_cid):
    return self.get_json(report_cid)

  def get_pass_report_model(self, report_cid):
    payload = self.get_pass_report(report_cid)
    if not isinstance(payload, dict):
      return None
    return PassReport.from_dict(payload)

  def put_pass_report(self, pass_report, *, show_logs=False):
    if isinstance(pass_report, PassReport):
      payload = pass_report.to_dict()
    else:
      payload = PassReport.from_dict(pass_report).to_dict()
    return self.put_json(payload, show_logs=show_logs)

  def get_archive(self, job_specs):
    return self.get_json((job_specs or {}).get("job_cid"))

  def get_archive_model(self, job_specs):
    payload = self.get_archive(job_specs)
    if not isinstance(payload, dict):
      return None
    return JobArchive.from_dict(payload)

  def put_archive(self, archive, *, show_logs=False):
    if isinstance(archive, JobArchive):
      payload = archive.to_dict()
    else:
      payload = JobArchive.from_dict(archive).to_dict()
    return self.put_json(payload, show_logs=show_logs)
