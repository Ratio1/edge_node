import json

from ..models import JobArchive, JobConfig, PassReport


def json_document(payload):
  """I-286: `payload` as the JSON document R1FS stores. R1FS writes with sorted keys, which fails on an integer
  port key beside a string one (`80` beside `161/udp` or `443/<vhost>`); JSON keys are strings either way, so the
  round trip changes nothing a reader sees. A payload JSON cannot hold goes unchanged, for R1FS to refuse."""
  try:
    return json.loads(json.dumps(payload))
  except (TypeError, ValueError):
    return payload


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

  def get_json(self, cid, *, secret=None, timeout=None):
    if not cid:
      return None
    kwargs = {} if timeout is None else {"timeout": timeout}
    if secret:
      return self.owner.r1fs.get_json(cid, secret=secret, **kwargs)
    return self.owner.r1fs.get_json(cid, **kwargs)

  def put_json(self, payload, *, show_logs=False, secret=None):
    payload = json_document(payload)
    if secret:
      return self.owner.r1fs.add_json(payload, show_logs=show_logs, secret=secret)
    return self.owner.r1fs.add_json(payload, show_logs=show_logs)

  def delete(self, cid, *, show_logs=False, raise_on_error=False, purge=False):
    if not cid:
      return False
    if purge:
      return self.owner.r1fs.delete_file(
        cid,
        unpin_remote=True,
        run_gc=True,
        cleanup_local_files=True,
        show_logs=show_logs,
        raise_on_error=raise_on_error,
      )
    return self.owner.r1fs.delete_file(cid, show_logs=show_logs, raise_on_error=raise_on_error)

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
