from copy import deepcopy
import os

from naeural_core.config.runtime_dauth_credentials import get_node_local_credential

from ..llm_secret_mask import KnownSecrets, config_secrets
from ..tenancy.engagements import HOST_CREDENTIALS
from ..models import JobConfig
from ..repositories import ArtifactRepository
from ..graybox.models.target_config import (
  collect_target_config_secret_refs,
  resolve_target_config_secret_refs,
)
# Built-in fallback secret-store key. Used automatically when no dedicated
# deployment key is configured. The key is identical on every node that ships
# this plugin, so anyone with read access to R1FS-stored secret payloads can
# decrypt them. Deployments that need real key isolation can set
# REDMESH_SECRET_STORE_KEY (env) or cfg_redmesh_secret_store_key (config) —
# absent that, the default key is used and the resulting metadata records
# `unsafe_fallback=True` for auditability.
_DEFAULT_SECRET_STORE_KEY = "redmesh-default-plugin-key-v1"
# The analysis reads the job's secrets on the plugin loop, so that read must end.
_LLM_SECRET_READ_SECONDS = 5  # per attempt, two attempts


def _artifact_repo(owner):
  getter = getattr(type(owner), "_get_artifact_repository", None)
  if callable(getter):
    return getter(owner)
  return ArtifactRepository(owner)


class R1fsSecretStore:
  """Secret-store adapter backed by a protected R1FS JSON object."""

  def __init__(self, owner):
    self.owner = owner
    self.last_key_metadata = {}

  @staticmethod
  def _normalize_secret_key(value):
    if not isinstance(value, str):
      return ""
    value = value.strip()
    return value if len(value) >= 8 else ""

  @staticmethod
  def _truthy(value) -> bool:
    if isinstance(value, bool):
      return value
    if isinstance(value, str):
      return value.strip().lower() in {"1", "true", "yes", "y", "on"}
    return False

  def _dedicated_secret_store_key(self):
    shmem = getattr(self.owner, "global_shmem", None)
    env_key = self._normalize_secret_key(get_node_local_credential(shmem, "REDMESH_SECRET_STORE_KEY"))
    if env_key:
      return env_key, {
        "key_id": os.environ.get("REDMESH_SECRET_STORE_KEY_ID", "env:REDMESH_SECRET_STORE_KEY"),
        "key_version": os.environ.get(
          "REDMESH_SECRET_STORE_KEY_VERSION",
          str(getattr(self.owner, "cfg_redmesh_secret_store_key_version", "") or "v1"),
        ),
        "key_source": "environment",
        "unsafe_fallback": False,
      }
    cfg_key = self._normalize_secret_key(getattr(self.owner, "cfg_redmesh_secret_store_key", ""))
    if cfg_key:
      return cfg_key, {
        "key_id": str(getattr(
          self.owner,
          "cfg_redmesh_secret_store_key_id",
          "config:cfg_redmesh_secret_store_key",
        ) or "config:cfg_redmesh_secret_store_key"),
        "key_version": str(getattr(
          self.owner,
          "cfg_redmesh_secret_store_key_version",
          "v1",
        ) or "v1"),
        "key_source": "config",
        "unsafe_fallback": False,
      }
    return "", {}

  def _default_secret_store_key(self):
    return _DEFAULT_SECRET_STORE_KEY, {
      "key_id": "redmesh:default_plugin_key",
      "key_version": "v1",
      "key_source": "redmesh_default",
      "unsafe_fallback": True,
    }

  def _resolve_secret_store_key(self):
    key, metadata = self._dedicated_secret_store_key()
    if key:
      return key, metadata
    return self._default_secret_store_key()

  def _get_secret_store_key(self) -> str:
    key, _metadata = self._resolve_secret_store_key()
    return key

  def resolve_secret_store_key(self) -> tuple[str, dict]:
    secret_key, key_metadata = self._resolve_secret_store_key()
    self.last_key_metadata = dict(key_metadata or {})
    return secret_key, dict(key_metadata or {})

  @staticmethod
  def _valid_host_scope(tenant_id, engagement_id, asset_id):
    return all(isinstance(value, str) and value.strip() for value in (tenant_id, engagement_id, asset_id))

  def save_host_credentials(self, *, tenant_id: str, engagement_id: str, asset_id: str, payload: dict) -> str:
    if not self._valid_host_scope(tenant_id, engagement_id, asset_id):
      raise ValueError("host_credential_scope_invalid")
    if not isinstance(payload, dict) or not payload:
      raise ValueError("host_credential_payload_invalid")
    key, metadata = self.resolve_secret_store_key()
    doc = {
      "kind": "redmesh_host_credentials",
      "storage_mode": "encrypted_r1fs_json_v1",
      "tenant_id": tenant_id,
      "engagement_id": engagement_id,
      "asset_id": asset_id,
      "key_id": metadata["key_id"],
      "key_version": metadata["key_version"],
      "key_source": metadata["key_source"],
      "unsafe_key_fallback": metadata["unsafe_fallback"],
      "payload": payload,
    }
    try:
      ref = _artifact_repo(self.owner).put_json(doc, show_logs=False, secret=key)
    except Exception:
      raise ValueError("host_credential_store_failed") from None
    if not isinstance(ref, str) or not ref.strip():
      raise ValueError("host_credential_store_failed")
    return ref

  def load_host_credentials(
      self, secret_ref: str, *, tenant_id: str, engagement_id: str, asset_id: str,
      timeout: int | None = None) -> dict | None:
    if not secret_ref or not self._valid_host_scope(tenant_id, engagement_id, asset_id):
      return None
    key, _ = self.resolve_secret_store_key()
    bounded = {} if timeout is None else {"timeout": timeout, "show_logs": False}
    try:
      doc = _artifact_repo(self.owner).get_json(secret_ref, secret=key, **bounded)
    except Exception:
      return None
    if not isinstance(doc, dict):
      return None
    # The shared default key is accepted for now (owner, 2026-12-02; per-deployment keys postponed).
    if (doc.get("kind") != "redmesh_host_credentials"
        or doc.get("storage_mode") != "encrypted_r1fs_json_v1"
        or doc.get("tenant_id") != tenant_id
        or doc.get("engagement_id") != engagement_id
        or doc.get("asset_id") != asset_id):
      return None
    payload = doc.get("payload")
    return payload if isinstance(payload, dict) and payload else None

  def save_graybox_credentials(self, job_id: str, payload: dict) -> str:
    secret_key, key_metadata = self._resolve_secret_store_key()
    self.last_key_metadata = dict(key_metadata or {})
    secret_doc = {
      "kind": "redmesh_graybox_credentials",
      "job_id": job_id,
      "storage_mode": "encrypted_r1fs_json_v1",
      "key_id": key_metadata.get("key_id", ""),
      "key_version": key_metadata.get("key_version", ""),
      "key_source": key_metadata.get("key_source", ""),
      "unsafe_key_fallback": bool(key_metadata.get("unsafe_fallback", False)),
      "payload": payload,
    }
    return _artifact_repo(self.owner).put_json(secret_doc, show_logs=False, secret=secret_key)

  def save_model_test_provider_credentials(self, job_id: str, payload: dict) -> str:
    secret_key, key_metadata = self._resolve_secret_store_key()
    self.last_key_metadata = dict(key_metadata or {})
    secret_doc = {
      "kind": "redmesh_model_test_provider_credentials",
      "job_id": job_id,
      "storage_mode": "encrypted_r1fs_json_v1",
      "key_id": key_metadata.get("key_id", ""),
      "key_version": key_metadata.get("key_version", ""),
      "key_source": key_metadata.get("key_source", ""),
      "unsafe_key_fallback": bool(key_metadata.get("unsafe_fallback", False)),
      "payload": payload,
    }
    return _artifact_repo(self.owner).put_json(secret_doc, show_logs=False, secret=secret_key)

  def load_graybox_credentials(
      self, secret_ref: str, *, expected_job_id: str = "", timeout: int | None = None) -> dict | None:
    if not secret_ref:
      return None
    repo = _artifact_repo(self.owner)
    secret_key, key_metadata = self._resolve_secret_store_key()
    self.last_key_metadata = dict(key_metadata or {})
    # show_logs=False quiets the routine R1FS lines; a failed fetch still logs the CID (the SDK ignores it).
    bounded = {} if timeout is None else {"timeout": timeout, "show_logs": False}
    secret_doc = repo.get_json(secret_ref, secret=secret_key, **bounded)
    if not isinstance(secret_doc, dict):
      self.owner.P("Failed to fetch graybox secret payload from R1FS", color='r')
      return None
    if secret_doc.get("kind") != "redmesh_graybox_credentials":
      self.owner.P("Invalid graybox secret kind", color='r')
      return None
    if secret_doc.get("storage_mode") != "encrypted_r1fs_json_v1":
      self.owner.P("Invalid graybox secret storage mode", color='r')
      return None
    if expected_job_id and secret_doc.get("job_id") != expected_job_id:
      self.owner.P(
        f"Graybox secret belongs to job_id={secret_doc.get('job_id')}, expected {expected_job_id}",
        color='r',
      )
      return None
    payload = secret_doc.get("payload")
    if not isinstance(payload, dict):
      self.owner.P("Invalid graybox secret payload", color='r')
      return None
    return payload

  def load_model_test_provider_credentials(self, secret_ref: str, *, expected_job_id: str = "") -> dict | None:
    if not secret_ref:
      return None
    repo = _artifact_repo(self.owner)
    secret_key, key_metadata = self._resolve_secret_store_key()
    self.last_key_metadata = dict(key_metadata or {})
    secret_doc = repo.get_json(secret_ref, secret=secret_key)
    if not isinstance(secret_doc, dict):
      self.owner.P(f"Failed to fetch model-test provider secret payload from R1FS (CID: {secret_ref})", color='r')
      return None
    if secret_doc.get("kind") != "redmesh_model_test_provider_credentials":
      self.owner.P(f"Invalid model-test provider secret kind for ref {secret_ref}", color='r')
      return None
    if secret_doc.get("storage_mode") != "encrypted_r1fs_json_v1":
      self.owner.P(f"Invalid model-test provider secret storage mode for ref {secret_ref}", color='r')
      return None
    if expected_job_id and secret_doc.get("job_id") != expected_job_id:
      self.owner.P(
        f"Model-test provider secret ref {secret_ref} belongs to job_id={secret_doc.get('job_id')}, expected {expected_job_id}",
        color='r',
      )
      return None
    payload = secret_doc.get("payload")
    if not isinstance(payload, dict):
      self.owner.P(f"Invalid model-test provider secret payload for ref {secret_ref}", color='r')
      return None
    return payload

  def delete_secret(self, secret_ref: str) -> bool:
    if not secret_ref:
      return True
    try:
      return bool(_artifact_repo(self.owner).delete(secret_ref, show_logs=False, raise_on_error=False))
    except Exception as exc:
      # RM-167: neither the reference nor the error text (which may name it) is logged.
      self.owner.P(f"Failed to delete a secret file: {type(exc).__name__}", color='y')
      return False


def _blank_graybox_secret_fields(config_dict: dict) -> dict:
  sanitized = dict(config_dict)
  sanitized["official_username"] = ""
  sanitized["official_password"] = ""
  sanitized["regular_username"] = ""
  sanitized["regular_password"] = ""
  # OWASP API Top 10 (Subphase 1.5 commit #8) — header-auth secrets.
  sanitized["bearer_token"] = ""
  sanitized["api_key"] = ""
  sanitized["bearer_refresh_token"] = ""
  sanitized["regular_bearer_token"] = ""
  sanitized["regular_api_key"] = ""
  sanitized["regular_bearer_refresh_token"] = ""
  sanitized["gateway_api_key"] = ""
  sanitized["gateway_bearer_token"] = ""
  sanitized["gateway_bearer_refresh_token"] = ""
  sanitized.pop("target_config_secrets", None)
  sanitized.pop("weak_candidates", None)
  return sanitized


def _coerce_job_config_dict(config_dict: dict) -> dict:
  raw = deepcopy(config_dict or {})
  raw.setdefault("target", raw.get("target_url", ""))
  raw.setdefault("start_port", 0)
  raw.setdefault("end_port", 0)
  return JobConfig.from_dict(raw).to_dict()


def build_graybox_secret_payload(
  *,
  official_username="",
  official_password="",
  regular_username="",
  regular_password="",
  weak_candidates=None,
  bearer_token="",
  api_key="",
  bearer_refresh_token="",
  regular_bearer_token="",
  regular_api_key="",
  regular_bearer_refresh_token="",
  gateway_api_key="",
  gateway_bearer_token="",
  gateway_bearer_refresh_token="",
  target_config_secrets=None,
):
  return {
    "official_username": official_username or "",
    "official_password": official_password or "",
    "regular_username": regular_username or "",
    "regular_password": regular_password or "",
    "weak_candidates": list(weak_candidates) if isinstance(weak_candidates, list) else weak_candidates,
    # OWASP API Top 10 (Subphase 1.5 commit #8): API-native auth secrets.
    "bearer_token": bearer_token or "",
    "api_key": api_key or "",
    "bearer_refresh_token": bearer_refresh_token or "",
    "regular_bearer_token": regular_bearer_token or "",
    "regular_api_key": regular_api_key or "",
    "regular_bearer_refresh_token": regular_bearer_refresh_token or "",
    "gateway_api_key": gateway_api_key or "",
    "gateway_bearer_token": gateway_bearer_token or "",
    "gateway_bearer_refresh_token": gateway_bearer_refresh_token or "",
    "target_config_secrets": dict(target_config_secrets) if isinstance(target_config_secrets, dict) else {},
  }


def persist_job_config_with_secrets(
  owner,
  *,
  job_id: str,
  config_dict: dict,
):
  """
  Persist durable job config with secrets split into a separate secret object.

  Returns
  -------
  tuple[dict, str]
    Persisted config dict and resulting job_config_cid.
  """
  raw_config = deepcopy(config_dict or {})
  target_config_secrets = raw_config.get("target_config_secrets")
  persisted_config = _coerce_job_config_dict(raw_config)
  scan_type = persisted_config.get("scan_type", "network")
  if scan_type == "webapp":
    payload = build_graybox_secret_payload(
      official_username=persisted_config.get("official_username", ""),
      official_password=persisted_config.get("official_password", ""),
      regular_username=persisted_config.get("regular_username", ""),
      regular_password=persisted_config.get("regular_password", ""),
      weak_candidates=persisted_config.get("weak_candidates"),
      bearer_token=persisted_config.get("bearer_token", ""),
      api_key=persisted_config.get("api_key", ""),
      bearer_refresh_token=persisted_config.get("bearer_refresh_token", ""),
      regular_bearer_token=persisted_config.get("regular_bearer_token", ""),
      regular_api_key=persisted_config.get("regular_api_key", ""),
      regular_bearer_refresh_token=persisted_config.get("regular_bearer_refresh_token", ""),
      gateway_api_key=persisted_config.get("gateway_api_key", ""),
      gateway_bearer_token=persisted_config.get("gateway_bearer_token", ""),
      gateway_bearer_refresh_token=persisted_config.get("gateway_bearer_refresh_token", ""),
      target_config_secrets=target_config_secrets,
    )
    has_secret_payload = any([
      payload["official_username"],
      payload["official_password"],
      payload["regular_username"],
      payload["regular_password"],
      payload["weak_candidates"],
      payload["bearer_token"],
      payload["api_key"],
      payload["bearer_refresh_token"],
      payload["regular_bearer_token"],
      payload["regular_api_key"],
      payload["regular_bearer_refresh_token"],
      payload["gateway_api_key"],
      payload["gateway_bearer_token"],
      payload["gateway_bearer_refresh_token"],
      payload["target_config_secrets"],
    ])
    if has_secret_payload:
      store = R1fsSecretStore(owner)
      secret_ref = store.save_graybox_credentials(job_id, payload)
      if not secret_ref:
        owner.P("Failed to persist graybox secret payload in R1FS — aborting launch", color='r')
        return _blank_graybox_secret_fields(persisted_config), ""
      persisted_config["secret_ref"] = secret_ref
      key_metadata = store.last_key_metadata if isinstance(store.last_key_metadata, dict) else {}
      persisted_config["secret_store_key_id"] = key_metadata.get("key_id", "")
      persisted_config["secret_store_key_version"] = key_metadata.get("key_version", "")
      persisted_config["secret_store_key_source"] = key_metadata.get("key_source", "")
      persisted_config["secret_store_unsafe_fallback"] = bool(key_metadata.get("unsafe_fallback", False))
      persisted_config["has_regular_credentials"] = bool(payload["regular_username"] or payload["regular_password"])
      persisted_config["has_admin_credentials"] = bool(
        payload["official_username"]
        or payload["official_password"]
        or payload["bearer_token"]
        or payload["api_key"]
      )
      persisted_config["admin_context_status"] = (
        "provided" if persisted_config["has_admin_credentials"] else "absent"
      )
      persisted_config["has_weak_candidates"] = bool(payload["weak_candidates"])
      # OWASP API Top 10 (Subphase 1.5 commit #8) — non-secret capability flags.
      persisted_config["has_bearer_token"] = bool(payload["bearer_token"])
      persisted_config["has_api_key"] = bool(payload["api_key"])
      persisted_config["has_bearer_refresh_token"] = bool(payload["bearer_refresh_token"])
      persisted_config["has_regular_bearer_token"] = bool(payload["regular_bearer_token"])
      persisted_config["has_regular_api_key"] = bool(payload["regular_api_key"])
      persisted_config["has_regular_bearer_refresh_token"] = bool(payload["regular_bearer_refresh_token"])
      persisted_config["has_gateway_api_key"] = bool(payload["gateway_api_key"])
      persisted_config["has_gateway_bearer_token"] = bool(payload["gateway_bearer_token"])
      persisted_config["has_gateway_bearer_refresh_token"] = bool(payload["gateway_bearer_refresh_token"])
      persisted_config = _blank_graybox_secret_fields(persisted_config)

  job_config_cid = _artifact_repo(owner).put_job_config(persisted_config, show_logs=False)
  return persisted_config, job_config_cid


def _host_audit_credential(owner, job_config) -> dict | None:
  """The host credential that the audit of this job's asset logs in with, as its engagement holds it now, or
  None when there is none. Raises when the engagement cannot be read."""
  binding = job_config.get("execution_binding")
  if not isinstance(binding, dict) or job_config.get("scan_type") == "webapp":
    return None
  row = owner._execution_service().store.get("engagement", binding.get("tenant_id"), binding.get("engagement_id"))
  if not isinstance(row, dict):
    raise ValueError("engagement_unavailable")
  return (row.get(HOST_CREDENTIALS) or {}).get(binding.get("engagement_asset_id"))


def job_llm_secrets(owner, job_id: str, job_specs, job_config) -> KnownSecrets | None:
  """The credentials this job was configured with, and the host credential of its audit, to be masked in model
  requests and replies.

  None means that the job has, or may have, credentials that could not be read: its data must then not be
  sent to a model. The values stay in this process.
  """
  if not isinstance(job_config, dict) or not job_config:
    # A job that has a configuration which could not be fetched may well have credentials.
    return None if (job_specs or {}).get("job_config_cid") else KnownSecrets()
  # A job has at most one of the two: a web application's stored secrets, or a network asset's host credential.
  secret_ref = job_config.get("secret_ref")
  public = {}
  if secret_ref:
    def read():
      return R1fsSecretStore(owner).load_graybox_credentials(
        secret_ref, expected_job_id=job_id, timeout=_LLM_SECRET_READ_SECONDS)
  else:
    try:
      host = _host_audit_credential(owner, job_config)
      if host is None:
        return config_secrets(job_config)
      public = {"username": host.get("username")}
      binding = job_config["execution_binding"]
    except Exception as exc:
      owner.P(f"[LLM-MASK] host credential of job {job_id} unknown ({type(exc).__name__}); no analysis", color='y')
      return None

    def read():
      return R1fsSecretStore(owner).load_host_credentials(
        host.get("secret_ref"), tenant_id=binding.get("tenant_id"), engagement_id=binding.get("engagement_id"),
        asset_id=binding.get("engagement_asset_id"), timeout=_LLM_SECRET_READ_SECONDS)

  for _attempt in range(2):
    try:
      payload = read()
    except Exception as exc:
      owner.P(f"[LLM-MASK] secret read failed for job {job_id}: {type(exc).__name__}", color='y')
      continue
    if payload:
      return config_secrets(job_config, {**public, **payload})
  owner.P(f"[LLM-MASK] configured secrets of job {job_id} unavailable; no analysis", color='y')
  return None


def resolve_job_config_secrets(
  owner,
  config_dict: dict,
  include_secret_metadata: bool = True,
  expected_job_id: str = "",
) -> dict:
  """
  Resolve secret_ref into runtime-only inline credentials for worker execution.

  Backward compatibility:
  - configs without secret_ref are returned unchanged
  - legacy inline secrets remain supported
  """
  raw = deepcopy(config_dict or {})
  expected_job_id = expected_job_id or raw.get("job_id", "")
  resolved = _coerce_job_config_dict(raw)
  secret_ref = resolved.get("secret_ref")
  if not secret_ref:
    return resolved

  payload = R1fsSecretStore(owner).load_graybox_credentials(
    secret_ref, expected_job_id=expected_job_id,
  )
  if not payload:
    raise ValueError(f"Failed to resolve graybox secret_ref for job_id={expected_job_id or '<unknown>'}")

  resolved.update({
    "official_username": payload.get("official_username", ""),
    "official_password": payload.get("official_password", ""),
    "regular_username": payload.get("regular_username", ""),
    "regular_password": payload.get("regular_password", ""),
    "weak_candidates": payload.get("weak_candidates"),
    # OWASP API Top 10 (Subphase 1.5 commit #8) — API-native auth secrets.
    "bearer_token": payload.get("bearer_token", ""),
    "api_key": payload.get("api_key", ""),
    "bearer_refresh_token": payload.get("bearer_refresh_token", ""),
    "regular_bearer_token": payload.get("regular_bearer_token", ""),
    "regular_api_key": payload.get("regular_api_key", ""),
    "regular_bearer_refresh_token": payload.get("regular_bearer_refresh_token", ""),
    "gateway_api_key": payload.get("gateway_api_key", ""),
    "gateway_bearer_token": payload.get("gateway_bearer_token", ""),
    "gateway_bearer_refresh_token": payload.get("gateway_bearer_refresh_token", ""),
  })
  target_config_secrets = payload.get("target_config_secrets") or {}
  target_config_secret_refs = []
  if isinstance(resolved.get("target_config"), dict):
    target_config_secret_refs = collect_target_config_secret_refs(
      resolved["target_config"]
    )
  if target_config_secret_refs and not target_config_secrets:
    raise ValueError(
      "Failed to resolve target_config secret_ref value(s) "
      f"{', '.join(target_config_secret_refs)} for "
      f"job_id={expected_job_id or '<unknown>'}"
    )
  if target_config_secret_refs:
    try:
      resolved["target_config"] = resolve_target_config_secret_refs(
        resolved["target_config"],
        target_config_secrets,
      )
    except KeyError as exc:
      raise ValueError(
        f"Failed to resolve target_config secret_ref {exc.args[0]!r} "
        f"for job_id={expected_job_id or '<unknown>'}"
      ) from exc
  if not include_secret_metadata:
    resolved.pop("secret_ref", None)
  return resolved


def collect_secret_refs_from_job_config(job_config: dict) -> list[str]:
  secret_ref = (job_config or {}).get("secret_ref")
  if isinstance(secret_ref, str) and secret_ref:
    return [secret_ref]
  return []
