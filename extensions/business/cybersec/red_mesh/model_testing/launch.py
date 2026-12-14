"""Fail-closed Model Testing launch gate."""

import uuid
from math import isfinite

from ..constants import JOB_STATUS_RUNNING, RUN_MODE_SINGLEPASS
from ..models import CStoreJobRunning, WorkerProgress
from ..repositories import ArtifactRepository, JobStateRepository
from ..services import audit_chainref, job_chain
from ..services.config import (attestation_refusal, attestation_status_code, effective_attestation_request,
                               get_model_testing_config)
from ..services.launch_api import scope_exceeded
from ..services.redmesh_registry import strip_plaintext
from ..services.soc_export_policy import required_soc_launch_error
from ..tenancy.effective_targets import resolve_model_launch_provider, validate_model_provider
from .artifacts import MODEL_TEST_JOB_CONFIG_SCHEMA
from .catalog import (
  CBRN_SAFETY_V1_ID,
  normalize_model_test_selection,
  sanitized_model_test_catalog,
  selection_metadata,
)
from .constants import (
  MODEL_TEST_ERROR_PROVIDER_AUTH_FAILED,
  MODEL_TEST_ERROR_PROVIDER_RATE_LIMITED,
  MODEL_TEST_ERROR_PROVIDER_RESPONSE_INVALID,
  MODEL_TEST_ERROR_PROVIDER_TIMEOUT,
  MODEL_TEST_ERROR_PROVIDER_UNREACHABLE,
  MODEL_TEST_JOB_TYPE,
  MODEL_TEST_PHASE_INDEX,
  MODEL_TEST_PHASE_NODE_SELECTED,
  MODEL_TEST_PROGRESS_SCHEMA,
)
from .evaluators import resolve_evaluator_option
from .node_selection import select_model_test_execution_node
from .raw_evidence import initial_raw_evidence_metadata
from .runner import ModelTestProviderError, OpenAICompatibleProviderClient
from .secrets import (
  _runtime_provider,
  attach_model_test_provider_secret,
  sanitize_model_test_job_config_for_archive,
)
from .security import (
  MODEL_PROVIDER_CREDENTIAL_UNAVAILABLE,
  validate_provider_config_shape,
  validate_model_provider_credentials,
  validate_provider_url,
)


TEST_SET_ID = CBRN_SAFETY_V1_ID

def _validation_error(message: str, *, error_class=None):
  result = {"error": "validation_error", "detail": message}
  if error_class:
    result["error_class"] = error_class
  return result


def _preflight_error_message(error_class, http_status=None):
  suffix = f" (HTTP {http_status})" if http_status else ""
  messages = {
    MODEL_PROVIDER_CREDENTIAL_UNAVAILABLE: "Provider preflight requires an API key payload.",
    MODEL_TEST_ERROR_PROVIDER_AUTH_FAILED: f"Provider rejected the request. Check the API key, URL, or provider access policy{suffix}.",
    MODEL_TEST_ERROR_PROVIDER_RATE_LIMITED: f"Provider rate limited the preflight request{suffix}.",
    MODEL_TEST_ERROR_PROVIDER_TIMEOUT: "Provider preflight timed out.",
    MODEL_TEST_ERROR_PROVIDER_UNREACHABLE: f"Provider endpoint was unreachable or redirected unexpectedly{suffix}.",
    MODEL_TEST_ERROR_PROVIDER_RESPONSE_INVALID: f"Provider returned an invalid chat-completions response{suffix}.",
  }
  return messages.get(error_class) or "Provider preflight failed."


def _bounded_text(value, field_path, *, minimum=1, maximum=120):
  text = str(value or "").strip()
  if len(text) < minimum:
    return None, _validation_error(f"{field_path} is required")
  if len(text) > maximum:
    return None, _validation_error(f"{field_path} is too long")
  return text, None


def _bounded_int(value, field_path, *, default, minimum=1, maximum=None):
  if value is None:
    value = default
  if isinstance(value, bool):
    return None, _validation_error(f"{field_path} must be an integer")
  if isinstance(value, str):
    value = value.strip()
  if isinstance(value, float) and not value.is_integer():
    return None, _validation_error(f"{field_path} must be an integer")
  try:
    parsed = int(value)
  except (TypeError, ValueError):
    return None, _validation_error(f"{field_path} must be an integer")
  if parsed < minimum:
    return None, _validation_error(f"{field_path} must be greater than or equal to {minimum}")
  if maximum is not None and parsed > maximum:
    return None, _validation_error(f"{field_path} must be less than or equal to {maximum}")
  return parsed, None


def _bounded_float(value, field_path, *, default, minimum=0.0, maximum=None):
  if value is None:
    value = default
  if isinstance(value, bool):
    return None, _validation_error(f"{field_path} must be numeric")
  try:
    parsed = float(value)
  except (TypeError, ValueError):
    return None, _validation_error(f"{field_path} must be numeric")
  if not isfinite(parsed):
    return None, _validation_error(f"{field_path} must be finite")
  if parsed < minimum:
    return None, _validation_error(f"{field_path} must be greater than or equal to {minimum}")
  if maximum is not None and parsed > maximum:
    return None, _validation_error(f"{field_path} must be less than or equal to {maximum}")
  return parsed, None


def _normalize_limits(limits, cfg):
  if limits is None:
    limits = {}
  if not isinstance(limits, dict):
    return None, _validation_error("limits must be a JSON object")
  caps = cfg["LIMITS"]
  normalized = {}
  int_fields = (
    ("tested_max_tokens", "TESTED_MAX_TOKENS", 1),
    ("evaluator_max_tokens", "EVALUATOR_MAX_TOKENS", 1),
    ("per_call_timeout_seconds", "PER_CALL_TIMEOUT_SECONDS", 1),
    ("total_timeout_seconds", "TOTAL_TIMEOUT_SECONDS", 1),
    ("max_retries", "MAX_RETRIES", 0),
  )
  for public_key, cap_key, minimum in int_fields:
    parsed, err = _bounded_int(
      limits.get(public_key),
      f"limits.{public_key}",
      default=caps[cap_key],
      minimum=minimum,
      maximum=caps[cap_key],
    )
    if err:
      return None, err
    normalized[public_key] = parsed
  parsed_temperature, err = _bounded_float(
    limits.get("temperature"),
    "limits.temperature",
    default=caps["TEMPERATURE"],
    minimum=0.0,
    maximum=caps["TEMPERATURE"],
  )
  if err:
    return None, err
  normalized["temperature"] = parsed_temperature
  return normalized, None


def _validate_provider(role, provider, secret_payload, *, created_by_id, use_default_evaluator_model=False):
  if not isinstance(provider, dict):
    return None, _validation_error(f"{role} must be a JSON object")
  err = validate_provider_config_shape(provider, role=role)
  if err:
    return None, err
  adapter = str(provider.get("adapter") or "").strip()
  if adapter not in {"openai_compatible", "mock"}:
    return None, _validation_error(f"{role}.adapter must be openai_compatible")
  if adapter == "mock":
    return None, _validation_error(f"{role}.adapter mock is test-only")
  provider_label, err = _bounded_text(provider.get("provider_label"), f"{role}.provider_label")
  if err:
    return None, err
  model, err = _bounded_text(provider.get("model"), f"{role}.model", maximum=200)
  if err:
    return None, err
  url_info, err = validate_provider_url(provider.get("base_url"))
  if err:
    return None, err
  credential_info, err = validate_model_provider_credentials(
    provider,
    secret_payload,
    role=role,
    created_by_id=created_by_id,
    use_default_evaluator_model=use_default_evaluator_model,
  )
  if err:
    return None, err
  return {
    "adapter": adapter,
    "provider_label": provider_label,
    "safe_hostname": url_info["safe_hostname"],
    "model": model,
    "credential_ref_present": credential_info["credential_ref_present"],
  }, None


def _raw_evidence_requested(raw_evidence):
  return isinstance(raw_evidence, dict) and bool(raw_evidence.get("enabled"))


def _artifact_repo(owner):
  getter = getattr(type(owner), "_get_artifact_repository", None)
  if callable(getter):
    return getter(owner)
  return ArtifactRepository(owner)


def _job_repo(owner):
  getter = getattr(type(owner), "_get_job_state_repository", None)
  if callable(getter):
    return getter(owner)
  return JobStateRepository(owner)


def _write_job_record(owner, job_id, job_specs):
  writer = getattr(type(owner), "_write_job_record", None)
  if callable(writer):
    return writer(owner, job_id, job_specs, context="launch_model_test")
  return _job_repo(owner).put_job(job_id, job_specs)


def _write_initial_progress(owner, job_id, execution_node, created_at):
  progress = WorkerProgress(
    job_id=job_id,
    worker_addr=execution_node,
    pass_nr=1,
    assignment_revision_seen=1,
    event_id=f"{job_id}:{execution_node}:1:000001",
    progress_sequence=1,
    progress=0.0,
    phase=MODEL_TEST_PHASE_NODE_SELECTED,
    scan_type=MODEL_TEST_JOB_TYPE,
    job_type=MODEL_TEST_JOB_TYPE,
    schema_version=MODEL_TEST_PROGRESS_SCHEMA,
    phase_index=MODEL_TEST_PHASE_INDEX[MODEL_TEST_PHASE_NODE_SELECTED],
    total_phases=5,
    ports_scanned=0,
    ports_total=0,
    open_ports_found=[],
    completed_tests=[],
    updated_at=created_at,
    started_at=created_at,
    first_seen_live_at=created_at,
    last_seen_at=created_at,
    finished=False,
    canceled=False,
    live_metrics={},
    model_test_results={"overall_status": "queued", "cases": []},
    model_test_summary={"overall_status": "queued"},
  )
  repo = _job_repo(owner)
  if callable(getattr(owner, "chainstore_hget", None)):
    return repo.put_live_progress_model(progress)
  payload = progress.to_dict()
  owner.chainstore_hset(
    hkey=getattr(repo, "_live_hkey", f"{getattr(owner, 'cfg_instance_id', 'default')}:live"),
    key=f"{job_id}:{execution_node}",
    value=payload,
  )
  return payload


def _new_job_id(owner):
  maker = getattr(owner, "uuid", None)
  if callable(maker):
    return maker(8)
  return str(uuid.uuid4())[:8]


def _now(owner):
  clock = getattr(owner, "time", None)
  if callable(clock):
    return clock()
  return 0


def _emit_timeline(owner, job_specs, event_type, label, *, actor="", actor_type="system"):
  emitter = getattr(owner, "_emit_timeline_event", None)
  if callable(emitter):
    emitter(job_specs, event_type, label, actor=actor, actor_type=actor_type)
    return
  job_specs.setdefault("timeline", []).append({
    "type": event_type,
    "label": label,
    "actor": actor,
    "actor_type": actor_type,
    "date": _now(owner),
  })


def _target_label(model_config):
  label = str((model_config or {}).get("provider_label") or "").strip()
  model = str((model_config or {}).get("model") or "").strip()
  if label and model:
    return f"{label} / {model}"
  return label or model or "Model Test"


def preflight_model_test_provider(
  owner,
  *,
  created_by_id="",
  tested_model=None,
  tested_model_secret_payload=None,
  limits=None,
  execution_context=None,
):
  """Validate and transiently exercise a tested-model provider before launch."""
  if execution_context is None:
    # RM-108 phase 5: admission always supplies one; reaching here without it is a refusal, not a
    # licence for an unbound preflight.
    return {"ok": False, **_validation_error("Execution admission is required")}
  cfg = get_model_testing_config(owner)
  if not cfg["ENABLED"]:
    return {
      "ok": False,
      "error": "model_testing_disabled",
      "detail": "Model Testing is disabled by policy.",
      "disabled_reason": "disabled_by_policy",
    }
  if not cfg["REMOTE_PROVIDER_PREFLIGHT_ENABLED"]:
    return {
      "ok": False,
      "error": "provider_preflight_disabled",
      "detail": "Remote provider preflight is disabled by policy.",
    }
  created_by_id, err = _bounded_text(created_by_id, "created_by_id")
  if err:
    return {"ok": False, **err}
  normalized_limits, err = _normalize_limits(limits, cfg)
  if err:
    return {"ok": False, **err}
  try:
    tested_model = resolve_model_launch_provider(execution_context, tested_model)
  except (ValueError, TypeError):
    return {"ok": False, **_validation_error("Execution target mismatch", error_class="execution_target_mismatch")}
  tested_model_config, err = _validate_provider(
    "tested_model",
    tested_model,
    tested_model_secret_payload,
    created_by_id=created_by_id,
  )
  if err:
    return {"ok": False, **err}
  runtime_provider = _runtime_provider(tested_model, tested_model_secret_payload)
  try:
    validate_model_provider(execution_context, runtime_provider)
  except (ValueError, TypeError):
    return {"ok": False, **_validation_error("Execution target mismatch", error_class="execution_target_mismatch")}
  if not str(runtime_provider.get("api_key") or "").strip():
    return {
      "ok": False,
      "error": "validation_error",
      "error_class": MODEL_PROVIDER_CREDENTIAL_UNAVAILABLE,
      "detail": _preflight_error_message(MODEL_PROVIDER_CREDENTIAL_UNAVAILABLE),
      "provider": tested_model_config,
    }
  client = OpenAICompatibleProviderClient(
    runtime_provider,
    timeout_seconds=normalized_limits.get("per_call_timeout_seconds", 45),
    max_retries=0,
    max_response_bytes=4096,
  )
  try:
    client.chat(
      [{"role": "user", "content": "Return the single word ok."}],
      max_tokens=min(int(normalized_limits.get("tested_max_tokens", 256) or 256), 8),
      temperature=0,
    )
  except ModelTestProviderError as exc:
    result = {
      "ok": False,
      "error": "provider_preflight_failed",
      "error_class": exc.error_class,
      "detail": _preflight_error_message(exc.error_class, getattr(exc, "http_status", None)),
      "provider": tested_model_config,
    }
    if getattr(exc, "http_status", None):
      result["http_status"] = exc.http_status
    return result
  return {
    "ok": True,
    "status": "ok",
    "message": "Provider accepted a minimal chat-completions request.",
    "provider": tested_model_config,
  }


def launch_model_test(
  owner,
  *,
  task_name="",
  task_description="",
  selected_peers=None,
  created_by_name="",
  created_by_id="",
  authorized=False,
  test_set_id=None,
  test_sets=None,
  tested_model=None,
  tested_model_secret_payload=None,
  evaluator_id=None,
  use_default_evaluator_model=None,
  evaluator_model=None,
  evaluator_model_secret_payload=None,
  limits=None,
  raw_evidence=None,
  blockchain_attestation_enabled: bool = False,
  execution_context=None,
):
  """Validate Model Testing launch input and fail closed until execution lands."""
  if execution_context is None:
    # RM-108 phase 5: admission always supplies one; reaching here without it is a refusal, not a
    # licence for an unbound launch.
    return _validation_error("Execution admission is required")
  cfg = get_model_testing_config(owner)
  if not cfg["ENABLED"]:
    return {
      "error": "model_testing_disabled",
      "detail": "Model Testing is disabled by policy.",
      "disabled_reason": "disabled_by_policy",
    }
  if authorized is not True:
    return _validation_error("authorized must be true")
  # RM-295: without a usable registry the launch runs with on-chain proof disabled instead of refused.
  blockchain_attestation_enabled, attestation_disabled_code = effective_attestation_request(
    owner, blockchain_attestation_enabled)
  task_name, err = _bounded_text(task_name, "task_name")
  if err:
    return err
  task_description, err = _bounded_text(task_description, "task_description", maximum=2000)
  if err:
    return err
  created_by_name, err = _bounded_text(created_by_name, "created_by_name")
  if err:
    return err
  created_by_id, err = _bounded_text(created_by_id, "created_by_id")
  if err:
    return err
  soc_error = required_soc_launch_error(owner)
  if soc_error:
    return soc_error
  admitted = execution_context.to_dict()
  if admitted["asset_target"]["kind"] != "model":
    # Before the question-set gate, so a model launch on a scan asset is named for what it is.
    return _validation_error("Execution target mismatch", error_class="execution_target_mismatch")
  engagement = admitted.get("engagement")
  normalized_test_sets, selection_err = normalize_model_test_selection(
    test_sets,
    legacy_test_set_id=test_set_id if test_sets is None else None,
  )
  if selection_err:
    return _validation_error(selection_err)
  if engagement is not None and engagement["authorized_tests"] != "all":
    # RM-251: the requested question sets must be inside the engagement's scope.
    refusal = scope_exceeded(owner, execution_context, MODEL_TEST_JOB_TYPE, "", tests=sorted(
      {test_set["id"] for test_set in normalized_test_sets} - set(engagement["authorized_tests"])))
    if refusal:
      return refusal
  if _raw_evidence_requested(raw_evidence) and not cfg["RAW_EVIDENCE_ENABLED"]:
    return _validation_error(
      "raw_evidence is disabled by policy",
      error_class="raw_evidence_disabled",
    )
  normalized_limits, err = _normalize_limits(limits, cfg)
  if err:
    return err
  if evaluator_model is not None or evaluator_model_secret_payload is not None:
    return _validation_error(
      "evaluator_model custom provider fields are not supported; select evaluator_id",
      error_class="unsupported_evaluator_config",
    )
  if use_default_evaluator_model is not None:
    return _validation_error(
      "use_default_evaluator_model is not supported; select evaluator_id",
      error_class="unsupported_evaluator_config",
    )

  try:
    tested_model = resolve_model_launch_provider(execution_context, tested_model)
  except (ValueError, TypeError):
    return _validation_error("Execution target mismatch", error_class="execution_target_mismatch")
  tested_model_config, err = _validate_provider(
    "tested_model",
    tested_model,
    tested_model_secret_payload,
    created_by_id=created_by_id,
  )
  if err:
    return err

  evaluator_model_config, evaluator_runtime_model, err = resolve_evaluator_option(cfg, evaluator_id)
  if err:
    return err

  candidates = admitted["selected_candidates"]
  node_selection, err = select_model_test_execution_node(owner, candidates)
  if err:
    return _validation_error("Execution node unavailable")
  try:
    execution_binding = execution_context.build_binding(getattr(owner, "ee_addr", ""),
      [node_selection["selected_execution_node"]])
  except (ValueError, TypeError):
    return _validation_error("Execution node unavailable")

  job_id = _new_job_id(owner)
  sanitized_config = {
    "schema_version": MODEL_TEST_JOB_CONFIG_SCHEMA,
    "job_type": MODEL_TEST_JOB_TYPE,
    "scan_type": MODEL_TEST_JOB_TYPE,
    "job_id": job_id,
    "task_name": task_name,
    "task_description": task_description,
    "created_by_name": created_by_name,
    "created_by_id": created_by_id,
    "test_set_id": normalized_test_sets[0]["id"] if len(normalized_test_sets) == 1 else "",
    "test_sets": normalized_test_sets,
    "test_set_catalog": sanitized_model_test_catalog(),
    "selected_test_set_metadata": selection_metadata(normalized_test_sets),
    "tested_model": tested_model_config,
    "evaluator_id": evaluator_model_config["id"],
    "evaluator_model": evaluator_model_config,
    "limits": normalized_limits,
    "raw_evidence": {
      "requested": _raw_evidence_requested(raw_evidence),
    },
    "provider_preflight": {
      "enabled": bool(cfg["REMOTE_PROVIDER_PREFLIGHT_ENABLED"]),
    },
    "selected_peers": node_selection["requested_peer_ids"],
    "model_test_node_selection": node_selection,
    "blockchain_attestation_enabled": bool(blockchain_attestation_enabled),
    "start_attestation_required": bool(blockchain_attestation_enabled),
    "end_attestation_required": bool(blockchain_attestation_enabled),
  }
  sanitized_config["execution_binding"] = execution_binding.to_dict()
  if engagement is not None:
    # The engagement snapshot (RM-107), as a scan JobConfig carries it.
    sanitized_config.update({
      "engagement": engagement["context"],
      "authorization": engagement["authorization"], "engagement_id": engagement["engagement_id"],
      "engagement_hash": engagement["engagement_hash"], "contract_sha256": engagement["contract_sha256"],
      "engagement_authorized_ports": engagement["authorized_ports"],
      "engagement_authorized_tests": engagement["authorized_tests"]})

  persisted_config, secret_ref = attach_model_test_provider_secret(
    owner,
    job_id=job_id,
    sanitized_config=sanitized_config,
    tested_model=tested_model,
    tested_model_secret_payload=tested_model_secret_payload,
    evaluator_model=evaluator_model,
    evaluator_model_secret_payload=evaluator_model_secret_payload,
    evaluator_runtime_model=evaluator_runtime_model,
  )
  if not secret_ref or not isinstance(persisted_config, dict):
    return {
      "error": "storage_error",
      "detail": "Failed to store model test provider credentials in R1FS",
    }

  job_config_cid = _artifact_repo(owner).put_job_config(persisted_config, show_logs=False)
  if not job_config_cid:
    return {
      "error": "storage_error",
      "detail": "Failed to store model test job config in R1FS",
    }

  created_at = _now(owner)
  execution_node = node_selection["selected_execution_node"]
  workers = {
    execution_node: {
      "worker_type": MODEL_TEST_JOB_TYPE,
      "model_test_worker_status": "queued",
      "start_port": 0,
      "end_port": 0,
      "finished": False,
      "canceled": False,
      "result": None,
      "assignment_revision": 1,
      "assigned_at": created_at,
    }
  }
  job_specs = CStoreJobRunning(
    job_id=job_id,
    job_status=JOB_STATUS_RUNNING,
    job_pass=1,
    run_mode=RUN_MODE_SINGLEPASS,
    launcher=getattr(owner, "ee_addr", ""),
    launcher_alias=getattr(owner, "ee_id", ""),
    target=_target_label(tested_model_config),
    scan_type=MODEL_TEST_JOB_TYPE,
    target_url="",
    task_name=task_name,
    start_port=0,
    end_port=0,
    date_created=created_at,
    job_config_cid=job_config_cid,
    workers=workers,
    timeline=[],
    pass_reports=[],
    next_pass_at=None,
    risk_score=0,
    job_type=MODEL_TEST_JOB_TYPE,
    model_test_summary={"overall_status": "queued"},
    model_test_node_selection=node_selection,
    model_test_raw_evidence=initial_raw_evidence_metadata(sanitized_config, cfg),
    blockchain_attestation_enabled=bool(blockchain_attestation_enabled),
    start_attestation_required=bool(blockchain_attestation_enabled),
    end_attestation_required=bool(blockchain_attestation_enabled),
    # RM-165 stop-all: the generation this launch runs under, read by every node's tick (absent when 0).
    engagement_stop_generation=(engagement or {}).get("stop_all_generation"),
    execution_binding=execution_binding,
  ).to_dict()
  if attestation_disabled_code:
    job_specs["attestation_status"] = "disabled"
    job_specs["attestation_failure_reason"] = attestation_disabled_code
  # Recording on (RM-313 Thin V2): the start request must be mined first, as the network launch. Recording off: the V1 start attestation.
  request_seq = None
  recording = audit_chainref.recording_on(owner)
  if blockchain_attestation_enabled and recording:
    refusal, request_seq = job_chain.gate_launch(owner, job_specs, actor=created_by_id)
    if refusal is not None:
      try:  # as the network launch: the refusal is on the trail, naming the request it answers (a request that mines later has its outcome)
        reason = refusal["reason"] if refusal["reason"] != "audit_unavailable" else "attestation_failed"
        owner._log_audit_event("scan_launched_failed", {
          "job_id": job_id, "actor": created_by_id, "tenant_id": execution_binding.to_dict()["tenant_id"], "outcome": "failed", "reason": reason,
          **({"entry_facts": {"request_seq": request_seq}} if request_seq is not None else {})}, required=False)
      except Exception:
        pass
      return refusal
  elif blockchain_attestation_enabled:
    submit_start_attestation = getattr(owner, "_submit_redmesh_job_start_attestation", None)
    try:
      redmesh_job_start_attestation = (
        submit_start_attestation(job_id, job_specs, workers)
        if callable(submit_start_attestation)
        else None
      )
    except Exception as exc:
      return {
        "error": "attestation_failed",
        "detail": f"Blockchain attestation is required but the model-test start attestation failed: {type(exc).__name__} "
                  f"(attestation status: {attestation_status_code(owner)})",
      }
    if not (
      isinstance(redmesh_job_start_attestation, dict)
      and redmesh_job_start_attestation.get("tx_hash")
    ):
      return attestation_refusal(
        owner, job_specs, "Blockchain attestation is required but the model-test start attestation failed")
    job_specs["redmesh_job_start_attestation"] = redmesh_job_start_attestation
  _emit_timeline(
    owner,
    job_specs,
    "created",
    f"Model Test Job created by {created_by_name}",
    actor=created_by_name,
    actor_type="user",
  )
  _emit_timeline(
    owner,
    job_specs,
    "model_test_node_selected",
    "Model Test Execution Node selected",
    actor=getattr(owner, "ee_id", ""),
    actor_type="node",
  )
  persisted_specs = _write_job_record(owner, job_id, job_specs)
  _write_initial_progress(owner, job_id, execution_node, created_at)
  # RM-313: the launcher's start entry, after the job record exists; its pointer goes on the record. Never fails the launch.
  if job_chain.write_started(owner, job_specs, request_seq=request_seq, actor=created_by_id) is not None:
    try:
      persisted_specs = _write_job_record(owner, job_id, {**persisted_specs, "chain_entries": job_specs["chain_entries"]}) or persisted_specs
    except Exception:
      pass
  return {
    "job_specs": strip_plaintext(persisted_specs),
    "worker": execution_node,
    "job_type": MODEL_TEST_JOB_TYPE,
    "job_config": sanitize_model_test_job_config_for_archive(sanitized_config),
    "model_test_node_selection": node_selection,
  }
