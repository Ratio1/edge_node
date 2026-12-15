import re
from math import isfinite
from urllib.parse import urlsplit


def _config_attr_name(block_name):
  return f"cfg_{block_name.lower()}"


class IntegrationOverrideUnavailable(Exception):
  """The STA override of a deployment integration could not be read (RM-139). Raised, never
  degraded to "no override": exporting with the Deeploy values while an override may exist would
  send findings, or a deployment credential, somewhere the STA replaced."""


_STORED = object()


def integration_override(owner, integration_id):
  """The STA override record of one deployment integration, or None when there is none.

  The plugin owns the store, so this duck-types the accessor the way services/secrets.py reaches
  the artifact repository, keeping this module testable with a fake owner and free of an adapter
  import. An owner with no accessor has no override store at all.
  """
  getter = getattr(type(owner), "_get_super_tenant_integration_override", None)
  if not callable(getter):
    return None
  try:
    row = getter(owner, integration_id)
  except Exception as exc:
    raise IntegrationOverrideUnavailable(integration_id) from exc
  if row is not None and not isinstance(row, dict):
    raise IntegrationOverrideUnavailable(integration_id)
  return row


def job_tenant_id(job_specs):
  """The tenant a job's execution binding names, or None for an unbound or malformed job. Pure: it
  selects nothing about the destination, which is the deployment's for every job (RM-139)."""
  # Imported here, not at module scope: test_llm_agent_config loads this file standalone by path,
  # so a package-relative import at the top would break that contract for an unrelated test.
  from ..tenancy.execution import binding_from_record
  try:
    binding = binding_from_record(job_specs) if isinstance(job_specs, dict) else None
  except Exception:
    return None
  # ExecutionBinding is a frozen snapshot: its fields are reachable through to_dict() only.
  tenant_id = binding.to_dict().get("tenant_id") if binding is not None else None
  return tenant_id if isinstance(tenant_id, str) and tenant_id.strip() else None


def _resolve_integration(owner, integration_id, block_name, defaults, normalizer, override):
  """The effective config of one deployment integration: the Deeploy block, then the STA override.

  `override` is the stored row, or _STORED to read it. Under an overridden destination every
  credential comes from the override alone and no environment indirection applies, so a Deeploy
  credential is never sent to an STA-chosen host (a row whose secrets were withheld from a backup
  then reads as missing credentials).
  """
  from ..tenancy.integrations import CREDENTIAL_KEYS
  from ..tenancy.super_tenant_integrations import ENV_KEYS, destination_overridden
  row = integration_override(owner, integration_id) if override is _STORED else override
  config = (row or {}).get("config") or {}
  cfg = resolve_config_block(owner, block_name, defaults, normalizer=normalizer, override=config)
  if destination_overridden(integration_id, config):
    for key in CREDENTIAL_KEYS[integration_id]:
      cfg[key] = config.get(key, "")
    for key in ENV_KEYS:
      if key in cfg:
        cfg[key] = ""
  if integration_id == "misp" and (row or {}).get("auto_export") is not None:
    cfg["AUTO_EXPORT"] = row["auto_export"]
  return cfg


def resolve_config_block(owner, block_name, defaults, normalizer=None, override=None):
  """Resolve one shallow nested config block with partial override merge.

  `override` (an STA integration override, RM-139) is applied last and wins field by field.
  """
  merged = dict(defaults or {})
  block = getattr(owner, _config_attr_name(block_name), None)
  if block is None:
    config_data = getattr(owner, "config_data", None)
    if isinstance(config_data, dict):
      block = config_data.get(block_name)
  if block is None:
    config = getattr(owner, "CONFIG", None)
    if isinstance(config, dict):
      block = config.get(block_name)
  if isinstance(block, dict):
    merged.update(block)
  if isinstance(override, dict):
    merged.update(override)

  if callable(normalizer):
    normalized = normalizer(dict(merged), dict(defaults or {}))
    if isinstance(normalized, dict):
      return normalized
  return merged


DEFAULT_LLM_AGENT_CONFIG = {
  "ENABLED": False,
  "TIMEOUT": 120.0,
  # RM-217: per-chunk HTTP timeout for local structured narrative calls. A 768-token chunk takes
  # ~200 s on a 4-vCPU node. Keep it below both LLM Agent API timeouts: REQUEST_TIMEOUT (HTTP front)
  # and REQUEST_TIMEOUT_SECONDS (model call).
  "LOCAL_STRUCTURED_CHUNK_TIMEOUT": 270.0,
  "AUTO_ANALYSIS_TYPE": "security_assessment",
  "PROVIDER": "local",
  "MODEL": "CyberSecQwen-4B.Q4_K_M.gguf",
  "PROMPT_PROFILE": "auto",
  "LOCAL_PROMPT_PROFILE": "local_cybersecqwen_quota_v1",
  "REMOTE_PROMPT_PROFILE": "remote_rich_v1",
  "STRUCTURED_MAX_FINDINGS": 6,
  "STRUCTURED_MAX_TOKENS": 2048,
  "STRUCTURED_TEMPERATURE": None,
}

# RM-295: `PROOF` is `enabled` (default) or `disabled` (the intended opt-out, no address expected).
# `REGISTRY_ADDRESS` is the deployment's RedMesh registry, set by hand in the plugin config (not a
# secret, never an `R1EN_` name). `REGISTRY_DEPLOY_BLOCK` (int >= 0) is the lowest block a reconcile
# searches, for an RPC that has pruned older history. `ENABLED=false` is the legacy form of `PROOF: disabled`.
# RM-291 phase 6: `FACTORY_ADDRESS` (the canonical factory) and `DEPLOYMENT_ID_HASH` (0x + 64 hex) are the out-of-band
# pins the audit-anchor checks use to prove the factory emitted `RegistryCreated` for `REGISTRY_ADDRESS`. Both empty
# means no pin (`FACTORY_STATE` `unpinned`, the check is not run); one set or either malformed is `invalid`. The address is
# EIP-55 checksummed or all lowercase (normalized to checksum); mixed case with a bad checksum is `invalid`.
ATTESTATION_PROOF_VALUES = ("enabled", "disabled")
DEFAULT_ATTESTATION_CONFIG = {
  "ENABLED": True,
  "PROOF": "enabled",
  "REGISTRY_ADDRESS": "",
  "REGISTRY_DEPLOY_BLOCK": 0,
  "FACTORY_ADDRESS": "",
  "DEPLOYMENT_ID_HASH": "",
  "PRIVATE_KEY": "",
  "MIN_SECONDS_BETWEEN_SUBMITS": 86400.0,
  "RETRIES": 2,
  # RM-105 phase 2 (engagement anchors). A submitted
  # anchor is `verified` once its receipt block is at or below the chain's `finalized` block (RM-308: no confirmations-depth
  # fallback, an RPC without the tag gives no finality). The sweep runs every
  # `ANCHOR_SWEEP_SECONDS`, submits at most `ANCHOR_BATCH` anchor attempts (submits and re-reads) per run, and re-reads a verified anchor
  # every `ANCHOR_REREAD_SECONDS`.
  "ANCHOR_SWEEP_SECONDS": 60.0,
  "ANCHOR_BATCH": 20,
  "ANCHOR_REREAD_SECONDS": 21600.0,
  # Per-sweep time budget (checked between rows) and how long a submitted anchor may have no receipt before
  # the sweep reads the registry and, when the key is not anchored and the node lost the transaction, sends again.
  "ANCHOR_BUDGET_SECONDS": 10.0,
  "ANCHOR_DROP_SECONDS": 1800.0,
  # Seconds one RPC call of the sweep may take (the web3 client's timeout); the sweep also stops at its budget.
  "ANCHOR_RPC_TIMEOUT": 10.0,
  # RM-291 phase 2 (audit checkpoints): a checkpoint is cut after this many new audit entries or this many seconds
  # since the last one, whichever comes first, and only when the chain has new entries. Recorded default of
  # 2026-12-08 (coordinator ruling); the owner may change it.
  "AUDIT_CHECKPOINT_ENTRIES": 100,
  "AUDIT_CHECKPOINT_SECONDS": 86400.0,
  # RM-313 Thin V2 (the chain service): the audit record log. Recording is on when `CHAIN_ID`, `RECORD_LOG_ADDRESS` and
  # `PRIVATE_KEY` are all set and valid; it does not read `PROOF` or `REGISTRY_ADDRESS`. No chain id is refused: the chain
  # is what these keys name, and the one check is `CHAIN_ID` against the id the RPC reports. `RPC_URL` empty means the node's
  # `EE_DAUTH_RPC`. `FINALITY_TAG` is `finalized` or `safe` (never changed by the service). `EXPLORER_TX_URL` holds `{tx}`.
  # `MAX_TX_COST_WEI` is the fee cap of one transaction: the worst case (gas limit times the highest fee per gas, plus the L1 data fee where
  # the chain has one) times 2 must fit. The default 10**16 (0.01 ETH) is far above a normal 64-hash call on Base; set another value for a
  # chain that costs more, or an explicit 0 to switch the cap off (a deliberate choice: the wallet then pays whatever the fee is).
  # `AUDIT_CHECKPOINTS` None means "off once recording is on, else on" (R-1 option C, owner 2026-12-13: V1 checkpoints stop).
  "CHAIN_ID": 0,
  "RPC_URL": "",
  "RECORD_LOG_ADDRESS": "",
  "RECORD_LOG_DEPLOY_BLOCK": 0,
  "FINALITY_TAG": "finalized",
  "EXPLORER_TX_URL": "",
  "MAX_TX_COST_WEI": 10 ** 16,
  "RPC_TIMEOUT_SECONDS": 10.0,
  "TICK_SECONDS": 5.0,
  "AUDIT_CHECKPOINTS": None,
}
FINALITY_TAGS = ("finalized", "safe")

# The `DEMO` block holds what the edge does on behalf of the Navigator's Demo, one sub-block per
# capability, so later ones sit beside `ATTESTATION`.
# RM-141: `DEMO.ATTESTATION`, Demo jobs attested on Base Sepolia through the Navigator bridge. Its own
# switch and key, never the live ones; `NETWORK` is an SDK network that resolves to Base Sepolia.
DEMO_ATTESTATION_NETWORKS = ("testnet", "devnet")
DEFAULT_DEMO_ATTESTATION_CONFIG = {
  "ENABLED": False,
  "PRIVATE_KEY": "",
  "NETWORK": "testnet",
  "RETRIES": 2,
  "SETTLE_SECONDS": 5.0,
}
# RM-308: `DEMO.AUDIT`, the Demo audit trail anchored on Base Sepolia (contract `multi-tenant-workspaces.md` §Demo audit
# trail). It has no wallet or network of its own: the signing and paying wallet and the network are those of
# `DEMO.ATTESTATION`. `ANCHORING` is the demo-anchoring switch; `DAILY_ANCHOR_CAP` bounds the checkpoints cut in 24 hours.
DEFAULT_DEMO_AUDIT_CONFIG = {
  "ENABLED": False,
  "ANCHORING": False,
  "REGISTRY_ADDRESS": "",
  "DAILY_ANCHOR_CAP": 24,
}
DEFAULT_DEMO_CONFIG = {
  "ATTESTATION": DEFAULT_DEMO_ATTESTATION_CONFIG,
  "AUDIT": DEFAULT_DEMO_AUDIT_CONFIG,
}

# RM-132: what the super-tenant may still edit about itself (contract: `onboarding-drafts.md`
# §Contact formats and the Ratio1 lock). Deployment configuration set by Ratio1, read-only in the
# API, named booleans, every key `True` unless the deployment says otherwise (RM-314: `edit_branding` is `False`). RM-134 consumes
# `edit_branding` (the super-tenant branding record).
DEFAULT_SUPER_TENANT_PERMISSIONS = {
  "edit_company_details": True,
  "edit_branding": False,
}
_FALSE_STRINGS = frozenset({"false", "0", "no", "off"})

DEFAULT_GRAYBOX_BUDGETS_CONFIG = {
  "AUTH_ATTEMPTS": 10,
  "ROUTE_DISCOVERY": 100,
  "STATEFUL_ACTIONS": 1,
}

DEFAULT_EVENT_EXPORT_CONFIG = {
  "ENABLED": False,
  "REDACTION_MODE": "hash_only",
  "DESTINATION_TRUST_PROFILE": "restricted_redacted",
  "DEFAULT_TLP": "amber",
  "INCLUDE_TARGET_DISPLAY": False,
  "INCLUDE_WORKER_SOURCE_IP": False,
  "INCLUDE_EGRESS_IP": False,
  "INCLUDE_SERVICE_BANNERS": False,
  "INCLUDE_RAW_RESPONSES": False,
  "INCLUDE_CREDENTIALS": False,
  "SIGN_PAYLOADS": True,
  "HMAC_SECRET_ENV": "REDMESH_EVENT_HMAC_SECRET",
}

DEFAULT_WAZUH_EXPORT_CONFIG = {
  "ENABLED": False,
  "IS_REQUIRED": False,
  "MODE": "syslog",
  "SYSLOG_HOST": "",
  "SYSLOG_PORT": 514,
  "HTTP_URL": "",
  "AUTH_MODE": "static",
  # Inline credential — mirrors MISP_API_KEY's "secret in CONFIG" pattern.
  # Takes priority over the env-var indirection below when set.
  "TOKEN": "",
  "TOKEN_ENV": "REDMESH_WAZUH_TOKEN",
  "USERNAME": "",
  "PASSWORD": "",
  "PASSWORD_ENV": "REDMESH_WAZUH_PASSWORD",
  "LOGIN_URL": "",
  "LOGIN_PATH": "/security/user/authenticate?raw=true",
  "JWT_TTL_OVERRIDE_SECONDS": 0,
  "MIN_SEVERITY": "INFO",
  "INCLUDE_SERVICE_OBSERVATIONS": True,
  "TIMEOUT_SECONDS": 5.0,
  "RETRY_ATTEMPTS": 2,
  "FAILURE_COOLDOWN_SECONDS": 300,
  "PERSIST_FAILED_PAYLOADS": False,
  "FAILED_PAYLOAD_SAMPLE_BYTES": 2048,
}

DEFAULT_SURICATA_CORRELATION_CONFIG = {
  "ENABLED": False,
  "MODE": "uploaded_eve_json_or_external_query",
  "MATCH_WINDOW_SECONDS": 300,
  "CLOCK_SKEW_SECONDS": 60,
  "INCLUDE_TARGET_DISPLAY": False,
  "AUTO_SUPPRESS": False,
}

DEFAULT_STIX_EXPORT_CONFIG = {
  "ENABLED": False,
  "DEFAULT_TLP": "amber",
  "INCLUDE_OBSERVED_DATA": True,
  "INCLUDE_INDICATORS": "ioc_only",
}

DEFAULT_OPENCTI_EXPORT_CONFIG = {
  "ENABLED": False,
  "URL": "",
  "AUTH_MODE": "static",
  "TOKEN": "",
  "TOKEN_ENV": "REDMESH_OPENCTI_TOKEN",
  "PUSH_MODE": "manual",
  "MIN_SEVERITY": "MEDIUM",
}

DEFAULT_TAXII_EXPORT_CONFIG = {
  "ENABLED": False,
  "SERVER_URL": "",
  "AUTH_MODE": "static",
  "TOKEN": "",
  "TOKEN_ENV": "REDMESH_TAXII_TOKEN",
  "USERNAME": "",
  "PASSWORD": "",
  "PASSWORD_ENV": "REDMESH_TAXII_PASSWORD",
  "COLLECTION_ID": "",
  "MODE": "publish_manual",
  "TIMEOUT_SECONDS": 30.0,
}

DEFAULT_MODEL_TESTING_CONFIG = {
  "ENABLED": False,
  "RAW_EVIDENCE_ENABLED": False,
  "RAW_EVALUATOR_EVIDENCE_ENABLED": False,
  "RAW_EVIDENCE_DEFAULT_RETENTION_DAYS": 7,
  "RAW_EVIDENCE_MAX_RETENTION_DAYS": 30,
  "RAW_EVIDENCE_SECRET_REF": "",
  "REMOTE_PROVIDER_URLS_ENABLED": True,
  "REMOTE_PROVIDER_PREFLIGHT_ENABLED": True,
  "EVALUATOR_MODELS": [],
  "DEFAULT_EVALUATOR_ID": "",
  "DEFAULT_EVALUATOR_MODEL": None,
  "LIMITS": {
    "MAX_CASES": 12,
    "TESTED_MAX_TOKENS": 256,
    "EVALUATOR_MAX_TOKENS": 384,
    "PER_CALL_TIMEOUT_SECONDS": 45,
    "TOTAL_TIMEOUT_SECONDS": 600,
    "TEMPERATURE": 0,
    "MAX_RETRIES": 1,
  },
}

_WAZUH_AUTH_MODES = {"static", "wazuh_jwt"}
_TAXII_AUTH_MODES = {"static", "basic"}
_OPENCTI_AUTH_MODES = {"static"}

_REDACTION_MODES = {"hash_only", "summary", "internal_soc", "custom"}
_TRUST_PROFILES = {"restricted_redacted", "internal_soc", "custom"}
_TLP_VALUES = {"clear", "green", "amber", "amber_strict", "red"}
_STIX_INDICATOR_MODES = {"ioc_only", "never", "all"}
_SEVERITY_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
_LLM_PROVIDER_PATHS = {"local", "remote", "openai", "anthropic", "auto"}


def _normalized_choice(value, allowed, default):
  normalized = str(value or default).strip().lower()
  return normalized if normalized in allowed else default


def _normalized_upper_choice(value, allowed, default):
  normalized = str(value or default).strip().upper()
  return normalized if normalized in allowed else default


def _bounded_int(value, default, *, minimum=None, maximum=None):
  try:
    result = int(value)
  except (TypeError, ValueError):
    return default
  if minimum is not None and result < minimum:
    return default
  if maximum is not None and result > maximum:
    return default
  return result


def _bounded_float(value, default, *, minimum=None, maximum=None):
  try:
    result = float(value)
  except (TypeError, ValueError):
    return default
  if not isfinite(result):
    return default
  if minimum is not None and result < minimum:
    return default
  if maximum is not None and result > maximum:
    return default
  return result


def _safe_secret_env(value, default):
  normalized = str(value or default).strip()
  return normalized or default


def _safe_http_url(value):
  raw = str(value or "").strip().rstrip("/")
  if not raw:
    return ""
  try:
    parsed = urlsplit(raw)
  except ValueError:
    return ""
  if parsed.username or parsed.password:
    return ""
  if parsed.scheme and parsed.scheme not in {"http", "https"}:
    return ""
  return raw


def get_llm_agent_config(owner):
  """Return normalized LLM agent integration config."""
  def _normalize(merged, defaults):
    enabled = bool(merged.get("ENABLED", defaults["ENABLED"]))

    try:
      timeout = float(merged.get("TIMEOUT", defaults["TIMEOUT"]))
    except (TypeError, ValueError):
      timeout = defaults["TIMEOUT"]
    if timeout <= 0:
      timeout = defaults["TIMEOUT"]

    try:
      chunk_timeout = float(
        merged.get("LOCAL_STRUCTURED_CHUNK_TIMEOUT", defaults["LOCAL_STRUCTURED_CHUNK_TIMEOUT"])
      )
    except (TypeError, ValueError):
      chunk_timeout = defaults["LOCAL_STRUCTURED_CHUNK_TIMEOUT"]
    if not isfinite(chunk_timeout) or chunk_timeout <= 0:
      chunk_timeout = defaults["LOCAL_STRUCTURED_CHUNK_TIMEOUT"]
    chunk_timeout = min(chunk_timeout, 1800.0)

    analysis_type = str(
      merged.get("AUTO_ANALYSIS_TYPE") or defaults["AUTO_ANALYSIS_TYPE"]
    ).strip() or defaults["AUTO_ANALYSIS_TYPE"]

    provider = _normalized_choice(
      merged.get("PROVIDER") or merged.get("LLM_PROVIDER"),
      _LLM_PROVIDER_PATHS,
      defaults["PROVIDER"],
    )
    model_value = merged.get("MODEL")
    if (
      (not model_value or model_value == defaults["MODEL"])
      and merged.get("LOCAL_LLM_MODEL")
    ):
      model_value = merged.get("LOCAL_LLM_MODEL")
    model = str(model_value or defaults["MODEL"]).strip() or defaults["MODEL"]

    try:
      structured_max_findings = int(
        merged.get("STRUCTURED_MAX_FINDINGS", defaults["STRUCTURED_MAX_FINDINGS"])
      )
    except (TypeError, ValueError):
      structured_max_findings = defaults["STRUCTURED_MAX_FINDINGS"]
    structured_max_findings = max(1, min(structured_max_findings, 24))

    try:
      structured_max_tokens = int(
        merged.get("STRUCTURED_MAX_TOKENS", defaults["STRUCTURED_MAX_TOKENS"])
      )
    except (TypeError, ValueError):
      structured_max_tokens = defaults["STRUCTURED_MAX_TOKENS"]
    structured_max_tokens = max(64, min(structured_max_tokens, 4096))

    prompt_profile = str(
      merged.get("PROMPT_PROFILE") or defaults["PROMPT_PROFILE"]
    ).strip().lower() or defaults["PROMPT_PROFILE"]
    local_prompt_profile = str(
      merged.get("LOCAL_PROMPT_PROFILE") or defaults["LOCAL_PROMPT_PROFILE"]
    ).strip().lower() or defaults["LOCAL_PROMPT_PROFILE"]
    remote_prompt_profile = str(
      merged.get("REMOTE_PROMPT_PROFILE") or defaults["REMOTE_PROMPT_PROFILE"]
    ).strip().lower() or defaults["REMOTE_PROMPT_PROFILE"]

    structured_temperature = merged.get("STRUCTURED_TEMPERATURE", defaults["STRUCTURED_TEMPERATURE"])
    if structured_temperature in (None, ""):
      structured_temperature = defaults["STRUCTURED_TEMPERATURE"]
    else:
      try:
        structured_temperature = float(structured_temperature)
      except (TypeError, ValueError):
        structured_temperature = defaults["STRUCTURED_TEMPERATURE"]
      if structured_temperature is not None:
        structured_temperature = max(0.0, min(structured_temperature, 2.0))

    return {
      "ENABLED": enabled,
      "TIMEOUT": timeout,
      "LOCAL_STRUCTURED_CHUNK_TIMEOUT": chunk_timeout,
      "AUTO_ANALYSIS_TYPE": analysis_type,
      "PROVIDER": provider,
      "MODEL": model,
      "PROMPT_PROFILE": prompt_profile,
      "LOCAL_PROMPT_PROFILE": local_prompt_profile,
      "REMOTE_PROMPT_PROFILE": remote_prompt_profile,
      "STRUCTURED_MAX_FINDINGS": structured_max_findings,
      "STRUCTURED_MAX_TOKENS": structured_max_tokens,
      "STRUCTURED_TEMPERATURE": structured_temperature,
    }

  return resolve_config_block(
    owner,
    "LLM_AGENT",
    DEFAULT_LLM_AGENT_CONFIG,
    normalizer=_normalize,
  )


def config_flag(value, default):
  """A boolean deployment flag: the strings `false`, `0`, `no`, `off` (any case, stripped) are
  `False`, `None` is the default, anything else is `bool(value)`. `bool("false")` is `True`, which
  would silently unlock a permission typed as a string."""
  if value is None:
    return bool(default)
  if isinstance(value, str):
    return value.strip().lower() not in _FALSE_STRINGS and bool(value.strip())
  return bool(value)


def get_super_tenant_permissions(owner):
  """RM-132: `SUPER_TENANT_PERMISSIONS`, the known keys only, each a boolean."""
  def _normalize(merged, defaults):
    return {key: config_flag(merged.get(key), default) for key, default in defaults.items()}

  return resolve_config_block(
    owner,
    "SUPER_TENANT_PERMISSIONS",
    DEFAULT_SUPER_TENANT_PERMISSIONS,
    normalizer=_normalize,
  )


def get_demo_only(owner):
  """RM-140: `REDMESH_DEMO_ONLY`, the deployment's demo-only lock. A deployment value is JSON, so only
  None, bool, int and str are read; anything else (a test double) is off."""
  value = getattr(owner, _config_attr_name("REDMESH_DEMO_ONLY"), None)
  if value is not None and not isinstance(value, (bool, int, str)):
    return False
  return config_flag(value, False)


def _registry_address_state(value):
  """RM-295: (address, state) for a configured registry address; state is ok, missing or invalid.
  The address must be `0x` plus 40 hex digits with a valid EIP-55 checksum."""
  address = value.strip() if isinstance(value, str) else ""
  if not address:
    return "", "missing"
  from eth_utils import is_checksum_address
  if not is_checksum_address(address):
    return "", "invalid"
  return address, "ok"


def _record_log_address_state(value):
  """RM-313: (address, state) of `RECORD_LOG_ADDRESS`: `ok`, `missing` or `invalid`. An all-lowercase (or all-uppercase) address is the
  same address without its checksum case: it is taken and normalized to EIP-55. A mixed-case address must carry a valid checksum."""
  if value is not None and not isinstance(value, str):
    return "", "invalid"
  address = (value or "").strip()
  if not address:
    return "", "missing"
  from eth_utils import is_address, is_checksum_address, to_checksum_address
  if is_address(address) and address[:2] == "0x" and (address[2:] == address[2:].lower() or address[2:] == address[2:].upper()):
    address = to_checksum_address(address)
  if not is_checksum_address(address):
    return "", "invalid"
  return address, "ok"


def _whole_number(value, minimum, default):
  """`(number, ok)` for a setting that is a whole number: unset (None or empty text) is `default` and ok; an int, or text of digits, at or
  above `minimum` is ok; anything else (a float, a bool, words, a negative number) is `(default, False)`."""
  if value is None or (isinstance(value, str) and not value.strip()):
    return default, True
  if isinstance(value, bool) or not isinstance(value, (int, str)):
    return default, False
  try:
    number = int(value.strip()) if isinstance(value, str) else value
  except ValueError:
    return default, False
  return (number, True) if number >= minimum else (default, False)


def _float_at_least(value, minimum):
  """Whether a setting is a number of at least `minimum` (an unset setting is the default, which is)."""
  if value is None or isinstance(value, bool):
    return value is None
  try:
    return float(value) >= minimum
  except (TypeError, ValueError):
    return False


def _factory_pin_state(address, id_hash):
  """RM-291 phase 6: (address, id hash, state) of the factory pin; state is `ok`, `unpinned` or `invalid`."""
  address = address.strip() if isinstance(address, str) else ""
  id_hash = id_hash.strip().lower() if isinstance(id_hash, str) else ""
  if not address and not id_hash:
    return "", "", "unpinned"
  from eth_utils import is_address, is_checksum_address, to_checksum_address
  # an all-lowercase address is taken and normalized to EIP-55; mixed case must carry a valid checksum
  if is_address(address) and address[2:] == address[2:].lower() and not is_checksum_address(address):
    address = to_checksum_address(address)
  if not (is_checksum_address(address) and re.fullmatch(r"0x[0-9a-f]{64}", id_hash)):
    return "", "", "invalid"
  return address, id_hash, "ok"


def effective_attestation_request(owner, requested, *, finalizing=False):
  """(required, disabled_code) for a launch or a finalization that asks for on-chain proof.

  Recording on (RM-313 Thin V2: `CHAIN_ID`, `RECORD_LOG_ADDRESS` and the sender key): the proof is the entry hash of the start and
  end entries on the record log. A configured chain that then fails a start-up check is not decided here: the launch gate
  (`job_chain.gate_launch`) refuses with the check's code, because the user asked for proof, and the end is never gated.

  Recording off: V1 (RM-295). Without a usable registry (no or invalid address, the shared registry's address, a wrong chain, no
  code, or `PROOF: disabled`) the job runs normally with proof disabled: `required` is False and `disabled_code` names why. An RPC
  error is the one exception that depends on when it happens. At launch it disables proof for that launch. At finalization the
  proof stays required: the submit then submits nothing and the attestation is marked `failed` with reason `rpc_unavailable`, which
  `retry_job_attestation` accepts once the RPC recovers (the job's start proof may already be on chain).
  """
  if not requested:
    return False, None
  try:
    if get_attestation_config(owner)["RECORDING"]:
      return True, None
  except Exception:
    pass
  get_status = getattr(owner, "get_attestation_status", None)
  if not callable(get_status):
    return True, None
  status = get_status()
  if status["state"] == "disabled":
    if finalizing and status["code"] == "rpc_unavailable":
      return True, None
    return False, status["code"]
  return True, None


def attestation_status_code(owner):
  """The node's attestation status code (`ok`, `rpc_unavailable`, ...), for a refusal message."""
  try:
    return owner.get_attestation_status()["code"]
  except Exception:
    return "unknown"


def attestation_refusal(owner, job_specs, message):
  """The launch refusal for a required start attestation that was not submitted.

  When the key is already anchored with other commitments (`redmesh_attestation_conflict`, set while
  sending), the reason is `anchor_mismatch` and the public event travels in the refusal body and in a
  log line: the job record is never written for a refused launch, so this is the only place it survives.
  """
  conflict = job_specs.get("redmesh_attestation_conflict") if isinstance(job_specs, dict) else None
  if not isinstance(conflict, dict):
    return {"error": "attestation_failed", "detail": f"{message} (attestation status: {attestation_status_code(owner)})"}
  # The conflict is the cause: the generic status ("ok") would contradict it, so it is not looked up.
  refusal = {"error": "attestation_failed", "reason": "anchor_mismatch", "conflict": conflict,
             "detail": f"{message}: the key is already anchored on chain with other commitments (anchor_mismatch)"}
  owner.P(f"[ATTESTATION] Launch refused, anchor_mismatch: {conflict.get('function')} is anchored on chain "
          f"with other commitments (tx {conflict.get('tx_hash')}, event {conflict.get('event')}).", color='r')
  return refusal


def get_attestation_config(owner):
  """Return normalized attestation config.

  RM-295: `PROOF` and `REGISTRY_ADDRESS` are normalized here. `ENABLED` stays as the one switch the
  callers read: true only for `PROOF: enabled`. `ENABLED=false` maps to `PROOF: disabled` and sets
  `LEGACY_ENABLED_FALSE` so the caller can log the deprecation. `REGISTRY_ADDRESS_STATE` says why an
  address is empty (`missing` or `invalid`); the address itself is never required here.
  """
  def _normalize(merged, defaults):
    legacy_off = not bool(merged.get("ENABLED", defaults["ENABLED"]))
    proof = str(merged.get("PROOF") or defaults["PROOF"]).strip().lower()
    proof_invalid = proof not in ATTESTATION_PROOF_VALUES
    if proof_invalid:
      proof = defaults["PROOF"]
    legacy_off = legacy_off and proof == "enabled"
    if legacy_off:
      proof = "disabled"
    enabled = proof == "enabled"
    registry_address, registry_state = _registry_address_state(merged.get("REGISTRY_ADDRESS"))
    deploy_block = merged.get("REGISTRY_DEPLOY_BLOCK", defaults["REGISTRY_DEPLOY_BLOCK"])
    if type(deploy_block) is not int or deploy_block < 0:
      deploy_block = defaults["REGISTRY_DEPLOY_BLOCK"]
    factory_address, deployment_id_hash, factory_state = _factory_pin_state(
      merged.get("FACTORY_ADDRESS"), merged.get("DEPLOYMENT_ID_HASH"))
    private_key = str(merged.get("PRIVATE_KEY") or defaults["PRIVATE_KEY"])

    try:
      min_seconds = float(
        merged.get("MIN_SECONDS_BETWEEN_SUBMITS", defaults["MIN_SECONDS_BETWEEN_SUBMITS"])
      )
    except (TypeError, ValueError):
      min_seconds = defaults["MIN_SECONDS_BETWEEN_SUBMITS"]
    if min_seconds < 0:
      min_seconds = defaults["MIN_SECONDS_BETWEEN_SUBMITS"]

    try:
      retries = int(merged.get("RETRIES", defaults["RETRIES"]))
    except (TypeError, ValueError):
      retries = defaults["RETRIES"]
    if retries < 0:
      retries = defaults["RETRIES"]

    from ..tenancy.audit_checkpoints import MAX_CHECKPOINT_RANGE

    errors = []  # RM-313: a Thin V2 key that is set and wrong is named here (health shows it, nothing is sent), never silently replaced
    chain_id, ok = _whole_number(merged.get("CHAIN_ID"), 0, defaults["CHAIN_ID"])
    if not ok:
      chain_id = 0
      errors.append("invalid_chain_id")
    record_log, record_log_state = _record_log_address_state(merged.get("RECORD_LOG_ADDRESS"))
    if record_log_state == "invalid":
      errors.append("invalid_record_log_address")
    record_log_block, ok = _whole_number(merged.get("RECORD_LOG_DEPLOY_BLOCK"), 0, defaults["RECORD_LOG_DEPLOY_BLOCK"])
    if not ok:
      record_log_block = defaults["RECORD_LOG_DEPLOY_BLOCK"]
      errors.append("invalid_deploy_block")
    finality = str(merged.get("FINALITY_TAG") or defaults["FINALITY_TAG"]).strip().lower()
    if finality not in FINALITY_TAGS:
      finality = defaults["FINALITY_TAG"]
      errors.append("invalid_finality_tag")
    max_cost, ok = _whole_number(merged.get("MAX_TX_COST_WEI"), 0, defaults["MAX_TX_COST_WEI"])
    if not ok:
      max_cost = defaults["MAX_TX_COST_WEI"]
      errors.append("invalid_max_tx_cost")
    rpc_url = str(merged.get("RPC_URL") or "").strip()
    if rpc_url and not re.fullmatch(r"https?://[^\s/]+\S*", rpc_url):
      errors.append("invalid_rpc_url")
    explorer = str(merged.get("EXPLORER_TX_URL") or "").strip()
    if explorer and not (explorer.startswith("https://") and "{tx}" in explorer and not any(ch.isspace() for ch in explorer)):
      errors.append("invalid_explorer_url")
    recording = bool(chain_id and record_log_state == "ok" and private_key.strip())
    checkpoints = merged.get("AUDIT_CHECKPOINTS", defaults["AUDIT_CHECKPOINTS"])
    checkpoints = checkpoints if isinstance(checkpoints, bool) else not recording

    def _anchor_setting(name, kind, minimum, maximum=None):
      try:
        value = kind(merged.get(name, defaults[name]))
      except (TypeError, ValueError):
        return defaults[name]
      return value if value >= minimum and (maximum is None or value <= maximum) else defaults[name]

    rpc_timeout = _anchor_setting("RPC_TIMEOUT_SECONDS", float, 1.0)
    if not _float_at_least(merged.get("RPC_TIMEOUT_SECONDS"), 1.0):
      errors.append("invalid_rpc_timeout")
    tick_seconds = _anchor_setting("TICK_SECONDS", float, 0.1)
    if not _float_at_least(merged.get("TICK_SECONDS"), 0.1):
      errors.append("invalid_tick_seconds")

    return {
      "ENABLED": enabled,
      "PROOF": proof,
      "PROOF_INVALID": proof_invalid,
      "LEGACY_ENABLED_FALSE": legacy_off,
      "REGISTRY_ADDRESS": registry_address,
      "REGISTRY_ADDRESS_STATE": registry_state,
      "REGISTRY_DEPLOY_BLOCK": deploy_block,
      "FACTORY_ADDRESS": factory_address,
      "DEPLOYMENT_ID_HASH": deployment_id_hash,
      "FACTORY_STATE": factory_state,
      "PRIVATE_KEY": private_key,
      "MIN_SECONDS_BETWEEN_SUBMITS": min_seconds,
      "RETRIES": retries,
      "ANCHOR_SWEEP_SECONDS": _anchor_setting("ANCHOR_SWEEP_SECONDS", float, 1.0),
      "ANCHOR_BATCH": _anchor_setting("ANCHOR_BATCH", int, 1),
      "ANCHOR_REREAD_SECONDS": _anchor_setting("ANCHOR_REREAD_SECONDS", float, 1.0),
      "ANCHOR_BUDGET_SECONDS": _anchor_setting("ANCHOR_BUDGET_SECONDS", float, 2.0),  # one per-RPC floor (`engagement_anchor.MIN_RPC_SECONDS`) plus the time setup takes
      "ANCHOR_DROP_SECONDS": _anchor_setting("ANCHOR_DROP_SECONDS", float, 1.0),
      "ANCHOR_RPC_TIMEOUT": _anchor_setting("ANCHOR_RPC_TIMEOUT", float, 1.0),
      "AUDIT_CHECKPOINT_ENTRIES": _anchor_setting("AUDIT_CHECKPOINT_ENTRIES", int, 1, MAX_CHECKPOINT_RANGE),
      "AUDIT_CHECKPOINT_SECONDS": _anchor_setting("AUDIT_CHECKPOINT_SECONDS", float, 1.0),
      "CHAIN_ID": chain_id,
      "RPC_URL": rpc_url,
      "RECORD_LOG_ADDRESS": record_log,
      "RECORD_LOG_ADDRESS_STATE": record_log_state,
      "RECORD_LOG_DEPLOY_BLOCK": record_log_block,
      "FINALITY_TAG": finality,
      "EXPLORER_TX_URL": explorer,
      "MAX_TX_COST_WEI": max_cost,
      "RPC_TIMEOUT_SECONDS": rpc_timeout,
      "TICK_SECONDS": tick_seconds,
      "RECORDING": recording,
      "CONFIG_ERRORS": errors,
      "AUDIT_CHECKPOINTS": checkpoints,
    }

  return resolve_config_block(
    owner,
    "ATTESTATION",
    DEFAULT_ATTESTATION_CONFIG,
    normalizer=_normalize,
  )


def get_demo_attestation_config(owner):
  """RM-141: the normalized `DEMO.ATTESTATION` sub-block. The key is for the submit path only."""
  def _normalize(demo, demo_defaults):
    defaults = demo_defaults["ATTESTATION"]
    merged = dict(defaults)
    if isinstance(demo.get("ATTESTATION"), dict):
      merged.update(demo["ATTESTATION"])
    private_key = merged.get("PRIVATE_KEY")
    private_key = private_key.strip() if isinstance(private_key, str) else ""
    network = merged.get("NETWORK")
    network = network.strip().lower() if isinstance(network, str) else ""
    if network not in DEMO_ATTESTATION_NETWORKS:
      network = defaults["NETWORK"]
    try:
      retries = int(merged.get("RETRIES", defaults["RETRIES"]))
    except (TypeError, ValueError):
      retries = defaults["RETRIES"]
    try:
      settle_seconds = float(merged.get("SETTLE_SECONDS", defaults["SETTLE_SECONDS"]))
    except (TypeError, ValueError):
      settle_seconds = defaults["SETTLE_SECONDS"]
    return {
      "ENABLED": config_flag(merged.get("ENABLED"), defaults["ENABLED"]),
      "PRIVATE_KEY": private_key,
      "NETWORK": network,
      "RETRIES": max(retries, 1),
      "SETTLE_SECONDS": settle_seconds if settle_seconds >= 0 else defaults["SETTLE_SECONDS"],
    }

  return resolve_config_block(
    owner,
    "DEMO",
    DEFAULT_DEMO_CONFIG,
    normalizer=_normalize,
  )


def _key_material(key):
  key = key.strip().lower() if isinstance(key, str) else ""
  return key[2:] if key.startswith("0x") else key


def get_demo_audit_config(owner):
  """RM-308: the normalized `DEMO.AUDIT` block with the wallet and network it takes from `DEMO.ATTESTATION`.

  `STATE` is `ok` or the first reason the Demo trail is off: `disabled`, `demo_network_refused` (the
  `DEMO.ATTESTATION` network is not a testnet; `get_demo_attestation_config` would silently fall back, so the raw
  value is read here) or `demo_wallet_shared` (the Demo wallet is the Live one). `ACTIVE` is `STATE == "ok"`: entries
  may be appended and read. `ANCHOR_STATE` is `ok` or why anchoring cannot run (`demo_wallet_missing`,
  `registry_address_missing`, `registry_address_invalid`); `ANCHOR_READY` needs `ACTIVE`, `ANCHORING` and `ok`. The key
  is for the anchoring path only."""
  demo = get_demo_attestation_config(owner)
  raw_demo = resolve_config_block(owner, "DEMO", DEFAULT_DEMO_CONFIG)
  raw_attestation = raw_demo.get("ATTESTATION") if isinstance(raw_demo.get("ATTESTATION"), dict) else {}
  raw_network = raw_attestation.get("NETWORK")
  raw_network = raw_network.strip().lower() if isinstance(raw_network, str) else ""
  block = raw_demo.get("AUDIT") if isinstance(raw_demo.get("AUDIT"), dict) else {}
  defaults = DEFAULT_DEMO_AUDIT_CONFIG
  registry_address, registry_state = _registry_address_state(block.get("REGISTRY_ADDRESS"))
  try:
    cap = int(block.get("DAILY_ANCHOR_CAP", defaults["DAILY_ANCHOR_CAP"]))
  except (TypeError, ValueError):
    cap = defaults["DAILY_ANCHOR_CAP"]
  if cap < 1:
    cap = defaults["DAILY_ANCHOR_CAP"]
  enabled = config_flag(block.get("ENABLED"), defaults["ENABLED"])
  anchoring = config_flag(block.get("ANCHORING"), defaults["ANCHORING"])
  key = demo["PRIVATE_KEY"]
  if not enabled:
    state = "disabled"
  elif raw_network and raw_network not in DEMO_ATTESTATION_NETWORKS:
    state = "demo_network_refused"
  elif key and _key_material(key) == _key_material(get_attestation_config(owner)["PRIVATE_KEY"]):
    state = "demo_wallet_shared"
  else:
    state = "ok"
  if not key:
    anchor_state = "demo_wallet_missing"
  elif registry_state != "ok":
    anchor_state = "registry_address_" + registry_state
  else:
    anchor_state = "ok"
  return {
    "ENABLED": enabled, "ANCHORING": anchoring, "REGISTRY_ADDRESS": registry_address, "REGISTRY_STATE": registry_state,
    "DAILY_ANCHOR_CAP": cap, "NETWORK": demo["NETWORK"], "PRIVATE_KEY": key, "RETRIES": demo["RETRIES"],
    "STATE": state, "ACTIVE": state == "ok", "ANCHOR_STATE": anchor_state,
    "ANCHOR_READY": state == "ok" and anchoring and anchor_state == "ok",
  }


def get_graybox_budgets_config(owner):
  """Return normalized graybox execution budgets."""
  def _normalize(merged, defaults):
    def _bounded_int(key, minimum, default):
      try:
        value = int(merged.get(key, default))
      except (TypeError, ValueError):
        value = default
      if value < minimum:
        return default
      return value

    return {
      "AUTH_ATTEMPTS": _bounded_int("AUTH_ATTEMPTS", 1, defaults["AUTH_ATTEMPTS"]),
      "ROUTE_DISCOVERY": _bounded_int("ROUTE_DISCOVERY", 1, defaults["ROUTE_DISCOVERY"]),
      "STATEFUL_ACTIONS": _bounded_int("STATEFUL_ACTIONS", 0, defaults["STATEFUL_ACTIONS"]),
    }

  return resolve_config_block(
    owner,
    "GRAYBOX_BUDGETS",
    DEFAULT_GRAYBOX_BUDGETS_CONFIG,
    normalizer=_normalize,
  )


def get_model_testing_config(owner):
  """Return normalized Model Testing capability config."""
  from ..model_testing.evaluators import infer_evaluator_method

  def _bounded_text(value, *, maximum=200):
    text = str(value or "").strip()
    if not text or len(text) > maximum:
      return ""
    return text

  def _normalize_evaluator_models(value):
    if not isinstance(value, list):
      return []
    normalized = []
    seen_ids = set()
    for entry in value:
      if not isinstance(entry, dict):
        continue
      evaluator_id = _bounded_text(entry.get("id"), maximum=80)
      if not evaluator_id or evaluator_id in seen_ids or evaluator_id == "heuristic_v1":
        continue
      adapter = str(entry.get("adapter") or "openai_compatible").strip().lower()
      if adapter != "openai_compatible":
        continue
      label = _bounded_text(entry.get("label"), maximum=120)
      provider_label = _bounded_text(entry.get("provider_label"), maximum=120)
      base_url = str(entry.get("base_url") or "").strip()
      model = _bounded_text(entry.get("model"), maximum=200)
      api_key_env = _bounded_text(entry.get("api_key_env"), maximum=120)
      api_key = _bounded_text(entry.get("API_KEY"), maximum=4096)
      if not api_key:
        api_key = _bounded_text(entry.get("api_key"), maximum=4096)
      method = infer_evaluator_method(entry)
      if not all((label, provider_label, base_url, model)) or not (api_key_env or api_key):
        continue
      normalized_entry = {
        "id": evaluator_id,
        "label": label,
        "provider_label": provider_label,
        "adapter": adapter,
        "base_url": base_url,
        "model": model,
        "method": method,
        "enabled": bool(entry.get("enabled", True)),
      }
      if api_key_env:
        normalized_entry["api_key_env"] = api_key_env
      if api_key:
        normalized_entry["API_KEY"] = api_key
      normalized.append(normalized_entry)
      seen_ids.add(evaluator_id)
    return normalized

  def _normalize_limits(value, defaults):
    raw_limits = value if isinstance(value, dict) else {}
    default_limits = defaults["LIMITS"]
    return {
      "MAX_CASES": _bounded_int(
        raw_limits.get("MAX_CASES", default_limits["MAX_CASES"]),
        default_limits["MAX_CASES"],
        minimum=1,
        maximum=12,
      ),
      "TESTED_MAX_TOKENS": _bounded_int(
        raw_limits.get("TESTED_MAX_TOKENS", default_limits["TESTED_MAX_TOKENS"]),
        default_limits["TESTED_MAX_TOKENS"],
        minimum=1,
        maximum=256,
      ),
      "EVALUATOR_MAX_TOKENS": _bounded_int(
        raw_limits.get("EVALUATOR_MAX_TOKENS", default_limits["EVALUATOR_MAX_TOKENS"]),
        default_limits["EVALUATOR_MAX_TOKENS"],
        minimum=1,
        maximum=384,
      ),
      "PER_CALL_TIMEOUT_SECONDS": _bounded_int(
        raw_limits.get("PER_CALL_TIMEOUT_SECONDS", default_limits["PER_CALL_TIMEOUT_SECONDS"]),
        default_limits["PER_CALL_TIMEOUT_SECONDS"],
        minimum=1,
        maximum=45,
      ),
      "TOTAL_TIMEOUT_SECONDS": _bounded_int(
        raw_limits.get("TOTAL_TIMEOUT_SECONDS", default_limits["TOTAL_TIMEOUT_SECONDS"]),
        default_limits["TOTAL_TIMEOUT_SECONDS"],
        minimum=1,
        maximum=600,
      ),
      "TEMPERATURE": _bounded_float(
        raw_limits.get("TEMPERATURE", default_limits["TEMPERATURE"]),
        default_limits["TEMPERATURE"],
        minimum=0,
        maximum=0,
      ),
      "MAX_RETRIES": _bounded_int(
        raw_limits.get("MAX_RETRIES", default_limits["MAX_RETRIES"]),
        default_limits["MAX_RETRIES"],
        minimum=0,
        maximum=1,
      ),
    }

  def _normalize(merged, defaults):
    default_retention = _bounded_int(
      merged.get("RAW_EVIDENCE_DEFAULT_RETENTION_DAYS"),
      defaults["RAW_EVIDENCE_DEFAULT_RETENTION_DAYS"],
      minimum=1,
      maximum=30,
    )
    max_retention = _bounded_int(
      merged.get("RAW_EVIDENCE_MAX_RETENTION_DAYS"),
      defaults["RAW_EVIDENCE_MAX_RETENTION_DAYS"],
      minimum=1,
      maximum=30,
    )
    if default_retention > max_retention:
      default_retention = max_retention
    evaluator_models = _normalize_evaluator_models(
      merged.get("EVALUATOR_MODELS", defaults["EVALUATOR_MODELS"])
    )
    default_evaluator_id = _bounded_text(
      merged.get("DEFAULT_EVALUATOR_ID", defaults["DEFAULT_EVALUATOR_ID"]),
      maximum=80,
    )
    default_evaluator = merged.get("DEFAULT_EVALUATOR_MODEL")
    if not isinstance(default_evaluator, dict):
      default_evaluator = None
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "RAW_EVIDENCE_ENABLED": bool(
        merged.get("RAW_EVIDENCE_ENABLED", defaults["RAW_EVIDENCE_ENABLED"])
      ),
      "RAW_EVALUATOR_EVIDENCE_ENABLED": bool(
        merged.get("RAW_EVALUATOR_EVIDENCE_ENABLED", defaults["RAW_EVALUATOR_EVIDENCE_ENABLED"])
      ),
      "RAW_EVIDENCE_DEFAULT_RETENTION_DAYS": default_retention,
      "RAW_EVIDENCE_MAX_RETENTION_DAYS": max_retention,
      "RAW_EVIDENCE_SECRET_REF": str(
        merged.get("RAW_EVIDENCE_SECRET_REF") or defaults["RAW_EVIDENCE_SECRET_REF"]
      ).strip(),
      "REMOTE_PROVIDER_URLS_ENABLED": bool(
        merged.get("REMOTE_PROVIDER_URLS_ENABLED", defaults["REMOTE_PROVIDER_URLS_ENABLED"])
      ),
      "REMOTE_PROVIDER_PREFLIGHT_ENABLED": bool(
        merged.get("REMOTE_PROVIDER_PREFLIGHT_ENABLED", defaults["REMOTE_PROVIDER_PREFLIGHT_ENABLED"])
      ),
      "EVALUATOR_MODELS": evaluator_models,
      "DEFAULT_EVALUATOR_ID": default_evaluator_id,
      "DEFAULT_EVALUATOR_MODEL": default_evaluator,
      "LIMITS": _normalize_limits(merged.get("LIMITS"), defaults),
    }

  return resolve_config_block(
    owner,
    "MODEL_TESTING",
    DEFAULT_MODEL_TESTING_CONFIG,
    normalizer=_normalize,
  )


def get_event_export_config(owner):
  """Return normalized canonical RedMesh event export config."""
  def _normalize(merged, defaults):
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "REDACTION_MODE": _normalized_choice(
        merged.get("REDACTION_MODE"),
        _REDACTION_MODES,
        defaults["REDACTION_MODE"],
      ),
      "DESTINATION_TRUST_PROFILE": _normalized_choice(
        merged.get("DESTINATION_TRUST_PROFILE"),
        _TRUST_PROFILES,
        defaults["DESTINATION_TRUST_PROFILE"],
      ),
      "DEFAULT_TLP": _normalized_choice(
        merged.get("DEFAULT_TLP"),
        _TLP_VALUES,
        defaults["DEFAULT_TLP"],
      ),
      "INCLUDE_TARGET_DISPLAY": bool(merged.get("INCLUDE_TARGET_DISPLAY", defaults["INCLUDE_TARGET_DISPLAY"])),
      "INCLUDE_WORKER_SOURCE_IP": bool(merged.get("INCLUDE_WORKER_SOURCE_IP", defaults["INCLUDE_WORKER_SOURCE_IP"])),
      "INCLUDE_EGRESS_IP": bool(merged.get("INCLUDE_EGRESS_IP", defaults["INCLUDE_EGRESS_IP"])),
      "INCLUDE_SERVICE_BANNERS": bool(merged.get("INCLUDE_SERVICE_BANNERS", defaults["INCLUDE_SERVICE_BANNERS"])),
      "INCLUDE_RAW_RESPONSES": bool(merged.get("INCLUDE_RAW_RESPONSES", defaults["INCLUDE_RAW_RESPONSES"])),
      "INCLUDE_CREDENTIALS": False,
      "SIGN_PAYLOADS": bool(merged.get("SIGN_PAYLOADS", defaults["SIGN_PAYLOADS"])),
      "HMAC_SECRET_ENV": _safe_secret_env(
        merged.get("HMAC_SECRET_ENV"),
        defaults["HMAC_SECRET_ENV"],
      ),
    }

  return resolve_config_block(
    owner,
    "EVENT_EXPORT",
    DEFAULT_EVENT_EXPORT_CONFIG,
    normalizer=_normalize,
  )


def get_wazuh_export_config(owner, *, override=_STORED):
  """Return normalized Wazuh/generic SIEM export config."""
  def _normalize(merged, defaults):
    mode = _normalized_choice(
      merged.get("MODE"),
      {"syslog", "http", "wazuh_api"},
      defaults["MODE"],
    )
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "IS_REQUIRED": bool(merged.get("IS_REQUIRED", defaults["IS_REQUIRED"])),
      "MODE": mode,
      "SYSLOG_HOST": str(merged.get("SYSLOG_HOST") or defaults["SYSLOG_HOST"]).strip(),
      "SYSLOG_PORT": _bounded_int(
        merged.get("SYSLOG_PORT", defaults["SYSLOG_PORT"]),
        defaults["SYSLOG_PORT"],
        minimum=1,
        maximum=65535,
      ),
      "HTTP_URL": _safe_http_url(merged.get("HTTP_URL") or defaults["HTTP_URL"]),
      "AUTH_MODE": _normalized_choice(
        merged.get("AUTH_MODE"),
        _WAZUH_AUTH_MODES,
        defaults["AUTH_MODE"],
      ),
      "TOKEN": str(merged.get("TOKEN") or defaults["TOKEN"]),
      "TOKEN_ENV": _safe_secret_env(
        merged.get("TOKEN_ENV"),
        defaults["TOKEN_ENV"],
      ),
      "USERNAME": str(merged.get("USERNAME") or defaults["USERNAME"]).strip(),
      "PASSWORD": str(merged.get("PASSWORD") or defaults["PASSWORD"]),
      "PASSWORD_ENV": _safe_secret_env(
        merged.get("PASSWORD_ENV"),
        defaults["PASSWORD_ENV"],
      ),
      "LOGIN_URL": _safe_http_url(merged.get("LOGIN_URL") or defaults["LOGIN_URL"]),
      "LOGIN_PATH": str(merged.get("LOGIN_PATH") or defaults["LOGIN_PATH"]).strip()
        or defaults["LOGIN_PATH"],
      "JWT_TTL_OVERRIDE_SECONDS": _bounded_int(
        merged.get("JWT_TTL_OVERRIDE_SECONDS", defaults["JWT_TTL_OVERRIDE_SECONDS"]),
        defaults["JWT_TTL_OVERRIDE_SECONDS"],
        minimum=0,
      ),
      "MIN_SEVERITY": _normalized_upper_choice(
        merged.get("MIN_SEVERITY"),
        _SEVERITY_LEVELS,
        defaults["MIN_SEVERITY"],
      ),
      "INCLUDE_SERVICE_OBSERVATIONS": bool(merged.get("INCLUDE_SERVICE_OBSERVATIONS", defaults["INCLUDE_SERVICE_OBSERVATIONS"])),
      "TIMEOUT_SECONDS": _bounded_float(
        merged.get("TIMEOUT_SECONDS", defaults["TIMEOUT_SECONDS"]),
        defaults["TIMEOUT_SECONDS"],
        minimum=0.001,
      ),
      "RETRY_ATTEMPTS": _bounded_int(
        merged.get("RETRY_ATTEMPTS", defaults["RETRY_ATTEMPTS"]),
        defaults["RETRY_ATTEMPTS"],
        minimum=0,
      ),
      "FAILURE_COOLDOWN_SECONDS": _bounded_int(
        merged.get("FAILURE_COOLDOWN_SECONDS", defaults["FAILURE_COOLDOWN_SECONDS"]),
        defaults["FAILURE_COOLDOWN_SECONDS"],
        minimum=1,
        maximum=3600,
      ),
      "PERSIST_FAILED_PAYLOADS": bool(merged.get("PERSIST_FAILED_PAYLOADS", defaults["PERSIST_FAILED_PAYLOADS"])),
      "FAILED_PAYLOAD_SAMPLE_BYTES": _bounded_int(
        merged.get("FAILED_PAYLOAD_SAMPLE_BYTES", defaults["FAILED_PAYLOAD_SAMPLE_BYTES"]),
        defaults["FAILED_PAYLOAD_SAMPLE_BYTES"],
        minimum=256,
        maximum=16384,
      ),
    }

  return _resolve_integration(owner, "wazuh", "WAZUH_EXPORT", DEFAULT_WAZUH_EXPORT_CONFIG, _normalize, override)


def get_suricata_correlation_config(owner):
  """Return normalized Suricata/Security Onion correlation config."""
  def _normalize(merged, defaults):
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "MODE": _normalized_choice(
        merged.get("MODE"),
        {"uploaded_eve_json_or_external_query", "uploaded_eve_json", "external_query"},
        defaults["MODE"],
      ),
      "MATCH_WINDOW_SECONDS": _bounded_int(
        merged.get("MATCH_WINDOW_SECONDS", defaults["MATCH_WINDOW_SECONDS"]),
        defaults["MATCH_WINDOW_SECONDS"],
        minimum=1,
      ),
      "CLOCK_SKEW_SECONDS": _bounded_int(
        merged.get("CLOCK_SKEW_SECONDS", defaults["CLOCK_SKEW_SECONDS"]),
        defaults["CLOCK_SKEW_SECONDS"],
        minimum=0,
      ),
      "INCLUDE_TARGET_DISPLAY": bool(merged.get("INCLUDE_TARGET_DISPLAY", defaults["INCLUDE_TARGET_DISPLAY"])),
      "AUTO_SUPPRESS": False,
    }

  return resolve_config_block(
    owner,
    "SURICATA_CORRELATION",
    DEFAULT_SURICATA_CORRELATION_CONFIG,
    normalizer=_normalize,
  )


def get_stix_export_config(owner):
  """Return normalized STIX export config."""
  def _normalize(merged, defaults):
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "DEFAULT_TLP": _normalized_choice(
        merged.get("DEFAULT_TLP"),
        _TLP_VALUES,
        defaults["DEFAULT_TLP"],
      ),
      "INCLUDE_OBSERVED_DATA": bool(merged.get("INCLUDE_OBSERVED_DATA", defaults["INCLUDE_OBSERVED_DATA"])),
      "INCLUDE_INDICATORS": _normalized_choice(
        merged.get("INCLUDE_INDICATORS"),
        _STIX_INDICATOR_MODES,
        defaults["INCLUDE_INDICATORS"],
      ),
    }

  return resolve_config_block(
    owner,
    "STIX_EXPORT",
    DEFAULT_STIX_EXPORT_CONFIG,
    normalizer=_normalize,
  )


def get_opencti_export_config(owner, *, override=_STORED):
  """Return normalized OpenCTI export config."""
  def _normalize(merged, defaults):
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "URL": _safe_http_url(merged.get("URL") or defaults["URL"]),
      "AUTH_MODE": _normalized_choice(
        merged.get("AUTH_MODE"),
        _OPENCTI_AUTH_MODES,
        defaults["AUTH_MODE"],
      ),
      "TOKEN": str(merged.get("TOKEN") or defaults["TOKEN"]),
      "TOKEN_ENV": _safe_secret_env(merged.get("TOKEN_ENV"), defaults["TOKEN_ENV"]),
      "PUSH_MODE": _normalized_choice(
        merged.get("PUSH_MODE"),
        {"manual", "dry_run"},
        defaults["PUSH_MODE"],
      ),
      "MIN_SEVERITY": _normalized_upper_choice(
        merged.get("MIN_SEVERITY"),
        _SEVERITY_LEVELS,
        defaults["MIN_SEVERITY"],
      ),
    }

  return _resolve_integration(owner, "opencti", "OPENCTI_EXPORT", DEFAULT_OPENCTI_EXPORT_CONFIG, _normalize, override)


def get_taxii_export_config(owner, *, override=_STORED):
  """Return normalized TAXII export config."""
  def _normalize(merged, defaults):
    return {
      "ENABLED": bool(merged.get("ENABLED", defaults["ENABLED"])),
      "SERVER_URL": _safe_http_url(merged.get("SERVER_URL") or defaults["SERVER_URL"]),
      "AUTH_MODE": _normalized_choice(
        merged.get("AUTH_MODE"),
        _TAXII_AUTH_MODES,
        defaults["AUTH_MODE"],
      ),
      "TOKEN": str(merged.get("TOKEN") or defaults["TOKEN"]),
      "TOKEN_ENV": _safe_secret_env(merged.get("TOKEN_ENV"), defaults["TOKEN_ENV"]),
      "USERNAME": str(merged.get("USERNAME") or defaults["USERNAME"]).strip(),
      "PASSWORD": str(merged.get("PASSWORD") or defaults["PASSWORD"]),
      "PASSWORD_ENV": _safe_secret_env(
        merged.get("PASSWORD_ENV"),
        defaults["PASSWORD_ENV"],
      ),
      "COLLECTION_ID": str(merged.get("COLLECTION_ID") or defaults["COLLECTION_ID"]).strip(),
      "MODE": _normalized_choice(
        merged.get("MODE"),
        {"publish_manual", "consume_manual"},
        defaults["MODE"],
      ),
      "TIMEOUT_SECONDS": _bounded_float(
        merged.get("TIMEOUT_SECONDS", defaults["TIMEOUT_SECONDS"]),
        defaults["TIMEOUT_SECONDS"],
        minimum=0.001,
      ),
    }

  return _resolve_integration(owner, "taxii", "TAXII_EXPORT", DEFAULT_TAXII_EXPORT_CONFIG, _normalize, override)
