import re
from copy import deepcopy
from urllib.parse import urlparse

from ..constants import (
  REDMESH_BACKEND_VERSION,
  COMMON_PORTS,
  COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS,
  DISTRIBUTION_MIRROR,
  DISTRIBUTION_SLICE,
  FEATURE_CATALOG,
  JOB_STATUS_RUNNING,
  LOCAL_WORKERS_MAX,
  LOCAL_WORKERS_MIN,
  PORT_ORDER_SEQUENTIAL,
  PORT_ORDER_SHUFFLE,
  RUN_MODE_CONTINUOUS_MONITORING,
  RUN_MODE_SINGLEPASS,
  TIMEOUT_PROFILES,
  TIMEOUT_PROFILE_STANDARD,
  ScanType,
)
from ..models import (
  CStoreJobRunning,
  JobConfig,
)
from ..graybox.models.target_config import (
  GrayboxTargetConfig,
  collect_target_config_secret_refs,
  validate_target_config_secret_ref_positions,
)
from ..graybox.http_client import validate_target_config_paths
from ..graybox.safety import SafetyControls
from ..repositories import ArtifactRepository, JobStateRepository
from ..repositories.cstore import AttestationStoreError
from ..tenancy.effective_targets import resolve_launch_target, target_snapshot, validate_effective_config
from ..graybox.scenario_runtime import (
  GRAYBOX_ASSIGNMENT_MIRROR,
  GRAYBOX_ASSIGNMENT_SLICE,
  GRAYBOX_DEFAULT_REQUEST_BUDGET,
  build_graybox_worker_assignments,
  summarize_graybox_worker_assignments,
)
from .config import get_graybox_budgets_config
from .event_hooks import emit_lifecycle_event
from .secrets import collect_secret_refs_from_job_config, persist_job_config_with_secrets
from ..tenancy.engagements import (ROE_ENFORCEMENT_UNAVAILABLE, ROE_STRICT, SAFETY_PROFILES, SCAN_MODES,
                                   effective_credential_attempts, feature_ids_for_kind, ports_outside)
from ..attestation_v2.body import activation_key
from ..attestation_v2.outbox import attestation_secret
from ..attestation_v2.scan_events import ATTESTATION_NOT_RECORDABLE, record_launched, unrecordable_reason
from ..tenancy.tenant_contracts import contract_no
from ..tenancy.tenant_assets import ENVIRONMENT_POLICY, launch_environment
from .soc_export_policy import required_soc_launch_error


NETWORK_SCAN_MIN_DELAY_SECONDS = 25.0
NETWORK_SCAN_MAX_DELAY_SECONDS = 70.0
NETWORK_LOW_SCAN_DELAY_WARNING_SECONDS = 15.0
WEBAPP_SCAN_MIN_DELAY_SECONDS = 3.0
WEBAPP_SCAN_MAX_DELAY_SECONDS = 10.0
WEBAPP_LOW_SCAN_DELAY_WARNING_SECONDS = 3.0
DUNE_DELAY_PROFILES = {
  ScanType.NETWORK.value: {
    "min_seconds": NETWORK_SCAN_MIN_DELAY_SECONDS,
    "max_seconds": NETWORK_SCAN_MAX_DELAY_SECONDS,
    "low_seconds": NETWORK_LOW_SCAN_DELAY_WARNING_SECONDS,
  },
  ScanType.WEBAPP.value: {
    "min_seconds": WEBAPP_SCAN_MIN_DELAY_SECONDS,
    "max_seconds": WEBAPP_SCAN_MAX_DELAY_SECONDS,
    "low_seconds": WEBAPP_LOW_SCAN_DELAY_WARNING_SECONDS,
  },
}
PRODUCTION_LOCAL_WORKERS = 1
DEFAULT_MONITOR_INTERVAL_SECONDS = 24 * 60 * 60
LOW_MONITOR_INTERVAL_SECONDS = DEFAULT_MONITOR_INTERVAL_SECONDS

UNSAFE_CONFIRMATION_DUNE_DISABLED = "dune-disabled"
UNSAFE_CONFIRMATION_DUNE_DELAY_BELOW_PRODUCTION = "dune-delay-below-production"
UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW = "continuous-interval-low"
UNSAFE_CONFIRMATION_CONTINUOUS_MONITORING_OFF = "continuous-monitoring-off"
UNSAFE_CONFIRMATION_REDACT_CREDENTIALS_OFF = "redact-credentials-off"
UNSAFE_CONFIRMATION_ICS_SAFE_MODE_OFF = "ics-safe-mode-off"
UNSAFE_CONFIRMATION_TLS_VERIFICATION_OFF = "tls-verification-off"
UNSAFE_CONFIRMATION_STATEFUL_PROBES_ON = "stateful-probes-on"
UNSAFE_CONFIRMATION_MIRROR_STATEFUL_ON = "mirror-stateful-on"
UNSAFE_CONFIRMATION_UNVERIFIED_AUTH_ON = "unverified-auth-on"
UNSAFE_CONFIRMATION_THREADS_PER_NODE_RAISED = "threads-per-node-raised"

UNSAFE_CONFIRMATION_IDS = {
  UNSAFE_CONFIRMATION_DUNE_DISABLED,
  UNSAFE_CONFIRMATION_DUNE_DELAY_BELOW_PRODUCTION,
  UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW,
  UNSAFE_CONFIRMATION_CONTINUOUS_MONITORING_OFF,
  UNSAFE_CONFIRMATION_REDACT_CREDENTIALS_OFF,
  UNSAFE_CONFIRMATION_ICS_SAFE_MODE_OFF,
  UNSAFE_CONFIRMATION_TLS_VERIFICATION_OFF,
  UNSAFE_CONFIRMATION_STATEFUL_PROBES_ON,
  UNSAFE_CONFIRMATION_MIRROR_STATEFUL_ON,
  UNSAFE_CONFIRMATION_UNVERIFIED_AUTH_ON,
  UNSAFE_CONFIRMATION_THREADS_PER_NODE_RAISED,
}


def _job_repo(owner):
  getter = getattr(type(owner), "_get_job_state_repository", None)
  if callable(getter):
    return getter(owner)
  return JobStateRepository(owner)


def validation_error(message: str):
  """Return a consistent validation error payload."""
  return {"error": "validation_error", "detail": message}


def _raw_socket_available():
  """Whether this node can open a raw socket (CAP_NET_RAW) for SYN scans.

  Imported lazily so launch_api stays importable without the worker package.
  """
  from ..worker.syn_scan import raw_socket_available
  return raw_socket_available()


def _normalize_scan_mode(value):
  """Normalize and format-validate a network scan_mode. Returns ``(mode, error)``."""
  mode = (value or "connect").strip().lower()
  if mode not in SCAN_MODES:
    return None, validation_error(
      "scan_mode must be one of: {}".format(", ".join(sorted(SCAN_MODES)))
    )
  return mode, None


def resolve_network_scan_mode(value):
  """Validate and capability-check a network scan_mode.

  Returns ``(mode, None)`` on success or ``(None, error_payload)``. Format validation comes
  before the node capability check: a ``syn`` request on a node without a raw socket is refused
  at launch with a typed ``scan_mode_unavailable`` error rather than downgraded to a full
  handshake. RM-094. RM-125: an engagement no longer gates the scan mode.
  """
  mode, error = _normalize_scan_mode(value)
  if error:
    return None, error
  if mode == "syn" and not _raw_socket_available():
    return None, {"error": "scan_mode_unavailable",
                  "detail": "SYN scan mode requires a raw socket (CAP_NET_RAW) on the node"}
  return mode, None


def normalize_network_timeout_profile(value):
  normalized = str(value or TIMEOUT_PROFILE_STANDARD).strip().upper()
  if normalized not in TIMEOUT_PROFILES:
    return None, validation_error(
      "timeout_profile must be STANDARD or THOROUGH for network scans"
    )
  return normalized, None


def _parse_confirmation_ids(value):
  if value in (None, ""):
    return set(), None
  if not isinstance(value, (list, tuple, set)):
    return None, validation_error("unsafe_launch_confirmations must be a list of strings")
  confirmation_ids = set()
  for item in value:
    if not isinstance(item, str) or not item.strip():
      return None, validation_error("unsafe_launch_confirmations must contain non-empty strings")
    confirmation_ids.add(item.strip())
  unknown = sorted(confirmation_ids - UNSAFE_CONFIRMATION_IDS)
  if unknown:
    return None, validation_error(
      "unsafe_launch_confirmations contains unknown id(s): " + ", ".join(unknown)
    )
  return confirmation_ids, None


def _parse_float_setting(value, field_path: str, *, default: float | None = None):
  if value is None or value == "":
    value = default
  if isinstance(value, bool):
    return None, validation_error(f"{field_path} must be a number")
  try:
    parsed = float(value)
  except (TypeError, ValueError):
    return None, validation_error(f"{field_path} must be a number")
  return parsed, None


def _parse_int_setting(value, field_path: str, *, default: int | None = None):
  if value is None or value == "":
    value = default
  if isinstance(value, bool):
    return None, validation_error(f"{field_path} must be an integer")
  try:
    parsed = int(value)
  except (TypeError, ValueError):
    return None, validation_error(f"{field_path} must be an integer")
  return parsed, None


def _validate_unsafe_confirmations(*, required_ids: set[str], provided_ids: set[str]):
  missing = sorted(required_ids - provided_ids)
  if missing:
    return validation_error(
      "Unsafe launch setting(s) require confirmation: " + ", ".join(missing)
    )
  return None


def _auth_allows_unverified(auth_desc) -> bool:
  return bool(getattr(auth_desc, "allow_unverified_auth", False))


def _parse_positive_int(value, field_path: str, *, default=None,
                        maximum: int | None = None):
  """Parse a launcher numeric input as a positive integer.

  Numeric strings are accepted for UI/API compatibility. Invalid,
  boolean, zero, and negative values are rejected instead of silently
  falling back to defaults because these values affect scanner safety.
  """
  if value is None:
    value = default
  if isinstance(value, bool):
    return None, validation_error(f"{field_path} must be a positive integer")
  if isinstance(value, str):
    value = value.strip()
  if isinstance(value, float) and not value.is_integer():
    return None, validation_error(f"{field_path} must be a positive integer")
  if value == "" or value is None:
    return None, validation_error(f"{field_path} must be a positive integer")
  try:
    parsed = int(value)
  except (TypeError, ValueError):
    return None, validation_error(f"{field_path} must be a positive integer")
  if parsed <= 0:
    return None, validation_error(f"{field_path} must be greater than 0")
  if maximum is not None and parsed > maximum:
    return None, validation_error(
      f"{field_path} must be less than or equal to {maximum}"
    )
  return parsed, None


def _dune_delay_profile(scan_type):
  return DUNE_DELAY_PROFILES.get(
    str(scan_type or ScanType.NETWORK.value),
    DUNE_DELAY_PROFILES[ScanType.NETWORK.value],
  )


def _validate_positive_int_field(container, key, field_path: str, *,
                                  maximum: int | None = None):
  if not isinstance(container, dict) or key not in container:
    return None
  parsed, err = _parse_positive_int(
    container.get(key), field_path, maximum=maximum,
  )
  if err:
    return err
  container[key] = parsed
  return None


def _validate_positive_int_list(container, key, field_path: str):
  if not isinstance(container, dict) or key not in container:
    return None
  values = container.get(key)
  if not isinstance(values, list):
    return validation_error(f"{field_path} must be a list of positive integers")
  parsed_values = []
  for idx, value in enumerate(values):
    parsed, err = _parse_positive_int(value, f"{field_path}[{idx}]")
    if err:
      return err
    parsed_values.append(parsed)
  container[key] = parsed_values
  return None


def _validate_graybox_numeric_fields(canonical: dict | None):
  """Validate scanner-safety numeric fields in canonical target_config."""
  if not isinstance(canonical, dict):
    return None
  discovery = canonical.get("discovery") or {}
  for key in ("max_pages", "max_depth"):
    err = _validate_positive_int_field(discovery, key, f"discovery.{key}")
    if err:
      return err

  access = canonical.get("access_control") or {}
  for idx, endpoint in enumerate(access.get("idor_endpoints") or []):
    err = _validate_positive_int_list(
      endpoint, "test_ids", f"access_control.idor_endpoints[{idx}].test_ids",
    )
    if err:
      return err

  api = canonical.get("api_security") or {}
  err = _validate_positive_int_field(
    api, "max_total_requests", "api_security.max_total_requests",
  )
  if err:
    return err
  for idx, endpoint in enumerate(api.get("object_endpoints") or []):
    err = _validate_positive_int_list(
      endpoint, "test_ids", f"api_security.object_endpoints[{idx}].test_ids",
    )
    if err:
      return err
  for idx, endpoint in enumerate(api.get("property_endpoints") or []):
    err = _validate_positive_int_field(
      endpoint, "test_id",
      f"api_security.property_endpoints[{idx}].test_id",
    )
    if err:
      return err
  for idx, endpoint in enumerate(api.get("resource_endpoints") or []):
    for key in ("baseline_limit", "abuse_limit"):
      err = _validate_positive_int_field(
        endpoint, key, f"api_security.resource_endpoints[{idx}].{key}",
      )
      if err:
        return err
    err = _validate_positive_int_field(
      endpoint, "oversized_payload_bytes",
      f"api_security.resource_endpoints[{idx}].oversized_payload_bytes",
      maximum=262_144,
    )
    if err:
      return err
  return None


def _validate_api_auth_descriptor(auth_desc):
  auth_type = getattr(auth_desc, "auth_type", "form") or "form"
  if auth_type not in ("bearer", "api_key", "basic"):
    return None
  probe_path = (getattr(auth_desc, "authenticated_probe_path", "") or "").strip()
  allow_unverified = bool(getattr(auth_desc, "allow_unverified_auth", False))
  if not probe_path and not allow_unverified:
    return validation_error(
      "api_security.auth.authenticated_probe_path is required for bearer/api_key/basic "
      "auth unless allow_unverified_auth=true"
    )
  if not probe_path:
    return None
  method = (
    getattr(auth_desc, "authenticated_probe_method", "GET") or "GET"
  ).upper()
  allow_non_readonly = bool(
    getattr(auth_desc, "allow_non_readonly_auth_validation_method", False)
  )
  if method not in ("GET", "HEAD") and not allow_non_readonly:
    return validation_error(
      "api_security.auth.authenticated_probe_method must be GET or HEAD "
      "unless allow_non_readonly_auth_validation_method=true"
    )
  return None


def _normalize_carrier_name(value: str) -> str:
  return str(value or "").strip().lower()


def _auth_descriptor_carrier(auth_desc, *, default_auth_type="form"):
  auth_type = getattr(auth_desc, "auth_type", default_auth_type) or default_auth_type
  if auth_type == "bearer":
    header_name = getattr(auth_desc, "bearer_token_header_name", "Authorization")
    return ("header", _normalize_carrier_name(header_name), header_name or "Authorization")
  if auth_type == "basic":
    return ("header", "authorization", "Authorization")
  if auth_type == "api_key":
    location = _normalize_carrier_name(getattr(auth_desc, "api_key_location", "header")) or "header"
    if location == "query":
      param_name = getattr(auth_desc, "api_key_query_param", "api_key")
      return ("query", _normalize_carrier_name(param_name), param_name or "api_key")
    header_name = getattr(auth_desc, "api_key_header_name", "X-Api-Key")
    return ("header", _normalize_carrier_name(header_name), header_name or "X-Api-Key")
  return None


def _validate_gateway_auth_descriptor(gateway_desc):
  if not gateway_desc:
    return None
  auth_type = getattr(gateway_desc, "auth_type", "") or ""
  if auth_type not in ("api_key", "bearer"):
    return validation_error(
      "api_security.gateway_auth.auth_type must be 'api_key' or 'bearer'"
    )
  if auth_type == "bearer":
    header_name = getattr(gateway_desc, "bearer_token_header_name", "Authorization")
    if not _normalize_carrier_name(header_name):
      return validation_error("api_security.gateway_auth.bearer_token_header_name required")
    return None
  location = _normalize_carrier_name(getattr(gateway_desc, "api_key_location", "header")) or "header"
  if location not in ("header", "query"):
    return validation_error(
      "api_security.gateway_auth.api_key_location must be 'header' or 'query'"
    )
  if location == "header":
    header_name = getattr(gateway_desc, "api_key_header_name", "X-Gateway-Key")
    if not _normalize_carrier_name(header_name):
      return validation_error("api_security.gateway_auth.api_key_header_name required")
  else:
    param_name = getattr(gateway_desc, "api_key_query_param", "api_key")
    if not _normalize_carrier_name(param_name):
      return validation_error("api_security.gateway_auth.api_key_query_param required")
  return None


def _validate_layered_auth_carriers(gateway_desc, app_desc):
  gateway_carrier = _auth_descriptor_carrier(gateway_desc, default_auth_type="")
  app_carrier = _auth_descriptor_carrier(app_desc, default_auth_type="form")
  if not gateway_carrier or not app_carrier:
    return None
  gateway_kind, gateway_name, gateway_display = gateway_carrier
  app_kind, app_name, _app_display = app_carrier
  if gateway_kind == app_kind and gateway_name and gateway_name == app_name:
    return validation_error(
      "api_security.gateway_auth and api_security.auth use the same carrier "
      f"{gateway_kind} {gateway_display!r}; configure distinct headers or query parameters"
    )
  return None


def _normalize_allowlist(entries):
  if not entries:
    return []
  if not isinstance(entries, (str, list, tuple, set)):
    return []
  if isinstance(entries, str):
    entries = [entries]
  normalized = []
  for entry in entries:
    value = str(entry).strip()
    if value:
      normalized.append(value.lower())
  return normalized


def _split_allowlist_entries(entries):
  hosts = []
  scopes = []
  for entry in _normalize_allowlist(entries):
    if entry.startswith("/"):
      scopes.append(entry)
      continue
    if "://" in entry:
      parsed = urlparse(entry)
      if parsed.hostname:
        hosts.append(parsed.hostname.lower())
      if parsed.path and parsed.path != "/":
        scopes.append(parsed.path.rstrip("/"))
      continue
    hosts.append(entry)
  return hosts, scopes


def _host_in_allowlist(hostname: str, entries) -> bool:
  hostname = (hostname or "").strip().lower()
  if not hostname:
    return False
  hosts, _ = _split_allowlist_entries(entries)
  if "/" in hostname:
    # RM-165: a CIDR is listed as that exact string; a suffix or an empty host list can never admit a range.
    return hostname in hosts
  if not hosts:
    return True
  return any(hostname == entry or hostname.endswith("." + entry) for entry in hosts)


def _scope_in_allowlist(scope_prefix: str, entries) -> bool:
  _, scopes = _split_allowlist_entries(entries)
  if not scopes:
    return True
  scope_prefix = (scope_prefix or "").strip()
  if not scope_prefix:
    return False
  return any(scope_prefix.startswith(entry) for entry in scopes)


def _extract_scope_prefix(target_config) -> str:
  if not isinstance(target_config, dict):
    return ""
  discovery = target_config.get("discovery") or {}
  if not isinstance(discovery, dict):
    return ""
  return str(discovery.get("scope_prefix", "") or "")


def _extract_discovery_max_pages(target_config) -> int:
  if not isinstance(target_config, dict):
    return 50
  discovery = target_config.get("discovery") or {}
  if not isinstance(discovery, dict):
    return 50
  try:
    return max(int(discovery.get("max_pages", 50) or 50), 1)
  except (TypeError, ValueError):
    return 50


def _validate_graybox_target_config(target_config):
  """Validate typed graybox target_config before workers see it."""
  _, _, error = normalize_graybox_target_config(target_config)
  return error


def normalize_graybox_target_config(target_config, target_config_secrets=None):
  """Validate and canonicalize graybox target_config.

  Returns ``(typed_config, canonical_dict, error)``. ``canonical_dict`` is
  the only target_config shape that may be persisted; it is emitted from
  the typed dataclasses after unknown-key and nested-secret validation.
  """
  if target_config is None:
    if target_config_secrets:
      return None, None, validation_error(
        "target_config_secrets were provided but target_config has no secret_ref entries"
      )
    return GrayboxTargetConfig(), None, None
  if not isinstance(target_config, dict):
    return None, None, validation_error("target_config must be a JSON object")
  if target_config_secrets is not None and not isinstance(target_config_secrets, dict):
    return None, None, validation_error("target_config_secrets must be a JSON object when provided")
  if isinstance(target_config_secrets, dict):
    for key, value in target_config_secrets.items():
      if not isinstance(key, str) or not key.strip():
        return None, None, validation_error("target_config_secrets keys must be non-empty strings")
      if not isinstance(value, str):
        return None, None, validation_error(
          f"target_config_secrets[{key!r}] must be a string"
        )
  try:
    typed_config = GrayboxTargetConfig.from_dict(deepcopy(target_config))
    canonical = typed_config.to_dict()
    numeric_error = _validate_graybox_numeric_fields(canonical)
    if numeric_error:
      return None, None, numeric_error
    typed_config = GrayboxTargetConfig.from_dict(deepcopy(canonical))
    validate_target_config_secret_ref_positions(canonical)
    required_refs = collect_target_config_secret_refs(canonical)
    provided_refs = set((target_config_secrets or {}).keys())
    missing_refs = [ref for ref in required_refs if ref not in provided_refs]
    if missing_refs:
      return None, None, validation_error(
        "target_config secret_ref value(s) missing from target_config_secrets: "
        + ", ".join(missing_refs)
      )
    unknown_refs = sorted(provided_refs - set(required_refs))
    if unknown_refs:
      return None, None, validation_error(
        "target_config_secrets contains unknown secret_ref value(s): "
        + ", ".join(unknown_refs)
      )
  except KeyError as exc:
    return None, None, validation_error(f"target_config is missing required field: {exc}")
  except (TypeError, ValueError) as exc:
    return None, None, validation_error(f"target_config is invalid: {exc}")
  return typed_config, canonical, None


def _pinned_hosts(execution_context):
  """RM-165: the pin and the vhosts of the bound target, which the allowlist checks beside its address."""
  target = execution_context.to_dict()["asset_target"] if execution_context is not None else {}
  return tuple(([target["pinIp"]] if "pinIp" in target else []) + list(target.get("vhosts", ())))


def _validate_authorization_context(
  owner,
  *,
  target_host: str,
  scan_type: str,
  authorized: bool,
  target_confirmation: str,
  target_config,
  extra_hosts=(),
):
  """The launch confirmation and the node's configured target allowlist. RM-165: `extra_hosts` (a pinned
  target's IP and its vhosts) are checked beside the target host.

  RM-095 removed the request-fed context (`scope_id`, `authorization_ref`,
  `engagement_metadata`, `target_allowlist`): the engagement carries it now.
  """
  if not authorized:
    return None, validation_error("Scan authorization required. Confirm you are authorized to scan this target.")

  normalized_host = (target_host or "").strip().lower()
  normalized_confirmation = (target_confirmation or "").strip().lower()
  if normalized_confirmation and normalized_confirmation != normalized_host:
    return None, validation_error(
      f"target_confirmation must echo the resolved target host ({normalized_host})"
    )

  normalized_allowlist = _normalize_allowlist(getattr(owner, "cfg_scan_target_allowlist", []))
  if normalized_allowlist:
    for host in (normalized_host, *extra_hosts):
      if not _host_in_allowlist(host, normalized_allowlist):
        return None, validation_error(
          f"Target {(host or '').strip().lower()} is outside the configured allowlist."
        )

  scope_prefix = _extract_scope_prefix(target_config)
  if scan_type == ScanType.WEBAPP.value and scope_prefix and normalized_allowlist:
    if not _scope_in_allowlist(scope_prefix, normalized_allowlist):
      return None, validation_error(
        f"Configured discovery scope {scope_prefix} is outside the configured allowlist."
      )

  return {
    "target_confirmation": normalized_confirmation or normalized_host,
    "target_allowlist": normalized_allowlist or None,
  }, None


def require_engagement(execution_context):
  """Hard gate (RM-095): a tenant launch runs inside an engagement. Returns (facts, error)."""
  if execution_context is None:
    return None, None
  engagement = execution_context.to_dict().get("engagement")
  if engagement is None:
    return None, {
      "error": "engagement_required", "status_code": 400,
      "detail": "A tenant launch requires an engagement_id.",
    }
  return engagement, None


def environment_floor_error(execution_context, scan_type, options):
  """RM-131: a tenant launch on an asset whose environment carries `dune_floor` (prod, and an
  unset environment) keeps Dune on with delays at or above the scan type's defaults."""
  if execution_context is None:
    return None
  environment = launch_environment(execution_context.to_dict().get("asset_environment"))
  if not ENVIRONMENT_POLICY.get(environment, {}).get("dune_floor"):
    return None
  profile = _dune_delay_profile(scan_type)
  if (options.get("dune_sand_walking_enabled", True)
      and float(options.get("scan_min_delay") or 0) >= profile["min_seconds"]
      and float(options.get("scan_max_delay") or 0) >= profile["max_seconds"]):
    return None
  return {
    "error": "environment_dune_floor", "status_code": 400,
    "detail": (f"A {environment} asset keeps Dune sand walking on, with probe delays of at least "
                f"{profile['min_seconds']:g}s (min) and {profile['max_seconds']:g}s (max)."),
    "environment": environment,
    "min_seconds": profile["min_seconds"],
    "max_seconds": profile["max_seconds"],
  }


def _apply_launch_safety_policy(
  owner,
  *,
  scan_type: str,
  active_peers: list[str],
  nr_local_workers: int,
  scan_min_delay: float,
  max_weak_attempts: int,
  target_config,
  allow_stateful_probes: bool,
  verify_tls: bool,
):
  warnings = []
  policy = {"scan_type": scan_type}
  target_config_dict = deepcopy(target_config) if isinstance(target_config, dict) else target_config

  if scan_type == ScanType.NETWORK.value:
    concurrency_budget = max(len(active_peers or []), 1) * max(int(nr_local_workers or 1), 1)
    warning_threshold = max(int(getattr(owner, "cfg_network_concurrency_warning_threshold", 16) or 16), 1)
    policy.update({
      "concurrency_budget": concurrency_budget,
      "recommended_concurrency_budget": warning_threshold,
      "scan_min_delay": scan_min_delay,
    })
    if concurrency_budget > warning_threshold:
      warnings.append(
        f"Requested network concurrency {concurrency_budget} exceeds recommended threshold {warning_threshold}."
      )
    policy["warnings"] = warnings
    return max_weak_attempts, target_config_dict, allow_stateful_probes, policy

  graybox_budgets = get_graybox_budgets_config(owner)
  auth_budget = graybox_budgets["AUTH_ATTEMPTS"]
  discovery_budget = graybox_budgets["ROUTE_DISCOVERY"]
  stateful_budget = graybox_budgets["STATEFUL_ACTIONS"]

  requested_attempts = max(int(max_weak_attempts or 0), 0)
  effective_attempts = min(requested_attempts, auth_budget)
  if requested_attempts > effective_attempts:
    warnings.append(
      f"max_weak_attempts capped from {requested_attempts} to policy budget {effective_attempts}."
    )

  requested_pages = _extract_discovery_max_pages(target_config_dict)
  effective_pages = min(requested_pages, discovery_budget)
  if isinstance(target_config_dict, dict):
    discovery = dict(target_config_dict.get("discovery") or {})
    discovery["max_pages"] = effective_pages
    target_config_dict["discovery"] = discovery
  if requested_pages > effective_pages:
    warnings.append(
      f"discovery.max_pages capped from {requested_pages} to policy budget {effective_pages}."
    )

  effective_stateful = bool(allow_stateful_probes and stateful_budget > 0)
  if allow_stateful_probes and not effective_stateful:
    warnings.append("Stateful graybox probes were disabled by policy budget.")
  elif effective_stateful:
    warnings.append("Stateful graybox probes are enabled. Use only for explicitly approved workflows.")

  if not verify_tls:
    warnings.append("TLS verification is disabled for an authenticated scan.")

  policy.update({
    "auth_attempt_budget": auth_budget,
    "effective_auth_attempt_budget": effective_attempts,
    "route_discovery_budget": discovery_budget,
    "effective_route_discovery_budget": effective_pages,
    "stateful_action_budget": stateful_budget,
    "effective_stateful_action_budget": 1 if effective_stateful else 0,
    "warnings": warnings,
  })
  return effective_attempts, target_config_dict, effective_stateful, policy


def parse_exceptions(owner, exceptions):
  """Normalize port-exception input to a list of ints."""
  if not exceptions:
    return []
  if isinstance(exceptions, list):
    return [int(x) for x in exceptions if str(x).isdigit()]
  return [int(x) for x in owner.re.findall(r"\d+", str(exceptions)) if x.isdigit()]


def resolve_enabled_features(owner, excluded_features, scan_type=ScanType.NETWORK.value):
  """Validate excluded features and derive enabled features for audit/config."""
  excluded_features = excluded_features or owner.cfg_excluded_features or []
  all_features = owner._get_all_features(scan_type=scan_type)
  invalid = [f for f in excluded_features if f not in all_features]
  if invalid:
    owner.P(f"Warning: Unknown features in excluded_features (ignored): {owner.json_dumps(invalid)}")
  excluded_features = [f for f in excluded_features if f in all_features]
  enabled_features = [f for f in all_features if f not in excluded_features]
  owner.P(f"Excluded features: {owner.json_dumps(excluded_features)}")
  owner.P(f"Enabled features: {owner.json_dumps(enabled_features)}")
  return excluded_features, enabled_features


def unknown_feature_error(owner, requested):
  """I-185: an exclusion the request names that the node does not know, for any scan type, is refused,
  not dropped. The console sends exclusions from the all-types catalog, so another type's method is
  known (and dropped later by `resolve_enabled_features`). Config exclusions (cfg_excluded_features) are
  not checked here: a stale one is logged and dropped."""
  all_features = owner._get_all_features(scan_type=None)
  unknown = [str(f)[:64] for f in (requested or []) if f not in all_features]
  if not unknown:
    return None
  unknown = unknown[:20]  # a bounded echo of the request
  return {
    "error": "unknown_feature", "status_code": 400,
    "detail": f"Unknown excluded feature(s): {', '.join(unknown)}.",
    "features": unknown,
  }


def resolve_active_peers(owner, selected_peers):
  """Validate selected peers against chainstore peers and return active peers."""
  chainstore_peers = owner.cfg_chainstore_peers
  if not chainstore_peers:
    return None, validation_error("No workers found in chainstore peers configuration.")

  if selected_peers and len(selected_peers) > 0:
    invalid_peers = [p for p in selected_peers if p not in chainstore_peers]
    if invalid_peers:
      return None, validation_error(
        f"Invalid peer addresses not found in chainstore_peers: {invalid_peers}. "
        f"Available peers: {chainstore_peers}"
      )
    return selected_peers, None
  return chainstore_peers, None


def normalize_common_launch_options(
  owner,
  distribution_strategy,
  port_order,
  run_mode,
  monitor_interval,
  scan_min_delay,
  scan_max_delay,
  nr_local_workers,
  scan_type=ScanType.NETWORK.value,
  unsafe_confirmation_ids=None,
):
  """Apply defaults and bounds to common launch settings."""
  unsafe_confirmation_ids = unsafe_confirmation_ids or set()
  dune_profile = _dune_delay_profile(scan_type)
  distribution_strategy = str(distribution_strategy or "").upper()
  if not distribution_strategy or distribution_strategy not in [DISTRIBUTION_MIRROR, DISTRIBUTION_SLICE]:
    distribution_strategy = owner.cfg_distribution_strategy

  port_order = str(port_order or "").upper()
  if not port_order or port_order not in [PORT_ORDER_SHUFFLE, PORT_ORDER_SEQUENTIAL]:
    port_order = owner.cfg_port_order

  run_mode = str(run_mode or "").upper()
  if not run_mode or run_mode not in [RUN_MODE_SINGLEPASS, RUN_MODE_CONTINUOUS_MONITORING]:
    run_mode = RUN_MODE_CONTINUOUS_MONITORING

  monitor_interval, err = _parse_int_setting(
    monitor_interval, "monitor_interval", default=DEFAULT_MONITOR_INTERVAL_SECONDS,
  )
  if err:
    return err
  if monitor_interval <= 0:
    monitor_interval = DEFAULT_MONITOR_INTERVAL_SECONDS

  scan_min_delay, err = _parse_float_setting(scan_min_delay, "scan_min_delay", default=0.0)
  if err:
    return err
  scan_max_delay, err = _parse_float_setting(scan_max_delay, "scan_max_delay", default=0.0)
  if err:
    return err
  if scan_min_delay < 0 or scan_max_delay < 0:
    return validation_error("scan_min_delay and scan_max_delay must be greater than or equal to 0")

  dune_disabled = (
    UNSAFE_CONFIRMATION_DUNE_DISABLED in unsafe_confirmation_ids
    and scan_min_delay <= 0
    and scan_max_delay <= 0
  )
  if dune_disabled:
    scan_min_delay = 0.0
    scan_max_delay = 0.0
  else:
    if scan_min_delay <= 0:
      scan_min_delay = dune_profile["min_seconds"]
    if scan_max_delay <= 0:
      scan_max_delay = dune_profile["max_seconds"]
  if scan_min_delay > scan_max_delay:
    return validation_error("scan_max_delay must be greater than or equal to scan_min_delay")

  nr_local_workers, err = _parse_int_setting(
    nr_local_workers, "nr_local_workers", default=PRODUCTION_LOCAL_WORKERS,
  )
  if err:
    return err
  if nr_local_workers <= 0:
    nr_local_workers = PRODUCTION_LOCAL_WORKERS
  nr_local_workers = max(LOCAL_WORKERS_MIN, min(LOCAL_WORKERS_MAX, nr_local_workers))

  return {
    "distribution_strategy": distribution_strategy,
    "port_order": port_order,
    "run_mode": run_mode,
    "monitor_interval": monitor_interval,
    "scan_min_delay": scan_min_delay,
    "scan_max_delay": scan_max_delay,
    "nr_local_workers": nr_local_workers,
    "dune_sand_walking_enabled": not dune_disabled,
  }


def required_unsafe_confirmation_ids(
  *,
  scan_type,
  options,
  redact_credentials,
  ics_safe_mode,
  verify_tls,
  allow_stateful_probes,
  allow_mirror_stateful=False,
  auth_desc=None,
):
  required = set()
  low_scan_delay_warning_seconds = _dune_delay_profile(scan_type)["low_seconds"]
  if not options.get("dune_sand_walking_enabled", True):
    required.add(UNSAFE_CONFIRMATION_DUNE_DISABLED)
  elif (
    float(options.get("scan_min_delay") or 0) < low_scan_delay_warning_seconds
    or float(options.get("scan_max_delay") or 0) < low_scan_delay_warning_seconds
  ):
    required.add(UNSAFE_CONFIRMATION_DUNE_DELAY_BELOW_PRODUCTION)
  if (
    options.get("run_mode") == RUN_MODE_CONTINUOUS_MONITORING
    and int(options.get("monitor_interval") or 0) < LOW_MONITOR_INTERVAL_SECONDS
  ):
    required.add(UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW)
  if not bool(redact_credentials):
    required.add(UNSAFE_CONFIRMATION_REDACT_CREDENTIALS_OFF)
  if int(options.get("nr_local_workers") or 1) > PRODUCTION_LOCAL_WORKERS:
    required.add(UNSAFE_CONFIRMATION_THREADS_PER_NODE_RAISED)
  if scan_type == ScanType.NETWORK.value and not bool(ics_safe_mode):
    required.add(UNSAFE_CONFIRMATION_ICS_SAFE_MODE_OFF)
  if scan_type == ScanType.WEBAPP.value:
    if not bool(verify_tls):
      required.add(UNSAFE_CONFIRMATION_TLS_VERIFICATION_OFF)
    if bool(allow_stateful_probes):
      required.add(UNSAFE_CONFIRMATION_STATEFUL_PROBES_ON)
    if bool(allow_mirror_stateful):
      required.add(UNSAFE_CONFIRMATION_MIRROR_STATEFUL_ON)
    if auth_desc is not None and _auth_allows_unverified(auth_desc):
      required.add(UNSAFE_CONFIRMATION_UNVERIFIED_AUTH_ON)
  return required


def comparison_bundle_methods():
  """Expand COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS to their probe method names."""
  ids = set(COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS)
  methods = []
  for item in FEATURE_CATALOG:
    if item.get("id") in ids:
      methods.extend(item.get("methods", []))
  return methods


def compute_comparison_port_tier(start_port, end_port, full_mirror=False):
  """Ports mirrored to every node in comparison mode (compared across countries).

  The comparison tier is the set every node scans, so it is what can be compared
  across countries. By default (SLICE) it is the standard ``COMMON_PORTS`` bundle;
  the operator's chosen range is NOT mirrored — it is sliced across nodes for
  coverage. With ``full_mirror`` (the operator chose MIRROR) the whole chosen
  range is added to the tier, so every port is compared, at N x the work.
  Returns a sorted list of valid ports.
  """
  tier = set(COMMON_PORTS)
  if full_mirror:
    tier |= set(range(start_port, end_port + 1))
  return sorted(p for p in tier if 1 <= p <= 65535)


def build_comparison_workers(active_peers, start_port, end_port, full_mirror=False):
  """Comparison-mode assignment: mirror the comparison tier + slice the rest.

  Every node scans the same comparison tier (for cross-country comparison). Under
  SLICE (default) the tier is just the standard ``COMMON_PORTS``, and the
  operator's chosen range is split across nodes for efficient coverage; under
  ``full_mirror`` (MIRROR) the tier is the whole range, so every node scans an
  identical full set and there is no coverage slice. Each worker carries an
  explicit, possibly non-contiguous ``target_ports`` list.
  """
  comparison_tier = compute_comparison_port_tier(start_port, end_port, full_mirror=full_mirror)
  comparison_set = set(comparison_tier)
  # Coverage ports = the operator's chosen range minus whatever is already
  # mirrored in the tier. Empty under full mirror (the whole range is the tier).
  if full_mirror:
    coverage_ports = []
  else:
    coverage_ports = [p for p in range(start_port, end_port + 1) if p not in comparison_set]

  num_workers = len(active_peers)
  base_count = len(coverage_ports) // num_workers
  rem_count = len(coverage_ports) % num_workers
  workers = {}
  idx = 0
  for i, address in enumerate(active_peers):
    size = base_count + 1 if i < rem_count else base_count
    node_slice = coverage_ports[idx:idx + size]
    idx += size
    target_ports = sorted(comparison_set | set(node_slice))
    workers[address] = {
      "start_port": target_ports[0],
      "end_port": target_ports[-1],
      "target_ports": target_ports,
      "finished": False,
      "result": None,
      "assignment_revision": 1,
    }
  return workers


def build_network_workers(owner, active_peers, start_port, end_port, distribution_strategy,
                          comparison_mode=False):
  """Build peer assignments for network scans."""
  num_workers = len(active_peers)
  if num_workers == 0:
    return None, validation_error("No workers available for job execution.")

  if comparison_mode:
    full_mirror = distribution_strategy == DISTRIBUTION_MIRROR
    return build_comparison_workers(active_peers, start_port, end_port, full_mirror=full_mirror), None

  workers = {}
  if distribution_strategy == DISTRIBUTION_MIRROR:
    for address in active_peers:
      workers[address] = {
        "start_port": start_port,
        "end_port": end_port,
        "finished": False,
        "result": None,
        "assignment_revision": 1,
      }
    return workers, None

  total_ports = end_port - start_port + 1
  base_ports_count = total_ports // num_workers
  rem_ports_count = total_ports % num_workers
  current_start = start_port
  for i, address in enumerate(active_peers):
    size = base_ports_count + 1 if i < rem_ports_count else base_ports_count
    current_end = current_start + size - 1
    workers[address] = {
      "start_port": current_start,
      "end_port": current_end,
      "finished": False,
      "result": None,
      "assignment_revision": 1,
    }
    current_start = current_end + 1
  return workers, None


def build_webapp_workers(
  owner,
  active_peers,
  target_port,
  *,
  graybox_assignment_strategy,
  request_budget=GRAYBOX_DEFAULT_REQUEST_BUDGET,
  allow_stateful_probes=False,
  allow_mirror_stateful=False,
  allow_mirror_per_worker_budget=False,
):
  """Build peer assignments for webapp scans. Every peer gets the same target."""
  if not active_peers:
    return None, validation_error("No workers available for job execution.")
  assignments, assignment_error = build_graybox_worker_assignments(
    active_peers,
    strategy=graybox_assignment_strategy,
    total_request_budget=request_budget,
    allow_stateful=allow_stateful_probes,
    allow_mirror_stateful=allow_mirror_stateful,
    allow_mirror_per_worker_budget=allow_mirror_per_worker_budget,
    assignment_revision=1,
  )
  if assignment_error:
    return None, validation_error(assignment_error)
  workers = {}
  for address in active_peers:
    workers[address] = {
      "start_port": target_port,
      "end_port": target_port,
      "finished": False,
      "result": None,
      **assignments[address],
    }
  return workers, None


_RELEASE_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$")


_REFUSAL_FIELD_MAX = 256


def log_launch_refusal(owner, *, reason, scan_type, target, tenant_id, engagement_id,
                       engagement_asset_id, actor, outside=None):
  """Audit one refused launch. Call only once the tenant is verified: the row is read per tenant.

  The row carries the selectors, the target as requested (truncated) and the actor; never the
  request body. A failure to audit never changes the refusal the caller returns.
  """
  def clip(value):
    return value[:_REFUSAL_FIELD_MAX] if isinstance(value, str) else ""
  try:
    owner._log_audit_event("launch_refused", {
      "tenant_id": clip(tenant_id), "engagement_id": clip(engagement_id),
      "engagement_asset_id": clip(engagement_asset_id), "scan_type": clip(scan_type),
      "target": clip(target), "reason": reason, "actor": clip(actor),
      # RM-251: what a `scope_exceeded` launch asked for outside the scope, bounded as the response.
      **(outside or {}),
    })
  except Exception:
    pass


def _log_target_mismatch(owner, execution_context, scan_type, target):
  """The refusal of a launch naming a target other than the engagement asset's."""
  if execution_context is None:
    return
  facts = execution_context.to_dict()
  log_launch_refusal(owner, reason="target_mismatch", scan_type=scan_type, target=target,
    tenant_id=facts["tenant_id"], engagement_id=facts["engagement_id"],
    engagement_asset_id=facts["engagement_asset_id"], actor=facts["actor_id"])


_SCOPE_ECHO_MAX = 20


def scope_exceeded(owner, execution_context, scan_type, target, *, ports=(), tests=()):
  """RM-251: the refusal of a launch outside its engagement's authorized ports or tests (400), audited
  as `launch_refused`. Names what is outside, bounded as `unknown_feature`. None when nothing is."""
  if not ports and not tests:
    return None
  facts = execution_context.to_dict()
  ports, tests = [list(span) for span in ports[:_SCOPE_ECHO_MAX]], [str(test)[:64] for test in tests[:_SCOPE_ECHO_MAX]]
  log_launch_refusal(owner, reason="scope_exceeded", scan_type=scan_type, target=target,
    tenant_id=facts["tenant_id"], engagement_id=facts["engagement_id"],
    engagement_asset_id=facts["engagement_asset_id"], actor=facts["actor_id"],
    outside={"ports": ports, "tests": tests})
  named = [", ".join(f"{start}-{end}" for start, end in ports), ", ".join(tests)]
  return {
    "error": "scope_exceeded", "status_code": 400,
    "detail": "The launch is outside the engagement's authorized scope: " + "; ".join(n for n in named if n) + ".",
    "ports": ports, "tests": tests,
  }


def _launch_scope_error(owner, execution_context, engagement, *, scan_type, target, start_port, end_port,
                        exceptions, comparison_ports, enabled_features):
  """RM-251: ports (network: the range plus the comparison tier, minus exceptions) and enabled methods
  (after the comparison bundle) must lie inside the scope of the targeted asset (RM-277: the facts carry it
  as the engagement's); exclusions only narrow."""
  authorized_ports, authorized_tests = engagement["authorized_ports"], engagement["authorized_tests"]
  stray_ports = []
  if authorized_ports != "all" and scan_type == ScanType.NETWORK.value:
    # The worker subtracts the exceptions from every port, the comparison tier included.
    effective = (set(range(start_port, end_port + 1)) | set(comparison_ports or ())) - set(exceptions or ())
    stray_ports = ports_outside(effective, authorized_ports)
  stray_tests = []
  if authorized_tests != "all":
    # RM-277: a webapp test is a graybox probe family, named as its method without the leading underscore.
    owner_of = {method: method.lstrip("_") if item["id"] == "graybox" else item["id"]
                for item in FEATURE_CATALOG for method in item.get("methods", [])}
    stray_tests = sorted({owner_of.get(method, method) for method in enabled_features} - set(authorized_tests))
    # A kind with no authorized id is outside even when no method is enabled (the port scan or crawl still runs).
    kind_ids = feature_ids_for_kind(scan_type)
    if not set(authorized_tests) & set(kind_ids):
      stray_tests = sorted(set(stray_tests) | set(kind_ids))
  return scope_exceeded(owner, execution_context, scan_type, target, ports=stray_ports, tests=stray_tests)


def _roe_unavailable(owner, execution_context, effective, scan_type, target):
  """RM-281 launcher refusal, kept by RM-164 for the rollout: a launch whose effective `credential_attempts` is
  `auth_only` is refused (400), audited as `launch_refused`, until the node config sets
  `ROE_ENFORCEMENT_ROLLED_OUT` (an older worker would run the job lax)."""
  if effective != "auth_only" or getattr(owner, "cfg_roe_enforcement_rolled_out", False) is True:
    return None
  facts = execution_context.to_dict() if execution_context is not None else {}
  log_launch_refusal(owner, reason=ROE_ENFORCEMENT_UNAVAILABLE, scan_type=scan_type, target=target,
    tenant_id=facts.get("tenant_id"), engagement_id=facts.get("engagement_id"),
    engagement_asset_id=facts.get("engagement_asset_id"), actor=facts.get("actor_id"))
  return {"error": ROE_ENFORCEMENT_UNAVAILABLE, "status_code": 400,
          "detail": "The asset allows credential attempts only with authentication, which this network cannot "
                     "enforce yet."}


_ATTESTATION_REFUSALS = {
  "registry_missing": "Attestation is on and no registry address is configured, so the launch could never be "
                      "anchored.",
  "intent_not_recorded": "The launch could not be recorded, so nothing was started.",
}


def _store_launch_soc_status(owner, job_id, job_specs):
  """Add the SOC delivery status of the launch event to the stored job, read again: only that field is written, and
  nothing when the job was stopped or announced something else since the launch write."""
  # simplicity: the whole record is stored again, so an update by another node that has not replicated here yet can be
  # lost, whatever the field; revisit when the job repository has a compare-and-set.
  current = _job_repo(owner).get_job(job_id)
  if ("soc_event_status" not in job_specs or not isinstance(current, dict) or current.get("soc_event_status")
      or current.get("job_status") != job_specs["job_status"]):
    return
  current = {**current, "soc_event_status": job_specs["soc_event_status"]}
  write_job_record = getattr(type(owner), "_write_job_record", None)
  if callable(write_job_record):
    write_job_record(owner, job_id, current, context="launch_soc_status", reject_stale=True)
  else:
    _job_repo(owner).put_job(job_id, current)


def _attestation_refusal(owner, execution_context, reason, scan_type, target):
  """RM-367: refuse (409) a launch whose anchor cannot be recorded, audited as `launch_refused`."""
  facts = execution_context.to_dict() if execution_context is not None else {}
  log_launch_refusal(owner, reason=ATTESTATION_NOT_RECORDABLE, scan_type=scan_type, target=target,
    tenant_id=facts.get("tenant_id"), engagement_id=facts.get("engagement_id"),
    engagement_asset_id=facts.get("engagement_asset_id"), actor=facts.get("actor_id"),
    outside={"attestation_reason": reason})
  return {"error": ATTESTATION_NOT_RECORDABLE, "status_code": 409, "reason": reason,
          "detail": _ATTESTATION_REFUSALS[reason]}


def _has_no_anchor(owner, tenant_id, event_key):
  """True when the event has no anchor row and none owed. ChainStore answers None for a failed getter too, so a None
  counts only when the listing does not name the field; raises when that cannot be told."""
  repo = _job_repo(owner)
  if repo.get_attest(tenant_id, event_key) is not None:
    return False
  rows = owner.chainstore_hgetall(hkey=repo.attest_hkey())
  field = repo.attest_field(tenant_id, event_key)
  if not isinstance(rows, dict) or (field in rows and rows[field] is None):
    raise AttestationStoreError("Attestation row not readable")
  return field not in rows


def _unanchored(owner, tenant_id, engagement):
  """RM-367: what of this launch has no anchor row and none owed (`engagement`, `contract`): stored before
  anchoring, or while attestation was off. A read that fails answers nothing: the mark never refuses a launch."""
  try:
    missing = []
    if _has_no_anchor(owner, tenant_id, activation_key(tenant_id, engagement["engagement_id"], 1)):
      missing.append("engagement")
    service = owner._execution_service()
    contract_id, _ = service._engagement_contract(
      service.store.get("tenant", tenant_id) or {}, engagement["contract_sha256"])
    if contract_id and _has_no_anchor(owner, tenant_id, activation_key(tenant_id, contract_id, contract_no(contract_id))):
      missing.append("contract")
    return missing
  except Exception as exc:
    owner.P(f"[ATTESTATION] anchor rows of a launch not read: {type(exc).__name__}", color='y')
    return []


# RM-273 Phase 3 activation gate: a `none` launch is refused `anonymous_mode_unavailable` while this is False. On since
# RM-276 lab step 7 (worker, client rules and evidence masking landed; the RM-268 regression ran on the final tree).
ANONYMOUS_MODE_ENABLED = True


def _anonymous_refusal(owner, execution_context, reason, message, target):
  """RM-273 Phase 3: refuse an `auth_mode none` launch (400), audited as `launch_refused` like `_roe_unavailable`."""
  facts = execution_context.to_dict() if execution_context is not None else {}   # none: empty selectors
  log_launch_refusal(owner, reason=reason, scan_type=ScanType.WEBAPP.value, target=target,
    tenant_id=facts.get("tenant_id"), engagement_id=facts.get("engagement_id"),
    engagement_asset_id=facts.get("engagement_asset_id"), actor=facts.get("actor_id"))
  return {"error": reason, "status_code": 400, "detail": message}


def anonymous_admission_error(auth_mode):
  """RM-273 Phase 3: a `none` launch that names no engagement is `anonymous_not_allowed` (the gate answers first)."""
  if auth_mode != "none":
    return None
  return {"error": "anonymous_not_allowed" if ANONYMOUS_MODE_ENABLED else "anonymous_mode_unavailable",
          "status_code": 400, "success": False}


_ANONYMOUS_CREDENTIALS_MESSAGE = "An unauthenticated scan takes no application credentials."


def _anonymous_launch_error(owner, execution_context, engagement, target, credentials):
  """RM-273 Phase 3: the refusals of an `auth_mode none` launch, in order: an engagement asset that does not allow
  it, then any app credential parameter (gateway secrets are not one)."""
  if engagement is None or engagement.get("allow_unauthenticated") is not True:
    return _anonymous_refusal(owner, execution_context, "anonymous_not_allowed",
      "The engagement asset does not allow an unauthenticated scan.", target)
  if any(credentials):
    return _anonymous_refusal(owner, execution_context, "anonymous_credentials_refused",
      _ANONYMOUS_CREDENTIALS_MESSAGE, target)
  return None


def _typed_config_has_credentials(typed_config):
  """RM-273 Phase 3: whether a target_config carries token-issuance credentials (jwt_endpoints, token_request_body)."""
  jwt = typed_config.misconfig.jwt_endpoints
  return bool(jwt.username or jwt.password or typed_config.api_security.token_endpoints.token_request_body)


def _redmesh_release(console_version, report_pipeline_version):
  """The job's release record: this backend, plus what the launching console reports.

  The console and its report pipeline are separate deployables, so only the
  console can say which of each launched the job (RM-103 item 12). A part
  the caller did not send is omitted, never guessed; a malformed one refuses
  the launch rather than persisting an unreadable release string.
  """
  release = {"backend": REDMESH_BACKEND_VERSION}
  for key, value in (("console", console_version), ("report_pipeline", report_pipeline_version)):
    if value in (None, ""):
      continue
    if not isinstance(value, str) or not _RELEASE_VERSION_RE.match(value):
      return None, validation_error(f"{key}_version must be a short version string")
    release[key] = value
  return release, None


def announce_launch(
  owner,
  *,
  execution_context=None,
  target,
  start_port,
  end_port,
  exceptions,
  distribution_strategy,
  port_order,
  excluded_features,
  run_mode,
  monitor_interval,
  scan_min_delay,
  scan_max_delay,
  scan_mode="connect",
  task_name,
  task_description,
  active_peers,
  workers,
  redact_credentials,
  ics_safe_mode,
  scanner_identity,
  scanner_user_agent,
  created_by_name,
  created_by_id,
  nr_local_workers,
  scan_type,
  target_url,
  official_username,
  official_password,
  regular_username,
  regular_password,
  weak_candidates,
  max_weak_attempts,
  app_routes,
  verify_tls,
  target_config,
  allow_stateful_probes,
  target_confirmation,
  target_allowlist,
  safety_policy,
  graybox_assignment_strategy=GRAYBOX_ASSIGNMENT_SLICE,
  engagement=None,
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
  blockchain_attestation_enabled=False,
  comparison_mode=False,
  timeout_profile=TIMEOUT_PROFILE_STANDARD,
  console_version="",
  report_pipeline_version="",
  auth_mode="required",
  safety_profile=None,
):
  """Persist immutable config, announce job in CStore, and return launch response."""
  redmesh_release, release_error = _redmesh_release(console_version, report_pipeline_version)
  if release_error:
    return release_error
  safety_profile = safety_profile or None
  if (safety_profile or "") not in SAFETY_PROFILES:
    return validation_error("safety_profile must be 'roe_strict' or absent")
  if safety_profile == ROE_STRICT:
    allow_stateful_probes = False  # RM-164: stateful graybox probes are hard-off under roe_strict
  comparison_mode = bool(comparison_mode)
  feature_error = unknown_feature_error(owner, excluded_features)
  if feature_error:
    return feature_error
  excluded_features, enabled_features = resolve_enabled_features(
    owner,
    excluded_features,
    scan_type=scan_type,
  )

  # Comparison mode: mirror the graybox tests so every node runs the same webapp
  # checks (comparable across countries) and force-enable the standard bundle.
  comparison_ports = None
  if comparison_mode:
    if scan_type == ScanType.WEBAPP.value:
      graybox_assignment_strategy = GRAYBOX_ASSIGNMENT_MIRROR
      bundle_methods = comparison_bundle_methods()
      all_features = set(owner._get_all_features(scan_type=scan_type))
      enable = [m for m in bundle_methods if m in all_features]
      excluded_features = [f for f in excluded_features if f not in enable]
      enabled_features = sorted(set(enabled_features) | set(enable))
    else:
      # Network scans: record the mirrored comparison tier (ports scanned from
      # every node) so the report can distinguish compared vs coverage ports.
      # Under MIRROR the whole range is the tier; under SLICE it is bounded.
      comparison_ports = compute_comparison_port_tier(
        start_port, end_port,
        full_mirror=(distribution_strategy == DISTRIBUTION_MIRROR),
      )

  if not scanner_identity:
    scanner_identity = owner.cfg_scanner_identity
  if not scanner_user_agent:
    scanner_user_agent = owner.cfg_scanner_user_agent

  binding = None
  if execution_context is not None:
    scope_error = _launch_scope_error(
      owner, execution_context, engagement, scan_type=scan_type, target=target or target_url,
      start_port=start_port, end_port=end_port, exceptions=exceptions, comparison_ports=comparison_ports,
      enabled_features=enabled_features)
    if scope_error:
      return scope_error
    if not workers:
      return validation_error("Empty execution assignment")
    if scan_type == ScanType.NETWORK.value:
      excluded_ports = set(exceptions or [])
      for worker in workers.values():
        ports = worker.get("target_ports") or range(worker.get("start_port", 0), worker.get("end_port", -1) + 1)
        if not any(port not in excluded_ports for port in ports):
          return validation_error("Empty execution assignment")
    try:
      binding = execution_context.build_binding(owner.ee_addr, list(workers))
    except ValueError:
      return validation_error("Invalid execution assignment")
  credential_attempts = effective_credential_attempts(
    safety_profile, auth_mode, engagement.get("credential_attempts") if engagement is not None else None)
  roe_error = _roe_unavailable(owner, execution_context, credential_attempts, scan_type, target or target_url)
  if roe_error:
    return roe_error
  # RM-367: with attestation on, nothing is written for a launch whose anchor cannot be recorded. The intent is made
  # here (RM-341: no IO) and travels in the job record write below.
  attesting = attestation_secret(owner) is not None
  refusal_reason = unrecordable_reason(owner)
  intent_record = {} if binding is None else {"execution_binding": binding.to_dict()}
  if refusal_reason is None:
    record_launched(owner, intent_record, workers=workers, engagement=engagement)
    if attesting and binding is not None and not intent_record.get("anchor_intents"):  # no unbound job can launch
      refusal_reason = "intent_not_recorded"
  if refusal_reason:
    return _attestation_refusal(owner, execution_context, refusal_reason, scan_type, target or target_url)

  job_id = owner.uuid(8)
  if safety_profile == ROE_STRICT:
    scanner_user_agent = f"RedMesh/{REDMESH_BACKEND_VERSION} (job {job_id})"  # RM-164: names RedMesh and the job
  owner.P(f"Launching {job_id=} {target=} with {exceptions=}")
  owner.P(f"Announcing pentest to workers (instance_id {owner.cfg_instance_id})...")

  job_config = JobConfig(
    execution_binding=binding,
    redmesh_release=redmesh_release,
    target=target,
    start_port=start_port,
    end_port=end_port,
    exceptions=exceptions,
    distribution_strategy=distribution_strategy,
    port_order=port_order,
    nr_local_workers=nr_local_workers,
    enabled_features=enabled_features,
    excluded_features=excluded_features,
    run_mode=run_mode,
    timeout_profile=timeout_profile,
    scan_min_delay=scan_min_delay,
    scan_max_delay=scan_max_delay,
    scan_mode=scan_mode,
    ics_safe_mode=ics_safe_mode,
    redact_credentials=redact_credentials,
    scanner_identity=scanner_identity,
    scanner_user_agent=scanner_user_agent,
    task_name=task_name,
    task_description=task_description,
    monitor_interval=monitor_interval,
    selected_peers=active_peers,
    comparison_mode=comparison_mode,
    comparison_ports=comparison_ports,
    created_by_name=created_by_name or "",
    created_by_id=created_by_id or "",
    authorized=True,
    target_confirmation=target_confirmation,
    # The node's configured allowlist (never request input since RM-095): the graybox worker
    # enforces its path scopes at runtime (`GrayboxHttpClient(allowlist=...)`).
    target_allowlist=target_allowlist,
    safety_policy=safety_policy,
    scan_type=scan_type,
    target_url=target_url,
    official_username=official_username,
    official_password=official_password,
    regular_username=regular_username,
    regular_password=regular_password,
    weak_candidates=weak_candidates,
    max_weak_attempts=max_weak_attempts,
    app_routes=app_routes,
    verify_tls=verify_tls,
    target_config=target_config,
    allow_stateful_probes=allow_stateful_probes,
    graybox_assignment_strategy=graybox_assignment_strategy,
    auth_mode=auth_mode,
    safety_profile=safety_profile,
    # The engagement snapshot (RM-095): reports and exports keep reading these fields.
    **({"engagement": engagement["context"],
        "authorization": engagement["authorization"], "engagement_id": engagement["engagement_id"],
        "engagement_hash": engagement["engagement_hash"],
        "contract_sha256": engagement["contract_sha256"],
        "engagement_authorized_ports": engagement["authorized_ports"],
        "engagement_authorized_tests": engagement["authorized_tests"],
        "engagement_allow_unauthenticated": engagement.get("allow_unauthenticated", False),
        # RM-165: the exclusions and declared source IPs, each only when the engagement has them.
        **{"engagement_" + key: engagement[key] for key in ("exclusions", "declared_source_ips") if key in engagement},
        # RM-165 stop-all: the generation this launch runs under (absent when the engagement was never stopped).
        "engagement_stop_generation": engagement.get("stop_all_generation"),
        # RM-382: absent for a contract.
        "engagement_authority_basis": engagement.get("authority_basis")} if engagement is not None else {}),
    # RM-165: the bound target's pin, vhosts and CIDR expansion (after the exclusions) for the workers.
    **(target_snapshot(execution_context.to_dict()["asset_target"], (engagement or {}).get("exclusions"))
       if execution_context is not None else {}),
    # RM-281: beside the scope. RM-164: under roe_strict the effective value (`auth_only`), with or without an
    # engagement, so an RM-281 Phase 1 worker aborts the job; under `none` the asset value (the worker derives
    # `auth_only`).
    **({"engagement_credential_attempts": "auth_only" if safety_profile == ROE_STRICT
        else engagement.get("credential_attempts", "allowed")} if engagement is not None or safety_profile == ROE_STRICT
       else {}),
    # OWASP API Top 10 (Subphase 1.5 commit #8): runtime-only secret
    # fields. Blanked by `_blank_graybox_secret_fields` before persistence;
    # `has_bearer_token` / `has_api_key` capability flags are set on the
    # persisted JobConfig by `persist_job_config_with_secrets`.
    bearer_token=bearer_token,
    api_key=api_key,
    bearer_refresh_token=bearer_refresh_token,
    regular_bearer_token=regular_bearer_token,
    regular_api_key=regular_api_key,
    regular_bearer_refresh_token=regular_bearer_refresh_token,
    gateway_api_key=gateway_api_key,
    gateway_bearer_token=gateway_bearer_token,
    gateway_bearer_refresh_token=gateway_bearer_refresh_token,
    blockchain_attestation_enabled=bool(blockchain_attestation_enabled),
    start_attestation_required=bool(blockchain_attestation_enabled),
    end_attestation_required=bool(blockchain_attestation_enabled),
  )

  validate_effective_config(job_config.to_dict(), target=target,
                            engagement=engagement if execution_context is not None else None)
  persisted_config, job_config_cid = persist_job_config_with_secrets(
    owner,
    job_id=job_id,
    config_dict={
      **job_config.to_dict(),
      "target_config_secrets": deepcopy(target_config_secrets or {}),
    },
  )
  if not job_config_cid:
    owner.P("Failed to store job config in R1FS — aborting launch", color='r')
    return {"error": "job_config_store_failed", "detail": "Failed to store job config in R1FS"}

  assignment_summary = summarize_graybox_worker_assignments(workers) if scan_type == ScanType.WEBAPP.value else {}
  job_specs = CStoreJobRunning(
    execution_binding=binding,
    job_id=job_id,
    job_status=JOB_STATUS_RUNNING,
    job_pass=1,
    run_mode=run_mode,
    launcher=owner.ee_addr,
    launcher_alias=owner.ee_id,
    target=target,
    scan_type=scan_type,
    target_url=target_url,
    task_name=task_name,
    start_port=start_port,
    end_port=end_port,
    date_created=owner.time(),
    job_config_cid=job_config_cid,
    workers=workers,
    timeline=[],
    pass_reports=[],
    next_pass_at=None,
    risk_score=0,
    graybox_assignment_summary=assignment_summary or None,
    blockchain_attestation_enabled=bool(blockchain_attestation_enabled),
    start_attestation_required=bool(blockchain_attestation_enabled),
    end_attestation_required=bool(blockchain_attestation_enabled),
    safety_profile=safety_profile,
    engagement_stop_generation=engagement.get("stop_all_generation") if engagement is not None else None,
  ).to_dict()
  owner._emit_timeline_event(
    job_specs, "created",
    f"Job created by {created_by_name}",
    actor=created_by_name,
    actor_type="user"
  )
  owner._emit_timeline_event(job_specs, "started", "Scan started", actor=owner.ee_id, actor_type="node")
  if "anchor_intents" in intent_record:
    job_specs["anchor_intents"] = intent_record["anchor_intents"]

  config_cids = [job_config_cid, *collect_secret_refs_from_job_config(persisted_config)]
  write_job_record = getattr(type(owner), "_write_job_record", None)
  try:
    if callable(write_job_record):
      stored = write_job_record(owner, job_id, job_specs, context="launch_test")
    else:
      stored = _job_repo(owner).put_job(job_id, job_specs)
  except Exception:
    # The write may have landed before it raised: the files go only when the store's listing shows no record.
    if owner._job_record_deleted(job_id) is True:
      for cid in config_cids:
        ArtifactRepository(owner).delete(cid, purge=True)
    raise
  # A refused write stored no job: nothing was launched. CStore stores a write here before it sends it, and
  # answers False both when it stored nothing and when no peer confirmed in time: only a record the listing does not
  # show is refused. In doubt (the listing fails) the launch stands, since the nodes may run it.
  if stored is None or owner._job_record_deleted(job_id) is True:
    for cid in config_cids:
      ArtifactRepository(owner).delete(cid, purge=True)
    if not attesting:
      return {"error": "job_config_store_failed", "detail": _ATTESTATION_REFUSALS["intent_not_recorded"]}
    return _attestation_refusal(owner, execution_context, "intent_not_recorded", scan_type, target or target_url)

  # After the write, so a refused launch emits no event; the SOC delivery status is then written again.
  try:
    emit_lifecycle_event(
      owner,
      job_specs,
      event_type="redmesh.job.started",
      event_action="started",
      event_outcome="success",
      pass_nr=1,
    )
    if stored is not None:
      _store_launch_soc_status(owner, job_id, job_specs)
  except Exception as exc:  # the job is stored and will run: an event failure never answers as a failed launch
    owner.P(f"Launch event of job {job_id} not emitted or its status not stored: {type(exc).__name__}", color='y')

  owner._log_audit_event("scan_launched", {
    "job_id": job_id,
    "target": target,
    "start_port": start_port,
    "end_port": end_port,
    "launcher": owner.ee_addr,
    "enabled_features_count": len(enabled_features),
    "redact_credentials": redact_credentials,
    "ics_safe_mode": ics_safe_mode,
    "has_target_allowlist": bool(target_allowlist),
    **({"engagement_id": engagement["engagement_id"], "engagement_hash": engagement["engagement_hash"]}
       if engagement is not None else {}),
    "safety_warning_count": len((safety_policy or {}).get("warnings", [])),
    **({"tenant_id": binding.to_dict()["tenant_id"],
        "engagement_asset_id": binding.to_dict()["engagement_asset_id"]} if binding is not None else {}),
  })

  marks = (_unanchored(owner, binding.to_dict()["tenant_id"], engagement)
           if attesting and binding is not None and engagement is not None else [])
  # RM-108 phase 5: admission never yields an unbound launch, so the response never lists the
  # other current jobs a pre-tenancy console once needed to find its own job in.
  return {"job_specs": job_specs, "worker": owner.ee_addr, "job_config": persisted_config,
          **({"unanchored": marks} if marks else {})}


def launch_network_scan(
  owner,
  *,
  execution_context=None,
  target="",
  start_port=1,
  end_port=65535,
  exceptions="64297",
  distribution_strategy="",
  port_order="",
  excluded_features=None,
  run_mode="",
  monitor_interval=0,
  scan_min_delay=0.0,
  scan_max_delay=0.0,
  task_name="",
  task_description="",
  selected_peers=None,
  redact_credentials=True,
  ics_safe_mode=True,
  scanner_identity="",
  scanner_user_agent="",
  authorized=False,
  created_by_name="",
  created_by_id="",
  nr_local_workers=0,
  target_confirmation="",
  unsafe_launch_confirmations=None,
  blockchain_attestation_enabled=False,
  comparison_mode=False,
  timeout_profile=TIMEOUT_PROFILE_STANDARD,
  scan_mode="connect",
  console_version="",
  report_pipeline_version="",
  safety_profile=None,
):
  """Launch a network scan using network-specific validation and worker slicing."""
  try:
    requested_target = target
    target = resolve_launch_target(execution_context, "network", target)
  except ValueError:
    _log_target_mismatch(owner, execution_context, ScanType.NETWORK.value, requested_target)
    return validation_error("Execution target mismatch")
  if not target:
    return validation_error("target required for network scan")
  engagement, engagement_error = require_engagement(execution_context)
  if engagement_error:
    return engagement_error

  comparison_mode = bool(comparison_mode)
  timeout_profile, timeout_profile_error = normalize_network_timeout_profile(timeout_profile)
  if timeout_profile_error:
    return timeout_profile_error
  # scan_mode: format-validate, then the raw-socket capability rule. SYN needs CAP_NET_RAW;
  # refuse at launch, never downgrade. RM-125: the engagement does not gate the mode.
  scan_mode, scan_mode_error = resolve_network_scan_mode(scan_mode)
  if scan_mode_error:
    return scan_mode_error
  start_port = int(start_port)
  end_port = int(end_port)
  if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
    return validation_error("start_port and end_port must be between 1 and 65535")
  if start_port > end_port:
    return validation_error("start_port must be less than end_port")

  confirmation_ids, confirmation_error = _parse_confirmation_ids(unsafe_launch_confirmations)
  if confirmation_error:
    return confirmation_error

  options = normalize_common_launch_options(
    owner,
    distribution_strategy=distribution_strategy,
    port_order=port_order,
    run_mode=run_mode,
    monitor_interval=monitor_interval,
    scan_min_delay=scan_min_delay,
    scan_max_delay=scan_max_delay,
    nr_local_workers=nr_local_workers,
    scan_type=ScanType.NETWORK.value,
    unsafe_confirmation_ids=confirmation_ids,
  )
  if "error" in options:
    return options
  floor_error = environment_floor_error(execution_context, ScanType.NETWORK.value, options)
  if floor_error:
    return floor_error
  # Comparison mode keeps the operator's MIRROR/SLICE choice: MIRROR mirrors the
  # whole range to every node (full comparison); SLICE uses the tiered scheme
  # (mirror the comparison tier, slice the bulk). See build_comparison_workers.
  required_confirmation_ids = required_unsafe_confirmation_ids(
    scan_type=ScanType.NETWORK.value,
    options=options,
    redact_credentials=redact_credentials,
    ics_safe_mode=ics_safe_mode,
    verify_tls=True,
    allow_stateful_probes=False,
  )
  confirmation_error = _validate_unsafe_confirmations(
    required_ids=required_confirmation_ids,
    provided_ids=confirmation_ids,
  )
  if confirmation_error:
    return confirmation_error

  if execution_context is not None:
    active_peers, peer_error = execution_context.to_dict()["selected_candidates"], None
  else:
    active_peers, peer_error = resolve_active_peers(owner, selected_peers)
  if peer_error:
    return peer_error

  authorization_context, auth_error = _validate_authorization_context(
    owner,
    target_host=target,
    scan_type=ScanType.NETWORK.value,
    authorized=authorized,
    target_confirmation=target_confirmation,
    target_config=None,
    extra_hosts=_pinned_hosts(execution_context),
  )
  if auth_error:
    return auth_error
  soc_error = required_soc_launch_error(owner)
  if soc_error:
    return soc_error

  max_weak_attempts, target_config, allow_stateful_probes, safety_policy = _apply_launch_safety_policy(
    owner,
    scan_type=ScanType.NETWORK.value,
    active_peers=active_peers,
    nr_local_workers=options["nr_local_workers"],
    scan_min_delay=options["scan_min_delay"],
    max_weak_attempts=5,
    target_config=None,
    allow_stateful_probes=False,
    verify_tls=True,
  )

  workers, worker_error = build_network_workers(
    owner,
    active_peers,
    start_port,
    end_port,
    options["distribution_strategy"],
    comparison_mode=comparison_mode,
  )
  if worker_error:
    return worker_error
  exception_ports = parse_exceptions(owner, exceptions)

  return announce_launch(
    owner,
    execution_context=execution_context,
    target=target,
    start_port=start_port,
    end_port=end_port,
    exceptions=exception_ports,
    distribution_strategy=options["distribution_strategy"],
    port_order=options["port_order"],
    excluded_features=excluded_features,
    run_mode=options["run_mode"],
    monitor_interval=options["monitor_interval"],
    scan_min_delay=options["scan_min_delay"],
    scan_max_delay=options["scan_max_delay"],
    scan_mode=scan_mode,
    task_name=task_name,
    task_description=task_description,
    active_peers=active_peers,
    workers=workers,
    redact_credentials=redact_credentials,
    ics_safe_mode=ics_safe_mode,
    scanner_identity=scanner_identity,
    scanner_user_agent=scanner_user_agent,
    created_by_name=created_by_name,
    created_by_id=created_by_id,
    nr_local_workers=options["nr_local_workers"],
    scan_type=ScanType.NETWORK.value,
    target_url="",
    official_username="",
    official_password="",
    regular_username="",
    regular_password="",
    weak_candidates=None,
    max_weak_attempts=5,
    app_routes=None,
    verify_tls=True,
    target_config=None,
    allow_stateful_probes=False,
    target_confirmation=authorization_context["target_confirmation"],
    target_allowlist=authorization_context["target_allowlist"],
    safety_policy=safety_policy,
    engagement=engagement,
    blockchain_attestation_enabled=blockchain_attestation_enabled,
    comparison_mode=comparison_mode,
    timeout_profile=timeout_profile,
    console_version=console_version,
    report_pipeline_version=report_pipeline_version,
    safety_profile=safety_profile,
  )


def launch_webapp_scan(
  owner,
  *,
  execution_context=None,
  target_url="",
  excluded_features=None,
  run_mode="",
  monitor_interval=0,
  scan_min_delay=0.0,
  scan_max_delay=0.0,
  task_name="",
  task_description="",
  selected_peers=None,
  redact_credentials=True,
  ics_safe_mode=True,
  scanner_identity="",
  scanner_user_agent="",
  authorized=False,
  created_by_name="",
  created_by_id="",
  official_username="",
  official_password="",
  regular_username="",
  regular_password="",
  weak_candidates=None,
  max_weak_attempts=5,
  app_routes=None,
  verify_tls=True,
  target_config=None,
  allow_stateful_probes=False,
  target_confirmation="",
  # OWASP API Top 10 (Subphase 1.5 commit #8) — top-level secret params.
  # These NEVER appear inside the persisted JobConfig: they flow straight
  # into the R1FS secret payload via persist_job_config_with_secrets and
  # are zeroised on the public config before put_job_config().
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
  # OWASP API Top 10 — Subphase 1.7. When set, overrides
  # `target_config.api_security.max_total_requests` for the scan.
  request_budget=None,
  graybox_assignment_strategy=GRAYBOX_ASSIGNMENT_SLICE,
  allow_mirror_stateful=False,
  allow_mirror_per_worker_budget=False,
  unsafe_launch_confirmations=None,
  blockchain_attestation_enabled=False,
  comparison_mode=False,
  console_version="",
  report_pipeline_version="",
  auth_mode="required",
  safety_profile=None,
):
  """Launch a graybox webapp scan using webapp-specific validation and mirrored worker assignment.

  ``target_config`` is parsed through ``GrayboxTargetConfig`` before any
  authorization or persistence path sees it. The persisted ``JobConfig``
  receives only the typed canonical dict returned by
  ``normalize_graybox_target_config``; unknown keys and raw nested secret
  material in request-body-like fields fail closed at launch.

  Secret-handling: bearer/api-key app secrets and gateway secrets are
  top-level launch parameters — NOT inside ``target_config``. They travel
  through the same R1FS secret payload as ``official_password`` and are
  blanked from the persisted JobConfig before archive write.
  """
  # RM-273 Phase 3: `none` is refused outright while the activation gate is off, before anything else is checked.
  if auth_mode not in ("required", "none"):
    return validation_error("auth_mode must be 'required' or 'none'")
  if auth_mode == "none" and not ANONYMOUS_MODE_ENABLED:
    return _anonymous_refusal(owner, execution_context, "anonymous_mode_unavailable",
      "Unauthenticated scans are not available on this node.", target_url)
  if auth_mode == "none" and execution_context is None:   # no engagement to authorize it: refused before the target
    return _anonymous_refusal(owner, None, "anonymous_not_allowed",
      "Unauthenticated scans need an engagement asset that allows them.", target_url)
  try:
    requested_target = target_url
    target_url = resolve_launch_target(execution_context, "webapp", target_url)
  except ValueError:
    _log_target_mismatch(owner, execution_context, ScanType.WEBAPP.value, requested_target)
    return validation_error("Execution target mismatch")
  if not target_url:
    return validation_error("target_url required for webapp scan")
  engagement, engagement_error = require_engagement(execution_context)
  if engagement_error:
    return engagement_error
  if auth_mode == "none":
    anonymous_error = _anonymous_launch_error(owner, execution_context, engagement, target_url, (
      official_username, official_password, regular_username, regular_password, bearer_token, api_key,
      bearer_refresh_token, regular_bearer_token, regular_api_key, regular_bearer_refresh_token,
      weak_candidates, target_config_secrets))
    if anonymous_error:
      return anonymous_error
  max_weak_attempts, numeric_error = _parse_positive_int(
    max_weak_attempts, "max_weak_attempts", default=5,
  )
  if numeric_error:
    return numeric_error
  if request_budget is not None:
    request_budget, numeric_error = _parse_positive_int(
      request_budget, "request_budget",
    )
    if numeric_error:
      return numeric_error
  raw_target_config = deepcopy(target_config) if isinstance(target_config, dict) else target_config
  typed_target_config, target_config, config_error = normalize_graybox_target_config(
    target_config,
    target_config_secrets=target_config_secrets,
  )
  if config_error:
    return config_error
  if auth_mode == "none" and _typed_config_has_credentials(typed_target_config):
    return _anonymous_refusal(owner, execution_context, "anonymous_credentials_refused",
      _ANONYMOUS_CREDENTIALS_MESSAGE, target_url)

  confirmation_ids, confirmation_error = _parse_confirmation_ids(unsafe_launch_confirmations)
  if confirmation_error:
    return confirmation_error

  # Regular user credentials are mandatory for the selected application
  # auth mode. Admin/privileged credentials are optional comparison context.
  auth_desc = typed_target_config.api_security.auth
  auth_type = auth_desc.auth_type
  if auth_mode == "none":
    pass  # `auth_type` is ignored: nothing logs in
  elif auth_type in ("form", "basic"):
    if not regular_username or not regular_password:
      return validation_error("regular credentials required for webapp form auth")
    if bool(official_username) != bool(official_password):
      return validation_error("official_username and official_password must be supplied together")
  elif auth_type == "bearer":
    if not regular_bearer_token:
      return validation_error("regular_bearer_token required when auth_type='bearer'")
  elif auth_type == "api_key":
    if not regular_api_key:
      return validation_error("regular_api_key required when auth_type='api_key'")
  else:
    return validation_error(f"unknown auth_type: {auth_type!r}")
  auth_validation_error = None if auth_mode == "none" else _validate_api_auth_descriptor(auth_desc)
  if auth_validation_error:
    return auth_validation_error
  gateway_auth_desc = typed_target_config.api_security.gateway_auth
  gateway_auth_error = _validate_gateway_auth_descriptor(gateway_auth_desc)
  if gateway_auth_error:
    return gateway_auth_error
  if gateway_auth_desc:
    gateway_auth_type = gateway_auth_desc.auth_type
    if gateway_auth_type == "api_key" and not gateway_api_key:
      return validation_error(
        "gateway_api_key required when api_security.gateway_auth.auth_type='api_key'"
      )
    if gateway_auth_type == "bearer" and not gateway_bearer_token:
      return validation_error(
        "gateway_bearer_token required when api_security.gateway_auth.auth_type='bearer'"
      )
  carrier_error = None if auth_mode == "none" else _validate_layered_auth_carriers(gateway_auth_desc, auth_desc)
  if carrier_error:
    return carrier_error

  parsed = urlparse(target_url)
  if parsed.scheme not in ("http", "https") or not parsed.hostname:
    return validation_error("target_url must be a valid http/https URL")

  target = parsed.hostname
  target_port = parsed.port or (443 if parsed.scheme == "https" else 80)

  authorization_context, auth_error = _validate_authorization_context(
    owner,
    target_host=target,
    scan_type=ScanType.WEBAPP.value,
    authorized=authorized,
    target_confirmation=target_confirmation,
    target_config=target_config,
    extra_hosts=_pinned_hosts(execution_context),
  )
  if auth_error:
    return auth_error
  # RM-273 (D30): a private-range target needs the engagement's allow_private_targets.
  allow_private = ((engagement or {}).get("context") or {}).get("allow_private_targets") is True
  # RM-165: a pinned URL host is checked on its pin, never resolved through DNS.
  pin = execution_context.to_dict()["asset_target"].get("pinIp") if execution_context is not None else None
  private_reason = None if allow_private else SafetyControls.private_target_reason(
    target, resolver=(lambda host, port: [(None, None, None, "", (pin, 0))]) if pin else None)
  if private_reason:
    return validation_error(private_reason)
  path_scope_errors = validate_target_config_paths(
    target_url,
    raw_target_config,
    authorization_context["target_allowlist"],
  )
  if path_scope_errors:
    return validation_error("; ".join(path_scope_errors))
  soc_error = required_soc_launch_error(owner)
  if soc_error:
    return soc_error

  options = normalize_common_launch_options(
    owner,
    distribution_strategy=DISTRIBUTION_MIRROR,
    port_order=PORT_ORDER_SEQUENTIAL,
    run_mode=run_mode,
    monitor_interval=monitor_interval,
    scan_min_delay=scan_min_delay,
    scan_max_delay=scan_max_delay,
    nr_local_workers=1,
    scan_type=ScanType.WEBAPP.value,
    unsafe_confirmation_ids=confirmation_ids,
  )
  if "error" in options:
    return options
  floor_error = environment_floor_error(execution_context, ScanType.WEBAPP.value, options)
  if floor_error:
    return floor_error
  required_confirmation_ids = required_unsafe_confirmation_ids(
    scan_type=ScanType.WEBAPP.value,
    options=options,
    redact_credentials=redact_credentials,
    ics_safe_mode=ics_safe_mode,
    verify_tls=verify_tls,
    allow_stateful_probes=allow_stateful_probes,
    allow_mirror_stateful=allow_mirror_stateful,
    auth_desc=None if auth_mode == "none" else auth_desc,   # ignored under none
  )
  confirmation_error = _validate_unsafe_confirmations(
    required_ids=required_confirmation_ids,
    provided_ids=confirmation_ids,
  )
  if confirmation_error:
    return confirmation_error

  if execution_context is not None:
    active_peers, peer_error = execution_context.to_dict()["selected_candidates"], None
  else:
    active_peers, peer_error = resolve_active_peers(owner, selected_peers)
  if peer_error:
    return peer_error

  max_weak_attempts, target_config, allow_stateful_probes, safety_policy = _apply_launch_safety_policy(
    owner,
    scan_type=ScanType.WEBAPP.value,
    active_peers=active_peers,
    nr_local_workers=1,
    scan_min_delay=options["scan_min_delay"],
    max_weak_attempts=max_weak_attempts,
    target_config=target_config,
    allow_stateful_probes=allow_stateful_probes,
    verify_tls=verify_tls,
  )

  # OWASP API Top 10 (Subphase 1.7): when the caller passed an explicit
  # `request_budget`, inject it into `target_config.api_security` so the
  # worker's RequestBudget sizing picks it up over any value the caller
  # also placed in target_config.
  if request_budget is not None:
    if not isinstance(target_config, dict):
      target_config = {}
    api_security = dict(target_config.get("api_security") or {})
    api_security["max_total_requests"] = request_budget
    target_config["api_security"] = api_security

  typed_target_config, target_config, config_error = normalize_graybox_target_config(
    target_config,
    target_config_secrets=target_config_secrets,
  )
  if config_error:
    return config_error
  effective_request_budget = (
    request_budget
    or typed_target_config.api_security.max_total_requests
    or GRAYBOX_DEFAULT_REQUEST_BUDGET
  )

  workers, worker_error = build_webapp_workers(
    owner,
    active_peers,
    target_port,
    graybox_assignment_strategy=graybox_assignment_strategy,
    request_budget=effective_request_budget,
    allow_stateful_probes=allow_stateful_probes,
    allow_mirror_stateful=allow_mirror_stateful,
    allow_mirror_per_worker_budget=allow_mirror_per_worker_budget,
  )
  if worker_error:
    return worker_error

  return announce_launch(
    owner,
    execution_context=execution_context,
    target=target,
    start_port=target_port,
    end_port=target_port,
    exceptions=[],
    distribution_strategy=DISTRIBUTION_MIRROR,
    port_order=PORT_ORDER_SEQUENTIAL,
    excluded_features=excluded_features,
    run_mode=options["run_mode"],
    monitor_interval=options["monitor_interval"],
    scan_min_delay=options["scan_min_delay"],
    scan_max_delay=options["scan_max_delay"],
    task_name=task_name,
    task_description=task_description,
    active_peers=active_peers,
    workers=workers,
    redact_credentials=redact_credentials,
    ics_safe_mode=ics_safe_mode,
    scanner_identity=scanner_identity,
    scanner_user_agent=scanner_user_agent,
    created_by_name=created_by_name,
    created_by_id=created_by_id,
    nr_local_workers=1,
    scan_type=ScanType.WEBAPP.value,
    target_url=target_url,
    official_username=official_username,
    official_password=official_password,
    regular_username=regular_username,
    regular_password=regular_password,
    weak_candidates=weak_candidates,
    max_weak_attempts=max_weak_attempts,
    app_routes=app_routes,
    verify_tls=verify_tls,
    target_config=target_config,
    allow_stateful_probes=allow_stateful_probes,
    graybox_assignment_strategy=graybox_assignment_strategy,
    target_confirmation=authorization_context["target_confirmation"],
    target_allowlist=authorization_context["target_allowlist"],
    safety_policy=safety_policy,
    engagement=engagement,
    bearer_token=bearer_token,
    api_key=api_key,
    bearer_refresh_token=bearer_refresh_token,
    regular_bearer_token=regular_bearer_token,
    regular_api_key=regular_api_key,
    regular_bearer_refresh_token=regular_bearer_refresh_token,
    gateway_api_key=gateway_api_key,
    gateway_bearer_token=gateway_bearer_token,
    gateway_bearer_refresh_token=gateway_bearer_refresh_token,
    target_config_secrets=target_config_secrets,
    blockchain_attestation_enabled=blockchain_attestation_enabled,
    comparison_mode=comparison_mode,
    console_version=console_version,
    report_pipeline_version=report_pipeline_version,
    auth_mode=auth_mode,
    safety_profile=safety_profile,
  )


def launch_test(
  owner,
  *,
  execution_context=None,
  target="",
  start_port=1,
  end_port=65535,
  exceptions="64297",
  distribution_strategy="",
  port_order="",
  excluded_features=None,
  run_mode="",
  monitor_interval=0,
  scan_min_delay=0.0,
  scan_max_delay=0.0,
  task_name="",
  task_description="",
  selected_peers=None,
  redact_credentials=True,
  ics_safe_mode=True,
  scanner_identity="",
  scanner_user_agent="",
  authorized=False,
  created_by_name="",
  created_by_id="",
  nr_local_workers=0,
  scan_type="network",
  target_url="",
  official_username="",
  official_password="",
  regular_username="",
  regular_password="",
  weak_candidates=None,
  max_weak_attempts=5,
  app_routes=None,
  verify_tls=True,
  target_config=None,
  allow_stateful_probes=False,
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
  request_budget=None,
  graybox_assignment_strategy=GRAYBOX_ASSIGNMENT_SLICE,
  allow_mirror_stateful=False,
  allow_mirror_per_worker_budget=False,
  target_confirmation="",
  unsafe_launch_confirmations=None,
  blockchain_attestation_enabled=False,
  comparison_mode=False,
  timeout_profile=TIMEOUT_PROFILE_STANDARD,
  console_version="",
  report_pipeline_version="",
  auth_mode="required",
  safety_profile=None,
):
  """Compatibility shim that routes to scan-type-specific launch endpoints."""
  try:
    scan_type_enum = ScanType(scan_type)
  except ValueError:
    return validation_error(f"Invalid scan_type: {scan_type}. Valid: {[e.value for e in ScanType]}")

  if scan_type_enum != ScanType.WEBAPP and auth_mode != "required":
    return validation_error("auth_mode applies to webapp scans only")
  if execution_context is not None:
    unused_target = target if scan_type_enum == ScanType.WEBAPP else target_url
    if unused_target not in (None, ""):
      _log_target_mismatch(owner, execution_context, scan_type_enum.value, unused_target)
      return validation_error("Execution target mismatch")

  if scan_type_enum == ScanType.WEBAPP:
    # The launch_test endpoint already resolved the actor and set account attribution.
    # Delegate directly to preserve that attribution without a second actor lookup.
    return launch_webapp_scan(
      owner,
      execution_context=execution_context,
      target_url=target_url,
      excluded_features=excluded_features,
      run_mode=run_mode,
      monitor_interval=monitor_interval,
      scan_min_delay=scan_min_delay,
      scan_max_delay=scan_max_delay,
      task_name=task_name,
      task_description=task_description,
      selected_peers=selected_peers,
      redact_credentials=redact_credentials,
      ics_safe_mode=ics_safe_mode,
      scanner_identity=scanner_identity,
      scanner_user_agent=scanner_user_agent,
      authorized=authorized,
      created_by_name=created_by_name,
      created_by_id=created_by_id,
      official_username=official_username,
      official_password=official_password,
      regular_username=regular_username,
      regular_password=regular_password,
      weak_candidates=weak_candidates,
      max_weak_attempts=max_weak_attempts,
      app_routes=app_routes,
      verify_tls=verify_tls,
      target_config=target_config,
      allow_stateful_probes=allow_stateful_probes,
      bearer_token=bearer_token,
      api_key=api_key,
      bearer_refresh_token=bearer_refresh_token,
      regular_bearer_token=regular_bearer_token,
      regular_api_key=regular_api_key,
      regular_bearer_refresh_token=regular_bearer_refresh_token,
      gateway_api_key=gateway_api_key,
      gateway_bearer_token=gateway_bearer_token,
      gateway_bearer_refresh_token=gateway_bearer_refresh_token,
      target_config_secrets=target_config_secrets,
      request_budget=request_budget,
      graybox_assignment_strategy=graybox_assignment_strategy,
      allow_mirror_stateful=allow_mirror_stateful,
      allow_mirror_per_worker_budget=allow_mirror_per_worker_budget,
      target_confirmation=target_confirmation,
      unsafe_launch_confirmations=unsafe_launch_confirmations,
      blockchain_attestation_enabled=blockchain_attestation_enabled,
      comparison_mode=comparison_mode,
      console_version=console_version,
      report_pipeline_version=report_pipeline_version,
      auth_mode=auth_mode,
      safety_profile=safety_profile,
    )

  return launch_network_scan(
    owner,
    execution_context=execution_context,
    target=target,
    start_port=start_port,
    end_port=end_port,
    exceptions=exceptions,
    distribution_strategy=distribution_strategy,
    port_order=port_order,
    excluded_features=excluded_features,
    run_mode=run_mode,
    monitor_interval=monitor_interval,
    scan_min_delay=scan_min_delay,
    scan_max_delay=scan_max_delay,
    task_name=task_name,
    task_description=task_description,
    selected_peers=selected_peers,
    redact_credentials=redact_credentials,
    ics_safe_mode=ics_safe_mode,
    scanner_identity=scanner_identity,
    scanner_user_agent=scanner_user_agent,
    authorized=authorized,
    created_by_name=created_by_name,
    created_by_id=created_by_id,
    nr_local_workers=nr_local_workers,
    target_confirmation=target_confirmation,
    unsafe_launch_confirmations=unsafe_launch_confirmations,
    blockchain_attestation_enabled=blockchain_attestation_enabled,
    comparison_mode=comparison_mode,
    timeout_profile=timeout_profile,
    console_version=console_version,
    report_pipeline_version=report_pipeline_version,
    safety_profile=safety_profile,
  )
