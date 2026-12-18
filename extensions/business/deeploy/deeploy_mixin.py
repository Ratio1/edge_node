import copy
import hashlib
import json
import ipaddress
import re
from urllib.parse import urlsplit
from datetime import datetime, timezone
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from math import isfinite
from secrets import token_urlsafe

from naeural_core.constants import BASE_CT
from naeural_core.main.net_mon import NetMonCt

from extensions.business.dauth.dauth_mixin import (
  DAUTH_SECRET_REVEAL_ACTION,
  DAUTH_VIEW_SECRETS_PERMISSION,
)
from extensions.business.dauth.dauth_registry import dauth_registry_write_kwargs
from naeural_core import constants as ct
from ratio1.bc.base import compact_canonical_sha256
from ratio1.const.base import dAuth

from extensions.business.deeploy.deeploy_const import DEEPLOY_ERRORS, DEEPLOY_KEYS, \
  DEEPLOY_STATUS, DEEPLOY_PLUGIN_DATA, DEEPLOY_FORBIDDEN_SIGNATURES, CONTAINER_APP_RUNNER_SIGNATURE, \
  DEEPLOY_RESOURCES, JOB_TYPE_RESOURCE_SPECS, WORKER_APP_RUNNER_SIGNATURE, JOB_APP_TYPES, JOB_APP_TYPES_ALL, \
  CONTAINERIZED_APPS_SIGNATURES, DEEPLOY_PLUS_PREFERRED_NODES_HKEY, DEEPLOY_RUNTIME_KEYS, \
  DEEPLOY_DYNAMIC_ENV_KEYS, DEEPLOY_DYNAMIC_ENV_TYPES
from extensions.business.deeploy.deeploy_cmdapi_integration import (
  build_pipeline_config,
  dispatch_pipeline_config,
)
from extensions.business.deeploy.selected_secrets import (
  canonicalize_selected_per_node_config,
  compile_request_selections,
  inherit_selections,
  iter_instances,
  materialized_selections,
  restore_per_node_response_shape,
  same_dynamic_structure,
  saved_instance_identity,
  selected_leaf_paths,
  selected_value_paths,
)

from extensions.business.deeploy.container_allocations import allocated_resources, legacy_stack_ram_witness, validate_native_limits
from extensions.utils.memory_formatter import parse_memory_to_mb, size_bytes
from extensions.business.container_apps.container_utils import (
  CSTORE_AUTH_ENV_KEYS,
  CSTORE_AUTH_SECRET_ENV_KEYS,
  validate_exposed_ports_origin_tls_options,
)
from extensions.business.container_apps.runner_security import (
  APP_CONTROL_REQUEST_VERSION_KEY, APP_CONTROL_SETTINGS, APP_CONTROL_VERSION, APP_CONTROL_VERSION_KEY,
  DEEPLOY_GENERATED_SEMAPHORE_WAITS as GENERATED_SEMAPHORE_WAITS,
  RUNNER_SECURITY_FLAGS,
  RUNNER_SECURITY_GRANTS_KEY,
  RUNNER_SECURITY_LEGACY_KEY,
  RUNNER_SECURITY_REQUEST_VERSION_KEY,
  RUNNER_SECURITY_VERSION,
  RUNNER_SECURITY_VERSION_KEY,
  edge_networking_enabled,
  explicit_semaphore_wait_keys,
  semaphore_network_participants,
  semaphore_wait_keys,
)
from .runner_security_policy import materialize_saved_runner_security, project_runner_security, runner_storage_overlays
from extensions.utils.per_node_config import (
  CANONICAL_PER_NODE_CONFIG_KEY,
  PER_NODE_CONFIG_KEYS,
  PER_NODE_CONFIG_STRUCTURED_KEYS,
  deep_merge_config,
  iter_overlays as iter_per_node_overlays,
  lookup_keys,
  normalize_config as normalize_per_node_config,
  overlay_for_node as per_node_overlay_for_node,
  validate_selectors as validate_per_node_selectors,
)

DEEPLOY_DEBUG = True
STACK_CPU_QUANTUM = Decimal("0.01")
DEEPLOY_BACKEND_DYNAMIC_ENV_TYPES = (
  DEEPLOY_DYNAMIC_ENV_TYPES.STATIC,
  DEEPLOY_DYNAMIC_ENV_TYPES.HOST_IP,
  DEEPLOY_DYNAMIC_ENV_TYPES.SHMEM,
)

MESSAGE_PREFIX = "Please sign this message for Deeploy: "
DEEPLOY_WRAPPER_HEADER = "Please sign this Deeploy request:"
DEEPLOY_WRAPPER_HASH_LABEL = "Request hash"
DEEPLOY_V3_HASH_EXCLUDED_KEYS = {
  "address",
  "signature",
  BASE_CT.BCctbase.SIGN,
  BASE_CT.BCctbase.SENDER,
  BASE_CT.BCctbase.HASH,
  BASE_CT.BCctbase.SIGN_CANON_V,
  BASE_CT.BCctbase.ETH_SIGN,
  BASE_CT.BCctbase.ETH_SENDER,
}
PREFERRED_NODE_ADDRESS_RE = re.compile(r"^0xai_[A-Za-z0-9_-]+$")
PREFERRED_NODES_SCHEMA_VERSION = 1
PREFERRED_NODES_MAX_COUNT = 100
PREFERRED_NODES_MAX_PAYLOAD_BYTES = 32 * 1024
PREFERRED_NODE_ALIAS_MAX_LENGTH = 128
PREFERRED_NODE_DESCRIPTION_MAX_LENGTH = 512
DEEPLOY_DAUTH_SECRET_PLACEHOLDER = dAuth.DAUTH_SECRET_PLACEHOLDER
DEEPLOY_DAUTH_JOB_SECRETS_HKEY = "DAUTH_JOB_SECRETS"
DEEPLOY_DAUTH_SECRET_REVEAL_MAX_AGE_SECONDS = 120
DEEPLOY_DAUTH_SECRET_PATH_SUFFIXES = (
  ("CLOUDFLARE_TOKEN",),
  ("NGROK_AUTH_TOKEN",),
  ("EXPOSED_PORTS", "*", "token"),
  ("EXPOSED_PORTS", "*", "tunnel", "token"),
  ("VCS_DATA", "TOKEN"),
  ("CR_DATA", "PASSWORD"),
  # A volume-sync set's secret: kept out of the stored pipeline even when a client sends no secret_paths for it.
  ("ENV", "R1EN_SYNC_SECRET"),
  ("ENV", "CF_TUNNEL_TOKEN"),
  ("ENV", "CRDB_PASSWORD"),
  ("ENV", "CRDB_CA_CRT"),
  ("ENV", "CRDB_NODE_CRT"),
  ("ENV", "CRDB_NODE_KEY"),
  ("ENV", "CRDB_CLIENT_ROOT_CRT"),
  ("ENV", "CRDB_CLIENT_ROOT_KEY"),
)
SENSITIVE_LOG_KEY_PARTS = (
  "BEGINPRIVATEKEY",
  "BEGINRSAPRIVATEKEY",
  "BEGINOPENSSHPRIVATEKEY",
  "CERTIFICATE",
  "CA_CRT",
  "CA_KEY",
  "NODE_CRT",
  "NODE_KEY",
  "CLIENT_CRT",
  "CLIENT_KEY",
  "CRDB_CA_CRT",
  "CRDB_NODE_CRT",
  "CRDB_NODE_KEY",
  "CRDB_CLIENT_ROOT_CRT",
  "CRDB_CLIENT_ROOT_KEY",
  "CRDBCACRT",
  "CRDBNODECRT",
  "CRDBNODEKEY",
  "CRDBCLIENTROOTCRT",
  "CRDBCLIENTROOTKEY",
  "TOKEN",
  "PASSWORD",
  "PASS",
  "PWD",
  "SECRET",
  "PRIVATE_KEY",
  "PRIVATEKEY",
  "API_KEY",
  "APIKEY",
  "ACCESS_KEY",
  "ACCESSKEY",
)
COCKROACHDB_IMAGE_REPOSITORIES = frozenset((
  "ghcr.io/ratio1/deeploy-cockroachdb-service",
  "ghcr.io/ratio1/r1db",
))
COCKROACHDB_LEGACY_IMAGE_REPOSITORY = "ghcr.io/ratio1/deeploy-cockroachdb-service"
COCKROACHDB_CERT_ENV_KEYS = (
  "CRDB_CA_CRT",
  "CRDB_NODE_CRT",
  "CRDB_NODE_KEY",
)
COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS = (
  "CRDB_CLIENT_ROOT_CRT",
  "CRDB_CLIENT_ROOT_KEY",
)
COCKROACHDB_SLOT_SECRET_KEYS = ("CF_TUNNEL_TOKEN", *COCKROACHDB_CERT_ENV_KEYS, *COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS)
COCKROACHDB_SLOT_ENV_KEYS = ("CRDB_NODE_ID", *COCKROACHDB_SLOT_SECRET_KEYS)
COCKROACHDB_TOPOLOGY_ENV_KEYS = ("CRDB_NODE_COUNT", "CRDB_NUM_REPLICAS", "CRDB_NUM_VOTERS", "CRDB_HOSTNAMES", "CRDB_SECURE")
COCKROACHDB_REQUIRED_AUTH_ENV_KEYS = (
  "CRDB_DATABASE",
  "CRDB_USER",
  "CRDB_PASSWORD",
)
COCKROACHDB_RESERVED_USERS = frozenset(("root", "admin", "node", "public"))
COCKROACHDB_LEGACY_COMPAT_RESERVED_USERS = frozenset(("admin", "node", "public"))
COCKROACHDB_MIN_TARGET_NODES = 3
COCKROACHDB_ALLOCATION_PARAM = "deeploy_cockroachdb"
COCKROACHDB_CERT_REGENERATION_REQUEST_KEY = "cockroachdb_certificate_regeneration_id"
COCKROACHDB_CERT_HOSTNAME_KEY = "certificateHostname"
COCKROACHDB_CERT_GENERATION_ID_KEY = "certificateGenerationId"
COCKROACHDB_CERT_CA_SHA256_KEY = "certificateCaSha256"
COCKROACHDB_CERT_REGENERATION_INTENT_KEY = "certificateRegenerationIntentSha256"
COCKROACHDB_CERT_LIFECYCLE_KEYS = (
  COCKROACHDB_CERT_HOSTNAME_KEY,
  COCKROACHDB_CERT_GENERATION_ID_KEY,
  COCKROACHDB_CERT_CA_SHA256_KEY,
  COCKROACHDB_CERT_REGENERATION_INTENT_KEY,
)
MANAGED_SERVICE_KIND_COCKROACHDB = "cockroachdb"
SUPPORTED_MANAGED_SERVICE_KINDS = (MANAGED_SERVICE_KIND_COCKROACHDB,)
COCKROACHDB_CERT_REGENERATION_ACTION_KIND = "cockroachdb_certificate_regeneration"

class _DeeployMixin:
  def __init__(self):
    super(_DeeployMixin, self).__init__()    
    return


  def Pd(self, s, *args, **kwargs):
    """
    Print a message to the console.
    """
    if self.cfg_deeploy_verbose:
      s = "[DEPDBG] " + s
      self.P(s, *args, **kwargs)
    return  

  @staticmethod
  def _node_specs_number(value):
    """
    Normalize resource telemetry numbers for JSON responses.
    """
    if value is None or isinstance(value, bool):
      return None
    try:
      number = float(value)
    except (TypeError, ValueError):
      return None
    if not isfinite(number) or number < 0:
      return None
    if number.is_integer():
      return int(number)
    return round(number, 3)


  def _normalize_node_specs_address(self, node_addr):
    """
    Normalize a caller-provided node address to the prefixed internal form.
    """
    if node_addr is None:
      return None

    raw_addr = str(node_addr).strip()
    if not raw_addr:
      return None

    if hasattr(self, 'bc') and hasattr(self.bc, 'maybe_add_prefix'):
      return self.bc.maybe_add_prefix(raw_addr)

    return raw_addr if raw_addr.startswith("0xai_") else f"0xai_{raw_addr}"


  def _netmon_node_is_online_for_control(self, node_addr):
    """
    Use NetMon's explicit command/control liveness predicate when available.

    Summary-backed liveness is only a preflight for control/deploy requests; the
    actual mutation still depends on command dispatch and response handling.
    """
    checker = getattr(self.netmon, "network_node_is_online_for_control", None)
    if callable(checker):
      return checker(node_addr)
    return self.netmon.network_node_is_online(node_addr)


  def _get_node_specs(self, target_nodes):
    """
    Return total and live-available CPU, memory, and disk specs for nodes.
    Values are reported in cores and GB, matching heartbeat telemetry units.
    """
    if not isinstance(target_nodes, (list, tuple, set)):
      raise ValueError("'target_nodes' must be a list of node addresses.")

    result = {}
    seen = set()

    for node in target_nodes:
      node_addr = self._normalize_node_specs_address(node)
      if not node_addr or node_addr in seen:
        continue
      seen.add(node_addr)

      try:
        result[node_addr] = {
          "node_alias": self.netmon.network_node_eeid(node_addr),
          "node_is_online": self._netmon_node_is_online_for_control(node_addr),
          "cpu": {
            "total": self._node_specs_number(self.netmon.network_node_total_cpu_cores(node_addr)),
            "available": self._node_specs_number(self.netmon.network_node_avail_cpu_cores(node_addr)),
          },
          "memory": {
            "total": self._node_specs_number(self.netmon.network_node_total_mem(node_addr)),
            "available": self._node_specs_number(self.netmon.network_node_avail_mem(node_addr)),
          },
          "disk": {
            "total": self._node_specs_number(self.netmon.network_node_total_disk(node_addr)),
            "available": self._node_specs_number(self.netmon.network_node_avail_disk(node_addr)),
          },
        }
      except Exception as exc:
        result[node_addr] = {
          "error": str(exc),
        }
    # endfor target_nodes

    return result


  def _preferred_nodes_now(self):
    """
    Return the current timestamp for Preferred Nodes metadata.

    Returns
    -------
    str
        UTC ISO-8601 timestamp with millisecond precision. The format matches
        the dApp's existing `Date.toISOString()` values so old local-cache
        entries and CStore entries can be compared lexicographically.
    """
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


  def _preferred_node_default_alias(self, address: str):
    """
    Return the fallback alias for a preferred node address.

    Parameters
    ----------
    address : str
        Normalized Ratio1 node address.

    Returns
    -------
    str
        Compact address alias used only when live node metadata does not expose
        `node_alias` yet.
    """
    if len(address) <= 18:
      return address
    return f"{address[:12]}...{address[-6:]}"


  def _preferred_nodes_storage_key(self, auth_result: dict):
    """
    Build the CStore field key for a CSP's Preferred Nodes list.

    Parameters
    ----------
    auth_result : dict
        Deeploy auth result containing `escrow_owner`.

    Returns
    -------
    str
        Lowercase escrow owner address used as the first implementation's CSP
        storage key.

    Raises
    ------
    ValueError
        If the auth result does not contain an escrow owner.
    """
    return self._preferred_nodes_owner_storage_key(
      auth_result.get(DEEPLOY_KEYS.ESCROW_OWNER, "")
    )


  def _preferred_nodes_owner_storage_key(self, owner: str):
    """
    Build the CStore field key for a CSP owner's Preferred Nodes list.
    """
    escrow_owner = str(owner).strip()
    if not escrow_owner:
      raise ValueError("Preferred Nodes storage requires an escrow owner.")
    # Keying by owner lets delegates share the owner CSP list in v1.
    return escrow_owner.lower()


  def get_plus_level_for_escrow(self, sender: str, sender_escrow: str, escrow_owner: str):
    """
    Return the Plus+ entitlement level for an active CSP escrow.

    Parameters
    ----------
    sender : str
        Wallet address that signed the Deeploy request.
    sender_escrow : str
        Escrow contract resolved by Deeploy auth.
    escrow_owner : str
        CSP owner resolved by Deeploy auth.

    Returns
    -------
    int
        Plus+ level. If the blockchain adapter exposes a Plus+ helper, that
        helper is used. Otherwise active escrow users temporarily fall back to
        level `1` until the escrow ABI exposes the storage getter everywhere.
    """
    if hasattr(self, "bc"):
      get_csp_plus_level = getattr(self.bc, "get_csp_plus_level", None)
      if callable(get_csp_plus_level):
        return int(get_csp_plus_level(sender_escrow))

      get_escrow_plus_level = getattr(self.bc, "get_escrow_plus_level", None)
      if callable(get_escrow_plus_level):
        return int(get_escrow_plus_level(sender_escrow))

      get_sender_plus_level = getattr(self.bc, "get_plus_level_for_escrow", None)
      if callable(get_sender_plus_level):
        return int(get_sender_plus_level(sender, sender_escrow, escrow_owner))

    return 1


  def _normalize_preferred_node_entry(self, node: dict, now: str):
    """
    Normalize and validate one Preferred Nodes entry.

    Parameters
    ----------
    node : dict
        Raw preferred-node entry from API request or CStore payload.
    now : str
        Timestamp fallback for missing `createdAt` or `updatedAt` fields.

    Returns
    -------
    dict
        Normalized entry with address, alias, optional description, and
        timestamps.

    Raises
    ------
    ValueError
        If the entry is not a dictionary, the address is invalid, or metadata
        exceeds configured limits.
    """
    if not isinstance(node, dict):
      raise ValueError("Preferred node entries must be dictionaries.")

    address = str(node.get("address", "")).strip()
    if not PREFERRED_NODE_ADDRESS_RE.match(address):
      raise ValueError(f"Invalid preferred node address: {address}")

    legacy_label = str(node.get("label", "")).strip()
    alias = str(node.get("alias", "")).strip() or legacy_label or self._preferred_node_default_alias(address)
    if len(alias) > PREFERRED_NODE_ALIAS_MAX_LENGTH:
      raise ValueError("Preferred node alias is too long.")

    description = str(node.get("description", "")).strip()
    if len(description) > PREFERRED_NODE_DESCRIPTION_MAX_LENGTH:
      raise ValueError("Preferred node description is too long.")

    created_at = str(node.get("createdAt", "")).strip() or now
    updated_at = str(node.get("updatedAt", "")).strip() or now

    normalized = {
      "address": address,
      "alias": alias,
      "createdAt": created_at,
      "updatedAt": updated_at,
    }
    if description:
      normalized["description"] = description
    return normalized


  def normalize_preferred_nodes(self, preferred_nodes):
    """
    Normalize a full Preferred Nodes list.

    Parameters
    ----------
    preferred_nodes : list[dict]
        Raw preferred-node list from API input or CStore.

    Returns
    -------
    list[dict]
        Normalized, deduplicated entries. If duplicate addresses are supplied,
        the last entry wins while preserving the position of first occurrence.

    Raises
    ------
    ValueError
        If the list shape, list length, entry address, or entry metadata is
        invalid.
    """
    if not isinstance(preferred_nodes, list):
      raise ValueError("'preferred_nodes' must be a list.")
    if len(preferred_nodes) > PREFERRED_NODES_MAX_COUNT:
      raise ValueError(f"too many preferred nodes: {len(preferred_nodes)} > {PREFERRED_NODES_MAX_COUNT}")

    now = self._preferred_nodes_now()
    ordered_addresses = []
    by_address = {}
    for raw_node in preferred_nodes:
      node = self._normalize_preferred_node_entry(raw_node, now)
      address = node["address"]
      if address not in by_address:
        ordered_addresses.append(address)
      by_address[address] = node
    return [by_address[address] for address in ordered_addresses]


  def _parse_preferred_nodes_payload(self, raw_payload):
    """
    Parse a Preferred Nodes CStore value.

    Parameters
    ----------
    raw_payload : str | dict | list | None
        Value returned by CStore. Versioned JSON text is preferred, while dict
        and list values are accepted for compatibility with older or manual
        writes.

    Returns
    -------
    list[dict]
        Normalized preferred-node entries.

    Raises
    ------
    ValueError
        If the stored payload cannot be parsed or has an unsupported shape.
    """
    if raw_payload is None:
      return []

    payload = raw_payload
    if isinstance(raw_payload, str):
      if not raw_payload.strip():
        return []
      try:
        payload = json.loads(raw_payload)
      except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid Preferred Nodes CStore JSON: {exc}") from exc

    if isinstance(payload, dict):
      nodes = payload.get(DEEPLOY_KEYS.PREFERRED_NODES, payload.get("nodes", []))
    elif isinstance(payload, list):
      nodes = payload
    else:
      raise ValueError("Unsupported Preferred Nodes CStore payload.")

    return self.normalize_preferred_nodes(nodes)


  def deeploy_load_preferred_nodes(self, auth_result: dict):
    """
    Load Preferred Nodes for the authenticated CSP from CStore.

    Parameters
    ----------
    auth_result : dict
        Deeploy auth result. The `escrow_owner` field determines the CStore
        field key for this first implementation.

    Returns
    -------
    list[dict]
        Normalized preferred-node entries. Missing storage returns an empty
        list.
    """
    key = self._preferred_nodes_storage_key(auth_result)
    raw_payload = self.chainstore_hget(hkey=DEEPLOY_PLUS_PREFERRED_NODES_HKEY, key=key)
    return self._parse_preferred_nodes_payload(raw_payload)


  def deeploy_save_preferred_nodes(self, sender: str, auth_result: dict, preferred_nodes):
    """
    Save Preferred Nodes for the authenticated CSP in CStore.

    Parameters
    ----------
    sender : str
        Wallet address that signed the save request.
    auth_result : dict
        Deeploy auth result. The `escrow_owner` field determines the CStore
        field key.
    preferred_nodes : list[dict]
        Full replacement Preferred Nodes list.

    Returns
    -------
    list[dict]
        Normalized entries written to CStore.

    Raises
    ------
    ValueError
        If validation fails or the serialized CStore payload exceeds the
        configured maximum size.
    """
    key = self._preferred_nodes_storage_key(auth_result)
    nodes = self.normalize_preferred_nodes(preferred_nodes)
    payload = {
      "version": PREFERRED_NODES_SCHEMA_VERSION,
      "updated_at": self._preferred_nodes_now(),
      "updated_by": sender,
      "nodes": nodes,
    }
    serialized_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if len(serialized_payload.encode("utf-8")) > PREFERRED_NODES_MAX_PAYLOAD_BYTES:
      raise ValueError("Preferred Nodes payload is too large.")

    saved = self.chainstore_hset(
      hkey=DEEPLOY_PLUS_PREFERRED_NODES_HKEY,
      key=key,
      value=serialized_payload,
    )
    if not saved:
      raise ValueError("Failed to save Preferred Nodes to CStore.")
    return nodes


  def migrate_preferred_nodes_for_csp_owner_transfer(self, old_owner: str, new_owner: str):
    """
    Move Preferred Nodes from the previous CSP owner key to the new owner key.
    """
    old_key = self._preferred_nodes_owner_storage_key(old_owner)
    new_key = self._preferred_nodes_owner_storage_key(new_owner)
    if old_key == new_key:
      return {
        DEEPLOY_KEYS.STATUS: "already_current",
        "from": old_key,
        "to": new_key,
      }

    raw_payload = self.chainstore_hget(
      hkey=DEEPLOY_PLUS_PREFERRED_NODES_HKEY,
      key=old_key,
    )
    if not raw_payload:
      return {
        DEEPLOY_KEYS.STATUS: "missing",
        "from": old_key,
        "to": new_key,
      }

    self._parse_preferred_nodes_payload(raw_payload)
    saved = self.chainstore_hset(
      hkey=DEEPLOY_PLUS_PREFERRED_NODES_HKEY,
      key=new_key,
      value=raw_payload,
    )
    if not saved:
      raise ValueError("Failed to migrate Preferred Nodes to new owner.")

    deleted = self.chainstore_hset(
      hkey=DEEPLOY_PLUS_PREFERRED_NODES_HKEY,
      key=old_key,
      value=None,
    )
    if not deleted:
      raise ValueError("Failed to clear Preferred Nodes from previous owner.")

    return {
      DEEPLOY_KEYS.STATUS: "moved",
      "from": old_key,
      "to": new_key,
    }


  def __get_emv_types(self, values):
    types = []
    known_types = self.bc.eth_types
    for value in values:
      if isinstance(value, str):        
        if value.startswith("0x") and len(value) == 42  and not value.startswith("0xai_"):
          types.append(known_types.ETH_ADDR)
        else:
          types.append(known_types.ETH_STR)
      elif isinstance(value, int):
        types.append(known_types.ETH_INT)
      elif isinstance(value, list) and isinstance(value[0], str):
        types.append(known_types.ETH_ARRAY_STR)
      elif isinstance(value, list) and isinstance(value[0], int):
        types.append(known_types.ETH_ARRAY_INT)
    return types  


  def __verify_signature(self, payload, no_hash=True):
    """
    Verify the signature of the request.
    """
    claimed_sender = payload.get("EE_ETH_SENDER", "unknown")
    signature = payload.get("EE_ETH_SIGN", "missing")
    self.Pd(
      "Verifying signature for claimed sender={}, sig={}..., no_hash={}, prefix='{}'".format(
        claimed_sender, signature[:20] if isinstance(signature, str) else signature, no_hash, MESSAGE_PREFIX
      )
    )
    sender = self.bc.eth_verify_payload_signature(
      payload=payload,
      message_prefix=MESSAGE_PREFIX,
      no_hash=no_hash,
      indent=1,
      verify_safe=True,
    )
    if sender is None:
      self.P(
        "Signature verification FAILED for claimed sender={}. "
        "Recovered address is None. Check that the signing key matches the sender address "
        "and that the payload was not modified after signing.".format(claimed_sender),
        color='r'
      )
    elif sender.lower() != claimed_sender.lower():
      self.P(
        "Signature verification MISMATCH: recovered={} != claimed={}".format(sender, claimed_sender),
        color='r'
      )
    else:
      self.Pd("Signature verification OK: recovered={}".format(sender))
    return sender


  def _deeploy_payload_hash(self, payload):
    """
    Return the v3 compact-canonical SHA-256 hash for a Deeploy request.
    """
    return compact_canonical_sha256(payload, excluded_keys=DEEPLOY_V3_HASH_EXCLUDED_KEYS)


  @staticmethod
  def _deeploy_wrapper_nodes_count(payload):
    """
    Return the node count shown in the v3 wallet-readable wrapper.
    """
    target_nodes = payload.get(DEEPLOY_KEYS.TARGET_NODES)
    if isinstance(target_nodes, list) and len(target_nodes) > 0:
      return len(target_nodes)

    target_nodes_count = payload.get(DEEPLOY_KEYS.TARGET_NODES_COUNT)
    if isinstance(target_nodes_count, (int, float, str)) and not isinstance(target_nodes_count, bool):
      return target_nodes_count

    return 0


  def _deeploy_wrapper_message(self, request_type, payload, hash_value):
    """Build the exact v3 message shown and signed by the dApp wallet.

    Parameters
    ----------
    request_type, payload, hash_value
      Wallet domain, original request body and verified body digest.

    Returns
    -------
    str
      EIP-191 wallet message including the Force edit consequences when applicable.

    Examples
    --------
    >>> oracle._deeploy_wrapper_message("force edit pipeline", {"job_id": 31}, digest)  # doctest: +SKIP
    """
    lines = [
      DEEPLOY_WRAPPER_HEADER,
      "",
      f"Request type: {request_type}",
    ]
    if request_type == "force edit pipeline":
      # Domain and plain language both distinguish Force edit from legacy repair signatures.
      lines.append(f"Force edit for job {payload['job_id']}: A previous copy may still be running.")
      lines.append("Local data may be lost. I am responsible for backup, migration, and recovery.")

    plugins = payload.get(DEEPLOY_KEYS.PLUGINS)
    if isinstance(plugins, list):
      lines.append(f"Plugins: {len(plugins)}")

    lines.append(f"Nodes: {self._deeploy_wrapper_nodes_count(payload)}")
    lines.append(f"{DEEPLOY_WRAPPER_HASH_LABEL}: {hash_value}")
    return "\n".join(lines)


  def __verify_signature_v3(self, payload, request_type):
    """
    Verify a Deeploy v3 request signed as a readable wrapper around EE_HASH.
    """
    if not request_type:
      raise ValueError("Request type is required for Deeploy v3 signature verification.")

    claimed_sender = payload.get(BASE_CT.BCctbase.ETH_SENDER, "unknown")
    signature = payload.get(BASE_CT.BCctbase.ETH_SIGN, "missing")
    claimed_hash = payload.get(BASE_CT.BCctbase.HASH)

    if not isinstance(claimed_hash, str) or len(claimed_hash.strip()) == 0:
      raise ValueError(f"{BASE_CT.BCctbase.HASH} is required for Deeploy v3 signed requests.")

    claimed_hash = claimed_hash.strip()
    expected_hash = self._deeploy_payload_hash(payload)
    if expected_hash != claimed_hash:
      raise ValueError(
        "Invalid payload hash: received {} != computed {}".format(
          claimed_hash,
          expected_hash,
        )
      )

    expected_message = self._deeploy_wrapper_message(
      request_type=request_type,
      payload=payload,
      hash_value=expected_hash,
    )
    self.Pd(
      "Verifying v3 Deeploy signature for claimed sender={}, sig={}..., hash={}".format(
        claimed_sender,
        signature[:20] if isinstance(signature, str) else signature,
        expected_hash,
      )
    )
    sender = self.bc.eth_verify_text_signature(
      text=expected_message,
      signature=signature,
      no_hash=True,
      message_prefix="",
      expected_signer=claimed_sender,
    )
    if sender is None:
      self.P(
        "V3 signature verification FAILED for claimed sender={}. "
        "Recovered address is None. Check that the signing key matches the sender address "
        "and that the payload hash was not modified after signing.".format(claimed_sender),
        color='r'
      )
    elif sender.lower() != claimed_sender.lower():
      self.P(
        "V3 signature verification MISMATCH: recovered={} != claimed={}".format(sender, claimed_sender),
        color='r'
      )
    else:
      self.Pd("V3 signature verification OK: recovered={}".format(sender))
    return sender


  def _check_plugin_signature(self, signature: str):
    """
    Check if an app with the requested signature can be run through deeploy.
    """

    if not signature:
      raise ValueError(
        f"{DEEPLOY_ERRORS.REQUEST1}. Signature not provided."
      )

    if signature in DEEPLOY_FORBIDDEN_SIGNATURES:
      raise ValueError(
        f"{DEEPLOY_ERRORS.REQUEST2}. Signature '{signature}' is not allowed."
      )

    return


  def __check_allowed_wallet(self, inputs, require_job_edit=False):
    sender = inputs.get(BASE_CT.BCctbase.ETH_SENDER)
    escrow_details = self.bc.get_user_escrow_details(sender)
    if not escrow_details.get('isActive', False):
      raise ValueError("Wallet {} has no active escrow".format(sender))
    if require_job_edit and sender.lower() != escrow_details["escrowOwner"].lower():
      # Match the delegate permission used by the Deeploy editor (CSP escrow bit 2).
      permissions = escrow_details.get("permissions", 0)
      if type(permissions) is not int or permissions < 0 or not permissions & (1 << 2):
        raise ValueError("The active delegate lacks permission to edit this job.")
    inputs.wallet_escrow = escrow_details['escrowAddress']
    inputs.wallet_escrow_owner = escrow_details['escrowOwner']
    return inputs

  def __check_is_oracle(self, inputs):
    sender = inputs.get(BASE_CT.BCctbase.ETH_SENDER)
    eth_oracles = self.bc.get_eth_oracles()
    if len(eth_oracles) == 0:
      raise ValueError("No oracles found - this is a critical issue!")
    if not sender in eth_oracles:
      raise ValueError("Sender {} is not an oracle".format(sender))
    return True

  def _prepare_create_pipeline_deploy_plan(
    self,
    nodes,
    inputs,
    app_id,
    job_app_type=None,
    dct_deeploy_specs=None,
    service_kind=None,
    cockroachdb_legacy_compat_contexts=None,
    full_target_nodes=None,
    force_edit=False,
  ):
    """
    Build the exact create payload that will be sent to target nodes.

    The returned plan is safe to validate and then reuse for dispatch. This is
    critical for update redeploys because response keys are generated here and
    must not be regenerated after the live app has been deleted.
    """
    nodes = list(nodes or [])
    enable_chainstore_response = bool(inputs.get(DEEPLOY_KEYS.CHAINSTORE_RESPONSE, False))
    service_kind = self._resolve_deeploy_service_kind(
      inputs=inputs,
      deeploy_specs=dct_deeploy_specs,
      expected_service_kind=service_kind,
    )
    secure_config_nodes = full_target_nodes or nodes
    if not force_edit:
      # Force edit already projected the authenticated slot bundles, including dAuth placeholders.
      self._prepare_managed_service_secure_config(
        service_kind,
        inputs,
        secure_config_nodes,
        cockroachdb_legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
      )
    plugins = self.deeploy_prepare_plugins(inputs, app_id=app_id)
    self._validate_dependency_tree(inputs)
    job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)
    project_id = inputs.get(DEEPLOY_KEYS.PROJECT_ID, None)
    job_tags = inputs.get(DEEPLOY_KEYS.JOB_TAGS, [])
    project_name = inputs.get(DEEPLOY_KEYS.PROJECT_NAME, None)
    spare_nodes = inputs.get(DEEPLOY_KEYS.SPARE_NODES, [])
    allow_replication_in_the_wild = inputs.get(DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD, False)
    response_keys = self.defaultdict(list)
    pipeline_params = self._extract_pipeline_params(inputs)
    pipeline_kwargs = self._prepare_pipeline_param_kwargs(
      pipeline_params,
      reserved_keys={"app_alias", "owner", "is_deeployed", "deeploy_specs"},
    )
    ts = self.time()
    if dct_deeploy_specs:
      dct_deeploy_specs = self.deepcopy(dct_deeploy_specs)
      dct_deeploy_specs[DEEPLOY_KEYS.DATE_UPDATED] = ts
      if DEEPLOY_KEYS.DATE_CREATED not in dct_deeploy_specs:
        dct_deeploy_specs[DEEPLOY_KEYS.DATE_CREATED] = ts
    else:
      dct_deeploy_specs = {
        DEEPLOY_KEYS.NR_TARGET_NODES: len(nodes),
        DEEPLOY_KEYS.CURRENT_TARGET_NODES: nodes,
        DEEPLOY_KEYS.JOB_TAGS: job_tags,
        DEEPLOY_KEYS.DATE_CREATED: ts,
        DEEPLOY_KEYS.DATE_UPDATED: ts,
        DEEPLOY_KEYS.SPARE_NODES: spare_nodes,
        DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD: allow_replication_in_the_wild,
      }

    if job_id is not None or DEEPLOY_KEYS.JOB_ID not in dct_deeploy_specs:
      dct_deeploy_specs[DEEPLOY_KEYS.JOB_ID] = job_id
    if project_id is not None or DEEPLOY_KEYS.PROJECT_ID not in dct_deeploy_specs:
      dct_deeploy_specs[DEEPLOY_KEYS.PROJECT_ID] = project_id
    if project_name is not None or DEEPLOY_KEYS.PROJECT_NAME not in dct_deeploy_specs:
      dct_deeploy_specs[DEEPLOY_KEYS.PROJECT_NAME] = project_name
    dct_deeploy_specs[DEEPLOY_KEYS.JOB_TAGS] = job_tags
    dct_deeploy_specs[DEEPLOY_KEYS.SPARE_NODES] = spare_nodes
    dct_deeploy_specs[DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD] = allow_replication_in_the_wild
    if service_kind:
      dct_deeploy_specs[DEEPLOY_KEYS.SERVICE_KIND] = service_kind
    else:
      dct_deeploy_specs.pop(DEEPLOY_KEYS.SERVICE_KIND, None)
    dct_deeploy_specs = self._ensure_deeploy_specs_job_config(
      dct_deeploy_specs,
      pipeline_params=pipeline_params,
    )

    detected_job_app_type = job_app_type or self.deeploy_detect_job_app_type(plugins)
    if detected_job_app_type in (JOB_APP_TYPES.NATIVE, JOB_APP_TYPES.STACK) and inputs.get("node_res_req"):
      # Keep the signed worker tier for lossless edits and recovery on subsequent revisions.
      dct_deeploy_specs["node_res_req"] = self.deepcopy(inputs.get("node_res_req"))
    if detected_job_app_type in JOB_APP_TYPES_ALL:
      dct_deeploy_specs[DEEPLOY_KEYS.JOB_APP_TYPE] = detected_job_app_type

    # A replacement uses exactly the requested targets. Partial redeploys must
    # explicitly supply the full deployment order to keep byIndex selectors stable.
    per_node_order_nodes = self._ordered_nodes_for_per_node_config(
      nodes if full_target_nodes is None else full_target_nodes,
    )
    if any(node not in per_node_order_nodes for node in nodes):
      raise ValueError("Dispatch nodes must belong to the full deployment target list.")
    dct_deeploy_specs[DEEPLOY_KEYS.NR_TARGET_NODES] = len(per_node_order_nodes)
    dct_deeploy_specs[DEEPLOY_KEYS.CURRENT_TARGET_NODES] = self.deepcopy(per_node_order_nodes)
    self._validate_per_node_config_selectors(plugins, per_node_order_nodes)
    node_plugins_by_addr = {}
    for fallback_index, addr in enumerate(nodes):
      try:
        node_index = per_node_order_nodes.index(addr)
      except ValueError:
        node_index = fallback_index
      # Nodes to peer with for CHAINSTORE
      nodes_to_peer = nodes
      node_plugins = self._resolve_deployment_semaphore_wiring(self.deepcopy(plugins), app_id, detected_job_app_type)
      self._validate_final_emitted_semaphore_keys(node_plugins)
      validation_plugins = self._materialize_plugins_for_node(
        plugins=node_plugins,
        node_addr=addr,
        node_index=node_index,
      )
      self._validate_materialized_plugins_for_node(validation_plugins, node_addr=addr)
      
      # Configure chainstore peers and response keys
      for plugin in node_plugins:
        for plugin_instance in plugin[self.ct.CONFIG_PLUGIN.K_INSTANCES]:
          # Configure peers if there are any
          if len(nodes_to_peer) > 0:
            plugin_instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_PEERS] = nodes_to_peer
            plugin_instance["PER_NODE_TARGET_NODES"] = self.deepcopy(per_node_order_nodes)
          # endif
          
          # Configure response keys if needed
          if enable_chainstore_response:
            response_key = self._generate_chainstore_response_key(
              plugin_instance[self.ct.CONFIG_INSTANCE.K_INSTANCE_ID]
            )
            plugin_instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = response_key
            response_keys[addr].append(response_key)
          else:
            plugin_instance.pop(self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY, None)
          # endif
        # endfor each plugin instance
      # endfor each plugin
  
      node_plugins_by_addr[addr] = node_plugins

    prepared_response_keys = self._normalize_chainstore_response_mapping(response_keys)
    if enable_chainstore_response:
      if prepared_response_keys:
        dct_deeploy_specs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS] = self.deepcopy(prepared_response_keys)
      else:
        dct_deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
    else:
      dct_deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)

    return {
      "enable_chainstore_response": enable_chainstore_response,
      "response_keys": prepared_response_keys if enable_chainstore_response else {},
      "node_plugins_by_addr": node_plugins_by_addr,
      "deeploy_specs": dct_deeploy_specs,
      "pipeline_kwargs": pipeline_kwargs,
      "pipeline_params": pipeline_params,
      "nodes": nodes,
    }

  def __create_pipeline_on_nodes(
    self,
    nodes,
    inputs,
    app_id,
    app_alias,
    app_type,
    owner,
    job_app_type=None,
    dct_deeploy_specs=None,
    prepared_deploy_plan=None,
    prepared_pipeline_configs=None,
    skip_response_key_reset=False,
    full_target_nodes=None,
    dispatch_state=None,
  ):
    """
    Create new pipelines on each node and set CSTORE `response_key` for the "callback" action
    """
    if prepared_deploy_plan is None:
      prepared_deploy_plan = self._prepare_create_pipeline_deploy_plan(
        nodes=nodes,
        inputs=inputs,
        app_id=app_id,
        job_app_type=job_app_type,
        dct_deeploy_specs=dct_deeploy_specs,
        full_target_nodes=full_target_nodes,
      )

    enable_chainstore_response = bool(prepared_deploy_plan.get("enable_chainstore_response"))
    prepared_response_keys = self._normalize_chainstore_response_mapping(
      prepared_deploy_plan.get("response_keys", {})
    )
    dct_deeploy_specs = self.deepcopy(prepared_deploy_plan.get("deeploy_specs", {}))
    pipeline_kwargs = self.deepcopy(prepared_deploy_plan.get("pipeline_kwargs", {}))
    node_plugins_by_addr = prepared_deploy_plan.get("node_plugins_by_addr", {})

    if prepared_pipeline_configs is None:
      prepared_pipeline_configs = self._build_create_pipeline_configs(
        inputs=inputs,
        app_id=app_id,
        app_alias=app_alias,
        app_type=app_type,
        owner=owner,
        prepared_deploy_plan=prepared_deploy_plan,
      )
      prepared_pipeline_configs = self._prepare_runner_storage_configs(prepared_pipeline_configs)

    if enable_chainstore_response and not skip_response_key_reset:
      self._reset_chainstore_response_keys(
        prepared_response_keys,
        context=f"create pipeline '{app_alias}'",
      )

    saved_pipeline = None
    for addr, pipeline_config in prepared_pipeline_configs.items():
      pipeline_config = self.deepcopy(pipeline_config)
      msg = ''
      if self.cfg_deeploy_verbose > 1:
        msg = f":\n {self.json_dumps(self._redact_per_node_config_for_log(pipeline_config), indent=2)}"
      self.P(f"Creating pipeline '{app_alias}' on {addr}{msg}")

      if addr is not None:
        saved_pipeline = pipeline_config
        if dispatch_state is not None:
          dispatch_state["dispatch_attempted"] = True
        dispatch_pipeline_config(self, addr, pipeline_config)

      # endif addr is valid
    # endfor each target node

    cleaned_response_keys = prepared_response_keys if enable_chainstore_response else {}
    return cleaned_response_keys, saved_pipeline

  def _build_create_pipeline_configs(
    self,
    inputs,
    app_id,
    app_alias,
    app_type,
    owner,
    prepared_deploy_plan,
  ):
    """Use Core's pure builder to create exact per-node pipeline metadata."""
    dct_deeploy_specs = self.deepcopy(prepared_deploy_plan.get("deeploy_specs", {}))
    pipeline_kwargs = self.deepcopy(prepared_deploy_plan.get("pipeline_kwargs", {}))
    node_plugins_by_addr = prepared_deploy_plan.get("node_plugins_by_addr", {})
    configs = {}
    for addr, node_plugins in node_plugins_by_addr.items():
      configs[addr] = build_pipeline_config(
        self,
        name=app_id,
        stream_type=app_type,
        app_alias=app_alias,
        owner=owner,
        url=inputs.get(DEEPLOY_KEYS.PIPELINE_INPUT_URI),
        plugins=self.deepcopy(node_plugins),
        is_deeployed=True,
        deeploy_specs=self.deepcopy(dct_deeploy_specs),
        **pipeline_kwargs,
      )
    return configs

  def _redact_pipeline_configs_and_build_secret_bundle(
    self,
    job_id,
    pipeline_configs,
    prior_bundle,
    prior_pipeline=None,
    current_identity_aliases=None,
    allow_network_reset=False,
    issue_cstore_auth=True,
  ):
    """Redact command metadata and reconstruct its complete secret bundle.

    Parameters
    ----------
    job_id : str or int
        Job whose configs will be sent to workers.
    pipeline_configs : dict
        Desired configs keyed by target worker address.
    prior_bundle, prior_pipeline : dict or None
        Previously authorized secret values and their saved configuration.
    current_identity_aliases : dict or None
        Approved mappings between a current replica and its previous identity.
    allow_network_reset : bool
        Treat an explicit null networking choice as Automatic on a settings edit.
    issue_cstore_auth : bool
        Permit fresh owner consent to establish a previously missing binding.

    Returns
    -------
    tuple[dict, dict]
        Redacted worker configs and a complete secret bundle.

    Examples
    --------
    >>> coordinator._redact_pipeline_configs_and_build_secret_bundle(1, configs, bundle)  # doctest: +SKIP
    """
    redacted_configs = {}
    merged_new_secrets = None
    managed_secret_relocations = {}  # Only trusted preparation can record the source of a moved credential.
    pipeline_configs = self._prepare_runner_storage_configs(
      pipeline_configs, prior_pipeline, identity_aliases=current_identity_aliases,
      allow_network_reset=allow_network_reset,
      issue_cstore_auth=issue_cstore_auth, trusted_inputs=not issue_cstore_auth,
      managed_secret_relocations=managed_secret_relocations,
    )
    for node, pipeline in pipeline_configs.items():
      pipeline = self.deepcopy(pipeline)
      inherit_selections(
        pipeline, prior_pipeline, DEEPLOY_DAUTH_SECRET_PLACEHOLDER,
        identity_aliases=current_identity_aliases,
        managed_secret_relocations=managed_secret_relocations.get(node),
      )
      redacted, new_secrets = self._extract_and_redact_deeploy_dauth_secrets(pipeline)
      redacted_configs[node] = redacted
      merged_new_secrets = self._merge_deeploy_dauth_secret_fragments(
        merged_new_secrets,
        new_secrets,
      )
    if not redacted_configs:
      raise ValueError("Cannot stage Deeploy metadata without target pipeline configs.")
    bundle = {"job_id": str(job_id), "job_secrets": {}}
    for pipeline in redacted_configs.values():
      # A credential needed only on one opt-in target may be absent from the representative config.
      target_bundle = self._build_complete_dauth_job_secret_bundle(
        job_id=job_id,
        redacted_pipeline=pipeline,
        new_job_secrets=merged_new_secrets,
        prior_bundle=prior_bundle,
        prior_pipeline=prior_pipeline,
        current_identity_aliases=current_identity_aliases,
      )
      bundle["job_secrets"] = self._merge_deeploy_dauth_secret_fragments(
        bundle["job_secrets"], target_bundle["job_secrets"], reject_conflicts=True,
      )
    return redacted_configs, bundle

  def _reconcile_dauth_job_secrets(self, job_id, pipeline_configs, current_identity_aliases=None):
    """Reconcile on dAuth without loading secret bundles on this coordinator."""
    result = self.bc.reconcile_dauth_job_secrets({
      "job_id": str(job_id),
      "expected_pipeline_cid": self._get_pipeline_from_cstore(job_id),
      "pipeline_configs": pipeline_configs,
      "identity_aliases": [
        [list(current), list(source)]
        for current, source in (current_identity_aliases or {}).items()
      ],
    })
    configs = result["pipeline_configs"]
    for config in configs.values():
      _, secrets = self._extract_and_redact_deeploy_dauth_secrets(config)
      if secrets is not None:
        raise ValueError("dAuth returned pipeline configs containing secret values.")
    return configs, {
      "job_id": str(job_id), "staged_cid": result["pipeline_cid"],
      "dauth_reconciled": True,
    }

  def __update_pipeline_on_nodes(
    self,
    nodes,
    inputs,
    app_id,
    app_alias,
    app_type,
    owner,
    discovered_plugin_instances,
    dct_deeploy_specs = None,
    job_app_type=None,
    cockroachdb_legacy_compat_contexts=None,
  ):
    """
    Create new pipelines on each node and set CSTORE `response_key` for the "callback" action
    """
    enable_chainstore_response = bool(inputs.get(DEEPLOY_KEYS.CHAINSTORE_RESPONSE, False))

    # for plugin_instan
    job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)
    project_id = inputs.get(DEEPLOY_KEYS.PROJECT_ID, None)
    job_tags = inputs.get(DEEPLOY_KEYS.JOB_TAGS, [])
    project_name = inputs.get(DEEPLOY_KEYS.PROJECT_NAME, None)
    spare_nodes = inputs.get(DEEPLOY_KEYS.SPARE_NODES, [])
    allow_replication_in_the_wild = inputs.get(DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD, False)
    response_keys = self.defaultdict(list)
    pipeline_params = self._extract_pipeline_params(inputs)
    pipeline_kwargs = self._prepare_pipeline_param_kwargs(
      pipeline_params,
      reserved_keys={"app_alias", "owner", "is_deeployed", "deeploy_specs"},
    )
    ts = self.time()
    detected_job_app_type = job_app_type
    if not detected_job_app_type:
      plugins_for_detection = self.deeploy_prepare_plugins(inputs)
      detected_job_app_type = self.deeploy_detect_job_app_type(plugins_for_detection)

    if not dct_deeploy_specs:
      dct_deeploy_specs = {
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.PROJECT_ID: project_id,
        DEEPLOY_KEYS.PROJECT_NAME: project_name,
        DEEPLOY_KEYS.NR_TARGET_NODES: len(nodes),
        DEEPLOY_KEYS.CURRENT_TARGET_NODES: nodes,
        DEEPLOY_KEYS.JOB_TAGS: job_tags,
        DEEPLOY_KEYS.DATE_CREATED: ts,
        DEEPLOY_KEYS.DATE_UPDATED: ts,
        DEEPLOY_KEYS.SPARE_NODES: spare_nodes,
        DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD: allow_replication_in_the_wild,
      }
    else:
      dct_deeploy_specs = self.deepcopy(dct_deeploy_specs)
      dct_deeploy_specs[DEEPLOY_KEYS.DATE_UPDATED] = ts
      if DEEPLOY_KEYS.DATE_CREATED not in dct_deeploy_specs:
        dct_deeploy_specs[DEEPLOY_KEYS.DATE_CREATED] = ts
    if detected_job_app_type in JOB_APP_TYPES_ALL:
      dct_deeploy_specs[DEEPLOY_KEYS.JOB_APP_TYPE] = detected_job_app_type
    dct_deeploy_specs = self._ensure_deeploy_specs_job_config(
      dct_deeploy_specs,
      pipeline_params=pipeline_params,
    )
    self._prepare_cockroachdb_secure_config(
      inputs,
      nodes,
      legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
    )

    requested_by_instance_id, requested_by_signature, new_plugin_configs = self._organize_requested_plugins(inputs)

    nodes = []
    matched_requested_instance_ids = set()
    plugins_by_node = self.defaultdict(list)
    for plugin in discovered_plugin_instances:
      addr = plugin.get(DEEPLOY_PLUGIN_DATA.NODE)
      if not addr:
        continue

      if addr not in nodes:
        nodes.append(addr)

      signature = plugin.get(DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE)
      normalized_signature = signature.upper() if isinstance(signature, str) else signature

      instance_id = plugin.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      plugin_config = None

      if instance_id:
        plugin_config = requested_by_instance_id.get(instance_id)
        if plugin_config:
          matched_requested_instance_ids.add(instance_id)
        candidate_list = requested_by_signature.get(normalized_signature, [])
        if plugin_config and candidate_list:
          # Safe to modify list during iteration here because we break immediately after pop
          # This avoids the typical issue of modifying a list while iterating over it
          for idx, candidate in enumerate(candidate_list):
            if candidate is plugin_config:
              candidate_list.pop(idx)
              break
      else:
        candidate_list = requested_by_signature.get(normalized_signature, [])
        for idx, candidate in enumerate(candidate_list):
          candidate_instance_id = candidate.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
          if not candidate_instance_id:
            plugin_config = candidate_list.pop(idx)
            self._remove_consumed_new_plugin_config(new_plugin_configs, plugin_config)
            break

      prepared_plugin = self.deeploy_prepare_single_plugin_instance_update(
        inputs=inputs,
        instance_id=plugin.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID),
        plugin_signature=signature,
        plugin_config=plugin_config,
        fallback_instance=plugin.get(DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE),
      )

      chainstore_key = plugin.get(DEEPLOY_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY)
      if chainstore_key:
        prepared_instances = prepared_plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
        if prepared_instances and isinstance(prepared_instances[0], dict):
          prepared_instances[0][self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = chainstore_key

      plugins_by_node[addr].append(prepared_plugin)

    unique_nodes = nodes if nodes else []

    if not unique_nodes:
      target_nodes = inputs.get(DEEPLOY_KEYS.TARGET_NODES, []) if hasattr(inputs, 'get') else []
      if not target_nodes and hasattr(inputs, DEEPLOY_KEYS.TARGET_NODES):
        target_nodes = getattr(inputs, DEEPLOY_KEYS.TARGET_NODES)
      if isinstance(target_nodes, list):
        unique_nodes = list(target_nodes)

    missing_requested_instance_ids = [
      instance_id
      for instance_id in requested_by_instance_id
      if instance_id not in matched_requested_instance_ids
    ]
    if missing_requested_instance_ids:
      missing_ids = missing_requested_instance_ids
      raise ValueError(
        f"{DEEPLOY_ERRORS.PLUGINS3}: Unknown plugin instance_id(s) in update request: {missing_ids}"
      )

    if new_plugin_configs:
      if detected_job_app_type != JOB_APP_TYPES.NATIVE:
        raise ValueError(
          f"{DEEPLOY_ERRORS.PLUGINS3}. Adding new plugin instances via update is currently supported only for native apps."
        )
      for addr in unique_nodes:
        for plugin_config in new_plugin_configs:
          plugin_signature = (
            plugin_config.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
            or plugin_config.get("signature")
          )
          prepared_plugin = self.deeploy_prepare_single_plugin_instance_update(
            inputs=inputs,
            instance_id=None,
            plugin_signature=plugin_signature,
            plugin_config=plugin_config,
            fallback_instance=None,
          )
          plugins_by_node[addr].append(prepared_plugin)

    # This path updates a subset without replacing the deployment membership.
    configured_nodes = (dct_deeploy_specs or {}).get(DEEPLOY_KEYS.CURRENT_TARGET_NODES) or []
    unique_nodes = self._ordered_nodes_for_per_node_config(configured_nodes + unique_nodes)
    self._validate_per_node_config_selectors(
      [plugin for plugins in plugins_by_node.values() for plugin in plugins],
      unique_nodes,
    )

    # Resolve shmem and autowire per-node (not across all nodes),
    # because multi-node jobs have the same logical plugin_names on each
    # node, which would cause duplicate plugin_name errors if flattened.
    for addr, node_plugins in plugins_by_node.items():
      self._validate_plugin_runtime_keys(node_plugins)
      try:
        node_index = unique_nodes.index(addr)
      except ValueError:
        node_index = 0
      node_plugins = self._resolve_deployment_semaphore_wiring(node_plugins, app_id, detected_job_app_type)
      self._validate_final_emitted_semaphore_keys(node_plugins)
      validation_plugins = self._materialize_plugins_for_node(
        plugins=node_plugins,
        node_addr=addr,
        node_index=node_index,
      )
      self._validate_materialized_plugins_for_node(validation_plugins, node_addr=addr)
      plugins_by_node[addr] = node_plugins

    pipeline_to_save = None
    node_plugins_ready = {}
    for addr, plugins in plugins_by_node.items():
      nodes_to_peer = unique_nodes
      node_plugins = self.deepcopy(plugins)

      # Configure chainstore peers and response keys
      for plugin in node_plugins:
        for plugin_instance in plugin[self.ct.CONFIG_PLUGIN.K_INSTANCES]:
          # Configure peers if there are any
          if len(nodes_to_peer) > 0:
            plugin_instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_PEERS] = nodes_to_peer
            plugin_instance["PER_NODE_TARGET_NODES"] = self.deepcopy(unique_nodes)
          # endif

          # Configure response keys if needed
          if enable_chainstore_response:
            instance_id = plugin_instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
            if not instance_id:
              continue
            instance_id = str(instance_id)
            plugin_instance[self.ct.CONFIG_INSTANCE.K_INSTANCE_ID] = instance_id
            response_key = plugin_instance.get(self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY)
            if not isinstance(response_key, str) or not response_key:
              response_key = self._generate_chainstore_response_key(instance_id)
              plugin_instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = response_key
            if isinstance(response_key, str) and response_key:
              response_keys[addr].append(response_key)
          else:
            plugin_instance.pop(self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY, None)
          # endif
        # endfor each plugin instance
      # endfor each plugin

      self._prepare_node_runner_semaphore_waits({"PLUGINS": node_plugins}, addr)
      node_plugins_ready[addr] = node_plugins
    prepared_response_keys = self._normalize_chainstore_response_mapping(response_keys)
    if enable_chainstore_response:
      if prepared_response_keys:
        dct_deeploy_specs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS] = self.deepcopy(prepared_response_keys)
      else:
        dct_deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
    else:
      dct_deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
    if enable_chainstore_response:
      self._reset_chainstore_response_keys(
        prepared_response_keys,
        context=f"update pipeline '{app_alias}'",
      )
    cleaned_response_keys = prepared_response_keys if enable_chainstore_response else {}

    for addr, node_plugins in node_plugins_ready.items():
      msg = ''
      if self.cfg_deeploy_verbose > 1:
        msg = f":\n {self.json_dumps(self._redact_per_node_config_for_log(node_plugins), indent=2)}"
      self.P(f"Creating pipeline '{app_alias}' on {addr}{msg}")

      if addr is not None:

        pipeline = self.cmdapi_start_pipeline_by_params(
          name=app_id,
          app_alias=app_alias,
          pipeline_type=app_type,
          node_address=addr,
          owner=owner,
          url=inputs.pipeline_input_uri,
          plugins=node_plugins,
          is_deeployed=True,
          deeploy_specs=self.deepcopy(dct_deeploy_specs),
          **pipeline_kwargs,
        )

        self.Pd(f"Pipeline started: {self.json_dumps(self._redact_per_node_config_for_log(pipeline))}")
        pipeline[DEEPLOY_KEYS.PIPELINE_PARAMS] = self.deepcopy(pipeline_params)
        pipeline_to_save = pipeline
      # endif addr is valid
    # endfor each target node
    if enable_chainstore_response:
      if prepared_response_keys:
        dct_deeploy_specs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS] = self.deepcopy(prepared_response_keys)
      else:
        dct_deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
    else:
      dct_deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)

    cleaned_response_keys = prepared_response_keys if enable_chainstore_response else {}
    return cleaned_response_keys, pipeline_to_save

  def _prepare_updated_deeploy_specs(self, owner, app_id, job_id, discovered_plugin_instances):
    """
    Retrieve existing deeploy_specs and refresh the update timestamp.
    """
    nodes = []
    for instance in discovered_plugin_instances:
      node = instance.get(DEEPLOY_PLUGIN_DATA.NODE)
      if node and node not in nodes:
        nodes.append(node)

    try:
      online_apps = self._get_online_apps(
        owner=owner,
        target_nodes=nodes if nodes else None,
        job_id=job_id,
      )
    except Exception as exc:
      self.Pd(f"Unable to retrieve existing deeploy_specs for update: {exc}", color='r')
      return None

    specs = None
    for node, apps in online_apps.items():
      if app_id and app_id in apps:
        specs = apps[app_id].get(NetMonCt.DEEPLOY_SPECS)
        if specs:
          break
      for pipeline_name, data in apps.items():
        candidate_specs = data.get(NetMonCt.DEEPLOY_SPECS)
        if candidate_specs:
          specs = candidate_specs
          break
      if specs:
        break

    if not specs or not isinstance(specs, dict):
      return None

    refreshed_specs = self.deepcopy(specs)
    refreshed_specs[DEEPLOY_KEYS.DATE_UPDATED] = self.time()
    refreshed_specs = self._ensure_deeploy_specs_job_config(refreshed_specs)
    return refreshed_specs

  def _pipeline_plugins_to_reconcile_request(self, pipeline):
    """
    Convert persisted pipeline plugin config back to Deeploy request plugin entries.
    """
    request_plugins = []
    for plugin in pipeline.get(NetMonCt.PLUGINS.upper(), []):
      signature = plugin.get(self.ct.CONFIG_PLUGIN.K_SIGNATURE) or plugin.get("signature")
      if not signature:
        continue
      for instance in plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES, []):
        if not isinstance(instance, dict):
          continue
        request_plugin = {
          DEEPLOY_KEYS.PLUGIN_SIGNATURE: signature,
          **self.deepcopy(instance),
        }
        if str(signature).upper() in CONTAINERIZED_APPS_SIGNATURES:
          self._project_runner_security(request_plugin)  # Validate the replay using only saved current grants.
        instance_id = request_plugin.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
        if instance_id:
          request_plugin[DEEPLOY_KEYS.PLUGIN_INSTANCE_ID] = instance_id
        request_plugins.append(request_plugin)
    return request_plugins

  def _build_csp_reconcile_inputs(self, pipeline, job_id, target_nodes, chainstore_response):
    """
    Build internal Deeploy inputs from persisted pipeline data, not from the public request.
    """
    deeploy_specs = pipeline.get(NetMonCt.DEEPLOY_SPECS.upper(), {})
    if not isinstance(deeploy_specs, dict):
      deeploy_specs = {}
    pipeline_params = (
      pipeline.get(DEEPLOY_KEYS.PIPELINE_PARAMS)
      or deeploy_specs.get(DEEPLOY_KEYS.JOB_CONFIG, {}).get(DEEPLOY_KEYS.PIPELINE_PARAMS)
      or {}
    )
    request_data = {
      DEEPLOY_KEYS.APP_ALIAS: pipeline.get("APP_ALIAS") or pipeline.get("NAME"),
      DEEPLOY_KEYS.APP_ID: pipeline.get("NAME"),
      DEEPLOY_KEYS.CHAINSTORE_RESPONSE: bool(chainstore_response),
      DEEPLOY_KEYS.JOB_ID: job_id,
      DEEPLOY_KEYS.JOB_APP_TYPE: deeploy_specs.get(DEEPLOY_KEYS.JOB_APP_TYPE),
      DEEPLOY_KEYS.JOB_TAGS: deeploy_specs.get(DEEPLOY_KEYS.JOB_TAGS, []),
      DEEPLOY_KEYS.PIPELINE_INPUT_TYPE: pipeline.get("TYPE", "void"),
      DEEPLOY_KEYS.PIPELINE_INPUT_URI: pipeline.get("URL", None),
      DEEPLOY_KEYS.PIPELINE_PARAMS: pipeline_params,
      DEEPLOY_KEYS.PLUGINS: self._pipeline_plugins_to_reconcile_request(pipeline),
      DEEPLOY_KEYS.PROJECT_ID: deeploy_specs.get(DEEPLOY_KEYS.PROJECT_ID),
      DEEPLOY_KEYS.PROJECT_NAME: deeploy_specs.get(DEEPLOY_KEYS.PROJECT_NAME),
      DEEPLOY_KEYS.SPARE_NODES: deeploy_specs.get(DEEPLOY_KEYS.SPARE_NODES, []),
      DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD: deeploy_specs.get(
        DEEPLOY_KEYS.ALLOW_REPLICATION_IN_THE_WILD,
        False,
      ),
      DEEPLOY_KEYS.TARGET_NODES: target_nodes,
      DEEPLOY_KEYS.TARGET_NODES_COUNT: len(target_nodes),
    }
    return self.NestedDotDict(request_data)

  def _get_stale_csp_reconcile_nodes(self, job_id, new_owner):
    """
    Return live nodes whose Deeploy app owner does not match the new escrow owner.
    """
    stale_nodes = []
    online_apps = self._get_online_apps(job_id=job_id, owner=None)
    for node, apps in online_apps.items():
      for _, app_data in apps.items():
        app_owner = app_data.get(NetMonCt.OWNER)
        if isinstance(app_owner, str) and app_owner.lower() == new_owner.lower():
          continue
        stale_nodes.append(node)
        break
    return stale_nodes

  def _validate_csp_reconcile_restart_payload(
    self,
    inputs,
    migrated_pipeline,
    deeploy_specs,
    discovered_instances,
  ):
    """
    Validate the reconstructed restart request before any live pipeline is stopped.
    """
    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
    self._validate_plugins_array(plugins_array)
    self._validate_dependency_tree(inputs)

    pipeline_params = self._extract_pipeline_params(inputs)
    inputs[DEEPLOY_KEYS.PIPELINE_PARAMS] = pipeline_params
    inputs.pipeline_params = pipeline_params

    app_id = migrated_pipeline.get("NAME")
    prepared_plugins = self.deeploy_prepare_plugins(inputs, app_id=app_id)
    self.deeploy_detect_job_app_type(prepared_plugins)
    self._ensure_deeploy_specs_job_config(
      deeploy_specs,
      pipeline_params=pipeline_params,
    )
    self._ensure_plugin_instance_ids(
      inputs,
      discovered_plugin_instances=discovered_instances,
      app_id=app_id,
      job_id=inputs.get(DEEPLOY_KEYS.JOB_ID),
    )
    service_kind = self._resolve_deeploy_service_kind(
      inputs=inputs,
      deeploy_specs=deeploy_specs,
      discovered_plugin_instances=discovered_instances,
    )
    cockroachdb_legacy_compat_contexts = (
      self._get_cockroachdb_legacy_compat_contexts_from_discovered(
        discovered_instances,
      )
    )
    self._validate_managed_service_request_admission(
      service_kind,
      inputs,
      cockroachdb_legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
    )
    return cockroachdb_legacy_compat_contexts

  def _load_csp_reconcile_secret_bundle(self, job_id, pipeline):
    prior_bundle = self._load_dauth_job_secret_bundle(job_id)
    if isinstance(prior_bundle, dict):
      return prior_bundle
    if list(self._iter_deeploy_dauth_placeholder_paths(pipeline)):
      raise ValueError(
        "Cannot reconcile a redacted pipeline without its dAuth secret bundle"
      )
    return {"job_id": str(job_id), "job_secrets": {}}

  def _validate_job_secret_reveal_access(self, inputs, auth_result):
    """Authorize one wallet-signed reveal against the current job generation."""
    if inputs.get("action") != DAUTH_SECRET_REVEAL_ACTION:
      raise ValueError("Invalid job-secret reveal action.")

    nonce = inputs.get(DEEPLOY_KEYS.NONCE)
    if not isinstance(nonce, str) or not nonce:
      raise ValueError("Job-secret reveal nonce is required.")
    try:
      request_time = int(nonce, 16) / 1000
    except (TypeError, ValueError) as exc:
      raise ValueError("Job-secret reveal nonce is invalid.") from exc
    request_age = self.time() - request_time
    if request_age < 0:
      raise ValueError("Job-secret reveal nonce is from the future.")
    if request_age > DEEPLOY_DAUTH_SECRET_REVEAL_MAX_AGE_SECONDS:
      raise ValueError("Job-secret reveal nonce is expired.")

    sender = auth_result.get(DEEPLOY_KEYS.SENDER)
    escrow_owner = auth_result.get(DEEPLOY_KEYS.ESCROW_OWNER)
    escrow_details = self.bc.get_user_escrow_details(sender)
    if not isinstance(escrow_details, dict) or not escrow_details.get("isActive"):
      raise ValueError("Job-secret reveal sender has no active escrow.")
    details_owner = escrow_details.get("escrowOwner")
    if not isinstance(details_owner, str) or details_owner.lower() != str(escrow_owner).lower():
      raise ValueError("Job-secret reveal escrow owner is invalid.")
    is_owner = isinstance(sender, str) and sender.lower() == details_owner.lower()
    try:
      can_view_secrets = bool(int(escrow_details.get("permissions", 0)) & DAUTH_VIEW_SECRETS_PERMISSION)
    except (TypeError, ValueError):
      can_view_secrets = False
    if not is_owner and not can_view_secrets:
      raise ValueError("Job-secret reveal sender lacks view-secrets permission.")

    job_id = str(inputs.get(DEEPLOY_KEYS.JOB_ID, "")).strip()
    if not job_id:
      raise ValueError("Job ID is required for job-secret reveal.")
    current_pipeline_cid = self._get_pipeline_from_cstore(job_id)
    if not current_pipeline_cid:
      raise ValueError(f"No persisted pipeline found for job {job_id}.")

    pipeline = self.get_pipeline_from_r1fs(
      current_pipeline_cid,
      timeout=30,
      pin=False,
      raise_on_error=False,
      show_logs=False,
    )
    if not isinstance(pipeline, dict):
      raise ValueError(f"Pipeline payload for job {job_id} could not be loaded.")
    pipeline_owner = pipeline.get(NetMonCt.OWNER.upper())
    if not isinstance(pipeline_owner, str) or pipeline_owner.lower() != details_owner.lower():
      raise ValueError("Job-secret reveal sender does not own the persisted pipeline.")

    job = self.bc.get_job_details(job_id=int(job_id))
    job_owner = job.get("escrowOwner") if isinstance(job, dict) else None
    if not isinstance(job_owner, str) or job_owner.lower() != details_owner.lower():
      raise ValueError("Job-secret reveal sender does not own the on-chain job.")
    return job_id, current_pipeline_cid, pipeline

  def _request_dauth_job_secret_reveal(self, wallet_request, job_id, pipeline_cid):
    """Relay an authorized wallet request and decrypt the dAuth response."""
    network = self.bc.get_evm_network()
    dauth_url = self.bc.get_network_data(network)[dAuth.EvmNetData.DAUTH_URL_KEY]
    reveal_url = dauth_url.replace("/get_auth_data", "/reveal_job_secrets")

    relay_body = {
      "wallet_request": self.deepcopy(wallet_request),
      dAuth.DAUTH_NONCE: hex(int(self.time() * 1000)),
    }
    self.bc.sign(relay_body)
    response = self.requests.post(
      reveal_url,
      json={"body": relay_body},
      timeout=(10, 60),
    )
    if response.status_code != 200:
      raise RuntimeError(
        f"dAuth job-secret reveal failed with HTTP status {response.status_code}."
      )
    try:
      response_data = response.json()
    except (TypeError, ValueError) as exc:
      raise ValueError("dAuth job-secret reveal response is not valid JSON.") from exc
    result = response_data.get("result") if isinstance(response_data, dict) else None
    if not isinstance(result, dict):
      raise ValueError("dAuth job-secret reveal response result must be a dictionary.")

    verification = self.bc.verify(result, return_full_info=True)
    if not getattr(verification, "valid", False):
      raise ValueError("dAuth job-secret reveal response signature is invalid.")
    signer = getattr(verification, "sender", None)
    try:
      signer_eth = self.bc.node_address_to_eth_address(signer)
      signer_is_dauth_oracle = self.bc.is_dauth_oracle(node_address_eth=signer_eth)
    except Exception as exc:
      raise ValueError("dAuth job-secret reveal response signer is not authorized.") from exc
    if not signer_is_dauth_oracle:
      raise ValueError("dAuth job-secret reveal response signer is not authorized.")

    if result.get(dAuth.DAUTH_NONCE) != relay_body[dAuth.DAUTH_NONCE]:
      raise ValueError("dAuth job-secret reveal response nonce does not match the request.")
    if result.get("error") not in [None, ""]:
      raise RuntimeError("dAuth job-secret reveal was rejected.")
    if result.get(DEEPLOY_KEYS.STATUS) != DEEPLOY_STATUS.SUCCESS:
      raise ValueError("dAuth job-secret reveal response status is invalid.")
    if str(result.get(DEEPLOY_KEYS.JOB_ID, "")).strip() != job_id:
      raise ValueError("dAuth job-secret reveal response job ID does not match the request.")
    encrypted_bundle = result.get("encrypted_secret_bundle")
    if not isinstance(encrypted_bundle, str) or not encrypted_bundle:
      raise ValueError("dAuth encrypted job-secret bundle is invalid.")
    try:
      secret_bundle = json.loads(self.bc.decrypt_str(encrypted_bundle, signer))
    except Exception as exc:
      raise ValueError("dAuth job-secret bundle decryption failed.") from exc
    if not isinstance(secret_bundle, dict):
      raise ValueError("dAuth job-secret bundle must be a dictionary.")
    if str(secret_bundle.get(DEEPLOY_KEYS.JOB_ID, "")).strip() != job_id:
      raise ValueError("dAuth job-secret bundle job ID does not match the request.")
    if secret_bundle.get(DEEPLOY_KEYS.PIPELINE_CID) != pipeline_cid:
      raise ValueError("dAuth job-secret bundle pipeline generation is stale.")
    job_secrets = secret_bundle.get("job_secrets")
    if not isinstance(job_secrets, dict):
      raise ValueError("dAuth job-secret bundle payload is invalid.")
    if self._get_pipeline_from_cstore(job_id) != pipeline_cid:
      raise ValueError("Persisted pipeline changed while revealing job secrets.")
    return job_secrets

  def _resolve_dauth_job_secrets_for_reveal(self, pipeline, job_secrets):
    """Resolve exact placeholder paths in a transient pipeline copy."""
    if not isinstance(pipeline, dict):
      raise ValueError("Persisted pipeline payload is invalid.")
    if not isinstance(job_secrets, dict):
      raise ValueError("dAuth job-secret bundle payload is invalid.")

    resolved_pipeline = self.deepcopy(pipeline)
    unresolved = []
    for path in self._iter_deeploy_dauth_placeholder_paths(resolved_pipeline):
      found, value = self._get_dauth_secret_fragment_value(job_secrets, path)
      if (
        not found
        or value is None
        or value == DEEPLOY_DAUTH_SECRET_PLACEHOLDER
        or isinstance(value, (dict, list))
      ):
        unresolved.append("/".join(str(part) for part in path))
        continue
      self._set_dauth_secret_fragment_value(resolved_pipeline, path, value)

    if unresolved:
      raise ValueError(
        "dAuth job-secret bundle is missing values for: {}".format(
          ", ".join(unresolved)
        )
      )
    return resolved_pipeline

  # Repairs Deeploy's off-chain pipeline metadata and live node configs after
  # PoAI Manager moves a CSP escrow to a new owner on-chain.
  def _reconcile_csp_escrow_job_owner(self, job_id, old_owner, new_owner, transfer_id=None):
    pipeline_cid = self._get_pipeline_from_cstore(job_id)
    if not pipeline_cid:
      return {
        DEEPLOY_KEYS.STATUS: "pipeline_missing",
        DEEPLOY_KEYS.JOB_ID: job_id,
      }

    try:
      pipeline = self.get_pipeline_from_r1fs(
        pipeline_cid,
        timeout=30,
        pin=False,
        raise_on_error=False,
        show_logs=False,
      )
    except Exception as exc:
      return {
        DEEPLOY_KEYS.STATUS: "failed",
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.ERROR: str(exc),
      }

    if not isinstance(pipeline, dict):
      return {
        DEEPLOY_KEYS.STATUS: "pipeline_missing",
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.PIPELINE_CID: pipeline_cid,
      }

    if pipeline.get("DEEPLOY_SPECS", {}).get("secret_revision"):
      return self._admit_owner_transfer_operation(job_id, old_owner, new_owner, transfer_id)

    migrated_pipeline = self.deepcopy(pipeline)
    previous_owner = migrated_pipeline.get(NetMonCt.OWNER.upper())
    pipeline_changed = not (
      isinstance(previous_owner, str) and previous_owner.lower() == new_owner.lower()
    )
    if pipeline_changed:
      migrated_pipeline[NetMonCt.OWNER.upper()] = new_owner

    deeploy_specs = migrated_pipeline.get(NetMonCt.DEEPLOY_SPECS.upper(), {})
    if not isinstance(deeploy_specs, dict):
      deeploy_specs = {}
    else:
      deeploy_specs = self.deepcopy(deeploy_specs)
    deeploy_specs[DEEPLOY_KEYS.DATE_UPDATED] = self.time()
    migrated_pipeline[NetMonCt.DEEPLOY_SPECS.upper()] = deeploy_specs

    stale_nodes = self._get_stale_csp_reconcile_nodes(job_id=job_id, new_owner=new_owner)
    pipeline_to_persist = migrated_pipeline
    response_keys = {}
    node_update_delivered = False
    staging_state = None

    if stale_nodes:
      discovered_instances = self._discover_plugin_instances(
        job_id=job_id,
        owner=None,
        target_nodes=stale_nodes,
      )
      target_nodes = []
      for instance in discovered_instances:
        node = instance.get(DEEPLOY_PLUGIN_DATA.NODE)
        if node and node not in target_nodes:
          target_nodes.append(node)

      if not target_nodes:
        return {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.ERROR: "Stale live pipeline found but no plugin instances could be discovered",
          "old_owner": old_owner,
          "previous_owner": previous_owner,
          "new_owner": new_owner,
          "stale_nodes": stale_nodes,
        }

      chainstore_response = bool(deeploy_specs.get(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS))
      inputs = self._build_csp_reconcile_inputs(
        pipeline=migrated_pipeline,
        job_id=job_id,
        target_nodes=target_nodes,
        chainstore_response=chainstore_response,
      )
      try:
        cockroachdb_legacy_compat_contexts = self._validate_csp_reconcile_restart_payload(
          inputs=inputs,
          migrated_pipeline=migrated_pipeline,
          deeploy_specs=deeploy_specs,
          discovered_instances=discovered_instances,
        )
      except Exception as exc:
        return {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.ERROR: f"Reconstructed restart payload is invalid: {exc}",
          "old_owner": old_owner,
          "previous_owner": previous_owner,
          "new_owner": new_owner,
          "stale_nodes": stale_nodes,
        }

      service_kind = self._resolve_deeploy_service_kind(
        inputs=inputs,
        deeploy_specs=deeploy_specs,
        discovered_plugin_instances=discovered_instances,
      )
      prepared_deploy_plan = self._prepare_create_pipeline_deploy_plan(
        nodes=target_nodes,
        inputs=inputs,
        app_id=migrated_pipeline.get("NAME"),
        job_app_type=deeploy_specs.get(DEEPLOY_KEYS.JOB_APP_TYPE),
        dct_deeploy_specs=deeploy_specs,
        service_kind=service_kind,
        cockroachdb_legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
        full_target_nodes=deeploy_specs.get(DEEPLOY_KEYS.CURRENT_TARGET_NODES),
      )
      skip_response_key_reset = False
      if prepared_deploy_plan.get("enable_chainstore_response"):
        self._reset_chainstore_response_keys(
          prepared_deploy_plan.get("response_keys", {}),
          context=f"CSP reconciliation pipeline '{migrated_pipeline.get('NAME')}'",
        )
        skip_response_key_reset = True
      prepared_pipeline_configs = self._build_create_pipeline_configs(
        inputs=inputs,
        app_id=migrated_pipeline.get("NAME"),
        app_alias=migrated_pipeline.get("APP_ALIAS") or migrated_pipeline.get("NAME"),
        app_type=migrated_pipeline.get("TYPE", "void"),
        owner=new_owner,
        prepared_deploy_plan=prepared_deploy_plan,
      )
      try:
        prior_bundle = self._load_csp_reconcile_secret_bundle(job_id, pipeline)
        prepared_pipeline_configs, complete_secret_bundle = (
          self._redact_pipeline_configs_and_build_secret_bundle(
            job_id=job_id,
            pipeline_configs=prepared_pipeline_configs,
            prior_bundle=prior_bundle,
            prior_pipeline=pipeline,
            issue_cstore_auth=False,  # Ownership reconciliation replays saved bindings or their absence.
          )
        )
        node_plugins_by_addr = prepared_deploy_plan.get("node_plugins_by_addr", {})
        for node, pipeline_config in prepared_pipeline_configs.items():
          if node in node_plugins_by_addr:
            node_plugins_by_addr[node] = self.deepcopy(
              pipeline_config.get(self.ct.CONFIG_STREAM.K_PLUGINS, [])
            )
        pipeline_to_persist = next(iter(prepared_pipeline_configs.values()))
        staging_state = self.stage_job_pipeline_and_secrets(
          pipeline=pipeline_to_persist,
          job_id=job_id,
          secret_bundle=complete_secret_bundle,
        )
      except Exception as exc:
        return {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.ERROR: f"Failed to stage reconciled pipeline metadata: {exc}",
        }

      try:
        self.delete_pipeline_from_nodes(
          job_id=job_id,
          owner=None,
          target_nodes=target_nodes,
          allow_missing=True,
          discovered_instances=discovered_instances,
        )
        _, _, response_keys, _ = self.check_and_deploy_pipelines(
          owner=new_owner,
          inputs=inputs,
          app_id=migrated_pipeline.get("NAME"),
          app_alias=migrated_pipeline.get("APP_ALIAS") or migrated_pipeline.get("NAME"),
          app_type=migrated_pipeline.get("TYPE", "void"),
          update_nodes=[],
          new_nodes=target_nodes,
          discovered_plugin_instances=[],
          dct_deeploy_specs_create=prepared_deploy_plan.get("deeploy_specs"),
          prepared_create_deploy_plan=prepared_deploy_plan,
          prepared_pipeline_configs=prepared_pipeline_configs,
          skip_create_response_key_reset=skip_response_key_reset,
          job_app_type=deeploy_specs.get(DEEPLOY_KEYS.JOB_APP_TYPE),
          wait_for_responses=False,
        )
      except Exception as exc:
        self.rollback_staged_job_pipeline_and_secrets(staging_state)
        return {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.ERROR: f"Failed to replace reconciled pipeline: {exc}",
        }
      node_update_delivered = True

    if isinstance(pipeline_to_persist, dict):
      pipeline_to_persist[NetMonCt.OWNER.upper()] = new_owner
      pipeline_specs = pipeline_to_persist.get(NetMonCt.DEEPLOY_SPECS.upper())
      if isinstance(pipeline_specs, dict):
        pipeline_specs[DEEPLOY_KEYS.DATE_UPDATED] = self.time()
    else:
      pipeline_to_persist = migrated_pipeline

    if pipeline_changed or node_update_delivered:
      try:
        if staging_state is None:
          prior_bundle = self._load_csp_reconcile_secret_bundle(job_id, pipeline)
          staging_state = self.stage_job_pipeline_and_secrets(
            pipeline=pipeline_to_persist,
            job_id=job_id,
            secret_bundle=prior_bundle,
          )
      except Exception as exc:
        return {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.ERROR: f"Failed to stage reconciled pipeline metadata: {exc}",
        }
      if not self.commit_staged_job_pipeline_and_secrets(staging_state):
        self.rollback_staged_job_pipeline_and_secrets(staging_state)
        return {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.ERROR: "Failed to commit reconciled pipeline metadata",
        }

    if node_update_delivered:
      status = "node_update_delivered"
    elif pipeline_changed:
      status = "updated"
    else:
      status = "already_current"

    return {
      DEEPLOY_KEYS.STATUS: status,
      DEEPLOY_KEYS.JOB_ID: job_id,
      "old_owner": old_owner,
      "previous_owner": previous_owner,
      "new_owner": new_owner,
      "stale_nodes": stale_nodes,
      "response_keys": response_keys,
    }

  def _gather_running_pipeline_context(self, owner, app_id=None, job_id=None, *, published_targets=None):
    """
    Collect information about currently running pipeline instances for a job/app.

    Ensures follow-up operations keep parity with the active deployment state.

    Parameters
    ----------
    owner, app_id, job_id
      Job scope for live instance discovery.
    published_targets : list of str or None, optional
      Exact signed placement used when an ordinary edit omits its targets after a reviewed handoff.

    Returns
    -------
    dict
      {
        'discovered_instances': list,
        'nodes': list[str],
        'deeploy_specs': dict | None,
      }

    Examples
    --------
    >>> oracle._gather_running_pipeline_context(owner, 'app', 31)  # doctest: +SKIP
    """
    discovered_instances = self._discover_plugin_instances(
      app_id=app_id, job_id=job_id, owner=owner,
      **({"target_nodes": published_targets} if published_targets is not None else {}),
    )
    nodes = []
    for instance in discovered_instances:
      node_addr = instance.get(DEEPLOY_PLUGIN_DATA.NODE)
      if node_addr and node_addr not in nodes:
        nodes.append(node_addr)

    if not nodes:
      msg = f"{DEEPLOY_ERRORS.NODES3}: No running workers found for provided "
      msg += f"{f'app_id {app_id}' if app_id else f'job_id {job_id}'} and owner '{owner}'."
      raise ValueError(msg)

    deeploy_specs = self._prepare_updated_deeploy_specs(
      owner=owner,
      app_id=app_id,
      job_id=job_id,
      discovered_plugin_instances=discovered_instances,
    )
    configured_nodes = (deeploy_specs or {}).get(DEEPLOY_KEYS.CURRENT_TARGET_NODES) or []
    durable_nodes = (list(published_targets) if published_targets is not None
                     else self._ordered_nodes_for_per_node_config(configured_nodes + nodes))

    return {
      "discovered_instances": discovered_instances,
      "nodes": durable_nodes,
      "discovered_nodes": nodes,
      "deeploy_specs": deeploy_specs,
    }

  def __prepare_plugins_for_update(self, inputs, discovered_plugin_instances):
    """
    Prepare plugins for update using discovered instances instead of creating new ones
    """
    # Get the base plugin configuration from inputs
    base_plugin = self.deeploy_prepare_single_plugin_instance(inputs)
    
    # Group discovered instances by node and create plugin instances with proper IDs
    instances_by_node = {}
    for instance in discovered_plugin_instances:
      node = instance.get("NODE")
      instance_id = instance.get("instance_id")
      plugin_signature = instance.get("plugin_signature")
      
      if node not in instances_by_node:
        instances_by_node[node] = []
      
      # Create plugin instance config with discovered instance ID
      plugin_instance_config = self.deepcopy(base_plugin[self.ct.CONFIG_PLUGIN.K_INSTANCES][0])
      plugin_instance_config[self.ct.CONFIG_INSTANCE.K_INSTANCE_ID] = instance_id
      
      # Store the prepared instance directly
      instances_by_node[node].append(plugin_instance_config)
    
    return instances_by_node, base_plugin

  def _check_pipeline_responses_once(self, response_keys, dct_status=None):
    """
    Check pipeline responses once without blocking.

    Parameters
    ----------
    response_keys : dict
        Mapping of node address to list of chainstore response keys.
    dct_status : dict, optional
        Accumulator of responses already received.

    Returns
    -------
    tuple
        (dct_status, str_status, done) with updated status and completion flag.
    """
    if dct_status is None:
      dct_status = {}

    if len(response_keys) == 0:
      return dct_status, DEEPLOY_STATUS.COMMAND_DELIVERED, True

    for node_addr, response_keys_list in response_keys.items():
      for response_key in response_keys_list:
        if response_key in dct_status:
          continue
        res = self.chainstore_get(response_key)
        if res is not None:
          self.Pd(
            f"Received response for {response_key} from {node_addr}: {self.json_dumps(res)}. Node Addr: {node_addr}"
          )
          dct_status[response_key] = {
            'node': node_addr,
            'details': res
          }
        # endif response key present
      # endfor response keys of one node
    # endfor nodes

    total_response_keys = sum(len(keys) for keys in response_keys.values())
    done = len(dct_status) == total_response_keys
    str_status = DEEPLOY_STATUS.SUCCESS if done else DEEPLOY_STATUS.PENDING
    return dct_status, str_status, done

  def _get_pipeline_responses(self, response_keys, timeout_seconds=300):
    """
    Wait until all the responses are received via CSTORE and compose status response.
    Args:
        response_keys (dict): Dictionary mapping response keys to node addresses
                              {"node_addr": [key1, key2, ...], ...}
        timeout_seconds (int): Maximum time to wait for responses in seconds
    Returns:
        tuple: (dct_status, str_status) where:
            dct_status: Dictionary of response statuses
            str_status: Overall status ('success', 'timeout', or 'pending')

    Async job deeploy:

    1. Oracle A receives launch and sends command then responds with command-hash "X"
       setting `async_status=true` so that the API does NOT return immediately.
       Default async_status=true!
       X must be unique and stored in the pipeline definition (maybe the pipeline name or job_id)
    2. UI checks X via Oracle B
    3. Oracle B checks pipeline status (already received via net-config) via netmon AND looks at
       chainstore-response var from plugin instance and will respond False (not ready yet)
    4. UI again checks X via Oracle C
    5. Oracle C checks pipeline status via netmon AND looks at chainstore-response and sees
       correct status (job status updated from CAR/WAR to CStore)
    6. UI shows success

    """
    dct_status = {}
    str_status = DEEPLOY_STATUS.PENDING
    done = False if len(response_keys) > 0 else True
    start_time = self.time()

    self.P(f"Response keys to wait for: {self.json_dumps(response_keys, indent=2)}")

    if len(response_keys) == 0:
      str_status = DEEPLOY_STATUS.COMMAND_DELIVERED
      return dct_status, str_status

    self.P(f"Waiting for responses from {len(response_keys)} plugin instances...")

    while not done:
      current_time = self.time()
      if current_time - start_time > timeout_seconds:
        str_status = DEEPLOY_STATUS.TIMEOUT
        self.P(f"Timeout reached ({timeout_seconds} seconds) while waiting for responses. Current status: {self.json_dumps(dct_status, indent=2)}", color='r')
        self.P(f"Response keys: {self.json_dumps(response_keys, indent=2)}", color='r')
        break

      dct_status, str_status, done = self._check_pipeline_responses_once(
        response_keys=response_keys,
        dct_status=dct_status,
      )
      # end for each response key
    # endwhile cycle until all responses are received
    return dct_status, str_status

  def deeploy_get_nonce(self, hex_nonce):
    """
    Convert a hex nonce to a timestamp.
    """
    str_nonce = hex_nonce.replace("0x", "")
    try:
      scaled = int(str_nonce, 16)
    except:
      raise ValueError("Nonce is invalid!")
    _time = scaled / 1000
    diff = self.time() - _time
    if diff < 0:
      raise ValueError("Nonce is invalid(f)!")
    if diff > 12*60*60:
      raise ValueError("Nonce is expired!")      
    str_timestamp = self.time_to_str(_time)
    return str_timestamp
  
  
  def deeploy_verify_and_get_inputs(
    self,
    request: dict,
    require_sender_is_oracle: bool = False,
    no_hash: bool = True,
    request_type: str = None,
  ):
    sender = request.get(BASE_CT.BCctbase.ETH_SENDER)
    assert self.bc.is_valid_eth_address(sender), f"Invalid sender address: {sender}"

    # Create a copy of the request with default values
    request_with_defaults = {
      DEEPLOY_KEYS.TARGET_NODES: 0,
      DEEPLOY_KEYS.PIPELINE_INPUT_TYPE: 'void',
      DEEPLOY_KEYS.PIPELINE_INPUT_URI: None,
      DEEPLOY_KEYS.PIPELINE_PARAMS: {},
      DEEPLOY_KEYS.CHAINSTORE_RESPONSE: False,
      DEEPLOY_KEYS.APP_PARAMS: {},
      DEEPLOY_KEYS.JOB_APP_TYPE: None,
      DEEPLOY_KEYS.PLUGINS: None,
      **request
    }

    redacted_inputs = self._redact_per_node_config_for_log(request_with_defaults)
    inputs = self.NestedDotDict(request_with_defaults)
    self.Pd(f"Received request from {sender}{': ' + str(redacted_inputs) if DEEPLOY_DEBUG else '.'}")

    if BASE_CT.BCctbase.HASH in request:
      addr = self.__verify_signature_v3(request, request_type=request_type)
    else:
      addr = self.__verify_signature(request, no_hash=no_hash)
    if addr is None:
      raise ValueError("Signature verification failed: could not recover address from signature")
    if addr.lower() != sender.lower():
      raise ValueError("Invalid signature: recovered {} != {}".format(addr, sender))

    # Check if the sender is allowed to make the request
    if require_sender_is_oracle:
      self.__check_is_oracle(inputs)
    else:
      requires_job_edit = request_type in ("get job repair preview", "repair update pipeline", "force edit pipeline",
                                           "get failed create recovery preview", "recover failed create")
      self.__check_allowed_wallet(inputs, require_job_edit=requires_job_edit)

    return sender, inputs

  def _validate_plugin_instance_for_signature(self, signature: str, plugin_instance: dict, index: int = None):
    """
    Validate a plugin instance configuration based on its signature.
    Checks if all required fields for the signature are present.

    Args:
        signature (str): Plugin signature
        plugin_instance (dict): Plugin instance configuration
        index (int, optional): Index in array (for error messages)

    Raises:
        ValueError: If required fields are missing
    """
    index_str = f" at index {index}" if index is not None else ""

    if str(signature).upper() in CONTAINERIZED_APPS_SIGNATURES:
      # The signed boundary separately gates update-only clears before materialization.
      self._validate_runner_security_fields(plugin_instance, f"plugin{index_str}", allow_network_reset=True)

    # Type-specific validation
    if signature in CONTAINERIZED_APPS_SIGNATURES:
      # Check IMAGE field
      if not plugin_instance.get(DEEPLOY_KEYS.APP_PARAMS_IMAGE):
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST5}. Plugin instance{index_str} with signature '{signature}': 'IMAGE' field is required."
        )

      # Check CONTAINER_RESOURCES field
      if not plugin_instance.get(DEEPLOY_RESOURCES.CONTAINER_RESOURCES):
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST6}. Plugin instance{index_str} with signature '{signature}': 'CONTAINER_RESOURCES' field is required."
        )

      # Validate CONTAINER_RESOURCES structure
      resources = plugin_instance.get(DEEPLOY_RESOURCES.CONTAINER_RESOURCES, {})
      if not isinstance(resources, dict):
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST6}. Plugin instance{index_str} with signature '{signature}': 'CONTAINER_RESOURCES' must be a dictionary."
        )

      # Check required resource fields
      if DEEPLOY_RESOURCES.CPU not in resources:
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST6}. Plugin instance{index_str} with signature '{signature}': 'CONTAINER_RESOURCES.cpu' is required."
        )

      try:
        self._parse_cpu_value(resources.get(DEEPLOY_RESOURCES.CPU), default=None)
      except ValueError:
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST6}. Plugin instance{index_str} with signature '{signature}': 'CONTAINER_RESOURCES.cpu' must be a number."
        )

      if DEEPLOY_RESOURCES.MEMORY not in resources:
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST6}. Plugin instance{index_str} with signature '{signature}': 'CONTAINER_RESOURCES.memory' is required."
        )

      exposed_ports = plugin_instance.get("EXPOSED_PORTS")
      if exposed_ports is not None and not isinstance(exposed_ports, dict):
        raise ValueError(
          f"{DEEPLOY_ERRORS.REQUEST6}. Plugin instance{index_str} with signature '{signature}': 'EXPOSED_PORTS' must be a dictionary."
        )
      if exposed_ports is not None:
        validate_exposed_ports_origin_tls_options(
          exposed_ports,
          main_port=plugin_instance.get("PORT"),
        )

    # Add validation for other plugin types here as needed
    # elif signature == "SOME_OTHER_PLUGIN":
    #   ...

    return True

  def _validate_send_app_command_request(self, inputs):
    """
    Validate the request input for sending an app command.
    Checks if all required fields are present and valid.
    """
    app_id = inputs.get(DEEPLOY_KEYS.APP_ID, None)
    job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)

    if not app_id and not job_id:
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST8}. 'app_id' or 'job_id' should be provided.")

    if not inputs.command or inputs.command == "":
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST9}. 'command' not provided.")

    return


  def _validate_send_instance_command_request(self, inputs):
    """
    Validate the request input for sending an instance command.
    Checks if all required fields are present and valid.
    """
    app_id = inputs.get(DEEPLOY_KEYS.APP_ID, None)
    job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)

    if not app_id and not job_id:
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST8}. 'app_id' or 'job_id' should be provided.")

    if not inputs.target_nodes or len(inputs.target_nodes) == 0:
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST8}. 'target_nodes' are not provided.")

    if not inputs.plugin_signature or inputs.plugin_signature == "":
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST7}. 'plugin_signature' not provided.")

    if not inputs.instance_id or inputs.instance_id == "":
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST10}. 'instance_id' not provided.")

    if not inputs.instance_command or inputs.instance_command == "":
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST9}. 'instance_command' not provided.")

    return

  def _normalize_plugins_input(
    self,
    request: dict,
    *,
    preserve_legacy_instance_id: bool = False,
  ):
    """
    Normalize plugin input to always use the plugins array format.
    Converts legacy single-plugin format (plugin_signature + app_params) to new multi-plugin format.

    Args:
        request (dict): The request dictionary
        preserve_legacy_instance_id (bool): Copy a canonical top-level identity into a
            synthesized legacy plugin. Update processing enables this; create processing does not.

    Returns:
        dict: Request with normalized plugins array (simple format: each object is a plugin instance)

    Raises:
        ValueError: If neither plugins array nor legacy format is found
    """
    # Check if already using new format (plugins array)
    if DEEPLOY_KEYS.PLUGINS in request and request[DEEPLOY_KEYS.PLUGINS]:
      request_key, request_config = self._get_request_per_node_config(request)
      if request_key is not None:
        plugins_array = request[DEEPLOY_KEYS.PLUGINS]
        if not isinstance(plugins_array, list) or len(plugins_array) != 1:
          raise ValueError(
            "Top-level perNodeConfig with plugins[] requires exactly one plugin instance; "
            "put PER_NODE_CONFIG inside the target plugin for multi-plugin requests."
          )
        plugin_instance = plugins_array[0]
        if not isinstance(plugin_instance, dict):
          raise ValueError(
            "Top-level perNodeConfig with plugins[] requires the single plugin instance to be a dictionary."
          )
        existing_keys = [
          key for key in PER_NODE_CONFIG_KEYS
          if key in plugin_instance
        ]
        if existing_keys:
          raise ValueError(
            f"Top-level perNodeConfig cannot be combined with plugin-level PER_NODE_CONFIG: {existing_keys}."
          )
        plugin_instance["PER_NODE_CONFIG"] = self.deepcopy(request_config)
        for key in PER_NODE_CONFIG_KEYS:
          request.pop(key, None)
      return request

    # Try to convert from legacy format
    plugin_signature = request.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
    app_params = request.get(DEEPLOY_KEYS.APP_PARAMS, {})

    if plugin_signature:
      # Convert legacy format to simplified plugins array
      # Each object in array represents ONE plugin instance with its config
      self.Pd(f"Converting legacy plugin format to plugins array for signature: {plugin_signature}")
      plugin_instance = {
        DEEPLOY_KEYS.PLUGIN_SIGNATURE: plugin_signature,
        **app_params
      }
      if preserve_legacy_instance_id and DEEPLOY_KEYS.PLUGIN_INSTANCE_ID in request:
        top_level_instance_id = request.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
        if (
          DEEPLOY_KEYS.PLUGIN_INSTANCE_ID in app_params
          and app_params.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID) != top_level_instance_id
        ):
          raise ValueError(
            f"{DEEPLOY_ERRORS.REQUEST3}. Conflicting legacy instance_id values were provided "
            "at the top level and in app_params."
          )
        plugin_instance[DEEPLOY_KEYS.PLUGIN_INSTANCE_ID] = top_level_instance_id
      request_key, request_config = self._get_request_per_node_config(request)
      if request_key is not None:
        existing_keys = [
          key for key in PER_NODE_CONFIG_KEYS
          if isinstance(plugin_instance, dict) and key in plugin_instance
        ]
        if existing_keys:
          raise ValueError(
            f"Top-level perNodeConfig cannot be combined with plugin-level PER_NODE_CONFIG: {existing_keys}."
          )
        plugin_instance["PER_NODE_CONFIG"] = self.deepcopy(request_config)
        for key in PER_NODE_CONFIG_KEYS:
          request.pop(key, None)

      request[DEEPLOY_KEYS.PLUGINS] = [plugin_instance]
      return request

    # If neither format is present, raise error
    raise ValueError(
      f"{DEEPLOY_ERRORS.REQUEST3}. Neither 'plugins' array nor 'plugin_signature' provided."
    )

  def _sync_normalized_plugins_input(self, inputs, normalized_request):
    if DEEPLOY_KEYS.PLUGINS in normalized_request:
      inputs[DEEPLOY_KEYS.PLUGINS] = normalized_request[DEEPLOY_KEYS.PLUGINS]
    for key in PER_NODE_CONFIG_KEYS:
      if key not in normalized_request:
        try:
          inputs.pop(key, None)
        except Exception:
          pass
    return inputs

  def _validate_runner_security_fields(self, instance, label, *, allow_network_reset=False, allow_saved_null=False):
    """Validate all requested security fields, including superseded target overlays.

    Parameters
    ----------
    instance : dict
        Signed or persisted runner configuration.
    label : str
        Instance path to include in a validation error.
    allow_network_reset : bool, optional
        Permit the temporary update instruction before consuming it.
    allow_saved_null : bool, optional
        Keep legacy null values that were already stored.

    Returns
    -------
    None
        Raise ValueError with the submitted path if a value is invalid.

    Examples
    --------
    >>> coordinator._validate_runner_security_fields({"EDGE_NODE_NETWORKING": True}, "plugins[0]")  # doctest: +SKIP
    """
    raw_key = next((key for key in PER_NODE_CONFIG_KEYS if key in instance), CANONICAL_PER_NODE_CONFIG_KEY)
    raw = instance.get(raw_key)
    if raw is not None:
      self._normalize_per_node_config(raw)  # Check selector shape and reject duplicate aliases first.
    overlays = self._runner_storage_overlays({CANONICAL_PER_NODE_CONFIG_KEY: raw})
    for path, settings in [((), instance), *overlays.values()]:
      prefix = ".".join([label, raw_key, *map(str, path)]) if path else label
      seen = set()
      for key, value in settings.items():
        flag = key.upper()  # Core uses the same case-insensitive spelling for overlays.
        if flag not in RUNNER_SECURITY_FLAGS:
          continue
        if flag in seen:
          raise ValueError(f"{prefix}.{flag} has duplicate spellings.")
        seen.add(flag)
        if value is None and (allow_saved_null or (flag == "EDGE_NODE_NETWORKING" and allow_network_reset)):
          continue  # A signed reset or an exact value copied from storage.
        if type(value) is not bool:
          raise ValueError(f"{prefix}.{flag}, when present, must be a JSON boolean.")

  def _normalize_signed_runner_security(self, request, *, allow_network_reset=False):
    """Validate the signed runner fields and initialize clean semaphore provenance.

    Parameters
    ----------
    request : dict
        Normalized copy of the signed request used to prepare the deployment.
    allow_network_reset : bool, optional
        The request is a signed update that can clear a saved preference.

    Returns
    -------
    None
        Update the copied rows in place.

    Examples
    --------
    >>> coordinator._normalize_signed_runner_security({"plugins": []})  # doctest: +SKIP
    """
    protected_keys = (RUNNER_SECURITY_VERSION_KEY, RUNNER_SECURITY_LEGACY_KEY, RUNNER_SECURITY_GRANTS_KEY)
    if any(key.upper() in protected_keys for key in request):
      raise ValueError("Runner security provenance is assigned by the Deeploy coordinator.")
    policy_version = request.get(RUNNER_SECURITY_REQUEST_VERSION_KEY)
    accepts_grants = type(policy_version) is int and policy_version == RUNNER_SECURITY_VERSION
    controls_version = request.get(APP_CONTROL_REQUEST_VERSION_KEY)
    accepts_controls = type(controls_version) is int and controls_version == APP_CONTROL_VERSION
    rows = request.get(DEEPLOY_KEYS.PLUGINS)
    if not isinstance(rows, list):
      return  # The existing plugin validator reports a malformed array.
    for index, row in enumerate(rows):
      if not isinstance(row, dict):
        continue
      raw = next((row[key] for key in PER_NODE_CONFIG_KEYS if key in row), None)
      signature = row.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
      if str(signature).upper() in CONTAINERIZED_APPS_SIGNATURES:
        # These keys carry policy only on standard runners. Native plugins may have their own fields.
        for settings in (row, *iter_per_node_overlays(raw)):
          if any(key.upper() in protected_keys for key in settings):
            raise ValueError(f"plugins[{index}]: Runner security provenance is assigned by the Deeploy coordinator.")
        self._validate_runner_security_fields(row, f"plugins[{index}]", allow_network_reset=allow_network_reset)
        controls = [key for key in row if key.upper() in APP_CONTROL_SETTINGS]
        signed_controls = {}
        for key in controls:
          settings = row.pop(key)  # Older dashboards may echo saved controls as arbitrary custom parameters.
          if not accepts_controls:
            continue
          control = key.upper()
          # Only the authenticated request's explicit boolean is actionable on this route.
          if not isinstance(settings, dict) or set(settings) != {"ENABLED"} or type(settings["ENABLED"]) is not bool:
            raise ValueError(f"plugins[{index}].{control} must be an object containing a JSON boolean ENABLED.")
          if control in signed_controls:
            raise ValueError(f"plugins[{index}].{control} has duplicate spellings.")
          signed_controls[control] = {"ENABLED": settings["ENABLED"], APP_CONTROL_VERSION_KEY: APP_CONTROL_VERSION}
        row.update(signed_controls)
        layers = (row, *(settings for _, settings in self._runner_storage_overlays(row).values()))
        for settings in layers:
          for key in list(settings):
            if key.upper() not in RUNNER_SECURITY_FLAGS:
              continue
            value = settings.pop(key)
            if accepts_grants:
              settings[key.upper()] = value  # Dispatch one canonical spelling after verifying the signed intent.
      # A caller's wait list is authored input. Only the coordinator writes provenance.
      for key in list(row):
        if key.upper() == GENERATED_SEMAPHORE_WAITS:
          row.pop(key)
      if any(GENERATED_SEMAPHORE_WAITS in overlay for overlay in iter_per_node_overlays(raw)):
        raise ValueError(f"plugins[{index}].PER_NODE_CONFIG cannot override coordinator-generated semaphore waits.")
      if DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS in row:
        row[GENERATED_SEMAPHORE_WAITS] = []  # Distinguish authored keys from old saved unions.


  _runner_storage_overlays = staticmethod(runner_storage_overlays)

  @staticmethod
  def _match_runner_storage_overlay(overlays, selector):
    """Find a saved storage overlay using the runtime's address spellings.

    Parameters
    ----------
    overlays : dict
        Saved raw paths and settings indexed by selector.
    selector : tuple
        Desired selector kind and address or index.

    Returns
    -------
    tuple
        Saved path and settings, preferring the exact submitted selector.

    Examples
    --------
    >>> _DeeployMixin._match_runner_storage_overlay({}, ("node", "0xai_node"))
    ((), {})
    """
    kind, key = selector
    keys = lookup_keys(key) if kind == "node" else (key,)
    # Keep a separately authored exact overlay even when it omits a managed key.
    return next((overlays[(kind, address)] for address in keys if (kind, address) in overlays), ((), {}))

  @staticmethod
  def _runner_storage_targets(instance):
    """Read the ordered targets used for a runner's per-node storage settings.

    Parameters
    ----------
    instance : dict
        Desired or saved runner configuration.

    Returns
    -------
    list
        Explicit target order or the legacy ChainStore peer order.

    Examples
    --------
    >>> _DeeployMixin._runner_storage_targets({"CHAINSTORE_PEERS": ["node"]})
    ['node']
    """
    targets = instance.get("PER_NODE_TARGET_NODES")
    if not isinstance(targets, list) or not targets:
      targets = instance.get("CHAINSTORE_PEERS")  # Mirror the overlay order selected by a legacy worker.
    return targets if isinstance(targets, list) else []

  _project_runner_security = staticmethod(project_runner_security)
  _materialize_saved_runner_security = staticmethod(materialize_saved_runner_security)

  def _prepare_runner_storage_configs(
    self, pipeline_configs, prior_pipeline=None, prior_configs=None, identity_aliases=None, allow_network_reset=False,
    inherit_cstore_auth=True, issue_cstore_auth=True, trusted_inputs=False, managed_secret_relocations=None,
    allow_runner_grant_edit=True,
  ):
    """
    Preserve owner runner settings, validate the effective target and prepare CStore auth.

    Parameters
    ----------
    pipeline_configs : dict
        Desired pipeline configurations by target node.
    prior_pipeline : dict, optional
        Published configuration used for legacy or newly added targets.
    prior_configs : dict, optional
        Exact previous configurations of retained targets.
    identity_aliases : dict, optional
        Approved mappings from a new replica identity to its source.
    allow_network_reset : bool, optional
        Consume null from an authenticated update to clear its network preference.
    inherit_cstore_auth : bool, optional
        Carry existing CStore bindings only when the previous custody remains valid.
    issue_cstore_auth : bool, optional
        Allow only settings from a signed create or settings edit to issue missing values.
    trusted_inputs : bool, optional
        The desired configs are copies of previously saved rows for an internal mutation.
    managed_secret_relocations : dict, optional
        Receives changed credential paths by node and runner, with any authorized source and whether Edge copied the value.
    allow_runner_grant_edit : bool, optional
        Whether the signed operation authorizes current permission changes.

    Returns
    -------
    dict
        Copies with retained owner values and any new credentials, ready for dAuth redaction.

    Examples
    --------
    >>> coordinator._prepare_runner_storage_configs({})  # doctest: +SKIP
    {}
    """
    def inherit(current, previous, overlay=False):
      # The per-node contract accepts any casing for configuration keys; ENV variable names stay exact.
      current_keys = {key.upper(): key for key in current}
      previous_keys = {key.upper(): key for key in previous}
      for flag in RUNNER_SECURITY_FLAGS:
        if flag in previous_keys and flag not in current_keys:
          current[flag] = previous[previous_keys[flag]]  # Omitted fields keep their saved setting.
      if not overlay:
        for control in APP_CONTROL_SETTINGS:
          if control in previous and control not in current:
            current[control] = previous[control]  # Omitted actions retain the prior deliberately approved block.
      env_key = current_keys.get("ENV", "ENV") if overlay else "ENV"
      prior_env = previous.get(previous_keys.get("ENV", "ENV") if overlay else "ENV")
      if inherit_cstore_auth and isinstance(prior_env, dict):
        for key in CSTORE_AUTH_ENV_KEYS:
          if key in prior_env and isinstance(current.get(env_key, {}), dict):
            current.setdefault(env_key, {}).setdefault(key, prior_env[key])

    def retain_omitted_overlays(instance, previous, previous_overlays, targets, *, merge_supplied=False):
      retained = {}
      by_address = {}
      old_targets = self._runner_storage_targets(previous)
      for (kind, selector), (raw_path, overlay) in previous_overlays.items():
        storage = {}
        inherit(storage, overlay, overlay=True)  # Keep storage settings only.
        if merge_supplied:
          # A supplied application map owns its ENV paths. Keep only omitted permission grants here.
          for key in list(storage):
            if key.upper() == "ENV":
              storage.pop(key)
        if not storage:
          continue
        if kind == "node" and targets and not any(address in targets for address in lookup_keys(selector)):
          continue  # A removed target cannot retain an address-specific binding.
        if kind == "index" and old_targets and targets:
          if selector >= len(old_targets):
            continue
          address = old_targets[selector]
          new_index = next((targets.index(key) for key in lookup_keys(address) if key in targets), None)
          if new_index is None:
            continue
          if new_index != selector:
            # Keep the prior authorized target when the owner omitted the map during a placement edit.
            by_address[targets[new_index]] = storage
            continue
        if len(raw_path) == 1:
          retained[raw_path[0]] = storage
        else:
          retained.setdefault(raw_path[0], {})[raw_path[1]] = storage

      if by_address:
        # A previous byNode overlay already had precedence over byIndex for its target.
        section = next((key for key in ("byNode", "BY_NODE") if key in retained), "byNode")
        for node, storage in by_address.items():
          nodes = retained.setdefault(section, {})
          key = next((address for address in lookup_keys(node) if address in nodes), node)
          nodes[key] = deep_merge_config(storage, nodes.get(key, {}))
      if retained:
        supplied = instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
        if not merge_supplied or not supplied:
          instance[CANONICAL_PER_NODE_CONFIG_KEY] = retained
          return
        for (kind, selector), (path, storage) in self._runner_storage_overlays({
          CANONICAL_PER_NODE_CONFIG_KEY: retained,
        }).items():
          current_path, current = self._match_runner_storage_overlay(self._runner_storage_overlays(instance), (kind, selector))
          if current_path:
            inherit(current, storage, overlay=True)
            continue
          if not any(key in PER_NODE_CONFIG_STRUCTURED_KEYS for key in supplied):
            if kind == "node":
              supplied[path[-1]] = storage
              continue
            # A flat address map can be retained intact inside a structured map.
            supplied = {"byNode": supplied}
            instance[CANONICAL_PER_NODE_CONFIG_KEY] = supplied
            for selection in instance.get("SECRET_PATHS") or []:
              if isinstance(selection, list) and len(selection) > 2 and selection[0] == CANONICAL_PER_NODE_CONFIG_KEY:
                selection.insert(1, "byNode")
          section = {"default": "default", "index": "byIndex", "node": "byNode"}[kind]
          section = next((key for key in supplied if key.replace("_", "").lower() == section.lower()), section)
          if kind == "default":
            supplied[section] = storage
          else:
            entries = supplied.get(section) or {}  # A null section has no entries to merge on a markerless edit.
            entries[path[-1]] = storage
            supplied[section] = entries

    def retain_restored_selections(instance, authored, previous, relocations):
      current, previous_paths = instance.get("SECRET_PATHS"), previous.get("SECRET_PATHS", [])
      authored_overlays = self._runner_storage_overlays(authored)
      scopes = [(None, (), instance, authored)]  # The base ENV has no selector prefix.
      for selector, (raw, overlay) in self._runner_storage_overlays(instance).items():
        scopes.append((selector, raw, overlay, authored_overlays.get(selector, ((), {}))[1]))
      for selector, raw, settings, sent in scopes:
        env_key = next((name for name in settings if name.upper() == "ENV"), "ENV") if selector else "ENV"
        restored_env = settings.get(env_key)
        if not isinstance(restored_env, dict):
          continue
        authored_env = next((env for name, env in sent.items() if name.upper() == "ENV"), {}) if selector else sent.get("ENV", {})
        for key in CSTORE_AUTH_ENV_KEYS:  # Both optional identifiers can carry an owner selection.
          if key not in restored_env:
            continue
          copied = not isinstance(authored_env, dict) or key not in authored_env
          path = ["ENV", key]
          found, _ = self._get_dauth_secret_fragment_value(previous, path)
          prior_path = path if found else None  # Check the base row before consulting an overlay's authorized source.
          if selector:
            # Use the same authorized source selector that custody will use for a relocated placeholder.
            raw_path = [CANONICAL_PER_NODE_CONFIG_KEY, *raw, env_key, key]
            prior_path = self._prior_runner_storage_overlay_path(instance, previous, raw_path)
            kind, target = selector
            section = {"default": ["default"], "index": ["byIndex", str(target)], "node": ["byNode", target]}[kind]
            path = [CANONICAL_PER_NODE_CONFIG_KEY, *section, *path]
          if not copied and restored_env[key] == DEEPLOY_DAUTH_SECRET_PLACEHOLDER and prior_path is None:
            raise ValueError(f"{key} has no saved value for this target. Supply a value or remove the masked entry.")
          if not isinstance(previous_paths, list) or not previous_paths:
            continue  # The selection validator still owns malformed metadata.
          if prior_path != path:
            source = tuple(prior_path) if prior_path is not None else None
            # A new target can reuse a previously selected index without having an authorized source.
            relocations[tuple(path)] = (source, source is not None and copied)
          if copied and isinstance(current, list) and prior_path in previous_paths and path not in current:
            current.append(path)  # Only an automatically restored value inherits an explicit selection.

    prepared = {node: copy.deepcopy(pipeline) for node, pipeline in pipeline_configs.items()}
    canonical = list(iter_instances(prior_pipeline))
    logical_sources = {}
    prior_auth = {}
    for prior_config in [prior_pipeline, *(prior_configs or {}).values()]:
      instances = list(iter_instances(prior_config))
      # Authorized scale-up copies have the same slots and names but can carry distinct replica IDs.
      if [(identity[0], row.get("plugin_name")) for identity, row in instances] == [
        (identity[0], row.get("plugin_name")) for identity, row in canonical
      ]:
        for (identity, _), (logical, _) in zip(instances, canonical):
          if identity[0] in CONTAINERIZED_APPS_SIGNATURES and logical_sources.setdefault(identity, logical) != logical:
            raise ValueError("A runner replica has an ambiguous saved configuration identity.")
      for identity, previous in instances:
        env = previous.get("ENV", {})
        if inherit_cstore_auth and identity[0] in CONTAINERIZED_APPS_SIGNATURES and isinstance(env, dict):
          for key in CSTORE_AUTH_ENV_KEYS:
            if key in env:
              logical = logical_sources.get(identity, identity)
              prior_auth.setdefault(logical, {}).setdefault(key, env[key])

    cstore_requests = {}
    for node, pipeline in prepared.items():
      prior = dict(iter_instances((prior_configs or {}).get(node, prior_pipeline)))
      for identity, instance in iter_instances(pipeline):
        signature, instance_id = identity
        if signature not in CONTAINERIZED_APPS_SIGNATURES:
          continue
        source = saved_instance_identity(identity, prior, identity_aliases)
        previous = copy.deepcopy(prior.get(source, {}))
        label = f"{signature}/{instance_id}"
        saved_input = trusted_inputs or RUNNER_SECURITY_VERSION_KEY in instance
        if saved_input or not allow_runner_grant_edit:
          self._project_runner_security(instance)
        if previous:
          self._project_runner_security(previous)
        self._validate_runner_security_fields(
          instance, label, allow_network_reset=allow_network_reset, allow_saved_null=saved_input,
        )
        authored = copy.deepcopy(instance)
        # Only previously authorized grants survive omissions.
        inherit(instance, previous)
        previous_overlays = self._runner_storage_overlays(previous)
        targets = self._runner_storage_targets(instance)
        supplied_overlays = CANONICAL_PER_NODE_CONFIG_KEY in instance
        if supplied_overlays:
          for selector, (_, overlay) in self._runner_storage_overlays(instance).items():
            prior_selector = selector
            old_targets = self._runner_storage_targets(previous)
            kind, index = selector
            if kind == "index" and old_targets and index < len(targets):
              # An index is authorized for its previous target address, independent of order.
              index = next((old_targets.index(address) for address in lookup_keys(targets[index])
                            if address in old_targets), None)
              prior_selector = ("index", index)
            _, previous_overlay = self._match_runner_storage_overlay(previous_overlays, prior_selector)
            inherit(overlay, previous_overlay, overlay=True)
        if not supplied_overlays or not allow_runner_grant_edit:
          retain_omitted_overlays(instance, previous, previous_overlays, targets,
                                  merge_supplied=supplied_overlays)
        if inherit_cstore_auth:
          # Classify the copied values before opt-in can provision or reuse a logical runner's default binding.
          relocations = {}
          retain_restored_selections(instance, authored, previous, relocations)
          if relocations and managed_secret_relocations is not None:
            managed_secret_relocations.setdefault(node, {})[identity] = relocations
        authored_overlays = self._runner_storage_overlays(authored)
        if allow_network_reset and not saved_input and authored.get("EDGE_NODE_NETWORKING", False) is None:
          instance.pop("EDGE_NODE_NETWORKING")  # Clearing the base leaves Automatic as its fallback.
        # A null overlay is retained so Automatic takes precedence over a lower manual preference.
        # A complete coordinator-generated row can be replayed as configuration, not as fresh owner consent.
        if issue_cstore_auth and not saved_input:
          # Discover the winning signed setting at this target without mistaking an inherited opt-in for consent.
          flag = "CSTORE_ENABLED"
          node_index = next((targets.index(address) for address in lookup_keys(node) if address in targets), None)
          raw = copy.deepcopy(instance.get(CANONICAL_PER_NODE_CONFIG_KEY))
          for selector, (_, settings) in self._runner_storage_overlays({CANONICAL_PER_NODE_CONFIG_KEY: raw}).items():
            sent = {key.upper(): value for key, value in authored_overlays.get(selector, ((), {}))[1].items()}
            for key in list(settings):
              if key.upper() == flag:
                settings[key] = sent.get(flag) is True  # False marks a saved flag that wins over a signed lower layer.
          permission = self._overlay_for_node(raw, node, node_index)
          if permission.get(flag, authored.get(flag)) is True:
            if identity in prior and (identity_aliases or {}).get(identity, identity) != identity:
              # Missing fields on an exact replica are provisioned locally. Its approved alias only applies to a clone.
              cstore_requests[node, identity] = ((None, identity), {})
            else:
              logical = logical_sources.get(source, source)
              cstore_requests[node, identity] = (logical, prior_auth.get(logical, {}))
        self._project_runner_security(instance, from_flat=True, mirror_defaults=True)
      self._prepare_node_runner_semaphore_waits(pipeline, node)

    # Validate each target before generating CStore auth or handing the plan to custody.
    defaults = {}
    for node, pipeline in prepared.items():
      for identity, instance in iter_instances(pipeline):
        signature, instance_id = identity
        if (node, identity) not in cstore_requests:
          continue
        targets = self._runner_storage_targets(instance)
        node_index = next((targets.index(address) for address in lookup_keys(node) if address in targets), None)
        raw_overlay = instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
        overlay = self._overlay_for_node(raw_overlay, node, node_index)
        if overlay.get("CSTORE_ENABLED", instance.get("CSTORE_ENABLED")) is not True:
          continue
        base_env, overlay_env = instance.get("ENV", {}), overlay.get("ENV", {})
        if not isinstance(base_env, dict) or not isinstance(overlay_env, dict):
          raise ValueError("A runner with CSTORE_ENABLED must configure ENV as a dictionary.")
        # A newly opted-in replica can reuse the same logical instance's established, authorized binding.
        binding, previous_values = cstore_requests[node, identity]
        values = defaults.setdefault(binding, dict(previous_values))
        hkey, secret, password, username = CSTORE_AUTH_ENV_KEYS
        # Generate only missing effective values. Secrets must satisfy Navigator's minimum lengths.
        if hkey not in base_env and hkey not in overlay_env and hkey not in values:
          values[hkey] = f"{pipeline['NAME']}_{self.sanitize_name(instance_id)}:auth"
        if secret not in base_env and secret not in overlay_env and secret not in values:
          values[secret] = token_urlsafe(36)
        if password not in base_env and password not in overlay_env and password not in values:
          values[password] = token_urlsafe(18)
        if username not in base_env and username not in overlay_env and username not in values:
          values[username] = "redmesh-admin"
        for key in CSTORE_AUTH_ENV_KEYS:
          if key not in base_env and key not in overlay_env:
            instance.setdefault("ENV", {})[key] = values[key]
    return prepared


  def _ensure_deeploy_specs_job_config(self, deeploy_specs, pipeline_params=None):
    """
    Ensure deeploy_specs contains a job_config section holding pipeline_params.
    """
    if not isinstance(deeploy_specs, dict):
      return deeploy_specs

    specs = self.deepcopy(deeploy_specs)

    job_config = specs.get(DEEPLOY_KEYS.JOB_CONFIG)
    if not isinstance(job_config, dict):
      job_config = {}

    resolved_params = pipeline_params
    if resolved_params is None:
      resolved_params = job_config.get(DEEPLOY_KEYS.PIPELINE_PARAMS)

    if resolved_params is None:
      resolved_params = {}

    if not isinstance(resolved_params, dict):
      self.Pd(
        "Invalid pipeline_params detected while normalizing deeploy_specs; expected a dictionary.",
        color='y'
      )
      resolved_params = {}

    job_config[DEEPLOY_KEYS.PIPELINE_PARAMS] = self.deepcopy(resolved_params)
    specs[DEEPLOY_KEYS.JOB_CONFIG] = job_config
    return specs

  def _normalize_chainstore_response_mapping(self, mapping):
    """
    Return a sanitized node -> [chainstore_key] dictionary.
    """
    normalized = {}
    if not isinstance(mapping, dict):
      return normalized

    for node_addr, raw_value in mapping.items():
      keys = []
      if isinstance(raw_value, (list, tuple, set)):
        keys = [key for key in raw_value if isinstance(key, str) and key]
      elif isinstance(raw_value, str) and raw_value:
        keys = [raw_value]

      if not keys:
        continue

      deduped = list(dict.fromkeys(keys))
      if deduped:
        normalized[node_addr] = deduped

    return normalized

  def _merge_chainstore_response_keys(self, base_mapping, additions):
    """
    Merge node -> [chainstore_key] mappings, returning a new normalized dictionary.
    """
    merged = self._normalize_chainstore_response_mapping(base_mapping)
    extra = self._normalize_chainstore_response_mapping(additions)

    for node_addr, keys in extra.items():
      target = merged.setdefault(node_addr, [])
      for key in keys:
        if key not in target:
          target.append(key)

    return merged

  def _reset_chainstore_response_keys(self, response_keys, context: str = "pipeline commands"):
    """
    Clear chainstore response keys before dispatch so early confirmations are not lost.
    """
    normalized_keys = self._normalize_chainstore_response_mapping(response_keys)
    if not normalized_keys:
      return normalized_keys

    self.P(f"Resetting response keys in chainstore before dispatching {context}...")
    reset_kwargs = self._get_chainstore_response_local_reset_write_kwargs()
    for _, node_response_keys in normalized_keys.items():
      for response_key in node_response_keys:
        self._reset_chainstore_response_key(response_key, write_kwargs=reset_kwargs)
      # end for
    # end for

    return normalized_keys

  def _get_pipeline_params_from_deeploy_specs(self, deeploy_specs):
    """
    Retrieve pipeline_params from deeploy_specs, preferring the job_config payload.
    """
    if not isinstance(deeploy_specs, dict):
      return {}

    job_config = deeploy_specs.get(DEEPLOY_KEYS.JOB_CONFIG, {})
    if isinstance(job_config, dict):
      job_config_params = job_config.get(DEEPLOY_KEYS.PIPELINE_PARAMS, {})
      if job_config_params is None:
        job_config_params = {}
      if isinstance(job_config_params, dict):
        return self.deepcopy(job_config_params)
      self.Pd(
        "Invalid pipeline_params found under deeploy_specs.job_config; expected a dictionary.",
        color='y'
      )
    return {}

  def _extract_pipeline_params(self, inputs):
    """
    Return pipeline-level parameters ensuring a dictionary payload.

    Args:
        inputs: The request payload with potential pipeline_params entry.

    Returns:
        dict: Normalized pipeline params dictionary.
    """
    pipeline_params = {}
    try:
      pipeline_params = inputs.get(DEEPLOY_KEYS.PIPELINE_PARAMS, {})
    except Exception:
      if hasattr(inputs, DEEPLOY_KEYS.PIPELINE_PARAMS):
        pipeline_params = getattr(inputs, DEEPLOY_KEYS.PIPELINE_PARAMS)

    if pipeline_params is None:
      pipeline_params = {}

    if not isinstance(pipeline_params, dict):
      raise ValueError(
        f"{DEEPLOY_ERRORS.REQUEST3}. 'pipeline_params' must be a dictionary."
      )

    return pipeline_params

  def _prepare_pipeline_param_kwargs(self, pipeline_params, reserved_keys=None):
    """
    Prepare keyword arguments for pipeline creation based on pipeline_params.

    Args:
        pipeline_params (dict): Raw pipeline params from the request.
        reserved_keys (set[str] | None): Keys that should not be forwarded.

    Returns:
        dict: Filtered kwargs safe to pass into cmdapi_start_pipeline_by_params.
    """
    if not pipeline_params:
      return {}

    if not isinstance(pipeline_params, dict):
      raise ValueError(
        f"{DEEPLOY_ERRORS.REQUEST3}. 'pipeline_params' must be a dictionary."
      )

    reserved = {
      "name",
      "pipeline_type",
      "url",
      "plugins",
    }
    if reserved_keys:
      reserved.update(reserved_keys)

    return {
      key: value
      for key, value in pipeline_params.items()
      if key not in reserved
    }

  def _validate_plugins_array(self, plugins: list):
    """
    Validate the plugins array structure (simplified format).
    Each object in the array represents a single plugin instance with signature + config.

    Args:
        plugins (list): List of plugin instance configurations

    Raises:
        ValueError: If plugins array structure is invalid
    """
    if not isinstance(plugins, list):
      raise ValueError(
        f"{DEEPLOY_ERRORS.PLUGINS1}. 'plugins' must be an array, got {type(plugins).__name__}."
      )

    if len(plugins) == 0:
      raise ValueError(
        f"{DEEPLOY_ERRORS.PLUGINS1}. 'plugins' array cannot be empty."
      )

    for idx, plugin_instance in enumerate(plugins):
      if not isinstance(plugin_instance, dict):
        raise ValueError(
          f"{DEEPLOY_ERRORS.PLUGINS1}. Plugin instance at index {idx} must be a dictionary, got {type(plugin_instance).__name__}."
        )

      # Check required signature field
      signature = plugin_instance.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
      if not signature:
        raise ValueError(
          f"{DEEPLOY_ERRORS.PLUGINS2}. Plugin instance at index {idx} missing required field 'signature'."
        )

      # Check signature validity (forbidden signatures, etc)
      self._check_plugin_signature(signature)
      self._validate_dynamic_env_instance(plugin_instance)

      # Validate required fields for this specific plugin signature
      self._validate_plugin_instance_for_signature(signature, plugin_instance, index=idx)

    return True


  def deeploy_get_auth_result(self, inputs):
    sender = inputs.get(BASE_CT.BCctbase.ETH_SENDER)
    result = {
      DEEPLOY_KEYS.SENDER: sender,
      DEEPLOY_KEYS.NONCE: self.deeploy_get_nonce(inputs.nonce),
      DEEPLOY_KEYS.SENDER_ESCROW: inputs.wallet_escrow,
      DEEPLOY_KEYS.ESCROW_OWNER: inputs.wallet_escrow_owner,
    }
    return result

  def _parse_cpu_value(self, value, default=None):
    """
    Parse CPU value as float, allowing numeric strings.
    """
    if value is None:
      return default
    try:
      return float(value)
    except (TypeError, ValueError):
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST6}. 'CONTAINER_RESOURCES.cpu' must be a number.")

  def _parse_cpu_decimal(self, value, default=None):
    """
    Parse CPU using decimal arithmetic so Stack paid-tier boundary checks do
    not reject valid two-decimal allocations because of binary float drift.
    """
    if value is None:
      return default
    try:
      return Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError):
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST6}. 'CONTAINER_RESOURCES.cpu' must be a number.")

  def _format_cpu_decimal(self, value):
    return float(value.quantize(STACK_CPU_QUANTUM))

  def _parse_stack_storage_mb(self, value, context=""):
    raw_value = str(value).strip()
    if not re.fullmatch(r"\d+(?:\.\d+)?\s*[bkmg]?", raw_value, flags=re.IGNORECASE):
      raise ValueError(
        f"{DEEPLOY_ERRORS.JOB_RESOURCES3}: Stack container Volume Storage is invalid "
        f"{'in ' + context if context else ''}."
      )
    return parse_memory_to_mb(raw_value)

  def _aggregate_fixed_size_volumes_storage_mb(self, params):
    """
    Sum FIXED_SIZE_VOLUMES sizes from a plugin instance or app_params dict.

    Args:
        params: dict containing an optional FIXED_SIZE_VOLUMES key

    Returns:
        int: Total storage in MB across all fixed-size volumes
    """
    fixed_volumes = params.get('FIXED_SIZE_VOLUMES', {})
    if not isinstance(fixed_volumes, dict):
      return 0
    total_mb = 0
    for vol_name, vol_config in fixed_volumes.items():
      if not isinstance(vol_config, dict):
        continue
      size_str = vol_config.get('SIZE', '0')
      try:
        total_mb += parse_memory_to_mb(str(size_str))
      except Exception:
        self.Pd(f"  Failed to parse FIXED_SIZE_VOLUMES['{vol_name}'].SIZE='{size_str}'")
    return total_mb


  def _validate_fixed_size_volumes(self, params, context=""):
    """
    Validate FIXED_SIZE_VOLUMES structure in a plugin config or app_params.

    Checks:
    - Each entry is a dict with SIZE (parseable, > 0) and MOUNTING_POINT (non-empty)
    - No duplicate volume names

    Args:
        params: dict that may contain FIXED_SIZE_VOLUMES key
        context: string for error context (e.g., "plugin 0")

    Raises:
        ValueError: If validation fails
    """
    fixed_volumes = params.get('FIXED_SIZE_VOLUMES')
    if not fixed_volumes:
      return
    if not isinstance(fixed_volumes, dict):
      raise ValueError(f"FIXED_SIZE_VOLUMES must be a dict{' in ' + context if context else ''}")

    for vol_name, vol_config in fixed_volumes.items():
      ctx = f"FIXED_SIZE_VOLUMES['{vol_name}']{' in ' + context if context else ''}"
      if not isinstance(vol_config, dict):
        raise ValueError(f"{ctx} must be a dict with SIZE and MOUNTING_POINT")

      size_str = vol_config.get('SIZE')
      if not size_str:
        raise ValueError(f"{ctx} missing required 'SIZE' field")
      try:
        size_mb = parse_memory_to_mb(str(size_str))
      except Exception:
        raise ValueError(f"{ctx} has unparseable SIZE='{size_str}'")
      if size_mb <= 0:
        raise ValueError(f"{ctx} SIZE must be > 0 (got '{size_str}')")

      mounting_point = vol_config.get('MOUNTING_POINT')
      if not mounting_point or not str(mounting_point).strip():
        raise ValueError(f"{ctx} missing required 'MOUNTING_POINT' field")


  def _aggregate_container_resources(self, inputs):
    """
    Aggregate container resources across all CONTAINER_APP_RUNNER plugin instances.
    Sums CPU, memory, and storage requirements. Stack treats fixed-size
    volumes as reservations inside selected Volume Storage; other app types
    keep the legacy additive FIXED_SIZE_VOLUMES behavior.

    Args:
        inputs: Request inputs

    Returns:
        dict: Aggregated resources in format:
          {
            "cpu": <total_cpu>,
            "memory": "<total_memory_mb>m",
            "storage": "<total_storage_mb>m"  (only if > 0)
          }
    """
    self.Pd("Aggregating container resources...")
    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
    job_app_type = inputs.get(DEEPLOY_KEYS.JOB_APP_TYPE)
    is_stack_app = isinstance(job_app_type, str) and job_app_type.lower() == JOB_APP_TYPES.STACK

    is_native_app = isinstance(job_app_type, str) and job_app_type.lower() == JOB_APP_TYPES.NATIVE

    if is_stack_app and not plugins_array and inputs.get(DEEPLOY_KEYS.APP_PARAMS):
      # Legacy single-row input uses the same allocation parser as the normalized endpoint.
      plugins_array = [{**inputs[DEEPLOY_KEYS.APP_PARAMS], DEEPLOY_KEYS.PLUGIN_SIGNATURE:
                        inputs.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE) or "CONTAINER_APP_RUNNER"}]

    # For legacy format, use existing app_params
    if not plugins_array:
      self.Pd("Using legacy format (app_params) for resource aggregation")
      app_params = inputs.get(DEEPLOY_KEYS.APP_PARAMS, {})
      legacy_resources = app_params.get(DEEPLOY_RESOURCES.CONTAINER_RESOURCES, {})
      storage_mb = 0
      has_storage_resource = False
      if isinstance(legacy_resources, dict):
        legacy_resources = self.deepcopy(legacy_resources)
        if DEEPLOY_RESOURCES.CPU in legacy_resources:
          legacy_resources[DEEPLOY_RESOURCES.CPU] = self._format_cpu_decimal(self._parse_cpu_decimal(
            legacy_resources.get(DEEPLOY_RESOURCES.CPU)
          ))
        container_storage = legacy_resources.get(DEEPLOY_RESOURCES.STORAGE)
        if DEEPLOY_RESOURCES.STORAGE in legacy_resources:
          has_storage_resource = True
          storage_mb = self._parse_stack_storage_mb(container_storage)
      if not is_stack_app and not (is_native_app and has_storage_resource):
        fixed_storage_mb = self._aggregate_fixed_size_volumes_storage_mb(app_params)
        if fixed_storage_mb > 0:
          storage_mb += fixed_storage_mb
          has_storage_resource = True
      if has_storage_resource:
        legacy_resources[DEEPLOY_RESOURCES.STORAGE] = f"{storage_mb}m"
        self.Pd(f"Legacy storage requirement: {storage_mb}MB")
      self.Pd(f"Legacy resources: {legacy_resources}")
      return legacy_resources

    self.Pd(f"Processing {len(plugins_array)} plugin instances from plugins array")
    resource_footprints_by_key = {}
    used_instance_ids = set()

    # Iterate through plugins array (simplified format - each object is an instance)
    for idx, plugin_instance in enumerate(plugins_array):
      signature = plugin_instance.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE, "").upper()
      self.Pd(f"Plugin {idx}: signature={signature}")
      instance_id = plugin_instance.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID) or plugin_instance.get(ct.CONFIG_INSTANCE.K_INSTANCE_ID)
      if instance_id:
        instance_id = str(instance_id)
        if instance_id in used_instance_ids:
          raise ValueError(
            f"{DEEPLOY_ERRORS.PLUGINS3}: Duplicate plugin_instance_id '{instance_id}' in plugins array."
          )
        used_instance_ids.add(instance_id)

      # Only aggregate for CONTAINER_APP_RUNNER and WORKER_APP_RUNNER plugins
      if signature in CONTAINERIZED_APPS_SIGNATURES:
        resources = plugin_instance.get(DEEPLOY_RESOURCES.CONTAINER_RESOURCES, {})
        cpu = self._parse_cpu_decimal(resources.get(DEEPLOY_RESOURCES.CPU, 0), default=Decimal("0"))
        memory = resources.get(DEEPLOY_RESOURCES.MEMORY, "0m")
        container_storage = resources.get(DEEPLOY_RESOURCES.STORAGE)

        self.Pd(f"  Container resources: cpu={cpu}, memory={memory}")
        has_storage_resource = DEEPLOY_RESOURCES.STORAGE in resources
        if is_native_app or is_stack_app:
          # Price and place the same byte quantities that redistribution compares.
          try:
            allocation = allocated_resources(plugin_instance, native=is_native_app)
          except ValueError as exc:
            raise ValueError(f"{DEEPLOY_ERRORS.JOB_RESOURCES3}: plugin {idx}: {exc}") from exc
          cpu = allocation.cpu
          memory_mb = allocation.memory / 1024 ** 2
          storage_mb = allocation.storage / 1024 ** 2
          has_storage_resource = has_storage_resource or storage_mb > 0
        else:
          memory_mb = parse_memory_to_mb(memory)
          storage_mb = self._parse_stack_storage_mb(container_storage, context=f"plugin {idx}") if has_storage_resource else 0
        if not is_stack_app and not is_native_app:
          fixed_storage_mb = self._aggregate_fixed_size_volumes_storage_mb(plugin_instance)
          if fixed_storage_mb > 0:
            self.Pd(f"  FIXED_SIZE_VOLUMES storage: {fixed_storage_mb}MB")
            storage_mb += fixed_storage_mb
            has_storage_resource = True

        plugin_name = plugin_instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
        if instance_id:
          resource_key = (signature, DEEPLOY_KEYS.PLUGIN_INSTANCE_ID, str(instance_id))
        elif plugin_name:
          resource_key = (signature, DEEPLOY_KEYS.PLUGIN_NAME, str(plugin_name))
        else:
          resource_key = (signature, idx)

        footprint = resource_footprints_by_key.get(resource_key)
        if footprint is None:
          resource_footprints_by_key[resource_key] = (cpu, memory_mb, storage_mb, has_storage_resource)
        else:
          prev_cpu, prev_memory_mb, prev_storage_mb, prev_has_storage_resource = footprint
          resource_footprints_by_key[resource_key] = (
            max(prev_cpu, cpu),
            max(prev_memory_mb, memory_mb),
            max(prev_storage_mb, storage_mb),
            prev_has_storage_resource or has_storage_resource,
          )
      else:
        self.Pd(f"  Skipping non-container plugin: {signature}")

    total_cpu = Decimal("0")
    total_memory_mb = 0
    total_storage_mb = 0
    has_storage_resource = False
    for cpu, memory_mb, storage_mb, footprint_has_storage_resource in resource_footprints_by_key.values():
      total_cpu += cpu
      total_memory_mb += memory_mb
      total_storage_mb += storage_mb
      has_storage_resource = has_storage_resource or footprint_has_storage_resource

    if is_native_app or is_stack_app:
      # Preserve the public numeric representation when possible, including finer-than-centicore limits.
      cpu_value = float(total_cpu)
      if Decimal(str(cpu_value)) != total_cpu:
        cpu_value = str(total_cpu)  # An exact signed decimal can exceed binary float precision.
    else:
      cpu_value = self._format_cpu_decimal(total_cpu)  # Historical Generic pricing uses centicores.
    aggregated = {
      DEEPLOY_RESOURCES.CPU: cpu_value,
      DEEPLOY_RESOURCES.MEMORY: f"{total_memory_mb.normalize():f}m" if isinstance(total_memory_mb, Decimal) else f"{total_memory_mb}m",
    }
    if has_storage_resource:
      aggregated[DEEPLOY_RESOURCES.STORAGE] = f"{total_storage_mb.normalize():f}m" if isinstance(total_storage_mb, Decimal) else f"{total_storage_mb}m"
    self.Pd(f"Aggregated resources: {aggregated}")
    return aggregated

  def _organize_requested_plugins(self, inputs):
    """
    Organize requested plugin configurations by instance_id and signature,
    and separate newly requested plugin instances.
    """
    plugins_by_instance_id = {}
    plugins_by_signature = self.defaultdict(list)
    new_plugin_configs = []

    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
    if not plugins_array or not isinstance(plugins_array, list):
      return plugins_by_instance_id, plugins_by_signature, new_plugin_configs

    for plugin_instance in plugins_array:
      if not isinstance(plugin_instance, dict):
        continue

      signature = (
        plugin_instance.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
        or plugin_instance.get("signature")
      )
      if not signature:
        continue

      normalized_signature = signature.upper() if isinstance(signature, str) else signature
      instance_id = (
        plugin_instance.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
        or plugin_instance.get("instance_id")
        or plugin_instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
      )
      if instance_id:
        instance_id = str(instance_id)

      plugin_copy = self.deepcopy(plugin_instance)
      legacy_signature_value = plugin_copy.pop("signature", None)
      if DEEPLOY_KEYS.PLUGIN_SIGNATURE not in plugin_copy and legacy_signature_value is not None:
        plugin_copy[DEEPLOY_KEYS.PLUGIN_SIGNATURE] = legacy_signature_value
      plugin_copy[DEEPLOY_KEYS.PLUGIN_SIGNATURE] = plugin_copy.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE, signature)

      if instance_id:
        if instance_id in plugins_by_instance_id:
          raise ValueError(
            f"{DEEPLOY_ERRORS.PLUGINS3}: Duplicate plugin_instance_id '{instance_id}' in plugins array."
          )
        plugin_copy[DEEPLOY_KEYS.PLUGIN_INSTANCE_ID] = instance_id
        plugins_by_instance_id[instance_id] = plugin_copy
      else:
        plugin_copy.pop(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID, None)
        new_plugin_configs.append(plugin_copy)

      plugins_by_signature[normalized_signature].append(plugin_copy)

    return plugins_by_instance_id, plugins_by_signature, new_plugin_configs
  # TODO: END FIXME

  @staticmethod
  def _remove_consumed_new_plugin_config(new_plugin_configs, plugin_config):
    for idx, candidate in enumerate(new_plugin_configs):
      if candidate is plugin_config:
        new_plugin_configs.pop(idx)
        return True
    return False

  def _validate_update_plugin_identities(self, inputs, discovered_plugin_instances):
    """
    Validate explicit requested plugin IDs against discovered live identities.

    Plugins without an ID are new instances. Legacy existing plugins have their
    IDs backfilled before this method is called.
    """
    requested_by_instance_id, _, _ = self._organize_requested_plugins(inputs)
    discovered_by_instance_id = self.defaultdict(list)
    for plugin in discovered_plugin_instances or []:
      instance_id = plugin.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      if instance_id:
        discovered_by_instance_id[str(instance_id)].append(plugin)

    for instance_id, requested_plugin in requested_by_instance_id.items():
      discovered = discovered_by_instance_id.get(instance_id, [])
      if not discovered:
        raise ValueError(
          f"{DEEPLOY_ERRORS.PLUGINS3}: Unknown plugin instance_id(s) in update request: "
          f"{[instance_id]}"
        )

      requested_signature = (
        requested_plugin.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
        or requested_plugin.get("signature")
      )
      normalized_requested_signature = (
        requested_signature.upper()
        if isinstance(requested_signature, str)
        else requested_signature
      )
      observed_signatures = {
        signature.upper() if isinstance(signature, str) else signature
        for signature in (
          plugin.get(DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE)
          for plugin in discovered
        )
        if signature
      }
      if observed_signatures != {normalized_requested_signature}:
        raise ValueError(
          f"{DEEPLOY_ERRORS.PLUGINS3}: Plugin instance_id '{instance_id}' cannot be reused "
          f"with signature '{requested_signature}'."
        )
    return True

  @staticmethod
  def _bounded_drift_log_values(values, max_items=8, max_length=80):
    bounded = []
    for value in sorted({str(item) for item in values if item is not None}):
      cleaned = "".join(char if char.isprintable() else "?" for char in value)
      if len(cleaned) > max_length:
        cleaned = cleaned[:max_length - 3] + "..."
      bounded.append(cleaned)
      if len(bounded) >= max_items:
        break
    return bounded

  @staticmethod
  def _bounded_drift_log_message(message, max_length=2000):
    if len(message) <= max_length:
      return message
    suffix = "...[truncated]"
    return message[:max_length - len(suffix)] + suffix

  @classmethod
  def _differing_config_paths(cls, configs, max_paths=20, max_depth=8):
    if len(configs) < 2:
      return []

    missing = object()
    differing_paths = []

    def add_path(parts):
      if len(differing_paths) >= max_paths:
        return
      if not parts:
        differing_paths.append("$")
        return
      formatted = "$"
      for part in parts:
        if isinstance(part, int):
          formatted += f"[{part}]"
          continue
        segment = "".join(char if char.isprintable() else "?" for char in str(part))
        if len(segment) > 64:
          segment = segment[:61] + "..."
        formatted += f".{segment}"
      differing_paths.append(formatted)

    def walk(values, parts, depth):
      if len(differing_paths) >= max_paths:
        return
      first = values[0]
      if all(value == first for value in values[1:]):
        return
      if depth >= max_depth or missing in values:
        add_path(parts)
        return
      if all(isinstance(value, dict) for value in values):
        keys = sorted(
          {key for value in values for key in value},
          key=lambda key: str(key),
        )
        for key in keys:
          walk([value.get(key, missing) for value in values], parts + [key], depth + 1)
        return
      if all(isinstance(value, list) for value in values):
        lengths = {len(value) for value in values}
        if len(lengths) != 1:
          add_path(parts)
          return
        for idx in range(len(values[0])):
          walk([value[idx] for value in values], parts + [idx], depth + 1)
        return
      add_path(parts)

    walk(configs, [], 0)
    return differing_paths

  def _warn_on_live_plugin_config_drift(
    self,
    discovered_plugin_instances,
    job_id=None,
    app_id=None,
    max_groups=10,
  ):
    """
    Warn about differing live replica configs without logging config values.

    Discovery is an oracle signal only. Drift never changes or blocks the
    request-authoritative replacement payload.
    """
    instance_id_key = self.ct.BIZ_PLUGIN_DATA.INSTANCE_ID
    chainstore_response_key = self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY
    chainstore_peers_key = self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_PEERS
    grouped = self.defaultdict(list)

    for plugin in discovered_plugin_instances or []:
      signature = plugin.get(DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE)
      instance_id = plugin.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      if not instance_id:
        continue
      extracted_config = self._extract_discovered_plugin_conf(
        plugin,
        instance_id_key=instance_id_key,
        chainstore_response_key=chainstore_response_key,
        chainstore_peers_key=chainstore_peers_key,
      )
      grouped[str(instance_id)].append({
        "node": plugin.get(DEEPLOY_PLUGIN_DATA.NODE),
        "signature": signature,
        "plugin_name": (
          extracted_config.get(DEEPLOY_KEYS.PLUGIN_NAME)
          or plugin.get(DEEPLOY_KEYS.PLUGIN_NAME)
        ),
        "config": extracted_config,
      })

    warned_groups = 0
    drift_group_count = 0
    for instance_id, replicas in sorted(grouped.items()):
      differing_paths = self._differing_config_paths(
        [replica["config"] for replica in replicas],
      )
      if not differing_paths:
        continue
      drift_group_count += 1
      if warned_groups >= max_groups:
        continue
      warned_groups += 1
      nodes = self._bounded_drift_log_values(replica["node"] for replica in replicas)
      signatures = self._bounded_drift_log_values(replica["signature"] for replica in replicas)
      plugin_names = self._bounded_drift_log_values(replica["plugin_name"] for replica in replicas)
      safe_instance_id = self._bounded_drift_log_values([instance_id], max_items=1)[0]
      safe_job_id = self._bounded_drift_log_values([job_id], max_items=1)
      safe_app_id = self._bounded_drift_log_values([app_id], max_items=1)
      warning = (
        "Deeploy live replica config drift: "
        f"job_id={safe_job_id[0] if safe_job_id else None}, "
        f"app_id={safe_app_id[0] if safe_app_id else None}, "
        f"plugin_instance_id={safe_instance_id}, "
        f"nodes={nodes}, observed_signatures={signatures}, "
        f"observed_plugin_names={plugin_names}, differing_paths={differing_paths}. "
        "The submitted update remains authoritative."
      )
      self.P(
        self._bounded_drift_log_message(warning),
        color='y',
      )

    if drift_group_count > max_groups:
      safe_job_id = self._bounded_drift_log_values([job_id], max_items=1)
      safe_app_id = self._bounded_drift_log_values([app_id], max_items=1)
      summary = (
        "Additional Deeploy live replica drift groups omitted from logs: "
        f"job_id={safe_job_id[0] if safe_job_id else None}, "
        f"app_id={safe_app_id[0] if safe_app_id else None}, "
        f"omitted_groups={drift_group_count - max_groups}."
      )
      self.P(
        self._bounded_drift_log_message(summary),
        color='y',
      )
    return warned_groups

  def deeploy_check_payment_and_job_owner(self, inputs, owner, is_create, debug=False, reuse_paid_create=False,
                                         allow_saved_stack_ram=False):
    """
    Check if the payment is valid for the given job.
    """
    self.Pd(f"=== deeploy_check_payment_and_job_owner ===")
    self.Pd(f"  owner: {owner}")
    self.Pd(f"  is_create: {is_create}")
    self.Pd(f"  debug: {debug}")

    inputs["_verified_resource_tier"] = {}  # Clear caller data before writing the server-verified chain ceiling.
    allow_unpaid = inputs.get("allow_unpaid_job", False)
    network = self.bc.get_evm_network()
    self.Pd(f"  allow_unpaid: {allow_unpaid}, network: {network}")

    if allow_unpaid and network == 'devnet':
      if inputs.get(DEEPLOY_KEYS.JOB_APP_TYPE) == JOB_APP_TYPES.NATIVE:
        # Local unpaid development still uses the same resource contract.
        validate_native_limits(inputs, {}, is_create)
      self.Pd("  Bypassing payment check: unpaid job allowed on devnet")
      return True

    job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)
    self.Pd(f"Checking payment for job {job_id} by owner {owner}{' (debug mode)' if debug else ''}")

    if not job_id:
      self.Pd("  No job_id provided - validation failed")
      return False

    # Check if the job is paid
    self.Pd(f"  Fetching job details for job_id={job_id}...")
    job = self.bc.get_job_details(job_id=job_id)
    self.Pd(
      "Job details: {}".format(
        self.json_dumps(self._redact_per_node_config_for_log(job), indent=2)
      )
    )

    if not job:
      self.P(f"Job {job_id} not found.")
      self.Pd(f"=== Payment validation result: False ===")
      return False

    job_owner = job.get('escrowOwner', None)
    start_timestamp = job.get('startTimestamp', None)

    self.Pd(f"  Job owner: {job_owner}")
    self.Pd(f"  Start timestamp: {start_timestamp}")

    is_valid = (owner == job_owner) if owner and job_owner else False
    self.Pd(f"  Owner match: {is_valid} (owner={owner}, job_owner={job_owner})")

    if is_create and start_timestamp and not reuse_paid_create:
      self.Pd(f"  Job already started (timestamp={start_timestamp}) but is_create=True - invalidating")
      is_valid = False

    if not is_valid:
      self.Pd(f"=== Payment validation result: {is_valid} ===")
      return is_valid

    # At this point, owner is valid, now validate resources
    job_type = job.get('jobType')
    self.Pd(f"  Job type: {job_type}")

    if job_type is None:
      self.P(f"Job type missing or invalid for job {job_id}. Cannot validate resources.")
      msg = (f"{DEEPLOY_ERRORS.JOB_RESOURCES1}: Job type missing or invalid for job {job_id}.")
      raise ValueError(msg)

    expected_resources = JOB_TYPE_RESOURCE_SPECS.get(job_type)
    self.Pd(f"  Expected resources for job type {job_type}: {expected_resources}")

    if expected_resources is None:
      self.P(f"No resource specs configured for job type {job_type}. Cannot validate resources.")
      msg = (f"{DEEPLOY_ERRORS.JOB_RESOURCES2}: No resource specs configured for job type {job_type}.")
      raise ValueError(msg)

    if expected_resources:
      job_app_type = inputs.get(DEEPLOY_KEYS.JOB_APP_TYPE)
      if isinstance(job_app_type, str):
        job_app_type = job_app_type.lower()

      self.Pd(f"  Job app type from inputs: {job_app_type}")

      if not job_app_type:
        try:
          self.Pd("  Detecting job app type from plugins...")
          job_app_type = self.deeploy_detect_job_app_type(self.deeploy_prepare_plugins(inputs))
          self.Pd(f"  Detected job app type: {job_app_type}")
        except Exception as exc:
          self.Pd(f"  Failed to detect job app type: {exc}")
          job_app_type = None

      if job_app_type in (JOB_APP_TYPES.NATIVE, JOB_APP_TYPES.STACK):
        inputs["_verified_resource_tier"] = expected_resources  # Recover legacy paid tiers absent from stored plans.
      if job_app_type == JOB_APP_TYPES.NATIVE:
        # The paid worker limits each new CAR/WAR individually, including legacy full-tier defaults.
        validate_native_limits(inputs, expected_resources, is_create)
        for idx, row in enumerate(inputs.get(DEEPLOY_KEYS.PLUGINS) or []):
          self._validate_fixed_size_volumes(row, context=f"plugin {idx}")
      else:
        self.Pd(f"  Validating resources for non-native job (type={job_app_type})...")

        # Validate FIXED_SIZE_VOLUMES format (if present in any plugin)
        plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
        if plugins_array:
          for idx, pi in enumerate(plugins_array):
            self._validate_fixed_size_volumes(pi, context=f"plugin {idx}")
            signature = pi.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE, "").upper()
            resources = pi.get(DEEPLOY_RESOURCES.CONTAINER_RESOURCES, {})
            if (
              job_app_type == JOB_APP_TYPES.STACK and
              signature in CONTAINERIZED_APPS_SIGNATURES and
              (not isinstance(resources, dict) or DEEPLOY_RESOURCES.STORAGE not in resources)
            ):
              msg = (
                f"{DEEPLOY_ERRORS.JOB_RESOURCES3}: Stack container storage resources are required "
                f"for plugin {idx}."
              )
              self.P(msg)
              raise ValueError(msg)
        else:
          app_params = inputs.get(DEEPLOY_KEYS.APP_PARAMS, {})
          self._validate_fixed_size_volumes(app_params, context="app_params")

        # Aggregate container resources across all plugins (for multi-plugin support)
        aggregated_resources = self._aggregate_container_resources(inputs)
        requested_cpu = aggregated_resources.get(DEEPLOY_RESOURCES.CPU)
        requested_memory = aggregated_resources.get(DEEPLOY_RESOURCES.MEMORY)
        expected_cpu = expected_resources.get(DEEPLOY_RESOURCES.CPU)
        expected_memory = expected_resources.get(DEEPLOY_RESOURCES.MEMORY)

        self.Pd(f"  Requested: cpu={requested_cpu}, memory={requested_memory}")
        self.Pd(f"  Expected: cpu={expected_cpu}, memory={expected_memory}")

        # Validate storage (FIXED_SIZE_VOLUMES total <= job type allocation)
        requested_storage = aggregated_resources.get(DEEPLOY_RESOURCES.STORAGE)
        expected_storage = expected_resources.get(DEEPLOY_RESOURCES.STORAGE)
        if job_app_type == JOB_APP_TYPES.STACK and (requested_storage is None or expected_storage is None):
          msg = (
            f"{DEEPLOY_ERRORS.JOB_RESOURCES3}: Stack storage resources are required "
            f"for job type {job_type}."
          )
          self.P(msg)
          raise ValueError(msg)
        if requested_storage and expected_storage:
          # Stack aggregates and chain ceilings carry explicit units; preserve fractional MiB at the boundary.
          storage_quantity = size_bytes if job_app_type == JOB_APP_TYPES.STACK else parse_memory_to_mb
          if storage_quantity(requested_storage) > storage_quantity(expected_storage):
            msg = (
              f"{DEEPLOY_ERRORS.JOB_RESOURCES3}: Requested storage {requested_storage} "
              f"exceeds allowed storage {expected_storage} for job type {job_type}."
            )
            self.P(msg)
            raise ValueError(msg)

        #TODO should also check gpu as soon as it is supported and sent in the request
        # Normalize numeric values before comparison
        try:
          requested_cpu_val = None if requested_cpu is None else self._parse_cpu_decimal(requested_cpu)
        except (TypeError, ValueError, InvalidOperation) as e:
          self.Pd(f"  Failed to parse requested CPU: {e}")
          requested_cpu_val = None

        try:
          expected_cpu_val = None if expected_cpu is None else self._parse_cpu_decimal(expected_cpu)
        except (TypeError, ValueError, InvalidOperation) as e:
          self.Pd(f"  Failed to parse expected CPU: {e}")
          expected_cpu_val = None

        # Stack memory is priced at Docker byte precision. Generic keeps its legacy whole-MiB comparison.
        memory_quantity = size_bytes if job_app_type == JOB_APP_TYPES.STACK else parse_memory_to_mb
        requested_ram = None if requested_memory is None else memory_quantity(requested_memory)
        expected_ram = None if expected_memory is None else memory_quantity(expected_memory)

        self.Pd(f"  Normalized: requested_cpu={requested_cpu_val}, expected_cpu={expected_cpu_val}")
        self.Pd(f"  Normalized: requested_memory={requested_ram}, expected_memory={expected_ram}")

        if job_app_type == JOB_APP_TYPES.STACK:
          # Only ordinary running edits may continue to the per-worker canonical-plan check.
          saved_ram = False
          if allow_saved_stack_ram and not is_create and expected_ram is not None and requested_ram is not None and requested_ram > expected_ram:
            saved = self.get_job_pipeline_from_cstore(job_id, timeout=30, pin=False, raise_on_error=False, show_logs=False) or {}
            specs = saved.get("DEEPLOY_SPECS", {})
            if (str(specs.get("job_id")) == str(job_id) and saved.get("NAME") == inputs.get("app_id")
                and str(saved.get("OWNER", "")).lower() == owner.lower()
                and specs.get("current_target_nodes") == inputs.get("target_nodes")):
              saved_ram = bool(legacy_stack_ram_witness(saved, expected_ram, requested_ram))
          # The storage ceiling and its required presence were checked above.
          resources_match = (
            requested_cpu_val is not None and
            expected_cpu_val is not None and
            requested_ram is not None and
            expected_ram is not None and
            requested_cpu_val <= expected_cpu_val and
            (requested_ram <= expected_ram or saved_ram)
          )
        else:
          resources_match = (
            requested_cpu_val is not None and
            expected_cpu_val is not None and
            requested_ram is not None and
            expected_ram is not None and
            requested_cpu_val == expected_cpu_val and
            requested_ram == expected_ram
          )

        self.Pd(f"  Resources match: {resources_match}")

        if not resources_match:
          self.P(
            f"Requested resources {aggregated_resources} do not fit paid resources "
            f"{expected_resources} for job type {job_type}."
          )
          msg = (f"{DEEPLOY_ERRORS.JOB_RESOURCES3}: Requested resources {aggregated_resources} " +
                 f"do not fit paid resources {expected_resources} for job type {job_type}.")
          raise ValueError(msg)
        else:
          self.Pd(f"  Resource validation passed!")

    self.Pd(f"=== Payment validation result: {is_valid} ===")
    return is_valid

  def deeploy_detect_job_app_type(self, pipeline_plugins):
    """
    Detect the job application type based on the pipeline plugins configuration.
    """
    def extract_instance_confs(instances):
      result = []
      if not instances:
        return result
      for instance in instances:
        if not isinstance(instance, dict):
          continue
        instance_conf = instance.get('instance_conf') if isinstance(instance.get('instance_conf'), dict) else instance
        if instance_conf:
          result.append(instance_conf)
      return result

    normalized_plugins = []

    if isinstance(pipeline_plugins, dict):
      for signature, instances in pipeline_plugins.items():
        normalized_plugins.append((signature, extract_instance_confs(instances)))
    elif isinstance(pipeline_plugins, list):
      for plugin in pipeline_plugins:
        if not isinstance(plugin, dict):
          continue
        signature = plugin.get(self.ct.CONFIG_PLUGIN.K_SIGNATURE)
        instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES)
        if signature is None:
          signature = plugin.get("SIGNATURE") or plugin.get("signature")
        if instances is None:
          instances = plugin.get("INSTANCES") or plugin.get("instances")
        if signature is None and len(plugin) == 1:
          signature, instances = next(iter(plugin.items()))
        normalized_plugins.append((signature, extract_instance_confs(instances)))

    normalized_plugins = [
      (signature, instances)
      for signature, instances in normalized_plugins
      if signature
    ]

    plugin_count = len(normalized_plugins)
    # if no plugins were found, we define it as native app. (normally, shouldn't happen)
    if plugin_count == 0:
      return JOB_APP_TYPES.NATIVE

    if plugin_count > 1:
      return JOB_APP_TYPES.NATIVE

    signature, instances = normalized_plugins[0]
    normalized_signature = signature.upper() if isinstance(signature, str) else ''

    if normalized_signature in (CONTAINER_APP_RUNNER_SIGNATURE, WORKER_APP_RUNNER_SIGNATURE):
      # Multiple instances under one containerized signature → native multi-container
      if len(instances) > 1:
        return JOB_APP_TYPES.NATIVE

      if normalized_signature == CONTAINER_APP_RUNNER_SIGNATURE:
        service_keywords = ('postgresql', 'postgres', 'mongo', 'mongodb', 'mysql', 'mssql')
        for instance_conf in instances:
          if not isinstance(instance_conf, dict):
            continue
          image_value = (
            instance_conf.get(DEEPLOY_KEYS.APP_PARAMS_IMAGE)
            or instance_conf.get('IMAGE')
            or instance_conf.get('image')
          )
          if image_value and any(keyword in str(image_value).lower() for keyword in service_keywords):
            return JOB_APP_TYPES.SERVICE

      return JOB_APP_TYPES.GENERIC

    return JOB_APP_TYPES.NATIVE

  def _validate_dynamic_env_shmem_path(self, path, var_name):
    if not isinstance(path, (list, tuple)) or len(path) != 2:
      raise ValueError(
        "DYNAMIC_ENV shmem path for '{}' must be [provider, key].".format(var_name)
      )
    provider_name, target_key = path
    if not isinstance(provider_name, str) or not provider_name.strip():
      raise ValueError(
        "DYNAMIC_ENV shmem path for '{}' has empty provider.".format(var_name)
      )
    if not isinstance(target_key, str) or not target_key.strip():
      raise ValueError(
        "DYNAMIC_ENV shmem path for '{}' has empty target key.".format(var_name)
      )
    return provider_name, target_key

  @staticmethod
  def _normalized_dynamic_env_entry_type(entry):
    entry_type = entry.get(DEEPLOY_DYNAMIC_ENV_KEYS.TYPE)
    if isinstance(entry_type, str):
      return entry_type.strip()
    return entry_type

  def _canonicalize_dynamic_env_entry_type(self, entry, var_name):
    entry_type = self._normalized_dynamic_env_entry_type(entry)
    if not isinstance(entry_type, str) or not entry_type:
      raise ValueError(
        "DYNAMIC_ENV entry for '{}' must include a non-empty type.".format(var_name)
      )
    if entry_type not in DEEPLOY_BACKEND_DYNAMIC_ENV_TYPES:
      raise ValueError(
        "DYNAMIC_ENV entry for '{}' has unsupported type '{}'. "
        "Supported backend types: {}.".format(
          var_name,
          entry_type,
          ", ".join(DEEPLOY_BACKEND_DYNAMIC_ENV_TYPES),
        )
      )
    entry[DEEPLOY_DYNAMIC_ENV_KEYS.TYPE] = entry_type
    return entry_type

  def _is_shmem_dynamic_env_entry(self, entry):
    return (
      isinstance(entry, dict)
      and self._normalized_dynamic_env_entry_type(entry) == DEEPLOY_DYNAMIC_ENV_TYPES.SHMEM
    )

  def _validate_dynamic_env_container(self, container):
    if not isinstance(container, dict):
      return
    dynamic_env = next((value for key, value in container.items() if key.upper() == DEEPLOY_RUNTIME_KEYS.DYNAMIC_ENV), None)
    if dynamic_env is None:
      return
    if not isinstance(dynamic_env, dict):
      raise ValueError("DYNAMIC_ENV must be a dictionary.")
    for var_name, entries in dynamic_env.items():
      if not isinstance(var_name, str) or not var_name.strip():
        raise ValueError("DYNAMIC_ENV variable names must be non-empty strings.")
      if not isinstance(entries, list):
        raise ValueError(
          "DYNAMIC_ENV entries for '{}' must be a list.".format(var_name)
        )
      for entry in entries:
        if not isinstance(entry, dict):
          raise ValueError(
            "DYNAMIC_ENV entry for '{}' must be a dictionary.".format(var_name)
          )
        if entry.get(DEEPLOY_DYNAMIC_ENV_KEYS.SOURCE) == DEEPLOY_DYNAMIC_ENV_TYPES.SHMEM:
          raise ValueError(
            "DYNAMIC_ENV entry for '{}' uses unsupported source='{}'; "
            "backend shmem entries must use {{'{}': '{}', '{}': [provider, key]}}.".format(
              var_name,
              DEEPLOY_DYNAMIC_ENV_TYPES.SHMEM,
              DEEPLOY_DYNAMIC_ENV_KEYS.TYPE,
              DEEPLOY_DYNAMIC_ENV_TYPES.SHMEM,
              DEEPLOY_DYNAMIC_ENV_KEYS.PATH,
            )
          )
        entry_type = self._canonicalize_dynamic_env_entry_type(entry, var_name)
        if entry_type == DEEPLOY_DYNAMIC_ENV_TYPES.SHMEM:
          self._validate_dynamic_env_shmem_path(entry.get(DEEPLOY_DYNAMIC_ENV_KEYS.PATH), var_name)

  def _validate_dynamic_env_instance(self, instance):
    self._validate_dynamic_env_container(instance)
    if not isinstance(instance, dict):
      return
    for key in PER_NODE_CONFIG_KEYS:
      if key not in instance:
        continue
      for overlay in self._iter_per_node_dynamic_env_containers(instance[key]):
        self._validate_dynamic_env_container(overlay)

  def _validate_dynamic_env_config(self, plugins):
    for plugin in plugins:
      instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
      if not isinstance(instances, list):
        continue
      for instance in instances:
        self._validate_dynamic_env_instance(instance)

  def _iter_per_node_dynamic_env_containers(self, raw_config):
    if not isinstance(raw_config, dict):
      return

    has_structured_keys = any(
      key in raw_config
      for key in PER_NODE_CONFIG_STRUCTURED_KEYS
    )
    if has_structured_keys:
      for key in ("default", "DEFAULT"):
        overlay = raw_config.get(key)
        if isinstance(overlay, dict):
          yield overlay
      for section_key in ("byIndex", "BY_INDEX", "byNode", "BY_NODE"):
        section = raw_config.get(section_key)
        if not isinstance(section, dict):
          continue
        for overlay in section.values():
          if isinstance(overlay, dict):
            yield overlay
      return

    for overlay in raw_config.values():
      if isinstance(overlay, dict):
        yield overlay

  def _has_shmem_dynamic_env(self, plugins):
    """Check if any plugin instance has shmem-type DYNAMIC_ENV entries."""
    def has_shmem(container):
      if not isinstance(container, dict):
        return False
      dynamic_env = container.get(DEEPLOY_RUNTIME_KEYS.DYNAMIC_ENV)
      if not isinstance(dynamic_env, dict):
        return False
      for _key, entries in dynamic_env.items():
        if not isinstance(entries, list):
          continue
        for entry in entries:
          if self._is_shmem_dynamic_env_entry(entry):
            return True
      return False

    for plugin in plugins:
      instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
      if not isinstance(instances, list):
        continue
      for instance in instances:
        if not isinstance(instance, dict):
          continue
        if has_shmem(instance):
          return True
        for key in PER_NODE_CONFIG_KEYS:
          if key not in instance:
            continue
          for overlay in iter_per_node_overlays(instance[key]):
            if has_shmem(overlay):
              return True
    return False

  def _pop_per_node_config(self, plugin_instance):
    for key in PER_NODE_CONFIG_KEYS:
      if key in plugin_instance:
        return plugin_instance.pop(key)
    return None

  def _canonicalize_per_node_config_key(self, plugin_instance):
    """Rewrite the supported public spelling and reject ambiguous instances."""
    present_keys = [
      key for key in PER_NODE_CONFIG_KEYS
      if key in plugin_instance
    ]
    if len(present_keys) > 1:
      raise ValueError(
        f"Only one perNodeConfig spelling is allowed per plugin instance: {present_keys}."
      )
    if not present_keys:
      return plugin_instance

    key = present_keys[0]
    if key != CANONICAL_PER_NODE_CONFIG_KEY:
      plugin_instance[CANONICAL_PER_NODE_CONFIG_KEY] = plugin_instance.pop(key)
    return plugin_instance

  def _get_request_per_node_config(self, inputs):
    found_configs = []
    for key in PER_NODE_CONFIG_KEYS:
      value = None
      found = False
      try:
        if key in inputs:
          value = inputs.get(key)
          found = True
      except Exception:
        pass
      if not found:
        try:
          value = getattr(inputs, key)
          found = True
        except Exception:
          pass
      if found and value is not None:
        found_configs.append((key, value))

    if len(found_configs) > 1:
      raise ValueError(
        f"Only one top-level perNodeConfig spelling is allowed: {[key for key, _ in found_configs]}."
      )
    if found_configs:
      return found_configs[0]
    return None, None

  def _apply_request_per_node_config_to_payload(self, inputs, instance_payload):
    request_key, request_config = self._get_request_per_node_config(inputs)
    if request_key is None:
      return instance_payload

    existing_keys = [
      key for key in PER_NODE_CONFIG_KEYS
      if isinstance(instance_payload, dict) and key in instance_payload
    ]
    if existing_keys:
      raise ValueError(
        f"Top-level perNodeConfig cannot be combined with plugin-level PER_NODE_CONFIG: {existing_keys}."
      )
    instance_payload[CANONICAL_PER_NODE_CONFIG_KEY] = self.deepcopy(request_config)
    return instance_payload

  @staticmethod
  def _cockroachdb_image_repository(image):
    if not isinstance(image, str):
      return None
    repository = image.strip().lower().split("@", 1)[0]
    if not repository:
      return None
    last_slash = repository.rfind("/")
    last_colon = repository.rfind(":")
    if last_colon > last_slash:
      repository = repository[:last_colon]
    return repository or None

  def _is_legacy_cockroachdb_image(self, image):
    return self._cockroachdb_image_repository(image) == COCKROACHDB_LEGACY_IMAGE_REPOSITORY

  def _is_cockroachdb_plugin_instance(self, instance):
    if not isinstance(instance, dict):
      return False
    image = instance.get("IMAGE")
    if isinstance(image, str):
      repository = self._cockroachdb_image_repository(image)
      return repository in COCKROACHDB_IMAGE_REPOSITORIES
    env = instance.get("ENV")
    if isinstance(env, dict) and (
      "CRDB_NODE_COUNT" in env or "CRDB_HOSTNAMES" in env
    ):
      return True
    plugin_name = instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
    return isinstance(plugin_name, str) and plugin_name.lower() == "cockroachdb"

  def _request_has_cockroachdb_plugin(self, inputs):
    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
    if isinstance(plugins_array, list):
      for plugin_instance in plugins_array:
        if self._is_cockroachdb_plugin_instance(plugin_instance):
          return True
    return False

  def _discovered_has_cockroachdb_plugin(self, discovered_plugin_instances):
    for discovered in discovered_plugin_instances or []:
      if not isinstance(discovered, dict):
        continue
      instance_data = discovered.get(DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE)
      if not isinstance(instance_data, dict):
        continue
      instance_conf = instance_data.get("instance_conf")
      if self._is_cockroachdb_plugin_instance(instance_conf):
        return True
    return False

  def _plugins_have_cockroachdb_instance(self, plugins):
    for plugin in plugins or []:
      if self._is_cockroachdb_plugin_instance(plugin):
        return True
      if not isinstance(plugin, dict):
        continue
      instances = plugin.get("INSTANCES") or plugin.get("instances")
      if isinstance(instances, list) and any(
        self._is_cockroachdb_plugin_instance(instance) for instance in instances
      ):
        return True
    return False

  def _normalize_deeploy_service_kind(self, value, source):
    if value is None:
      return None
    if not isinstance(value, str) or not value.strip():
      raise ValueError(f"Deeploy service kind from {source} must be a non-empty string.")
    service_kind = value.strip().lower()
    if service_kind not in SUPPORTED_MANAGED_SERVICE_KINDS:
      raise ValueError(f"Unsupported Deeploy service kind '{value}'.")
    return service_kind

  def _resolve_deeploy_service_kind(
    self,
    inputs=None,
    deeploy_specs=None,
    discovered_plugin_instances=None,
    expected_service_kind=None,
    pipeline_plugins=None,
  ):
    explicit_kind = self._normalize_deeploy_service_kind(
      inputs.get(DEEPLOY_KEYS.SERVICE_KIND) if inputs is not None else None,
      "request",
    )
    persisted_kind = self._normalize_deeploy_service_kind(
      deeploy_specs.get(DEEPLOY_KEYS.SERVICE_KIND) if isinstance(deeploy_specs, dict) else None,
      "persisted Deeploy specifications",
    )
    expected_kind = self._normalize_deeploy_service_kind(expected_service_kind, "caller")
    request_plugins = inputs.get(DEEPLOY_KEYS.PLUGINS) if inputs is not None else None
    request_kind = (
      MANAGED_SERVICE_KIND_COCKROACHDB
      if self._plugins_have_cockroachdb_instance(request_plugins)
      else None
    )
    discovered_kind = (
      MANAGED_SERVICE_KIND_COCKROACHDB
      if self._discovered_has_cockroachdb_plugin(discovered_plugin_instances)
      or self._plugins_have_cockroachdb_instance(pipeline_plugins)
      else None
    )

    declared_kinds = [kind for kind in (explicit_kind, persisted_kind, expected_kind) if kind]
    detected_kinds = [kind for kind in (request_kind, discovered_kind) if kind]
    resolved_kinds = set(declared_kinds + detected_kinds)
    if len(resolved_kinds) > 1:
      raise ValueError("Deeploy service kind declarations do not match the detected service.")
    resolved_kind = next(iter(resolved_kinds), None)
    if resolved_kind and request_plugins is not None and request_kind != resolved_kind:
      raise ValueError("Deeploy service kind does not match the requested plugin configuration.")
    return resolved_kind

  def _cockroachdb_reserved_user_from_env(self, env):
    if not isinstance(env, dict):
      return None
    user = env.get("CRDB_USER")
    if not isinstance(user, str):
      return None
    normalized = user.strip().lower()
    if normalized in COCKROACHDB_RESERVED_USERS:
      return normalized
    return None

  @staticmethod
  def _cockroachdb_auth_tuple_from_config(config):
    if not isinstance(config, dict):
      return None
    env = config.get("ENV")
    if not isinstance(env, dict):
      return None
    values = tuple(env.get(key) for key in COCKROACHDB_REQUIRED_AUTH_ENV_KEYS)
    return values if all(isinstance(value, str) for value in values) else None

  def _cockroachdb_config_matches_legacy_compat_context(self, config, context):
    if not isinstance(config, dict) or not isinstance(context, dict):
      return False
    return (
      self._cockroachdb_config_uses_legacy_compat_credentials(config)
      and config.get("IMAGE") == context.get("image")
      and self._cockroachdb_auth_tuple_from_config(config) == context.get("auth")
    )

  def _cockroachdb_config_uses_legacy_compat_credentials(self, config):
    if not isinstance(config, dict):
      return False
    return (
      self._is_legacy_cockroachdb_image(config.get("IMAGE"))
      and self._cockroachdb_auth_tuple_from_config(config) is not None
      and self._cockroachdb_reserved_user_from_env(config.get("ENV"))
      in COCKROACHDB_LEGACY_COMPAT_RESERVED_USERS
    )

  def _cockroachdb_request_instance_id(self, plugin_instance):
    if not isinstance(plugin_instance, dict):
      return None
    instance_id = (
      plugin_instance.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
      or plugin_instance.get("instance_id")
      or plugin_instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
    )
    return str(instance_id) if instance_id else None

  def _extract_cockroachdb_instance_config(self, discovered):
    if not isinstance(discovered, dict):
      return {}
    plugin_instance = discovered.get(DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE, {})
    if not isinstance(plugin_instance, dict):
      return {}
    instance_conf = plugin_instance.get("instance_conf", plugin_instance)
    return instance_conf if isinstance(instance_conf, dict) else {}

  def _get_cockroachdb_legacy_compat_contexts_from_discovered(self, discovered_plugin_instances):
    configs_by_instance_id = {}
    for discovered in discovered_plugin_instances or []:
      if not isinstance(discovered, dict):
        continue
      instance_id = discovered.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      if not instance_id:
        continue
      configs_by_instance_id.setdefault(str(instance_id), []).append(
        self._extract_cockroachdb_instance_config(discovered)
      )

    contexts = {}
    for instance_id, configs in configs_by_instance_id.items():
      cockroachdb_flags = [self._is_cockroachdb_plugin_instance(config) for config in configs]
      if not any(cockroachdb_flags):
        continue
      if not all(cockroachdb_flags):
        raise ValueError(
          "R1DB runtime configuration is inconsistent across existing service replicas."
        )

      first = configs[0]
      image = first.get("IMAGE")
      auth = self._cockroachdb_auth_tuple_from_config(first)
      if any(
        config.get("IMAGE") != image
        or self._cockroachdb_auth_tuple_from_config(config) != auth
        for config in configs[1:]
      ):
        raise ValueError(
          "R1DB image or cluster-global credentials are inconsistent across existing service replicas."
        )

      reserved_user = self._cockroachdb_reserved_user_from_env(first.get("ENV"))
      if (
        auth is not None
        and self._is_legacy_cockroachdb_image(image)
        and reserved_user in COCKROACHDB_LEGACY_COMPAT_RESERVED_USERS
      ):
        contexts[instance_id] = {"image": image, "auth": auth}
    return contexts

  def _cockroachdb_request_matches_legacy_compat_context(
    self,
    plugin_instance,
    legacy_compat_contexts,
  ):
    instance_id = self._cockroachdb_request_instance_id(plugin_instance)
    context = (
      legacy_compat_contexts.get(instance_id)
      if instance_id and isinstance(legacy_compat_contexts, dict)
      else None
    )
    return self._cockroachdb_config_matches_legacy_compat_context(plugin_instance, context)

  def _validate_cockroachdb_per_node_auth_overlays(self, plugin_instance):
    if not isinstance(plugin_instance, dict):
      return True
    self._canonicalize_per_node_config_key(plugin_instance)
    raw_config = plugin_instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
    if raw_config is None:
      return True

    forbidden_keys = {key.upper() for key in COCKROACHDB_REQUIRED_AUTH_ENV_KEYS}
    for overlay in iter_per_node_overlays(raw_config):
      env = overlay.get("ENV")
      if env is None:
        continue
      if not isinstance(env, dict):
        raise ValueError("R1DB per-node ENV must be a dictionary.")
      forbidden = sorted(
        key for key in env
        if isinstance(key, str) and key.upper() in forbidden_keys
      )
      if forbidden:
        raise ValueError(
          "R1DB per-node ENV cannot override cluster-global credential fields: {}.".format(
            forbidden
          )
        )
    return True

  def _validate_managed_service_request_admission(
    self,
    service_kind,
    inputs,
    cockroachdb_legacy_compat_contexts=None,
  ):
    if service_kind != MANAGED_SERVICE_KIND_COCKROACHDB:
      return True
    for plugin_instance in inputs.get(DEEPLOY_KEYS.PLUGINS) or []:
      if not self._is_cockroachdb_plugin_instance(plugin_instance):
        continue
      self._validate_cockroachdb_per_node_auth_overlays(plugin_instance)
      env = plugin_instance.get("ENV")
      user = env.get("CRDB_USER") if isinstance(env, dict) else None
      if (
        isinstance(user, str)
        and user.strip().lower() in COCKROACHDB_RESERVED_USERS
        and not self._cockroachdb_request_matches_legacy_compat_context(
          plugin_instance,
          cockroachdb_legacy_compat_contexts,
        )
      ):
        raise ValueError("R1DB CRDB_USER is reserved.")
    return True

  def _validate_managed_service_target_change(
    self,
    service_kind,
    current_nodes,
    requested_nodes,
    inputs,
    discovered_plugin_instances=None,
  ):
    if service_kind == MANAGED_SERVICE_KIND_COCKROACHDB:
      return self._validate_cockroachdb_target_change(
        current_nodes=current_nodes,
        requested_nodes=requested_nodes,
        inputs=inputs,
        discovered_plugin_instances=discovered_plugin_instances,
      )
    return True

  def _saved_r1db_allocation(self, pipeline):
    """Find the persisted R1DB allocation in current and early job layouts.

    Parameters
    ----------
    pipeline : dict
      Authenticated published job configuration.

    Returns
    -------
    dict or None
      The saved managed-service allocation.

    Examples
    --------
    >>> oracle._saved_r1db_allocation({})  # doctest: +SKIP
    """
    stored = self._get_cockroachdb_allocation_from_specs(pipeline.get("DEEPLOY_SPECS") or {})
    if stored is None:
      stored = (pipeline.get("pipeline_params") or {}).get(COCKROACHDB_ALLOCATION_PARAM)
    if stored is None:
      stored = pipeline.get(COCKROACHDB_ALLOCATION_PARAM, pipeline.get(COCKROACHDB_ALLOCATION_PARAM.upper()))
    return stored if isinstance(stored, dict) else None

  def _force_edit_cockroachdb_allocation(self, pipeline, targets):
    """Project a saved CockroachDB allocation onto the signed ordered target slots.

    Parameters
    ----------
    pipeline, targets
      Authenticated published config and the requested replacement worker order.

    Returns
    -------
    dict
      The same cluster allocation with only vacated worker addresses replaced.

    Examples
    --------
    >>> allocation = oracle._force_edit_cockroachdb_allocation(prior, new_nodes)  # doctest: +SKIP
    """
    specs = pipeline["DEEPLOY_SPECS"]
    previous = specs.get("current_target_nodes", [])
    targets = self._require_cockroachdb_min_target_nodes(targets)
    stored = self._saved_r1db_allocation(pipeline)
    tunnels = stored.get("internalTunnels") if isinstance(stored, dict) else None
    if (not isinstance(tunnels, list) or len(tunnels) != len(previous) or stored.get("service") not in (None, "cockroachdb")
        or stored.get("nodeOrder") != previous or len(set(previous)) != len(previous) or len(targets) != len(previous)):
      raise ValueError("Force edit requires the saved R1DB allocation and the same number of cluster slots.")
    indices = set()
    for tunnel in tunnels:
      index = tunnel.get("index") if isinstance(tunnel, dict) else None
      if (type(index) is not int or not 1 <= index <= len(previous) or index in indices
          or tunnel.get("nodeAddress") != previous[index - 1] or not tunnel.get("originHostname")):
        raise ValueError("The saved R1DB tunnel allocation does not match its cluster slots.")
      indices.add(index)
    if any(old != new and new in previous for old, new in zip(previous, targets)):
      raise ValueError("Retained R1DB workers must stay in their saved cluster slots.")
    allocation = self.deepcopy(stored)
    allocation["nodeOrder"] = list(targets)
    for tunnel in allocation["internalTunnels"]:
      tunnel["nodeAddress"] = targets[tunnel["index"] - 1]  # Preserve endpoint, index, and tunnel ownership.
      tunnel.pop("token", None)  # Runtime credentials stay in dAuth, including for historical allocation formats.
    for key in ("clientTunnel", "dashboardTunnel"):
      endpoint = allocation.get(key)
      if endpoint is not None:
        if not isinstance(endpoint, dict):
          raise ValueError("The saved R1DB client or dashboard tunnel is malformed.")
        endpoint.pop("token", None)
    return allocation

  def _cockroachdb_slot_env_sources(self, instance, node, index):
    """Read the authenticated config paths supplying a CockroachDB slot's settings.

    Parameters
    ----------
    instance, node, index
      Saved runner row, original address and zero-based cluster slot.

    Returns
    -------
    dict
      Managed environment names mapped to their saved values and raw paths.

    Examples
    --------
    >>> oracle._cockroachdb_slot_env_sources({}, "node", 0)  # doctest: +SKIP
    {}
    """
    overlay_key = next((key for key in PER_NODE_CONFIG_KEYS if key in instance), CANONICAL_PER_NODE_CONFIG_KEY)
    overlays = self._runner_storage_overlays({CANONICAL_PER_NODE_CONFIG_KEY: instance.get(overlay_key)})
    settings = [((), instance)]  # Base settings precede default, indexed, and address-specific overlays.
    for selector in (("default", None), ("index", index), ("node", node)):
      path, overlay = self._match_runner_storage_overlay(overlays, selector)
      if path:
        settings.append(((overlay_key, *path), overlay))
    sources = {}
    for prefix, section in settings:
      env_key = next((key for key in section if key.upper() == "ENV"), "ENV")
      for key, value in (section.get(env_key) or {}).items():
        if key in COCKROACHDB_SLOT_ENV_KEYS:
          sources[key] = (value, [*prefix, env_key, key])  # Last effective overlay wins, like the worker.
    return sources

  def _prepare_force_edit_service(self, inputs, pipeline, targets):
    """Preserve managed R1DB topology and credential slots during a Force edit.

    Parameters
    ----------
    inputs, pipeline, targets
      Normalized signed input, published service config and ordered destinations.

    Returns
    -------
    None
      Updates only the normalized request used to prepare the deployment plan.

    Examples
    --------
    >>> oracle._prepare_force_edit_service(inputs, prior, new_nodes)  # doctest: +SKIP
    """
    if self._get_cockroachdb_regeneration_id(inputs) is not None:
      raise ValueError("Run R1DB certificate regeneration independently of Force edit.")
    allocation = self._force_edit_cockroachdb_allocation(pipeline, targets)
    previous = pipeline["DEEPLOY_SPECS"]["current_target_nodes"]
    params = self._extract_pipeline_params(inputs)
    supplied = params.get(COCKROACHDB_ALLOCATION_PARAM)
    if supplied is not None and (not isinstance(supplied, dict) or supplied.get("nodeOrder") not in (previous, targets)):
      raise ValueError("The reviewed R1DB node order does not match the selected workers.")
    if supplied is not None:
      # Compare cluster identity while allowing redacted tokens and the reviewed slot addresses.
      tunnel_fields = ("id", "tunnelId", "originHostname", "publicEndpoint", "alias")
      supplied_tunnels = supplied.get("internalTunnels")
      if not isinstance(supplied_tunnels, list) or any(
          not isinstance(tunnel, dict) or type(tunnel.get("index")) is not int or not 1 <= tunnel["index"] <= len(targets)
          or tunnel.get("nodeAddress") != supplied["nodeOrder"][tunnel["index"] - 1] for tunnel in supplied_tunnels
      ):
        raise ValueError("The reviewed R1DB tunnel allocation is invalid.")
      expected = {tunnel["index"]: tuple(tunnel.get(field) for field in tunnel_fields) for tunnel in allocation["internalTunnels"]}
      reviewed = {tunnel.get("index"): tuple(tunnel.get(field) for field in tunnel_fields) for tunnel in supplied_tunnels}
      if (len(supplied_tunnels) != len(expected) or reviewed != expected
          or any(not isinstance(supplied.get(name) or {}, dict)
                 or (supplied.get(name) or {}).get("url") != (allocation.get(name) or {}).get("url")
                 for name in ("clientTunnel", "dashboardTunnel"))):
        raise ValueError("Force edit must keep the saved R1DB tunnel allocation.")
    params[COCKROACHDB_ALLOCATION_PARAM] = allocation  # Endpoint and tunnel metadata come from the published config.
    inputs[DEEPLOY_KEYS.PIPELINE_PARAMS] = params
    saved = {identity[1]: instance for identity, instance in iter_instances(pipeline) if self._is_cockroachdb_plugin_instance(instance)}
    for plugin in inputs[DEEPLOY_KEYS.PLUGINS]:
      if not self._is_cockroachdb_plugin_instance(plugin):
        continue
      source = saved.get(self._cockroachdb_request_instance_id(plugin))
      if source is None:
        raise ValueError("Force edit requires the saved R1DB component identity.")
      env = plugin.setdefault("ENV", {})
      allowed_legacy = self._cockroachdb_config_uses_legacy_compat_credentials(source)
      source_env = source.get("ENV", {})
      for key in COCKROACHDB_REQUIRED_AUTH_ENV_KEYS:
        env.setdefault(key, source_env.get(key))  # Keep omitted SQL settings; explicitly signed edits still validate.
      self._validate_cockroachdb_auth_env(env, allow_legacy_reserved_user=allowed_legacy)
      if env["CRDB_USER"] != source_env.get("CRDB_USER") and env["CRDB_USER"].strip().lower() in COCKROACHDB_RESERVED_USERS:
        raise ValueError("Force edit cannot assign a different reserved SQL user.")
      for key in COCKROACHDB_TOPOLOGY_ENV_KEYS:
        if key in source_env:
          env[key] = source_env[key]
      env["CRDB_SECURE"] = "true"
      for key in COCKROACHDB_SLOT_ENV_KEYS:
        env.pop(key, None)  # Node and bootstrap material must exist only in the associated slot overlay.
      for key in ("VOLUMES", "FILE_VOLUMES", "FIXED_SIZE_VOLUMES"):
        if key in source:
          plugin[key] = self.deepcopy(source[key])  # Keep the managed database's on-disk identity.
        else:
          plugin.pop(key, None)
      self._canonicalize_per_node_config_key(plugin)
      self._validate_cockroachdb_per_node_auth_overlays(plugin)
      default, by_index, by_node = self._normalize_per_node_config(plugin.get(CANONICAL_PER_NODE_CONFIG_KEY))
      protected_env = (*COCKROACHDB_SLOT_ENV_KEYS, *COCKROACHDB_TOPOLOGY_ENV_KEYS)
      for settings in (plugin, default, *by_index.values(), *by_node.values()):
        if set(settings.get("DYNAMIC_ENV") or {}) & set(protected_env):
          raise ValueError("Force edit cannot override managed R1DB settings through dynamic environment variables.")
        if settings is not plugin:
          overlay_env = settings.get("ENV") or {}
          for key in protected_env:
            overlay_env.pop(key, None)  # Keep the existing selector and unrelated settings in their original scopes.
          if not overlay_env:
            settings.pop("ENV", None)
      by_node = {node: settings for node, settings in by_node.items() if settings}
      for index, node in enumerate(targets):
        slot = self._cockroachdb_slot_env_sources(source, previous[index], index)
        required = ("CF_TUNNEL_TOKEN", *COCKROACHDB_CERT_ENV_KEYS)
        if index == 0:
          required += COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS
        if any(not isinstance(slot.get(key, (None,))[0], str) or not slot[key][0] for key in required):
          raise ValueError("The saved R1DB slot has incomplete tunnel or certificate material.")
        selector = next((address for address in lookup_keys(node) if address in by_node), node)
        # Core selects one by-node spelling, so consolidate that spelling without moving another worker's settings.
        by_node[node] = by_node.pop(selector, {})
        overlay_env = by_node[node].setdefault("ENV", {})
        overlay_env.update({key: slot[key][0] for key in required})
        overlay_env["CRDB_NODE_ID"] = str(index + 1)
      plugin[CANONICAL_PER_NODE_CONFIG_KEY] = {"default": default, "byIndex": {str(i): v for i, v in by_index.items()}, "byNode": by_node}

  def _prepare_managed_service_secure_config(
    self,
    service_kind,
    inputs,
    target_nodes,
    cockroachdb_legacy_compat_contexts=None,
  ):
    if service_kind == MANAGED_SERVICE_KIND_COCKROACHDB:
      return self._prepare_cockroachdb_secure_config(
        inputs,
        target_nodes,
        legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
      )
    return inputs

  def _inherit_managed_service_runtime_config(
    self,
    service_kind,
    inputs,
    discovered_plugin_instances,
    target_nodes,
  ):
    if service_kind == MANAGED_SERVICE_KIND_COCKROACHDB:
      return self._inherit_cockroachdb_certificates_from_discovered(
        inputs,
        discovered_plugin_instances,
        target_nodes,
      )
    return inputs

  def _get_managed_service_update_action_request(self, service_kind, inputs):
    if service_kind != MANAGED_SERVICE_KIND_COCKROACHDB:
      return None
    regeneration_id = self._get_cockroachdb_regeneration_id(inputs)
    if not regeneration_id:
      return None
    return {
      "kind": COCKROACHDB_CERT_REGENERATION_ACTION_KIND,
      "operation_id": regeneration_id,
      "label": "R1DB certificate regeneration",
    }

  def _prepare_managed_service_update_action(
    self,
    service_kind,
    inputs,
    deeploy_specs,
    applied_operation=None,
  ):
    if service_kind != MANAGED_SERVICE_KIND_COCKROACHDB:
      return None
    operation_id, intent_hash, already_applied = self._prepare_cockroachdb_regeneration_lifecycle(
      inputs,
      deeploy_specs,
      applied_operation=applied_operation,
    )
    if not operation_id:
      return None
    return {
      "kind": COCKROACHDB_CERT_REGENERATION_ACTION_KIND,
      "operation_id": operation_id,
      "intent_hash": intent_hash,
      "already_applied": already_applied,
      "requires_all_target_responses": True,
      "already_applied_status_details": {
        "cockroachdb_certificate_regeneration": "already_applied",
      },
      "persistence_failure_error": (
        "R1DB certificate regeneration succeeded but metadata persistence failed."
      ),
      "label": "R1DB certificate regeneration",
    }

  def _prepare_managed_service_secure_config_for_pipeline(self, pipeline, target_nodes):
    if not isinstance(pipeline, dict):
      return pipeline
    deeploy_specs = pipeline.get(NetMonCt.DEEPLOY_SPECS, {})
    pipeline_plugins = pipeline.get(NetMonCt.PLUGINS, [])
    service_kind = self._resolve_deeploy_service_kind(
      deeploy_specs=deeploy_specs,
      pipeline_plugins=pipeline_plugins,
    )
    if service_kind:
      deeploy_specs[DEEPLOY_KEYS.SERVICE_KIND] = service_kind
      pipeline[NetMonCt.DEEPLOY_SPECS] = deeploy_specs
    if service_kind == MANAGED_SERVICE_KIND_COCKROACHDB:
      return self._prepare_cockroachdb_secure_config_for_pipeline(pipeline, target_nodes)
    return pipeline

  def _validate_cockroachdb_target_change(self, current_nodes, requested_nodes, inputs, discovered_plugin_instances=None):
    is_cockroachdb = (
      self._request_has_cockroachdb_plugin(inputs)
      or self._discovered_has_cockroachdb_plugin(discovered_plugin_instances)
    )
    if not is_cockroachdb:
      return True

    current_nodes = list(current_nodes or [])
    requested_nodes = self._require_cockroachdb_min_target_nodes(requested_nodes)
    if current_nodes and len(requested_nodes) < len(current_nodes):
      raise ValueError("R1DB scale-down is not supported in v1.")
    same_count_changed = (
      current_nodes
      and len(requested_nodes) == len(current_nodes)
      and requested_nodes != current_nodes
    )
    if same_count_changed:
      raise ValueError("R1DB node replacement or reordering is not supported in v1.")
    if current_nodes and len(requested_nodes) > len(current_nodes):
      existing_prefix = requested_nodes[:len(current_nodes)]
      if existing_prefix != current_nodes:
        raise ValueError("R1DB scale-up must append new nodes after the existing node order in v1.")
    return True

  def _require_cockroachdb_min_target_nodes(self, target_nodes):
    target_nodes = list(target_nodes or [])
    if (
      len(target_nodes) < COCKROACHDB_MIN_TARGET_NODES
      or len(set(target_nodes)) != len(target_nodes)
    ):
      raise ValueError(
        f"R1DB requires at least {COCKROACHDB_MIN_TARGET_NODES} target nodes "
        "with distinct addresses."
      )
    return target_nodes

  def _validate_cockroachdb_auth_env(self, env, allow_legacy_reserved_user=False):
    if not isinstance(env, dict):
      raise ValueError("R1DB service requires ENV configuration.")
    missing = [
      key for key in COCKROACHDB_REQUIRED_AUTH_ENV_KEYS
      if not isinstance(env.get(key), str) or not env.get(key).strip()
    ]
    if missing:
      raise ValueError(
        "R1DB service requires non-empty database, user, and password fields: {}.".format(missing)
      )

    identifier_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    for key in ("CRDB_DATABASE", "CRDB_USER"):
      value = env.get(key)
      if not identifier_re.fullmatch(value):
        raise ValueError(
          "R1DB {} must be a SQL identifier: letters, digits, and underscores, not starting with a digit.".format(key)
        )
    user = env.get("CRDB_USER", "").lower()
    if user in COCKROACHDB_RESERVED_USERS and not (
      allow_legacy_reserved_user
      and user in COCKROACHDB_LEGACY_COMPAT_RESERVED_USERS
    ):
      raise ValueError("R1DB CRDB_USER is reserved.")
    return True

  def _cockroachdb_cert_bundle_complete(self, instance, target_nodes):
    if not isinstance(instance, dict) or not target_nodes:
      return False
    raw_config = instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
    if not isinstance(raw_config, dict):
      return False
    try:
      common_ca = None
      for index, node in enumerate(target_nodes):
        overlay = self._overlay_for_node(raw_config, node, index)
        env = overlay.get("ENV")
        if not isinstance(env, dict):
          return False
        for key in COCKROACHDB_CERT_ENV_KEYS:
          if not isinstance(env.get(key), str) or "-----BEGIN" not in env.get(key):
            return False
        if common_ca is None:
          common_ca = env["CRDB_CA_CRT"]
        elif env["CRDB_CA_CRT"] != common_ca:
          return False
        if index == 0:
          for key in COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS:
            if not isinstance(env.get(key), str) or "-----BEGIN" not in env.get(key):
              return False
    except Exception:
      return False
    return True

  def _inherit_cockroachdb_certificates_from_discovered(
    self,
    inputs,
    discovered_plugin_instances,
    target_nodes,
  ):
    plugins = inputs.get(DEEPLOY_KEYS.PLUGINS)
    if not isinstance(plugins, list) or not isinstance(discovered_plugin_instances, list):
      return inputs
    cert_keys = (*COCKROACHDB_CERT_ENV_KEYS, *COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS)

    for plugin_instance in plugins:
      if not self._is_cockroachdb_plugin_instance(plugin_instance):
        continue
      instance_id = plugin_instance.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
      if not instance_id:
        continue
      self._canonicalize_per_node_config_key(plugin_instance)
      raw_config = plugin_instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
      by_node = {}
      for index, node in enumerate(target_nodes or []):
        overlay = self._overlay_for_node(raw_config, node, index) if raw_config else {}
        overlay = self.deepcopy(overlay) if isinstance(overlay, dict) else {}
        overlay_env = overlay.get("ENV")
        overlay_env = self.deepcopy(overlay_env) if isinstance(overlay_env, dict) else {}

        for discovered in discovered_plugin_instances:
          if discovered.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID) != instance_id:
            continue
          runtime = discovered.get(DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE, {})
          runtime_config = runtime.get("instance_conf", {}) if isinstance(runtime, dict) else {}
          runtime_raw_config = (
            runtime_config.get(CANONICAL_PER_NODE_CONFIG_KEY)
            or runtime_config.get("perNodeConfig")
          ) if isinstance(runtime_config, dict) else None
          discovered_node = discovered.get(DEEPLOY_PLUGIN_DATA.NODE)
          if discovered_node != node and not isinstance(runtime_raw_config, dict):
            continue
          runtime_envs = []
          direct_env = runtime_config.get("ENV") if isinstance(runtime_config, dict) else None
          if discovered_node == node and isinstance(direct_env, dict):
            runtime_envs.append(direct_env)
          runtime_overlay = (
            self._overlay_for_node(runtime_raw_config, node, index)
            if isinstance(runtime_raw_config, dict) else {}
          )
          per_node_env = runtime_overlay.get("ENV") if isinstance(runtime_overlay, dict) else None
          if isinstance(per_node_env, dict):
            runtime_envs.append(per_node_env)
          for runtime_env in runtime_envs:
            for key in cert_keys:
              if isinstance(runtime_env.get(key), str):
                overlay_env[key] = runtime_env[key]

        overlay["ENV"] = overlay_env
        by_node[node] = overlay
      plugin_instance[CANONICAL_PER_NODE_CONFIG_KEY] = {"byNode": by_node}
    return inputs

  def _cockroachdb_client_hostname(self, endpoint):
    if not isinstance(endpoint, str) or not endpoint.strip():
      raise ValueError("R1DB client tunnel endpoint is missing.")
    value = endpoint.strip()
    parsed = urlsplit(value if "://" in value else f"//{value}")
    if "://" in value and parsed.scheme.lower() != "tcp":
      raise ValueError("R1DB client tunnel endpoint must use the tcp scheme.")
    if parsed.username or parsed.password:
      raise ValueError("R1DB client tunnel endpoint must not include credentials.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
      raise ValueError("R1DB client tunnel endpoint must not include a path, query, or fragment.")
    try:
      parsed.port
    except ValueError as exc:
      raise ValueError("R1DB client tunnel endpoint contains an invalid port.") from exc
    hostname = parsed.hostname
    if not hostname or "*" in hostname:
      raise ValueError("R1DB client tunnel endpoint must contain an exact hostname or IP address.")
    hostname = hostname.rstrip(".").lower()
    try:
      ipaddress.ip_address(hostname)
      return hostname
    except ValueError:
      pass
    if len(hostname) > 253:
      raise ValueError("R1DB client tunnel hostname is too long.")
    labels = hostname.split(".")
    if any(
      not label
      or len(label) > 63
      or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
      for label in labels
    ):
      raise ValueError("R1DB client tunnel endpoint contains an invalid hostname.")
    return hostname

  def _get_cockroachdb_allocation(self, inputs, required=True):
    pipeline_params = self._extract_pipeline_params(inputs)
    allocation = pipeline_params.get(COCKROACHDB_ALLOCATION_PARAM)
    if not isinstance(allocation, dict):
      if not required:
        return None, None
      raise ValueError("R1DB client tunnel allocation is missing.")
    client_tunnel = allocation.get("clientTunnel")
    if not isinstance(client_tunnel, dict):
      if not required:
        return allocation, None
      raise ValueError("R1DB client tunnel allocation is missing.")
    endpoint = client_tunnel.get("url")
    if not endpoint and not required:
      return allocation, None
    hostname = self._cockroachdb_client_hostname(endpoint)
    return allocation, hostname

  def _get_cockroachdb_regeneration_id(self, inputs):
    value = inputs.get(COCKROACHDB_CERT_REGENERATION_REQUEST_KEY)
    if value is None:
      return None
    if not isinstance(value, str) or not re.fullmatch(
      r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
      value,
      flags=re.IGNORECASE,
    ):
      raise ValueError("R1DB certificate regeneration id must be a UUIDv4 string.")
    return value.lower()

  def _get_cockroachdb_allocation_from_specs(self, deeploy_specs):
    pipeline_params = self._get_pipeline_params_from_deeploy_specs(deeploy_specs)
    allocation = pipeline_params.get(COCKROACHDB_ALLOCATION_PARAM)
    return allocation if isinstance(allocation, dict) else None

  def _cockroachdb_regeneration_intent_hash(self, inputs):
    payload = self.deepcopy(dict(inputs))
    for key in (
      *DEEPLOY_V3_HASH_EXCLUDED_KEYS, DEEPLOY_KEYS.NONCE,
      COCKROACHDB_CERT_REGENERATION_REQUEST_KEY,
      "request_id", "expected_revision", DEEPLOY_KEYS.CHAINSTORE_RESPONSE,
    ):
      payload.pop(key, None)
    pipeline_params = payload.get(DEEPLOY_KEYS.PIPELINE_PARAMS)
    allocation = (
      pipeline_params.get(COCKROACHDB_ALLOCATION_PARAM)
      if isinstance(pipeline_params, dict) else None
    )
    if isinstance(allocation, dict):
      for key in (*COCKROACHDB_CERT_LIFECYCLE_KEYS, "updatedAt"):
        allocation.pop(key, None)
    return compact_canonical_sha256(payload)

  def _prepare_cockroachdb_regeneration_lifecycle(
    self,
    inputs,
    deeploy_specs,
    applied_operation=None,
  ):
    if not self._request_has_cockroachdb_plugin(inputs):
      return None, None, False

    regeneration_id = self._get_cockroachdb_regeneration_id(inputs)
    allocation, _ = self._get_cockroachdb_allocation(
      inputs,
      required=bool(regeneration_id),
    )
    current_allocation = self._get_cockroachdb_allocation_from_specs(deeploy_specs)
    if isinstance(allocation, dict) and isinstance(current_allocation, dict):
      for key in COCKROACHDB_CERT_LIFECYCLE_KEYS:
        if key in current_allocation:
          allocation[key] = self.deepcopy(current_allocation[key])
        else:
          allocation.pop(key, None)

    if not regeneration_id:
      return None, None, False

    # The durable deployment protocol requires node-owned readiness from every
    # target; the removed plugin response flag cannot weaken this barrier.
    intent_hash = self._cockroachdb_regeneration_intent_hash(inputs)
    if applied_operation:
      applied_id, applied_intent = applied_operation
      if applied_id == regeneration_id:
        if applied_intent != intent_hash:
          raise ValueError(
            "R1DB certificate regeneration id was already applied to a different update intent."
          )
        return regeneration_id, intent_hash, True
    if isinstance(current_allocation, dict) and current_allocation.get(
      COCKROACHDB_CERT_GENERATION_ID_KEY
    ) == regeneration_id:
      current_intent = current_allocation.get(COCKROACHDB_CERT_REGENERATION_INTENT_KEY)
      if current_intent != intent_hash:
        raise ValueError(
          "R1DB certificate regeneration id was already applied to a different update intent."
        )
      return regeneration_id, intent_hash, True

    allocation[COCKROACHDB_CERT_REGENERATION_INTENT_KEY] = intent_hash
    return regeneration_id, intent_hash, False

  def _pem_private_key(self, key):
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(
      encoding=serialization.Encoding.PEM,
      format=serialization.PrivateFormat.TraditionalOpenSSL,
      encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

  def _pem_certificate(self, cert):
    from cryptography.hazmat.primitives import serialization
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

  def _cockroachdb_name(self, value):
    from cryptography.x509.oid import NameOID
    from cryptography import x509
    return x509.Name([
      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Ratio1 Deeploy"),
      x509.NameAttribute(NameOID.COMMON_NAME, value),
    ])

  def _generate_cockroachdb_cert_bundle(self, target_nodes, client_hostname=None):
    """
    Generate a temporary CA and per-node R1DB certificates.

    The CA private key is intentionally kept only in memory for this call. The
    returned payload contains the CA certificate, per-node cert/key pairs, and
    a bootstrap-only root client certificate/key for node 1.
    """
    try:
      from cryptography import x509
      from cryptography.hazmat.primitives import hashes
      from cryptography.hazmat.primitives.asymmetric import rsa
      from cryptography.x509.oid import ExtendedKeyUsageOID
    except Exception as exc:
      raise ValueError(
        "R1DB secure deployment requires the Python 'cryptography' package."
      ) from exc

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = self._cockroachdb_name("deeploy-r1db-ca")
    ca_cert = (
      x509.CertificateBuilder()
      .subject_name(ca_subject)
      .issuer_name(ca_subject)
      .public_key(ca_key.public_key())
      .serial_number(x509.random_serial_number())
      .not_valid_before(now - timedelta(minutes=5))
      .not_valid_after(now + timedelta(days=3650))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(
        x509.KeyUsage(
          digital_signature=True,
          key_cert_sign=True,
          crl_sign=True,
          key_encipherment=False,
          content_commitment=False,
          data_encipherment=False,
          key_agreement=False,
          encipher_only=False,
          decipher_only=False,
        ),
        critical=True,
      )
      .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    ca_crt = self._pem_certificate(ca_cert)

    roach_names = [f"roach{i}" for i in range(1, len(target_nodes) + 1)]
    dns_sans = [*roach_names, "localhost"]
    ip_sans = ["127.0.0.1"]
    if client_hostname:
      try:
        ipaddress.ip_address(client_hostname)
        if client_hostname not in ip_sans:
          ip_sans.append(client_hostname)
      except ValueError:
        if client_hostname not in dns_sans:
          dns_sans.append(client_hostname)

    def build_signed_cert(common_name, public_key, san_dns=None, san_ips=None, client=False, server=False):
      san_items = []
      for dns_name in san_dns or []:
        san_items.append(x509.DNSName(dns_name))
      for ip_value in san_ips or []:
        san_items.append(x509.IPAddress(ipaddress.ip_address(ip_value)))
      usages = []
      if client:
        usages.append(ExtendedKeyUsageOID.CLIENT_AUTH)
      if server:
        usages.append(ExtendedKeyUsageOID.SERVER_AUTH)
      builder = (
        x509.CertificateBuilder()
        .subject_name(self._cockroachdb_name(common_name))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
      )
      if san_items:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_items), critical=False)
      if usages:
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=False)
      return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())

    node_bundles = {}
    for index, node in enumerate(target_nodes):
      node_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
      node_cert = build_signed_cert(
        common_name="node",
        public_key=node_key.public_key(),
        san_dns=dns_sans,
        san_ips=ip_sans,
        client=True,
        server=True,
      )
      node_bundles[node] = {
        "CRDB_CA_CRT": ca_crt,
        "CRDB_NODE_CRT": self._pem_certificate(node_cert),
        "CRDB_NODE_KEY": self._pem_private_key(node_key),
      }
      if index == 0:
        root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root_cert = build_signed_cert(
          common_name="root",
          public_key=root_key.public_key(),
          client=True,
          server=False,
        )
        node_bundles[node]["CRDB_CLIENT_ROOT_CRT"] = self._pem_certificate(root_cert)
        node_bundles[node]["CRDB_CLIENT_ROOT_KEY"] = self._pem_private_key(root_key)

    return node_bundles

  def _prepare_cockroachdb_secure_config(self, inputs, target_nodes, legacy_compat_contexts=None):
    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
    if not isinstance(plugins_array, list):
      return inputs

    cockroachdb_plugins = [
      plugin_instance for plugin_instance in plugins_array
      if self._is_cockroachdb_plugin_instance(plugin_instance)
    ]
    if not cockroachdb_plugins:
      return inputs
    target_nodes = self._require_cockroachdb_min_target_nodes(target_nodes)

    regeneration_id = self._get_cockroachdb_regeneration_id(inputs)
    for plugin_instance in cockroachdb_plugins:
      self._validate_cockroachdb_per_node_auth_overlays(plugin_instance)
      self._validate_cockroachdb_auth_env(
        plugin_instance.get("ENV"),
        allow_legacy_reserved_user=self._cockroachdb_request_matches_legacy_compat_context(
          plugin_instance,
          legacy_compat_contexts,
        ),
      )
    allocation, client_hostname = self._get_cockroachdb_allocation(
      inputs,
      required=bool(regeneration_id),
    )
    managed_hostname = (
      allocation.get(COCKROACHDB_CERT_HOSTNAME_KEY)
      if isinstance(allocation, dict) else None
    )
    hostname_changed = bool(
      client_hostname
      and isinstance(managed_hostname, str)
      and managed_hostname != client_hostname
    )
    # Each instance may update the shared allocation below.
    regeneration_pending = bool(
      regeneration_id
      and allocation.get(COCKROACHDB_CERT_GENERATION_ID_KEY) != regeneration_id
    )

    for plugin_instance in cockroachdb_plugins:
      env = plugin_instance.setdefault("ENV", {})
      env["CRDB_SECURE"] = "true"

      self._canonicalize_per_node_config_key(plugin_instance)
      raw_config = plugin_instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
      existing_complete = self._cockroachdb_cert_bundle_complete(plugin_instance, target_nodes)
      must_generate = not existing_complete or hostname_changed or regeneration_pending
      cert_bundle = (
        self._generate_cockroachdb_cert_bundle(target_nodes, client_hostname)
        if must_generate else None
      )

      by_node = {}
      for index, node in enumerate(target_nodes):
        overlay = self._overlay_for_node(raw_config, node, index) if raw_config else {}
        overlay = self.deepcopy(overlay) if isinstance(overlay, dict) else {}
        overlay_env = overlay.get("ENV")
        if not isinstance(overlay_env, dict):
          overlay_env = {}
        else:
          overlay_env = self.deepcopy(overlay_env)
        if cert_bundle is not None:
          overlay_env.update(cert_bundle[node])
        overlay["ENV"] = overlay_env
        by_node[node] = overlay
      plugin_instance[CANONICAL_PER_NODE_CONFIG_KEY] = {"byNode": by_node}

      if (
        isinstance(allocation, dict)
        and client_hostname
        and (cert_bundle is not None or managed_hostname == client_hostname)
      ):
        allocation[COCKROACHDB_CERT_HOSTNAME_KEY] = client_hostname
      if isinstance(allocation, dict) and cert_bundle is not None:
        ca_crt = cert_bundle[target_nodes[0]]["CRDB_CA_CRT"]
        allocation[COCKROACHDB_CERT_CA_SHA256_KEY] = hashlib.sha256(
          ca_crt.encode("ascii")
        ).hexdigest()
      if isinstance(allocation, dict) and cert_bundle is not None:
        if regeneration_id:
          allocation[COCKROACHDB_CERT_GENERATION_ID_KEY] = regeneration_id
        else:
          allocation.pop(COCKROACHDB_CERT_GENERATION_ID_KEY, None)
          allocation.pop(COCKROACHDB_CERT_REGENERATION_INTENT_KEY, None)

    return inputs

  def _prepare_cockroachdb_secure_config_for_pipeline(self, pipeline, target_nodes):
    if not isinstance(pipeline, dict):
      return pipeline
    plugins = pipeline.get(NetMonCt.PLUGINS)
    if not isinstance(plugins, list):
      return pipeline
    target_nodes = list(target_nodes or [])
    has_cockroachdb = False
    for plugin in plugins:
      if not isinstance(plugin, dict):
        continue
      instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or plugin.get("INSTANCES")
      if not isinstance(instances, list):
        continue
      for instance in instances:
        if self._is_cockroachdb_plugin_instance(instance):
          self._validate_cockroachdb_per_node_auth_overlays(instance)
          self._validate_cockroachdb_auth_env(
            instance.get("ENV"),
            allow_legacy_reserved_user=self._cockroachdb_config_uses_legacy_compat_credentials(
              instance
            ),
          )
          has_cockroachdb = True

    if not has_cockroachdb:
      return pipeline
    target_nodes = self._require_cockroachdb_min_target_nodes(target_nodes)

    pipeline_params = pipeline.get("pipeline_params")
    allocation = (
      pipeline_params.get(COCKROACHDB_ALLOCATION_PARAM)
      if isinstance(pipeline_params, dict) else None
    )
    client_tunnel = allocation.get("clientTunnel") if isinstance(allocation, dict) else None
    client_hostname = None
    if isinstance(client_tunnel, dict) and client_tunnel.get("url"):
      client_hostname = self._cockroachdb_client_hostname(client_tunnel.get("url"))
    cert_bundle = self._generate_cockroachdb_cert_bundle(target_nodes, client_hostname)
    for plugin in plugins:
      if not isinstance(plugin, dict):
        continue
      instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or plugin.get("INSTANCES")
      if not isinstance(instances, list):
        continue
      for instance in instances:
        if not self._is_cockroachdb_plugin_instance(instance):
          continue
        env = instance.setdefault("ENV", {})
        hostnames = [
          item.strip()
          for item in str(env.get("CRDB_HOSTNAMES", "")).split(",")
          if item.strip()
        ]
        if len(hostnames) != len(target_nodes):
          raise ValueError(
            "R1DB legacy scale-up requires CRDB_HOSTNAMES to contain "
            f"{len(target_nodes)} hostnames before redeploying the cluster."
          )
        env["CRDB_SECURE"] = "true"
        env["CRDB_NODE_COUNT"] = str(len(target_nodes))
        env["CRDB_HOSTNAMES"] = ",".join(hostnames)

        self._canonicalize_per_node_config_key(instance)
        raw_config = instance.get(CANONICAL_PER_NODE_CONFIG_KEY)
        by_node = {}
        for index, node in enumerate(target_nodes):
          overlay = self._overlay_for_node(raw_config, node, index) if raw_config else {}
          overlay = self.deepcopy(overlay) if isinstance(overlay, dict) else {}
          overlay_env = overlay.get("ENV")
          if not isinstance(overlay_env, dict):
            overlay_env = {}
          else:
            overlay_env = self.deepcopy(overlay_env)
          overlay_env.update(cert_bundle[node])
          overlay["ENV"] = overlay_env
          by_node[node] = overlay
        instance[CANONICAL_PER_NODE_CONFIG_KEY] = {"byNode": by_node}
    return pipeline

  def _normalize_per_node_config(self, raw_config):
    return normalize_per_node_config(raw_config)

  def _redact_per_node_config_for_log(self, plugins):
    deepcopy = getattr(self, "deepcopy", copy.deepcopy)
    redacted = deepcopy(plugins)

    def redact(value):
      if isinstance(value, dict):
        for key, item in list(value.items()):
          if isinstance(key, str) and key.upper() in ("ENV", "DYNAMIC_ENV"):
            # Logs also receive malformed, unvalidated requests. Key heuristics
            # cannot safely identify user-selected values such as CUSTOM_VALUE.
            value[key] = {name: "***" for name in item} if isinstance(item, dict) else "***"
          elif key in PER_NODE_CONFIG_KEYS and item:
            value[key] = "***"
          elif any(
            part in re.sub(r"[^A-Z0-9]", "", str(key).upper())
            for part in SENSITIVE_LOG_KEY_PARTS
          ):
            value[key] = "***" if item else item
          else:
            redact(item)
      elif isinstance(value, list):
        for item in value:
          redact(item)

    redact(redacted)
    return redacted

  def _matches_deeploy_dauth_secret_path(self, path):
    path = [str(part) for part in path]
    if len(path) >= 2 and path[-2].upper() == "ENV" and path[-1] in CSTORE_AUTH_SECRET_ENV_KEYS:
      return True  # Per-node config accepts a case-insensitive ENV field.
    for suffix in DEEPLOY_DAUTH_SECRET_PATH_SUFFIXES:
      if len(path) < len(suffix):
        continue
      tail = path[-len(suffix):]
      if all(expected == "*" or expected == actual for expected, actual in zip(suffix, tail)):
        return True
    return False

  def _has_deeploy_dauth_secret_value(self, value):
    if isinstance(value, (dict, list)):
      return False
    if value is None or value == "":
      return False
    return value != DEEPLOY_DAUTH_SECRET_PLACEHOLDER

  def _merge_deeploy_dauth_secret_fragments(self, target, source, reject_conflicts=False):
    """Merge sparse fragments; lifecycle node copies must agree on shared paths."""
    if source is None:
      return target
    if target is None:
      return self.deepcopy(source)
    if isinstance(target, dict) and isinstance(source, dict):
      for key, value in source.items():
        target[key] = self._merge_deeploy_dauth_secret_fragments(target.get(key), value, reject_conflicts)
      return target
    if isinstance(target, list) and isinstance(source, list):
      while len(target) < len(source):
        target.append(None)
      for idx, value in enumerate(source):
        target[idx] = self._merge_deeploy_dauth_secret_fragments(target[idx], value, reject_conflicts)
      return target
    if reject_conflicts and (type(target) is not type(source) or target != source):
      raise ValueError("Node configurations contain conflicting values at a shared secret path.")
    return self.deepcopy(source)

  def _extract_and_redact_deeploy_dauth_secrets(self, payload):
    redacted = self.deepcopy(payload)
    selected_paths = set(selected_leaf_paths(redacted))

    def walk(value, path):
      if isinstance(value, dict):
        secrets = {}
        for key, item in list(value.items()):
          item_path = path + [key]
          if (
            (tuple(item_path) in selected_paths and item != DEEPLOY_DAUTH_SECRET_PLACEHOLDER)
            or (
              self._matches_deeploy_dauth_secret_path(item_path)
              and self._has_deeploy_dauth_secret_value(item)
            )
          ):
            secrets[key] = self.deepcopy(item)
            value[key] = DEEPLOY_DAUTH_SECRET_PLACEHOLDER
            continue
          child_secrets = walk(item, item_path)
          if child_secrets is not None:
            secrets[key] = child_secrets
        return secrets or None
      if isinstance(value, list):
        secrets = [None] * len(value)
        found = False
        for idx, item in enumerate(value):
          child_secrets = walk(item, path + [idx])
          if child_secrets is not None:
            secrets[idx] = child_secrets
            found = True
        return secrets if found else None
      return None

    return redacted, walk(redacted, [])

  def _redact_deeploy_dauth_secrets_for_response(self, payload, pipeline=None, normalized_plugins=None):
    request = self.deepcopy(payload)
    payload = self.deepcopy(request)
    if isinstance(payload, dict) and (
      isinstance(payload.get("plugins"), list) or payload.get("plugin_signature")
    ):
      payload = self._normalize_plugins_input(payload, preserve_legacy_instance_id=True)
      compile_request_selections(request, payload)
      payload.pop(DEEPLOY_KEYS.APP_PARAMS, None)
      instances = dict(iter_instances(pipeline))
      for idx, plugin in enumerate(payload["plugins"]):
        self._canonicalize_per_node_config_key(plugin)
        normalized = normalized_plugins[idx] if normalized_plugins is not None else plugin
        identity = (
          str(normalized.get("plugin_signature", "")).upper(),
          str(normalized.get("instance_id", normalized.get("INSTANCE_ID", ""))),
        )
        instance = instances.get(identity)
        if instance is not None and "SECRET_PATHS" in instance:
          canonicalize_selected_per_node_config(plugin, instance["SECRET_PATHS"])
          paths = []
          for path in instance["SECRET_PATHS"]:
            try:
              selected_value_paths(plugin, path)
            except ValueError:
              continue  # Backend-inherited variables need not exist in the request.
            paths.append(self.deepcopy(path))
          plugin["SECRET_PATHS"] = paths
      redacted, _ = self._extract_and_redact_deeploy_dauth_secrets(payload)
      # Use canonical selectors for redaction without changing the caller's
      # response namespace (including legacy top-level per-node aliases).
      for idx, plugin in enumerate(request.get("plugins") or []):
        canonical = redacted["plugins"][idx]
        for key in list(plugin):
          canonical_key = CANONICAL_PER_NODE_CONFIG_KEY if key in PER_NODE_CONFIG_KEYS else key
          if canonical_key in canonical:
            plugin[key] = (
              restore_per_node_response_shape(plugin[key], canonical[canonical_key])
              if key in PER_NODE_CONFIG_KEYS else self.deepcopy(canonical[canonical_key])
            )
      for key in PER_NODE_CONFIG_KEYS:
        if key in request and request[key] is not None:
          request[key] = restore_per_node_response_shape(
            request[key], redacted["plugins"][0][CANONICAL_PER_NODE_CONFIG_KEY],
          )
      request.pop(DEEPLOY_KEYS.APP_PARAMS, None)
      payload = request
    redacted, _ = self._extract_and_redact_deeploy_dauth_secrets(payload)
    return redacted

  def _extract_dauth_job_secrets_from_prepared_deploy_plan(self, prepared_deploy_plan):
    if not isinstance(prepared_deploy_plan, dict):
      return None
    node_plugins_by_addr = prepared_deploy_plan.get("node_plugins_by_addr")
    if not isinstance(node_plugins_by_addr, dict):
      return None

    merged_plugins_secrets = None
    for node, plugins in list(node_plugins_by_addr.items()):
      redacted_plugins, plugins_secrets = self._extract_and_redact_deeploy_dauth_secrets(plugins)
      node_plugins_by_addr[node] = redacted_plugins
      merged_plugins_secrets = self._merge_deeploy_dauth_secret_fragments(
        merged_plugins_secrets,
        plugins_secrets,
      )
    if merged_plugins_secrets is None:
      return None
    return {"PLUGINS": merged_plugins_secrets}

  def _get_dauth_secret_fragment_value(self, fragment, path):
    current = fragment
    for part in path:
      if isinstance(current, dict) and part in current:
        current = current[part]
      elif isinstance(current, list) and type(part) is int and 0 <= part < len(current):
        current = current[part]
      else:
        return False, None
    return True, current

  def _set_dauth_secret_fragment_value(self, fragment, path, value):
    current = fragment
    for idx, part in enumerate(path):
      is_last = idx == len(path) - 1
      next_part = None if is_last else path[idx + 1]
      if isinstance(part, int):
        while len(current) <= part:
          current.append(None)
        if is_last:
          current[part] = self.deepcopy(value)
          continue
        if current[part] is None:
          current[part] = [] if isinstance(next_part, int) else {}
        current = current[part]
      else:
        if is_last:
          current[part] = self.deepcopy(value)
          continue
        if part not in current or current[part] is None:
          current[part] = [] if isinstance(next_part, int) else {}
        current = current[part]
    return fragment

  def _iter_deeploy_dauth_placeholder_paths(self, payload):
    def walk(value, path):
      if isinstance(value, dict):
        for key, item in value.items():
          item_path = path + [key]
          if item == DEEPLOY_DAUTH_SECRET_PLACEHOLDER:
            yield item_path
          else:
            yield from walk(item, item_path)
      elif isinstance(value, list):
        for idx, item in enumerate(value):
          yield from walk(item, path + [idx])
    yield from walk(payload, [])

  def _prior_runner_storage_overlay_path(self, current, previous, relative_path):
    """Find a saved CStore ENV value at the same authorized overlay selector.

    Parameters
    ----------
    current, previous : dict
        Desired and authenticated saved configs of the same logical runner.
    relative_path : list
        Managed CStore placeholder path relative to the runner instance.

    Returns
    -------
    list
        The stored equivalent path, or the unchanged path when no match is available.

    Examples
    --------
    >>> coordinator._prior_runner_storage_overlay_path({}, {}, ["ENV", "R1EN_CSTORE_AUTH_SECRET"])  # doctest: +SKIP
    ['ENV', 'R1EN_CSTORE_AUTH_SECRET']
    """
    if relative_path[:1] != [CANONICAL_PER_NODE_CONFIG_KEY]:
      return relative_path
    raw_selector = tuple(relative_path[1:-2])
    selector = next((key for key, (path, _) in self._runner_storage_overlays(current).items()
                     if path == raw_selector), None)
    if selector is None:
      return relative_path
    previous_overlays = self._runner_storage_overlays(previous)
    candidates = [selector]
    new_targets = self._runner_storage_targets(current)
    old_targets = self._runner_storage_targets(previous)
    if selector[0] == "index" and old_targets and selector[1] < len(new_targets):
      addresses = lookup_keys(new_targets[selector[1]])
      old_index = next((old_targets.index(address) for address in addresses if address in old_targets), None)
      candidates = [("index", old_index)] if old_index is not None else []
    elif selector[0] == "node":
      # An omitted index overlay can become address-bound when its target moves in the order.
      addresses = lookup_keys(selector[1])
      new_index = next((new_targets.index(address) for address in addresses if address in new_targets), None)
      old_index = next((old_targets.index(address) for address in addresses if address in old_targets), None)
      if old_index is not None and new_index is not None and old_index != new_index:
        candidates.append(("index", old_index))
    for candidate in candidates:
      raw, overlay = self._match_runner_storage_overlay(previous_overlays, candidate)
      for env_key, env in overlay.items():
        if env_key.upper() == "ENV" and isinstance(env, dict) and relative_path[-1] in env:
          return [CANONICAL_PER_NODE_CONFIG_KEY, *raw, env_key, relative_path[-1]]
    return None  # The same raw index can now belong to another target.

  def _build_complete_dauth_job_secret_bundle(
    self,
    job_id,
    redacted_pipeline,
    new_job_secrets,
    prior_bundle=None,
    prior_pipeline=None,
    current_identity_aliases=None,
    match_prior_instance=False,
    force_edit=False,
    cockroach_slots=None,
  ):
    """Reconstruct the current secret bundle from exact placeholder paths.

    Parameters
    ----------
    job_id, redacted_pipeline, new_job_secrets, prior_bundle, prior_pipeline
      Job scope, desired masked config, new values, and authenticated previous bundle and config.
    current_identity_aliases, match_prior_instance
      Previously verified component mappings or a requirement to use the exact prior row.
    force_edit : bool, optional
      Require fresh unrelated credentials for any per-index selector that changes recipients.
    cockroach_slots : dict, optional
      Verified target address to previous address and index mapping for the managed credentials alone.

    Returns
    -------
    dict
      The complete protected bundle for this deployment.

    Examples
    --------
    >>> custodian._build_complete_dauth_job_secret_bundle(1, config, new_values)  # doctest: +SKIP
    """
    prior_job_secrets = {}
    if isinstance(prior_bundle, dict):
      candidate = prior_bundle.get("job_secrets")
      if isinstance(candidate, (dict, list)):
        prior_job_secrets = candidate
    if not isinstance(new_job_secrets, (dict, list)):
      new_job_secrets = {}

    prior_nodes = (prior_pipeline or {}).get("DEEPLOY_SPECS", {}).get("current_target_nodes", [])
    new_nodes = redacted_pipeline.get("DEEPLOY_SPECS", {}).get("current_target_nodes", [])

    saved_positions = {}  # Index the authenticated source rows once for identity-aware reconciliation.
    source = prior_pipeline if isinstance(prior_pipeline, dict) else {}
    for pi, group in enumerate(source.get("PLUGINS", source.get("plugins", []))):
      for ii, instance in enumerate(group.get("INSTANCES", group.get("instances", []))):
        identity = self._dauth_secret_path_identity(source, ["PLUGINS", pi, "INSTANCES", ii])
        saved_positions.setdefault(identity, []).append((pi, ii, instance))  # Keep ambiguous identities detectable.
    complete = {}
    unresolved = []
    for path in self._iter_deeploy_dauth_placeholder_paths(redacted_pipeline):
      found, value = self._get_dauth_secret_fragment_value(new_job_secrets, path)
      if (cockroach_slots and len(path) == 9 and path[0] == "PLUGINS" and path[2] == "INSTANCES"
          and path[4:6] == [CANONICAL_PER_NODE_CONFIG_KEY, "byNode"] and path[6] in cockroach_slots
          and path[7] == "ENV" and path[8] in COCKROACHDB_SLOT_SECRET_KEYS
          and self._is_cockroachdb_plugin_instance(redacted_pipeline["PLUGINS"][path[1]]["INSTANCES"][path[3]])):
        saved = saved_positions.get(self._dauth_secret_path_identity(redacted_pipeline, path), ())
        found, value = False, None  # The incoming secret fragment cannot reassign credentials between slots.
        if len(saved) == 1:
          pi, ii, instance = saved[0]
          node, index = cockroach_slots[path[6]]
          slot = self._cockroachdb_slot_env_sources(instance, node, index)
          if path[-1] in slot and (index == 0 or path[-1] not in COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS):
            found, value = self._get_dauth_secret_fragment_value(prior_job_secrets, ["PLUGINS", pi, "INSTANCES", ii, *slot[path[-1]][1]])
        if not found or not value or value == DEEPLOY_DAUTH_SECRET_PLACEHOLDER:
          unresolved.append("/".join(str(part) for part in path))
        else:
          self._set_dauth_secret_fragment_value(complete, path, value)
        continue  # No generic positional fallback for an unresolved managed slot.
      if not found:
        if (force_edit and len(path) >= 7 and path[4] in PER_NODE_CONFIG_KEYS and path[5] in ("byIndex", "BY_INDEX")):
          index = int(path[6])  # Selector validation established a nonnegative slot before preparation.
          if index >= min(len(prior_nodes), len(new_nodes)) or prior_nodes[index] != new_nodes[index]:
            unresolved.append("/".join(str(part) for part in path))
            continue  # Only managed slot credentials can be inherited through a changed selector.
        identity = self._dauth_secret_path_identity(redacted_pipeline, path)
        saved_identity = saved_instance_identity(identity, saved_positions, current_identity_aliases)
        prior_path = path
        if identity and len(path) >= 4 and path[0] == "PLUGINS" and path[2] == "INSTANCES":
          current_instance = redacted_pipeline["PLUGINS"][path[1]]["INSTANCES"][path[3]]
          relative_path = path[4:]
          cstore_env = (
            len(relative_path) >= 2 and str(path[-2]).upper() == "ENV" and path[-1] in CSTORE_AUTH_ENV_KEYS
          )
          mandatory_cstore = cstore_env and path[-1] in CSTORE_AUTH_SECRET_ENV_KEYS
          selected_cstore_identifier = (
            cstore_env and not mandatory_cstore and identity[0] in CONTAINERIZED_APPS_SIGNATURES
            and relative_path in current_instance.get("SECRET_PATHS", [])
          )
          has_alias = (current_identity_aliases or {}).get(identity, identity) != identity
          if match_prior_instance or mandatory_cstore or selected_cstore_identifier or has_alias:
            # Use the same exact or alias row as storage preparation and selection inheritance.
            matches = saved_positions.get(saved_identity, [])
            if len(matches) != 1:
              unresolved.append("/".join(str(part) for part in path))
              continue
            pi, ii, prior_instance = matches[0]
            if (mandatory_cstore or selected_cstore_identifier) and identity[0] in CONTAINERIZED_APPS_SIGNATURES:
              relative_path = self._prior_runner_storage_overlay_path(current_instance, prior_instance, relative_path)
            # Identifiers that were public cannot supply a selected placeholder from another saved field.
            if relative_path is None or (
              selected_cstore_identifier and relative_path not in prior_instance.get("SECRET_PATHS", [])
            ) or (
              has_alias and not self._get_dauth_secret_fragment_value(prior_instance, relative_path)[0]
            ):
              unresolved.append("/".join(str(part) for part in path))
              continue
            prior_path = ["PLUGINS", pi, "INSTANCES", ii, *relative_path]
        found, value = self._get_dauth_secret_fragment_value(prior_job_secrets, prior_path)
        if found and (
          saved_identity is None or saved_identity != self._dauth_secret_path_identity(prior_pipeline, prior_path)
          or not same_dynamic_structure(path, redacted_pipeline, prior_pipeline, prior_path=prior_path)
        ):
          found = False
      if (
        not found
        or value is None
        or value == DEEPLOY_DAUTH_SECRET_PLACEHOLDER
        or isinstance(value, (dict, list))
      ):
        unresolved.append("/".join(str(part) for part in path))
        continue
      self._set_dauth_secret_fragment_value(complete, path, value)

    if unresolved:
      raise ValueError(
        "Unresolved dAuth secret placeholder path(s): {}.".format(
          ", ".join(unresolved)
        )
      )
    return {
      "job_id": str(job_id),
      "job_secrets": complete,
    }

  def _dauth_secret_path_identity(self, pipeline, path):
    """Return the plugin identity owning a secret path."""
    if not isinstance(pipeline, dict):
      return None
    normalized_path = [str(part).upper() if not isinstance(part, int) else part for part in path]
    try:
      plugins_pos = normalized_path.index("PLUGINS")
      plugin_idx = normalized_path[plugins_pos + 1]
    except (ValueError, IndexError):
      return None
    if not isinstance(plugin_idx, int):
      return None
    plugins = pipeline.get("PLUGINS", pipeline.get("plugins"))
    if not isinstance(plugins, list) or plugin_idx >= len(plugins):
      return None
    plugin = plugins[plugin_idx]
    if not isinstance(plugin, dict):
      return None
    signature = plugin.get("SIGNATURE", plugin.get("signature"))
    if not isinstance(signature, str) or not signature:
      return None

    instance_id = None
    if "INSTANCES" in normalized_path[plugins_pos + 2:]:
      instances_pos = normalized_path.index("INSTANCES", plugins_pos + 2)
      try:
        instance_idx = normalized_path[instances_pos + 1]
      except IndexError:
        return None
      instances = plugin.get("INSTANCES", plugin.get("instances"))
      if (
        not isinstance(instance_idx, int)
        or not isinstance(instances, list)
        or instance_idx >= len(instances)
        or not isinstance(instances[instance_idx], dict)
      ):
        return None
      instance = instances[instance_idx]
      instance_id = instance.get("INSTANCE_ID", instance.get("instance_id"))
      if instance_id in [None, ""]:
        return None
    return signature.upper(), None if instance_id is None else str(instance_id)

  def _store_deeploy_dauth_job_secrets(self, job_id, job_secrets):
    if not job_secrets:
      return False
    if job_id in [None, ""]:
      raise ValueError("Cannot store dAuth secrets without job_id.")
    job_id = str(job_id)
    bundle = {
      "job_id": job_id,
      "job_secrets": self.deepcopy(job_secrets),
    }
    ok = self.chainstore_hset(
      hkey=DEEPLOY_DAUTH_JOB_SECRETS_HKEY,
      key=job_id,
      value=bundle,
      **dauth_registry_write_kwargs(self),
    )
    if not ok:
      raise ValueError(f"Failed to store dAuth secrets for job {job_id}.")
    return True

  def _iter_per_node_configs(self, plugins):
    for plugin in plugins or []:
      instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
      for instance in instances:
        if not isinstance(instance, dict):
          continue
        for key in PER_NODE_CONFIG_KEYS:
          if key in instance:
            yield instance[key]

  def _validate_per_node_config_selectors(self, plugins, nodes):
    return validate_per_node_selectors(self._iter_per_node_configs(plugins), nodes)

  def _overlay_for_node(self, raw_config, node_addr, node_index):
    return per_node_overlay_for_node(raw_config, node_addr, node_index, copy_fn=self.deepcopy)

  def _materialize_plugins_for_node(self, plugins, node_addr, node_index=None):
    materialized = self.deepcopy(plugins)
    for plugin in materialized:
      instances = plugin.get(ct.CONFIG_PLUGIN.K_INSTANCES) or []
      for instance in instances:
        if not isinstance(instance, dict):
          continue
        targets = self._runner_storage_targets(instance)
        index = node_index if node_index is not None else next(
          (targets.index(address) for address in lookup_keys(node_addr) if address in targets), None,
        )
        secret_paths = (
          materialized_selections(instance, node_addr, index)
          if "SECRET_PATHS" in instance else None
        )
        raw_config = self._pop_per_node_config(instance)
        overlay = self._overlay_for_node(raw_config, node_addr, index)
        if overlay:
          merged = deep_merge_config(instance, overlay, copy_fn=self.deepcopy)
          instance.clear()
          instance.update(merged)
        if secret_paths is not None:
          instance["SECRET_PATHS"] = secret_paths
    return materialized

  def _prepare_node_runner_semaphore_waits(self, pipeline, node):
    """Validate the actual target graph and replace synthetic waits with local waits.

    Parameters
    ----------
    pipeline : dict
        Desired target config with inherited owner settings and canonical plugin identities.
    node : str
        Target address, as recorded by the deployment planner.

    Returns
    -------
    None
        Update only generated wait metadata and reject incompatible runner preferences.

    Examples
    --------
    >>> coordinator._prepare_node_runner_semaphore_waits({"PLUGINS": []}, "node")  # doctest: +SKIP
    """
    rows = dict(iter_instances(pipeline))
    if not any(signature in CONTAINERIZED_APPS_SIGNATURES for signature, _ in rows):
      return  # The security contract leaves native-only pipelines on their existing wait behavior.
    for row in rows.values():
      if DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS in row:
        # Separate real authored waits from an older coordinator's generated union.
        explicit = explicit_semaphore_wait_keys(row)
        row[DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS] = explicit
        # Native fallback remains an actual wait when no shmem reference drives that row.
        row[GENERATED_SEMAPHORE_WAITS] = [
          key for key in row.get(GENERATED_SEMAPHORE_WAITS, []) if key in explicit
        ]
    plugins = pipeline.get("PLUGINS", pipeline.get("plugins", [])) or []
    materialized = self._materialize_plugins_for_node(plugins, node_addr=node)
    effective_rows = dict(iter_instances({"PLUGINS": materialized}))
    participants = semaphore_network_participants(materialized)
    provider_keys = [row[DEEPLOY_RUNTIME_KEYS.SEMAPHORE] for row in effective_rows.values()
                     if row.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORE)]
    for identity, effective in effective_rows.items():
      signature, instance_id = identity
      if signature in CONTAINERIZED_APPS_SIGNATURES:
        try:
          edge_networking_enabled(effective, semaphore_required=identity in participants)
        except ValueError as exc:
          raise ValueError(f"{signature}/{instance_id} on target '{node}': {exc}") from exc
      raw = rows[identity]
      authored = raw.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS, [])
      waits = semaphore_wait_keys(effective, provider_keys)
      if waits or DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS in raw:
        # Native plugins still consume ordinary Core wait keys. Label only synthetic additions.
        raw[DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS] = waits
        raw[GENERATED_SEMAPHORE_WAITS] = sorted(
          (set(waits) - set(authored)) | set(raw.get(GENERATED_SEMAPHORE_WAITS, [])),
        )

  def _validate_materialized_plugins_for_node(self, plugins, node_addr=None):
    self._validate_dynamic_env_config(plugins)
    self._validate_final_emitted_semaphore_keys(plugins)
    validation_index = 0
    for plugin in plugins or []:
      signature = plugin.get(self.ct.CONFIG_PLUGIN.K_SIGNATURE)
      self._check_plugin_signature(signature)
      instances = plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
      if not isinstance(instances, list):
        raise ValueError("Prepared plugin INSTANCES must be a list.")
      for instance in instances:
        if not isinstance(instance, dict):
          raise ValueError("Prepared plugin instance must be a dictionary.")
        self._validate_plugin_instance_for_signature(
          signature=signature,
          plugin_instance=instance,
          index=validation_index,
        )
        validation_index += 1
    return True

  def _ordered_nodes_for_per_node_config(self, nodes):
    """Deduplicate the explicit full target list without restoring historical nodes."""
    return list(dict.fromkeys(nodes or []))

  @staticmethod
  def _validate_plugin_name(plugin_name):
    """
    Validate that a plugin_name contains only safe characters for use in
    semaphore keys. Allowed: letters, digits, hyphens, underscores.

    Raises
    ------
    ValueError
      If plugin_name contains invalid characters.
    """
    import re
    if not re.fullmatch(r'[a-zA-Z0-9_-]+', plugin_name):
      raise ValueError(
        "Invalid plugin_name '{}'. Only letters, digits, hyphens and underscores are allowed.".format(plugin_name)
      )

  def _validate_plugin_names(self, plugins):
    """
    Validate all plugin_name values across prepared plugins for charset
    and uniqueness.

    Parameters
    ----------
    plugins : list
      Prepared plugins payload with INSTANCES.

    Raises
    ------
    ValueError
      If a plugin_name has invalid characters or is duplicated.
    """
    used_names = set()
    for plugin in plugins:
      for instance in plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []:
        if not isinstance(instance, dict):
          continue
        pname = instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
        if not pname:
          continue
        self._validate_plugin_name(pname)
        if pname in used_names:
          raise ValueError(
            "Duplicate plugin_name '{}'. Each plugin must have a unique name.".format(pname)
          )
        used_names.add(pname)

  def _validate_runtime_key_shapes(self, instance):
    sem = instance.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORE)
    if sem is not None and (not isinstance(sem, str) or not sem.strip()):
      raise ValueError("SEMAPHORE, when present, must be a non-empty string.")

    semaphored_keys = instance.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS)
    if semaphored_keys is not None:
      if not isinstance(semaphored_keys, list):
        raise ValueError("SEMAPHORED_KEYS, when present, must be a list of non-empty strings.")
      for key in semaphored_keys:
        if not isinstance(key, str) or not key.strip():
          raise ValueError("SEMAPHORED_KEYS, when present, must be a list of non-empty strings.")

  def _validate_plugin_runtime_keys(self, plugins):
    """
    Validate runtime metadata before shmem resolution/autowire.

    Named instances can carry stale SEMAPHORE runtime metadata from a previous
    deployment. That metadata is rewritten later from app_id + plugin_name, so
    duplicate inbound SEMAPHORE values on named instances are not final yet.

    Unnamed instances have no logical name to recompute from. Their SEMAPHORE
    values are explicit provider namespaces and must be unique before any
    dispatch path can continue.
    """
    self._validate_plugin_names(plugins)
    self._validate_dynamic_env_config(plugins)
    used_semaphores = {}
    for plugin in plugins:
      for instance in plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []:
        if not isinstance(instance, dict):
          continue
        self._validate_runtime_key_shapes(instance)
        if instance.get(DEEPLOY_KEYS.PLUGIN_NAME):
          continue
        sem = instance.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORE)
        if sem is None:
          continue
        sem = str(sem)
        if not sem:
          continue
        provider_id = (
          instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
          or instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
          or sem
        )
        if sem in used_semaphores:
          raise ValueError(
            "Duplicate semaphore key '{}'. Provider '{}' already uses this key.".format(
              sem,
              used_semaphores[sem],
            )
          )
        used_semaphores[sem] = provider_id

  def _validate_final_emitted_semaphore_keys(self, plugins):
    """
    Validate final SEMAPHORE values after shmem resolution/autowire.

    At this point named providers have had stale runtime values replaced with
    current derived keys, so any duplicate SEMAPHORE value is a real deployment
    collision and must fail before node payload assembly.
    """
    self._validate_plugin_names(plugins)
    used_semaphores = {}
    for plugin in plugins:
      for instance in plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []:
        if not isinstance(instance, dict):
          continue
        self._validate_runtime_key_shapes(instance)
        sem = instance.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORE)
        if sem is None:
          continue
        sem = str(sem)
        if not sem:
          continue
        provider_id = (
          instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
          or instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
          or sem
        )
        if sem in used_semaphores:
          raise ValueError(
            "Duplicate final semaphore key '{}'. Provider '{}' already emits this key.".format(
              sem,
              used_semaphores[sem],
            )
          )
        used_semaphores[sem] = provider_id

  def _resolve_shmem_in_plugins(self, plugins, app_id):
    """
    Resolve shmem-type DYNAMIC_ENV entries inline using plugin names or existing semaphore keys.

    For each named instance: recomputes SEMAPHORE from app_id + plugin_name.
    For each shmem path: resolves path[0] from either plugin_name or a known semaphore key.
    For each consumer: rebuilds SEMAPHORED_KEYS from referenced semaphore keys.

    Parameters
    ----------
    plugins : list
      Prepared plugins payload. Instances can include plugin_name for shmem resolution.
    app_id : str
      Application identifier used to namespace semaphore keys.

    Returns
    -------
    list
      Modified plugins with shmem references resolved.
    """
    self._validate_dynamic_env_config(plugins)
    # Build provider lookup tables. We allow plugin names, current derived
    # semaphore keys, explicit unnamed semaphore keys, and stale inbound aliases
    # carried by named providers.
    # For named instances, SEMAPHORE is always derived from app_id + plugin_name.
    name_to_key = {}
    canonical_key_to_name = {}
    stale_alias_to_names = {}
    explicit_key_to_provider = {}
    used_names = set()
    normalized_app_id = app_id.strip() if isinstance(app_id, str) else None

    def add_stale_alias(alias, provider_name):
      if alias is None:
        return
      alias = str(alias)
      if not alias:
        return
      stale_alias_to_names.setdefault(alias, set()).add(provider_name)

    def resolve_provider_key(provider_name):
      target_keys = set()
      provider_labels = set()

      if provider_name in name_to_key:
        provider_labels.add(provider_name)
        target_keys.add(name_to_key[provider_name])

      if provider_name in canonical_key_to_name:
        mapped_name = canonical_key_to_name.get(provider_name)
        provider_labels.add(mapped_name)
        target_keys.add(name_to_key.get(mapped_name, provider_name))

      for mapped_name in stale_alias_to_names.get(provider_name, set()):
        provider_labels.add(mapped_name)
        target_keys.add(name_to_key.get(mapped_name, provider_name))

      if provider_name in explicit_key_to_provider:
        provider_labels.add(explicit_key_to_provider[provider_name])
        target_keys.add(provider_name)

      if len(target_keys) > 1:
        raise ValueError(
          "DYNAMIC_ENV shmem references ambiguous semaphore key '{}'. "
          "It matches providers: {}. Use plugin_name instead.".format(
            provider_name,
            sorted(provider_labels),
          )
        )

      if target_keys:
        return next(iter(target_keys))

      return None

    for plugin in plugins:
      for instance in plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []:
        if not isinstance(instance, dict):
          continue

        pname = instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
        sem = instance.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORE)
        sem = str(sem) if sem is not None else None

        if pname:
          self._validate_plugin_name(pname)
          if pname in used_names:
            raise ValueError(
              "Duplicate plugin_name '{}'. Each plugin must have a unique name.".format(pname)
            )
          used_names.add(pname)

        if pname:
          sem_key = "{}__{}".format(normalized_app_id, pname) if normalized_app_id else pname
          instance[DEEPLOY_RUNTIME_KEYS.SEMAPHORE] = sem_key
          name_to_key[pname] = sem_key

          existing_name = canonical_key_to_name.get(sem_key)
          if existing_name is not None and existing_name != pname:
            raise ValueError(
              "Duplicate semaphore key '{}'. plugin_name '{}' and '{}' resolve to the same key.".format(
                sem_key,
                existing_name,
                pname,
              )
            )
          canonical_key_to_name[sem_key] = pname

          if sem:
            add_stale_alias(sem, pname)

        elif sem:
          provider_id = instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID) or sem
          if sem in explicit_key_to_provider:
            existing_name = explicit_key_to_provider.get(sem)
            raise ValueError(
              "Duplicate semaphore key '{}'. Unresolved provider key '{}' already maps to '{}'.".format(
                sem,
                sem,
                existing_name,
              )
            )
          explicit_key_to_provider[sem] = provider_id

    def resolve_dynamic_env(container):
      # Overlay config keys are normalized before worker materialization.
      dynamic_env = next((value for key, value in container.items() if key.upper() == DEEPLOY_RUNTIME_KEYS.DYNAMIC_ENV), None)
      if not isinstance(dynamic_env, dict):
        return []

      providers = []
      for var_name, entries in dynamic_env.items():
        for entry in entries:
          if not self._is_shmem_dynamic_env_entry(entry):
            continue
          path = entry.get(DEEPLOY_DYNAMIC_ENV_KEYS.PATH)
          provider_name, target_key = self._validate_dynamic_env_shmem_path(path, var_name)
          sem_key = resolve_provider_key(provider_name)
          if sem_key is None:
            available = sorted(
              set(name_to_key) | set(canonical_key_to_name) | set(stale_alias_to_names) | set(explicit_key_to_provider)
            )
            raise ValueError(
              f"DYNAMIC_ENV shmem references unknown plugin '{provider_name}'. Available providers: {available}"
            )
          entry[DEEPLOY_DYNAMIC_ENV_KEYS.PATH] = [sem_key, target_key]
          providers.append(sem_key)
      return providers

    provider_keys = [*name_to_key.values(), *explicit_key_to_provider]
    has_shmem = self._has_shmem_dynamic_env(plugins)
    mixed_with_runners = any(str(group["SIGNATURE"]).upper() in CONTAINERIZED_APPS_SIGNATURES for group in plugins)
    for _, instance in iter_instances({"PLUGINS": plugins}):
      # Read saved wait provenance before rewriting aliases or shmem paths.
      authored = set()
      for key in explicit_semaphore_wait_keys(instance):
        resolved = resolve_provider_key(key)
        if resolved or not has_shmem or GENERATED_SEMAPHORE_WAITS in instance:
          authored.add(resolved or key)
      resolve_dynamic_env(instance)
      overlay_waits = []
      for overlay in self._iter_per_node_dynamic_env_containers(
        next((instance[key] for key in PER_NODE_CONFIG_KEYS if key in instance), None),
      ):
        overlay_waits.extend(resolve_dynamic_env(overlay))  # Resolve in the original selector map.
      instance.pop(DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS, None)
      if authored:
        instance[DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS] = sorted(authored)
      instance[GENERATED_SEMAPHORE_WAITS] = []  # Coarser legacy overlay waits must never become explicit.
      # Base waits still work for consumers of this pure preparation path. Final planning refreshes them per target.
      waits = semaphore_wait_keys(instance, provider_keys)
      if not mixed_with_runners:
        waits = sorted(set(waits) | set(overlay_waits))  # Preserve the existing native-only wait list.
      if waits:
        instance[DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS] = waits
        instance[GENERATED_SEMAPHORE_WAITS] = sorted(set(waits) - authored)
      elif not authored:
        instance.pop(GENERATED_SEMAPHORE_WAITS, None)

    return plugins

  def _resolve_deployment_semaphore_wiring(self, plugins, app_id, job_app_type):
    """Canonicalize explicit dependencies before applying the ordinary Native fallback.

    Parameters
    ----------
    plugins : list
        Desired plugin groups with unmaterialized selector maps.
    app_id : str
        Pipeline identifier used by derived semaphore names.
    job_app_type : str
        Validated deployment type used to decide whether to autowire.

    Returns
    -------
    list
        Plugin groups with resolvable aliases and legacy fallback waits.

    Examples
    --------
    >>> coordinator._resolve_deployment_semaphore_wiring([], "app", "native")  # doctest: +SKIP
    []
    """
    rows = (row for _, row in iter_instances({"PLUGINS": plugins}))
    if self._has_shmem_dynamic_env(plugins) or any(row.get(DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS) for row in rows):
      plugins = self._resolve_shmem_in_plugins(plugins, app_id)
      if semaphore_network_participants(plugins):
        return plugins  # A real authored relationship supersedes the default pairing.
    return self._autowire_native_container_semaphore(app_id, plugins, job_app_type)

  def _validate_dependency_tree(self, inputs):
    """
    Validate dependency_tree from inputs for circular dependencies.
    Raises ValueError if a cycle is detected.
    """
    dep_tree = inputs.get(DEEPLOY_KEYS.DEPENDENCY_TREE)
    if not dep_tree or not isinstance(dep_tree, list):
      return

    # Validate structure
    for edge in dep_tree:
      if not isinstance(edge, (list, tuple)) or len(edge) != 2:
        raise ValueError(
          f"{DEEPLOY_ERRORS.DEPENDENCY_TREE1}: Invalid dependency_tree entry: {edge}. Each entry must be a [from, to] pair."
        )

    # DFS cycle detection
    graph = {}
    for from_node, to_node in dep_tree:
      if from_node not in graph:
        graph[from_node] = []
      graph[from_node].append(to_node)

    WHITE, GRAY, BLACK = 0, 1, 2
    color = {node: WHITE for node in graph}

    def dfs(node):
      color[node] = GRAY
      for neighbor in graph.get(node, []):
        if neighbor not in color:
          color[neighbor] = WHITE
        c = color[neighbor]
        if c == GRAY:
          return True
        if c == WHITE and dfs(neighbor):
          return True
      color[node] = BLACK
      return False

    for node in list(graph.keys()):
      if color.get(node, WHITE) == WHITE:
        if dfs(node):
          raise ValueError(
            f"{DEEPLOY_ERRORS.DEPENDENCY_TREE2}: Circular dependency detected in dependency_tree."
          )
    return

  def _autowire_native_container_semaphore(self, app_id, plugins, job_app_type):
    """
    Auto-configure semaphore settings for a native job that has one native plugin
    and one containerized plugin (CONTAINER_APP_RUNNER or WORKER_APP_RUNNER).

    The native plugin acts as the orchestrator — it receives a SEMAPHORE key so that
    containerized plugins can wait for it to be ready. Each containerized plugin
    instance receives SEMAPHORED_KEYS containing all native semaphore keys.

    This is only meant for the simple native + CAR/WAR pattern. When the user
    provides explicit shmem DYNAMIC_ENV references, this autowiring is skipped
    and the user's explicit dependency tree takes precedence. Inbound SEMAPHORE
    / SEMAPHORED_KEYS values are treated as runtime metadata and replaced with
    values derived for the current app.

    Skips autowiring when:
    - job_app_type is not NATIVE
    - Fewer than 2 signature groups (need both a native and a containerized group)
    - Explicit shmem DYNAMIC_ENV entries detected (user-defined dependency tree)

    Parameters
    ----------
    app_id : str
      Application identifier used to build deterministic semaphore keys.
    plugins : list
      Prepared plugins payload (one entry per signature group, each with INSTANCES).
    job_app_type : str
      Detected job application type.

    Returns
    -------
    list
      Original plugins list, augmented with semaphore wiring when applicable.
    """
    try:
      if job_app_type != JOB_APP_TYPES.NATIVE:
        return plugins
      # end if

      if not isinstance(plugins, list) or len(plugins) < 2:
        return plugins
      # end if

      # Skip autowiring if explicit shmem references are present
      if self._has_shmem_dynamic_env(plugins):
        self.Pd("Skipping semaphore autowire; explicit shmem references detected.")
        return plugins
      # end if

      # Collect all native and container plugins
      native_plugins = []
      container_plugins = []

      for plugin in plugins:
        signature = plugin.get(self.ct.CONFIG_PLUGIN.K_SIGNATURE)
        if not signature:
          continue
        # end if
        normalized_signature = str(signature).upper()
        if normalized_signature in CONTAINERIZED_APPS_SIGNATURES:
          container_plugins.append(plugin)
        else:
          native_plugins.append(plugin)
        # end if
      # end for plugin

      if not container_plugins or not native_plugins:
        return plugins
      # end if

      # Set SEMAPHORE on all native instances
      semaphore_keys = []
      for native_plugin in native_plugins:
        native_instances = native_plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
        if not isinstance(native_instances, list):
          continue
        # end if
        for instance in native_instances:
          if not isinstance(instance, dict):
            continue
          # end if
          instance.pop(DEEPLOY_RUNTIME_KEYS.SEMAPHORE, None)
          instance.pop(DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS, None)
          instance.pop(GENERATED_SEMAPHORE_WAITS, None)
          instance_id = instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
          if not instance_id:
            continue
          # end if
          plugin_name = instance.get(DEEPLOY_KEYS.PLUGIN_NAME)
          if plugin_name:
            self._validate_plugin_name(plugin_name)
          semaphore_key = "{}__{}".format(app_id, plugin_name) if plugin_name else self.sanitize_name("{}__{}".format(app_id, instance_id))
          instance[DEEPLOY_RUNTIME_KEYS.SEMAPHORE] = semaphore_key
          semaphore_keys.append(semaphore_key)
        # end for instance
      # end for native_plugin

      if not semaphore_keys:
        return plugins
      # end if

      # Set SEMAPHORED_KEYS on all container instances
      for container_plugin in container_plugins:
        container_instances = container_plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES) or []
        if not isinstance(container_instances, list):
          continue
        # end if
        for instance in container_instances:
          if not isinstance(instance, dict):
            continue
          # end if
          instance.pop(DEEPLOY_RUNTIME_KEYS.SEMAPHORE, None)
          instance.pop(DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS, None)
          instance[DEEPLOY_RUNTIME_KEYS.SEMAPHORED_KEYS] = list(semaphore_keys)
          instance[GENERATED_SEMAPHORE_WAITS] = list(semaphore_keys)  # Recompute fallback after a signed edit.
        # end for instance
      # end for container_plugin

      return plugins
    except Exception as exc:
      self.Pd(f"Failed to autowire semaphore for native/container pair: {exc}", color='y')
      return plugins

  def deeploy_prepare_single_plugin_instance(self, inputs):
    """
    Prepare the a single plugin instance for the pipeline creation.
    """
    instance_id = self._generate_plugin_instance_id(signature=inputs.plugin_signature)
    app_params = self.deepcopy(inputs.app_params)
    self._apply_request_per_node_config_to_payload(inputs, app_params)
    plugin = {
      self.ct.CONFIG_PLUGIN.K_SIGNATURE : inputs.plugin_signature,
      self.ct.CONFIG_PLUGIN.K_INSTANCES : [
        {
          self.ct.CONFIG_INSTANCE.K_INSTANCE_ID : instance_id,
          **app_params
        }
      ]
    }
    self._canonicalize_per_node_config_key(plugin[self.ct.CONFIG_PLUGIN.K_INSTANCES][0])
    return plugin

  def deeploy_prepare_single_plugin_instance_update(self, inputs, instance_id, plugin_signature=None, plugin_config=None, fallback_instance=None):
    """
    Prepare the a single plugin instance for the pipeline creation.
    """
    signature = plugin_signature

    if not signature and plugin_config:
      signature = (
        plugin_config.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
        or plugin_config.get("signature")
      )

    if not signature:
      try:
        signature = inputs.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE, None)
      except Exception:
        signature = None

    if not signature and hasattr(inputs, DEEPLOY_KEYS.PLUGIN_SIGNATURE):
      signature = getattr(inputs, DEEPLOY_KEYS.PLUGIN_SIGNATURE)

    if not signature and fallback_instance and isinstance(fallback_instance, dict):
      signature = (
        fallback_instance.get(self.ct.CONFIG_PLUGIN.K_SIGNATURE)
        or fallback_instance.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)
        or fallback_instance.get("signature")
      )

    if not signature:
      raise ValueError(
        f"{DEEPLOY_ERRORS.REQUEST7}. 'plugin_signature' not provided for update."
      )

    if not instance_id:
      instance_id = self._generate_plugin_instance_id(signature=signature)

    instance_payload = {}

    if plugin_config:
      config_copy = self.deepcopy(plugin_config)
      config_copy.pop(DEEPLOY_KEYS.PLUGIN_SIGNATURE, None)
      config_copy.pop("signature", None)
      instance_payload = config_copy
    else:
      app_params = None
      try:
        app_params = inputs.get(DEEPLOY_KEYS.APP_PARAMS, None)
      except Exception:
        app_params = None

      if not app_params and hasattr(inputs, DEEPLOY_KEYS.APP_PARAMS):
        app_params = getattr(inputs, DEEPLOY_KEYS.APP_PARAMS)

      if app_params and isinstance(app_params, dict):
        instance_payload = self.deepcopy(app_params)
      elif fallback_instance and isinstance(fallback_instance, dict):
        instance_conf = fallback_instance.get("instance_conf")
        if instance_conf and isinstance(instance_conf, dict):
          instance_payload = self.deepcopy(instance_conf)
          instance_payload.pop(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID, None)
          instance_payload.pop(DEEPLOY_KEYS.PLUGIN_SIGNATURE, None)
          instance_payload.pop("signature", None)
        else:
          instance_payload = {}
      else:
        instance_payload = {}

      self._apply_request_per_node_config_to_payload(inputs, instance_payload)

    plugin = {
      self.ct.CONFIG_PLUGIN.K_SIGNATURE: signature,
      self.ct.CONFIG_PLUGIN.K_INSTANCES: [
        {
          self.ct.CONFIG_INSTANCE.K_INSTANCE_ID: instance_id,
          **instance_payload
        }
      ]
    }
    self._canonicalize_per_node_config_key(plugin[self.ct.CONFIG_PLUGIN.K_INSTANCES][0])
    return plugin

  def _generate_plugin_instance_id(self, signature: str):
    """
    Generate a unique plugin instance ID based on the plugin signature.
    """
    # 20 chars unique id using self.uuid() (inherited from utils)
    instance_id = signature.upper()[:13] + '_' + self.uuid(6)
    return instance_id

  def _generate_chainstore_response_key(self, instance_id: str):
    """
    Generate a unique chainstore response key based on the plugin instance ID.
    """
    response_key = instance_id + '_' + self.uuid(8)
    return response_key

  def deeploy_prepare_plugins(self, inputs, app_id=None):
    """
    Prepare the plugins for the pipeline creation.
    Converts simplified plugins array format to node-expected format with grouped instances.

    Args:
        inputs: Request inputs containing plugins array (simplified format) or legacy plugin_signature
        app_id: Optional application identifier for shmem resolution.

    Input Format (simplified):
        plugins: [
          {"signature": "PLUGIN_A", "param1": "val1"},
          {"signature": "PLUGIN_B", "param2": "val2"},
          {"signature": "PLUGIN_A", "param1": "val3"}  # another instance
        ]

    Returns:
        list: List of prepared plugins in node format:
          [
            {
              "SIGNATURE": "PLUGIN_A",
              "INSTANCES": [
                {"INSTANCE_ID": "PLUGIN_A_abc123", "param1": "val1"},
                {"INSTANCE_ID": "PLUGIN_A_def456", "param1": "val3"}
              ]
            },
            {
              "SIGNATURE": "PLUGIN_B",
              "INSTANCES": [
                {"INSTANCE_ID": "PLUGIN_B_xyz789", "param2": "val2"}
              ]
            }
          ]
    """
    # Check if using new plugins array format
    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)

    if plugins_array and isinstance(plugins_array, list):
      request_key, _request_config = self._get_request_per_node_config(inputs)
      if request_key is not None:
        raise ValueError(
          "Top-level perNodeConfig is only supported for legacy single-plugin requests; "
          "put PER_NODE_CONFIG inside the target plugin when using plugins[]."
        )
      # Group plugin instances by signature
      plugins_by_signature = {}

      used_instance_ids = set()

      for plugin_instance in plugins_array:
        signature = plugin_instance.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE)

        # Extract instance config (everything except metadata keys)
        # Note: plugin_name is intentionally kept so it can be recovered during job editing
        instance_config = {
          k: v for k, v in plugin_instance.items()
          if k not in {
            DEEPLOY_KEYS.PLUGIN_SIGNATURE,
            DEEPLOY_KEYS.PLUGIN_INSTANCE_ID,
            self.ct.CONFIG_INSTANCE.K_INSTANCE_ID,
            "signature",
            "instance_id",
          }
        }

        instance_id = (
          plugin_instance.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
          or plugin_instance.get("instance_id")
          or plugin_instance.get(self.ct.CONFIG_INSTANCE.K_INSTANCE_ID)
        )
        if instance_id:
          instance_id = str(instance_id)
        if not instance_id or instance_id in used_instance_ids:
          instance_id = self._generate_plugin_instance_id(signature=signature)
        used_instance_ids.add(instance_id)

        # Prepare instance with INSTANCE_ID
        prepared_instance = {
          self.ct.CONFIG_INSTANCE.K_INSTANCE_ID: instance_id,
          **instance_config
        }
        self._canonicalize_per_node_config_key(prepared_instance)

        # Group by signature
        if signature not in plugins_by_signature:
          plugins_by_signature[signature] = []
        plugins_by_signature[signature].append(prepared_instance)

      # Convert grouped dict to list format
      prepared_plugins = []
      for signature, instances in plugins_by_signature.items():
        prepared_plugin = {
          self.ct.CONFIG_PLUGIN.K_SIGNATURE: signature,
          self.ct.CONFIG_PLUGIN.K_INSTANCES: instances
        }
        prepared_plugins.append(prepared_plugin)

      # Validate runtime names and semaphore keys independent of shmem consumers.
      self._validate_plugin_runtime_keys(prepared_plugins)

      if app_id and self._has_shmem_dynamic_env(prepared_plugins):
        prepared_plugins = self._resolve_shmem_in_plugins(prepared_plugins, app_id)
        self._validate_final_emitted_semaphore_keys(prepared_plugins)

      return prepared_plugins

    # Legacy single-plugin format - use existing method
    plugin = self.deeploy_prepare_single_plugin_instance(inputs)
    plugins = [plugin]
    return plugins

  def check_and_deploy_pipelines(
      self, owner, inputs, app_id,
      app_alias, app_type,
      update_nodes, new_nodes,
      discovered_plugin_instances=[],
      dct_deeploy_specs=None, job_app_type=None,
      dct_deeploy_specs_create=None,
      prepared_create_deploy_plan=None,
      prepared_pipeline_configs=None,
      skip_create_response_key_reset=False,
      wait_for_responses=True,
      cockroachdb_legacy_compat_contexts=None,
      dispatch_state=None,
  ):
    """
    Validate the inputs and deploy the pipeline on the target nodes.

    Parameters
    ----------
    owner : str
        Escrow owner address.
    inputs : dict-like
        Normalized request inputs.
    app_id : str
        Application identifier.
    app_alias : str
        Application alias for display.
    app_type : str
        Pipeline type (capture type).
    update_nodes : list[str]
        Nodes that should receive update operations.
    new_nodes : list[str]
        Nodes that should receive create operations.
    discovered_plugin_instances : list, optional
        Discovered plugin instances used for update operations.
    dct_deeploy_specs : dict, optional
        Deeploy specs used for update operations.
    job_app_type : str, optional
        Detected or provided job app type.
    dct_deeploy_specs_create : dict, optional
        Deeploy specs used for create operations.
    prepared_create_deploy_plan : dict, optional
        Prevalidated create payload to dispatch without rebuilding generated
        response keys.
    skip_create_response_key_reset : bool, optional
        When True, the caller already reset the plan response keys.
    wait_for_responses : bool, optional
        When True, block until responses are collected or timeout.

    Returns
    -------
    tuple
        (dct_status, str_status, response_keys)
    """
    # Phase 1: Check if nodes are available

    if len(update_nodes) == 0 and len(new_nodes) == 0:
      msg = f"{DEEPLOY_ERRORS.NODES2}: No valid nodes provided"
      raise ValueError(msg)

    # Phase 2: Launch the pipeline on each node and set CSTORE `response_key`` for the "callback" action
    response_keys = {}
    pipeline_to_persist = None
    if len(update_nodes) > 0:
      update_response_keys, update_pipeline_to_persist = self.__update_pipeline_on_nodes(
        update_nodes, inputs, app_id, app_alias, app_type,
        owner, discovered_plugin_instances, dct_deeploy_specs,
        job_app_type=job_app_type,
        cockroachdb_legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
      )
      response_keys.update(update_response_keys)
      if update_pipeline_to_persist is not None:
        pipeline_to_persist = update_pipeline_to_persist
    if len(new_nodes) > 0:
      new_response_keys, created_pipeline_to_persist = self.__create_pipeline_on_nodes(
        new_nodes, inputs, app_id, app_alias, app_type, owner,
        job_app_type=job_app_type,
        dct_deeploy_specs=dct_deeploy_specs_create,
        prepared_deploy_plan=prepared_create_deploy_plan,
        prepared_pipeline_configs=prepared_pipeline_configs,
        skip_response_key_reset=skip_create_response_key_reset,
        dispatch_state=dispatch_state,
      )
      response_keys.update(new_response_keys)
      if created_pipeline_to_persist is not None:
        pipeline_to_persist = created_pipeline_to_persist

    # Phase 3: Wait until all the responses are received via CSTORE and compose status response
    if wait_for_responses:
      dct_status, str_status = self._get_pipeline_responses(response_keys, 300)
    else:
      dct_status, str_status = {}, DEEPLOY_STATUS.PENDING

    self.P(f"Pipeline responses: str_status = {str_status} | dct_status =\n {self.json_dumps(dct_status, indent=2)}")

    # if pipelines to not use CHAINSTORE_RESPONSE, we can assume nodes reveived the command (BLIND) - to be modified in native plugins
    # else we consider all good if str_status is SUCCESS

    return dct_status, str_status, response_keys, pipeline_to_persist

  def scale_up_job(self, new_nodes, update_nodes, job_id, owner, running_apps_for_job, wait_for_responses=True):
    """
    Scale up the job workers.
    """

    base_pipeline = self.get_job_base_pipeline_from_r1fs(
      job_id,
      owner=owner,
      expected_nodes=update_nodes,
      running_apps_for_job=running_apps_for_job,
    )
    generated_instance_identity_aliases = {}
    create_pipelines, update_pipelines, chainstore_response_keys = (
      self.prepare_create_update_pipelines(base_pipeline,
                                            new_nodes,
                                            update_nodes,
                                            running_apps_for_job,
                                            generated_instance_identity_aliases=(
                                              generated_instance_identity_aliases
                                            )))

    prepared_create_configs = self._build_scale_up_create_pipeline_configs(
      create_pipelines=create_pipelines,
      owner=owner,
    )
    prepared_create_configs, staging_state = self._reconcile_dauth_job_secrets(
      job_id, prepared_create_configs,
      current_identity_aliases=generated_instance_identity_aliases,
    )
    for node, pipeline in update_pipelines.items():
      redacted_plugins, _ = self._extract_and_redact_deeploy_dauth_secrets(
        pipeline.get("plugins", [])
      )
      pipeline["plugins"] = redacted_plugins
    self.P(f"Prepared create pipelines: {self.json_dumps(self._redact_per_node_config_for_log(create_pipelines))}")
    self.P(f"Prepared update pipelines: {self.json_dumps(self._redact_per_node_config_for_log(update_pipelines))}")
    self.P(f"Prepared chainstore response keys: {self.json_dumps(chainstore_response_keys)}")

    try:
      self.P(f"Resetting chainstore keys: {self.json_dumps(chainstore_response_keys)}")
      self._reset_chainstore_response_keys(
        chainstore_response_keys,
        context=f"scale up job {job_id}",
      )

      self._start_create_update_pipelines(
        create_pipelines=create_pipelines,
        update_pipelines=update_pipelines,
        owner=owner,
        prepared_create_configs=prepared_create_configs,
      )
    except Exception:
      self.rollback_staged_job_pipeline_and_secrets(staging_state)
      raise

    if wait_for_responses:
      dct_status, str_status = self._get_pipeline_responses(chainstore_response_keys, 300)
    else:
      dct_status, str_status = {}, DEEPLOY_STATUS.PENDING

    return dct_status, str_status, chainstore_response_keys, staging_state

  def _discover_plugin_instances(
    self,
    app_id: str = None,
    job_id: str = None,
    target_nodes: list[str] = None,
    owner: str = None,
    plugin_signature: str = None,
    instance_id: str = None
  ):
    """
    Discover the plugin instances for the given app_id and target nodes.

    Returns a list of dictionaries containing information about plugin instances.

    Parameters
    ----------
    app_id : str
      Generated application identifier in the form of {app_name}-{uuid4}.
    job_id : str
      Incremental job identifier. Interchangeable with app_id for discovery, but they are never the same.
    target_nodes : list[str]
      List of target node addresses to filter the search.
    owner : str
      Owner address to filter the search.
    plugin_signature : str
      Plugin signature to filter the search.
    instance_id : str
      Plugin instance ID to filter the search.

    Returns
    -------
    list[dict]
      List of discovered plugin instances with details.
    """
    apps = self._get_online_apps(owner=owner, target_nodes=target_nodes)
    self.P(
      "online apps for owner {} and target_nodes {}: {}".format(
        owner,
        target_nodes,
        self.json_dumps(self._redact_per_node_config_for_log(apps)),
      )
    )
    discovered_plugins = []
    for node, pipelines in apps.items():
      iter_plugins = []
      if target_nodes is not None and node not in target_nodes:
        continue
      # search by job_id
      if job_id is not None:
        for current_pipeline_app_id, pipeline in pipelines.items():
          current_pipeline_deeploy_specs = pipeline.get(NetMonCt.DEEPLOY_SPECS, None)
          current_pipeline_job_id = current_pipeline_deeploy_specs.get(DEEPLOY_KEYS.JOB_ID, None) if current_pipeline_deeploy_specs else None
          if not current_pipeline_job_id or current_pipeline_job_id != job_id:
            continue
          for current_plugin_signature, plugins_instances in pipeline[NetMonCt.PLUGINS].items():
            for instance_dict in plugins_instances:
              current_instance_id = instance_dict[NetMonCt.PLUGIN_INSTANCE]
              chainstore_key = instance_dict['instance_conf'].get(self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY, None)
              if current_plugin_signature == plugin_signature and current_instance_id == instance_id:
                # If we find a match by signature and instance_id, add it to the list and break.
                iter_plugins.append({
                  DEEPLOY_PLUGIN_DATA.APP_ID: current_pipeline_app_id,
                  DEEPLOY_PLUGIN_DATA.INSTANCE_ID: current_instance_id,
                  DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE: current_plugin_signature,
                  DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE: instance_dict,
                  DEEPLOY_PLUGIN_DATA.NODE: node,
                  DEEPLOY_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY: chainstore_key,
                })
                break
              if instance_id is None and (plugin_signature is None or plugin_signature == current_plugin_signature):
                # If no specific signature or instance_id is provided, add all instances
                iter_plugins.append({
                  DEEPLOY_PLUGIN_DATA.APP_ID: current_pipeline_app_id,
                  DEEPLOY_PLUGIN_DATA.INSTANCE_ID: current_instance_id,
                  DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE: current_plugin_signature,
                  DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE: instance_dict,
                  DEEPLOY_PLUGIN_DATA.NODE: node,
                  DEEPLOY_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY: chainstore_key,
                })
      # search by app_id
      if len(iter_plugins) > 0:
        discovered_plugins.extend(iter_plugins)
        continue
      if app_id is not None and app_id in pipelines:
        for current_plugin_signature, plugins_instances in pipelines[app_id][NetMonCt.PLUGINS].items():
          # plugins_instances is a list of dictionaries
          for instance_dict in plugins_instances:
            current_instance_id = instance_dict[NetMonCt.PLUGIN_INSTANCE]
            chainstore_key = instance_dict['instance_conf'].get(self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY, None)
            if current_plugin_signature == plugin_signature and current_instance_id == instance_id:
              # If we find a match by signature and instance_id, add it to the list and break.
              iter_plugins.append({
                DEEPLOY_PLUGIN_DATA.APP_ID : app_id,
                DEEPLOY_PLUGIN_DATA.INSTANCE_ID : current_instance_id,
                DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE : current_plugin_signature,
                DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE : instance_dict,
                DEEPLOY_PLUGIN_DATA.NODE: node,
                DEEPLOY_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY: chainstore_key,
              })
              break
            if instance_id is None and (plugin_signature is None or plugin_signature == current_plugin_signature):
              # If no specific signature or instance_id is provided, add all instances
              iter_plugins.append({
                DEEPLOY_PLUGIN_DATA.APP_ID : app_id,
                DEEPLOY_PLUGIN_DATA.INSTANCE_ID : current_instance_id,
                DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE : current_plugin_signature,
                DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE : instance_dict,
                DEEPLOY_PLUGIN_DATA.NODE: node,
                DEEPLOY_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY: chainstore_key,
              })
          # endfor each instance
        # endfor each plugin signature
      # endif app_id found
      discovered_plugins.extend(iter_plugins)

    # endfor each node
    return discovered_plugins

  def __send_instance_command_to_targets(self, plugins: list[dict], command: str):
    """
    Send a command to the specified nodes for the given plugin instance.
    """
    self.Pd("Sending instance command to targets...")
    for plugin in plugins:
      self.Pd(self.json_dumps(self._redact_per_node_config_for_log(plugin)))
      self.cmdapi_send_instance_command(pipeline=plugin[DEEPLOY_PLUGIN_DATA.APP_ID],
                                        signature=plugin[DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE],
                                        instance_id=plugin[DEEPLOY_PLUGIN_DATA.INSTANCE_ID],
                                        instance_command=command,
                                        node_address=plugin[DEEPLOY_PLUGIN_DATA.NODE])
    return

  def send_instance_command_to_nodes(self, inputs, owner):
    """
    Send a command to the specified nodes for the given plugin instance.
    """
    discovered_plugins = self._discover_plugin_instances(
      app_id=inputs.app_id,
      owner=owner,
      target_nodes=inputs.target_nodes,
      plugin_signature=inputs.plugin_signature,
      instance_id=inputs.instance_id
    )
    if len(discovered_plugins) == 0:
      raise ValueError(
        f"{DEEPLOY_ERRORS.PLINST1}: Plugin instance {inputs.plugin_signature} with ID {inputs.instance_id} not found in app {inputs.app_id} for owner {owner}.")

    self.__send_instance_command_to_targets(plugins=discovered_plugins, command=inputs.instance_command)

    return discovered_plugins


  def discover_and_send_instance_command(self, inputs, owner):
    """
    Discover the running pipelines by app_id and send the command to each instance.

    Returns:
        dict: A dictionary containing the discovered pipelines,
              where the keys are node addresses and the values are the pipelines.
    """
    app_id = inputs.get(DEEPLOY_KEYS.APP_ID, None)
    job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)

    plugin_signature = inputs.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE, None)
    discovered_plugins = self._discover_plugin_instances(
      app_id=app_id,
      job_id=job_id,
      plugin_signature=plugin_signature,
      owner=owner
    )

    if len(discovered_plugins) == 0:
      raise ValueError(
        f"{DEEPLOY_ERRORS.APP1}: App {inputs.app_id} not found on any node")

    self.__send_instance_command_to_targets(discovered_plugins, inputs.command)

    return discovered_plugins

  def get_job_base_pipeline_from_apps(self, apps):
    """
    Get the base pipeline from the apps.
    - pipeline only for one node has to be processed
    1. Get one pipeline from the apps.
    2. get deeploy_data from pipeline
    3. get plugins
    
    input apps will look like this:
    {
    "0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g": {
      "xxxxxxxxxxxxx_330037f": {
        "initiator": "0xai_AzMjCS6GuOV8Q3O-XvQfkvy9J-9F20M_yCGDzLFOd4mn",
        "owner": "0x311a63B88df90f19cd9bD7D9000B70480d842472",
        "last_config": "2025-09-29 14:51:43.458917",
        "is_deeployed": true,
        "deeploy_specs": {
          "allow_replication_in_the_wild": false,
          "current_target_nodes": [
            "0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"
          ],
          "date_created": 1759157077.267864,
          "date_updated": 1759157077.267864,
          "job_id": 66,
          "job_tags": [],
          "nr_target_nodes": 1,
          "project_id": null,
          "project_name": null,
          "spare_nodes": []
        },
        "plugins": {
          "CONTAINER_APP_RUNNER": [
            {
              "instance": "CONTAINER_APP_77eeea",
              "start": "2025-09-29 14:44:37.844865",
              "last_alive": "2025-09-29 15:04:31.459053",
              "last_error": null,
              "instance_conf": {
                "CHAINSTORE_PEERS": [
                  "0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"
                ],
                "CHAINSTORE_RESPONSE_KEY": "CONTAINER_APP_77eeea_c56bd384",
                "CLOUDFLARE_TOKEN": "",
                "CONTAINER_RESOURCES": {
                  "cpu": 1,
                  "memory": "128m"
                },
                "CR": "docker.io",
                "IMAGE": "tvitalii/ratio1-drive",
                "IMAGE_PULL_POLICY": "always",
                "INSTANCE_ID": "CONTAINER_APP_77eeea",
                "NGROK_USE_API": true,
                "PORT": 3333,
                "RESTART_POLICY": "always",
                "TUNNEL_ENGINE": "cloudflare"
              }
            }
          ]
        }
      }
    }
  }
    
    Returns:
    dict: The base pipeline
    app_id: The app_id of the base pipeline
    deeploy_specs: The deeploy specs of the base pipeline
    plugins: The plugins that run on that pipeline pipeline
      plugins will have the next structure:
       [
        {
          "INSTANCES":[
            {
              "CHAINSTORE_PEERS":[
                "0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"
              ],
              "CHAINSTORE_RESPONSE_KEY":"CONTAINER_APP_bc367a_09e1f1e1",
              "CLOUDFLARE_TOKEN":"",
              "CONTAINER_RESOURCES":{
                "cpu":1,
                "memory":"128m"
              },
              "CR":"docker.io",
              "IMAGE":"tvitalii/ratio1-drive",
              "IMAGE_PULL_POLICY":"always",
              "INSTANCE_ID":"CONTAINER_APP_bc367a",
              "NGROK_USE_API":true,
              "PORT":3333,
              "RESTART_POLICY":"always",
              "TUNNEL_ENGINE":"cloudflare"
            }
          ],
          "SIGNATURE":"CONTAINER_APP_RUNNER"
        }
      ]
    """
    
    if not apps or len(apps) == 0:
      return {}
    
    # 1. Get one pipeline from the apps (get the first node and first app)
    first_node = next(iter(apps.keys()))
    node_pipelines = apps[first_node]
    
    if not node_pipelines or len(node_pipelines) == 0:
      return {}
    
    first_app_id = next(iter(node_pipelines.keys()))
    base_pipeline = node_pipelines[first_app_id]
    
    # 2. Get deeploy_specs from pipeline
    deeploy_specs = base_pipeline.get(NetMonCt.DEEPLOY_SPECS, {})
    
    # 3. Get plugins and transform them to the expected structure
    plugins_data = base_pipeline.get(NetMonCt.PLUGINS, {})
    if isinstance(deeploy_specs, dict):
      current_job_app_type = deeploy_specs.get(DEEPLOY_KEYS.JOB_APP_TYPE)
      if not current_job_app_type:
        detected_job_app_type = self.deeploy_detect_job_app_type(plugins_data)
        if detected_job_app_type in JOB_APP_TYPES_ALL:
          deeploy_specs[DEEPLOY_KEYS.JOB_APP_TYPE] = detected_job_app_type
    transformed_plugins = []
    
    for plugin_signature, plugin_instances in plugins_data.items():
      plugin_instances_list = []
      
      for instance_data in plugin_instances:
        # Get the instance configuration and filter out runtime fields
        instance_conf = instance_data.get(NetMonCt.INSTANCE_CONF, {})
        
        # Remove runtime fields that shouldn't be in the output
        filtered_instance_conf = {k: v for k, v in instance_conf.items() 
                                 if k not in [NetMonCt.PLUGIN_INSTANCE, NetMonCt.PLUGIN_START, 
                                             NetMonCt.PLUGIN_LAST_ALIVE, NetMonCt.PLUGIN_LAST_ERROR]}
        
        plugin_instances_list.append(filtered_instance_conf)
      
      # Create the plugin structure with SIGNATURE and INSTANCES
      # todo: use constants
      transformed_plugin = {
        "SIGNATURE": plugin_signature,
        "INSTANCES": plugin_instances_list
      }
      transformed_plugins.append(transformed_plugin)

    pipeline_params = {}
    if isinstance(deeploy_specs, dict):
      normalized_specs = self._ensure_deeploy_specs_job_config(deeploy_specs)
      pipeline_params = self._get_pipeline_params_from_deeploy_specs(normalized_specs)
      deeploy_specs = normalized_specs

    # todo: use constants
    return {
      "base_pipeline": base_pipeline,
      "app_id": first_app_id,
      "deeploy_specs": deeploy_specs,
      "plugins": transformed_plugins,
      "pipeline_type": base_pipeline.get("TYPE", "void"),
      "url": base_pipeline.get("URL", None),
      "pipeline_params": pipeline_params,
    }

  def get_job_base_pipeline_from_r1fs(
    self,
    job_id,
    owner=None,
    expected_nodes=None,
    running_apps_for_job=None,
  ):
    """Load scale-up source metadata from the persisted R1FS pipeline."""
    pipeline = self.get_job_pipeline_from_cstore(job_id)
    if not isinstance(pipeline, dict):
      raise ValueError(f"No persisted R1FS pipeline found for job {job_id}.")

    name_key = self.ct.CONFIG_STREAM.K_NAME
    type_key = self.ct.CONFIG_STREAM.K_TYPE
    plugins_key = self.ct.CONFIG_STREAM.K_PLUGINS
    specs_key = self.ct.CONFIG_STREAM.DEEPLOY_SPECS
    plugins = pipeline.get(plugins_key)
    specs = pipeline.get(specs_key)
    if not isinstance(plugins, list) or not isinstance(specs, dict):
      raise ValueError(f"Persisted R1FS pipeline for job {job_id} is incomplete.")
    persisted_job_id = specs.get(DEEPLOY_KEYS.JOB_ID)
    if persisted_job_id in [None, ""] or str(persisted_job_id) != str(job_id):
      raise ValueError(f"Persisted R1FS pipeline job ID does not match job {job_id}.")

    persisted_owner = pipeline.get(NetMonCt.OWNER.upper())
    if owner is not None and persisted_owner != owner:
      raise ValueError(f"Persisted R1FS pipeline owner does not match job {job_id}.")

    app_id = pipeline.get(name_key)
    current_target_nodes = specs.get(DEEPLOY_KEYS.CURRENT_TARGET_NODES, [])
    for node in expected_nodes or []:
      if node not in current_target_nodes:
        raise ValueError(
          f"Persisted R1FS pipeline does not authorize existing node {node}."
        )
      node_apps = (running_apps_for_job or {}).get(node)
      if not isinstance(node_apps, dict) or app_id not in node_apps:
        raise ValueError(
          f"Persisted R1FS pipeline app ID does not match running node {node}."
        )
    pipeline_params = self._get_pipeline_params_from_deeploy_specs(specs) or {}
    return {
      "base_pipeline": self.deepcopy(pipeline),
      "app_id": pipeline.get(name_key),
      "deeploy_specs": self.deepcopy(specs),
      "plugins": self.deepcopy(plugins),
      "pipeline_type": pipeline.get(type_key, "void"),
      "url": pipeline.get(self.ct.CONFIG_STREAM.K_URL),
      "pipeline_params": self.deepcopy(pipeline_params),
    }

  def prepare_create_update_pipelines(
    self,
    base_pipeline,
    new_nodes,
    update_nodes,
    running_apps_for_job,
    generated_instance_identity_aliases=None,
  ):
    """
    Prepare the create and update pipelines.
    Running Apps for job example:
    {"0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g":{"xxxxxxxxxxxxx_74524a2":{"deeploy_specs":{"allow_replication_in_the_wild":false,"current_target_nodes":["0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"],"date_created":1759258054.05717,"date_updated":1759258054.05717,"job_id":66,"job_tags":[],"nr_target_nodes":1,"project_id":null,"project_name":null,"spare_nodes":[]},"initiator":"0xai_AzMjCS6GuOV8Q3O-XvQfkvy9J-9F20M_yCGDzLFOd4mn","is_deeployed":true,"last_config":"2025-09-30 21:17:50.119197","owner":"0x311a63B88df90f19cd9bD7D9000B70480d842472","plugins":{"CONTAINER_APP_RUNNER":[{"instance":"CONTAINER_APP_52d2c8","instance_conf":{"CHAINSTORE_PEERS":["0xai_A5UKxpSizb-O-4nE23vog8ioR-kQy64W3iePncYo4Jfc","0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"],"CHAINSTORE_RESPONSE_KEY":"CONTAINER_APP_52d2c8_4280c161","CLOUDFLARE_TOKEN":"some-test-token","CONTAINER_RESOURCES":{"cpu":1,"memory":"128m"},"CR":"docker.io","ENV":{"env3":3,"env4":4,"upd":"ok1","var1":2222222},"IMAGE":"tvitalii/ratio1-drive","IMAGE_PULL_POLICY":"always","INSTANCE_ID":"CONTAINER_APP_52d2c8","NGROK_USE_API":true,"PORT":3333,"RESTART_POLICY":"always","TUNNEL_ENGINE":"cloudflare"},"last_alive":null,"last_error":null,"start":"2025-09-30 21:53:01.643950"}]}}}}
    """
    self.Pd("Preparing create and update pipelines...")
    self.Pd(f"Base pipeline: {self.json_dumps(self._redact_per_node_config_for_log(base_pipeline))}")
    self.Pd(f"New nodes {type(new_nodes)}: {self.json_dumps(new_nodes)}")
    self.Pd(f"Update nodes{type(update_nodes)}: {self.json_dumps(update_nodes)}")

    pipeline_params = base_pipeline.get("pipeline_params")
    if not isinstance(pipeline_params, dict):
      pipeline_params = self._get_pipeline_params_from_deeploy_specs(
        base_pipeline.get(NetMonCt.DEEPLOY_SPECS, {})
      )
    if pipeline_params is None:
      pipeline_params = {}
    if not isinstance(pipeline_params, dict):
      self.Pd("Invalid pipeline_params detected in base pipeline; defaulting to empty dict.", color='y')
      pipeline_params = {}
    base_pipeline["pipeline_params"] = self.deepcopy(pipeline_params)

    raw_deeploy_specs = base_pipeline.get(NetMonCt.DEEPLOY_SPECS, {})
    deeploy_specs = self.deepcopy(raw_deeploy_specs) if isinstance(raw_deeploy_specs, dict) else {}
    persisted_nodes = deeploy_specs.get(DEEPLOY_KEYS.CURRENT_TARGET_NODES, [])
    if not isinstance(persisted_nodes, list):
      persisted_nodes = []
    requested_nodes = []
    for node in persisted_nodes + list(update_nodes or []) + list(new_nodes or []):
      if node not in requested_nodes:
        requested_nodes.append(node)
    # Scale-up extends the configured deployment, including temporarily offline
    # targets; discovery order must not change existing byIndex assignments.
    configured_nodes = deeploy_specs.get(DEEPLOY_KEYS.CURRENT_TARGET_NODES) or []
    chainstore_peers = self._ordered_nodes_for_per_node_config(configured_nodes + requested_nodes)
    job_app_type = None
    if isinstance(deeploy_specs, dict):
      job_app_type = deeploy_specs.get(DEEPLOY_KEYS.JOB_APP_TYPE)
      if not job_app_type:
        job_app_type = self.deeploy_detect_job_app_type(base_pipeline.get(NetMonCt.PLUGINS, []))
        if job_app_type in JOB_APP_TYPES_ALL:
          deeploy_specs[DEEPLOY_KEYS.JOB_APP_TYPE] = job_app_type
    deeploy_specs = self._ensure_deeploy_specs_job_config(
      deeploy_specs,
      pipeline_params=pipeline_params,
    )
    if isinstance(deeploy_specs, dict):
      deeploy_specs[DEEPLOY_KEYS.CURRENT_TARGET_NODES] = chainstore_peers
      deeploy_specs[DEEPLOY_KEYS.NR_TARGET_NODES] = len(chainstore_peers)
      deeploy_specs[DEEPLOY_KEYS.DATE_UPDATED] = self.time()
    base_pipeline[NetMonCt.DEEPLOY_SPECS] = self.deepcopy(deeploy_specs)
    for plugin in base_pipeline.get(NetMonCt.PLUGINS, []):
      if not isinstance(plugin, dict):
        continue
      for instance in plugin.get(self.ct.CONFIG_PLUGIN.K_INSTANCES, []) or []:
        if isinstance(instance, dict):
          self._canonicalize_per_node_config_key(instance)
    self._prepare_managed_service_secure_config_for_pipeline(base_pipeline, chainstore_peers)

    chainstore_response_keys = self.defaultdict(list)

    # prepare create pipelines:
    create_pipelines = {}
    for node in new_nodes:
      create_pipelines[node] = self.deepcopy(base_pipeline)
      for plugin in create_pipelines[node][NetMonCt.PLUGINS]:
        plugin_signature = plugin["SIGNATURE"]
        plugin_instances = plugin["INSTANCES"]
        for instance in plugin_instances:
          instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_PEERS] = chainstore_peers
          instance["PER_NODE_TARGET_NODES"] = self.deepcopy(chainstore_peers)
          source_instance_id = instance.get(self.ct.BIZ_PLUGIN_DATA.INSTANCE_ID)
          instance_id = self._generate_plugin_instance_id(signature=plugin_signature)
          if (
            isinstance(generated_instance_identity_aliases, dict)
            and source_instance_id not in [None, ""]
          ):
            generated_instance_identity_aliases[
              (str(plugin_signature).upper(), str(instance_id))
            ] = (
              str(plugin_signature).upper(),
              str(source_instance_id),
            )
          chainstore_response_key = self._generate_chainstore_response_key(
            instance_id=instance_id)
          instance[self.ct.BIZ_PLUGIN_DATA.INSTANCE_ID] = instance_id
          instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = chainstore_response_key
          chainstore_response_keys[node].append(chainstore_response_key)

    # prepare update pipelines:
    update_pipelines = {}
    for node in update_nodes:
      if node in running_apps_for_job:
        # Get the first app from running_apps_for_job for this node
        node_apps = running_apps_for_job[node]
        app_id = list(node_apps.keys())[0]  # Get the first app_id
        app_data = node_apps[app_id]
        plugins = app_data.get("plugins", {})
        
        update_pipelines[node] = self.deepcopy(base_pipeline)
        for plugin in update_pipelines[node][NetMonCt.PLUGINS]:
          plugin_signature = plugin["SIGNATURE"]
          plugin_instances = plugin["INSTANCES"]
          
          # Get the corresponding plugin instances from running_apps_for_job
          running_plugin_instances = plugins.get(plugin_signature, [])
          
          for i, instance in enumerate(plugin_instances):
            instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_PEERS] = chainstore_peers
            instance["PER_NODE_TARGET_NODES"] = self.deepcopy(chainstore_peers)
            
            # Use instance data from running_apps_for_job if available
            if i < len(running_plugin_instances):
              running_instance = running_plugin_instances[i]
              instance_id = running_instance.get("instance", "")
              instance_conf = running_instance.get("instance_conf", {})
              
              # Use existing instance_id and chainstore_response_key from running app
              instance[self.ct.BIZ_PLUGIN_DATA.INSTANCE_ID] = instance_id
              chainstore_response_key = instance_conf.get(self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY, "")
              
              if not chainstore_response_key or chainstore_response_key == "":
                chainstore_response_key = self._generate_chainstore_response_key(instance_id=instance_id)
                instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = chainstore_response_key
              else:
                instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = chainstore_response_key
            else:
              # Fallback: generate new instance_id if no running instance found
              instance_id = self._generate_plugin_instance_id(signature=plugin_signature)
              chainstore_response_key = self._generate_chainstore_response_key(instance_id=instance_id)
              instance[self.ct.BIZ_PLUGIN_DATA.INSTANCE_ID] = instance_id
              instance[self.ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY] = chainstore_response_key
            
            chainstore_response_keys[node].append(chainstore_response_key)

    normalized_existing_map = self._normalize_chainstore_response_mapping(
      deeploy_specs.get(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, {})
    )
    prepared_response_keys = {
      node: [key for key in keys if key]
      for node, keys in chainstore_response_keys.items()
      if any(key for key in keys if key)
    }
    merged_mapping = self._merge_chainstore_response_keys(
      normalized_existing_map,
      prepared_response_keys
    )

    if isinstance(deeploy_specs, dict):
      if merged_mapping:
        deeploy_specs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS] = self.deepcopy(merged_mapping)
      else:
        deeploy_specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
      base_pipeline[NetMonCt.DEEPLOY_SPECS] = self.deepcopy(deeploy_specs)

    for pipeline in create_pipelines.values():
      specs = pipeline.get(NetMonCt.DEEPLOY_SPECS, {})
      if not isinstance(specs, dict):
        continue
      if merged_mapping:
        specs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS] = self.deepcopy(merged_mapping)
      else:
        specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
      pipeline[NetMonCt.DEEPLOY_SPECS] = specs

    for pipeline in update_pipelines.values():
      specs = pipeline.get(NetMonCt.DEEPLOY_SPECS, {})
      if not isinstance(specs, dict):
        continue
      if merged_mapping:
        specs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS] = self.deepcopy(merged_mapping)
      else:
        specs.pop(DEEPLOY_KEYS.CHAINSTORE_RESPONSE_KEYS, None)
      pipeline[NetMonCt.DEEPLOY_SPECS] = specs

    return create_pipelines, update_pipelines, prepared_response_keys

  def _build_scale_up_create_pipeline_configs(self, create_pipelines, owner):
    configs = {}
    for node, pipeline in create_pipelines.items():
      pipeline_params = pipeline.get('pipeline_params', {})
      if not isinstance(pipeline_params, dict):
        pipeline_params = {}
      pipeline_kwargs = self._prepare_pipeline_param_kwargs(
        pipeline_params,
        reserved_keys={"app_alias", "owner", "is_deeployed", "deeploy_specs"},
      )
      configs[node] = build_pipeline_config(
        self,
        name=pipeline['app_id'],
        stream_type=pipeline['pipeline_type'],
        owner=owner,
        url=pipeline.get('url'),
        plugins=pipeline['plugins'],
        is_deeployed=True,
        deeploy_specs=pipeline['deeploy_specs'],
        **pipeline_kwargs,
      )
    if not configs:
      raise ValueError("Scale-up did not produce a new-node pipeline config.")
    return configs

  def _start_create_update_pipelines(
    self,
    create_pipelines,
    update_pipelines,
    owner,
    prepared_create_configs=None,
  ):
    """
    Start the create and update pipelines.
    """
    if prepared_create_configs is None:
      prepared_create_configs = self._build_scale_up_create_pipeline_configs(
        create_pipelines,
        owner,
      )
    for node, pipeline_config in prepared_create_configs.items():
      dispatch_pipeline_config(self, node, self.deepcopy(pipeline_config))
    for node, pipeline in update_pipelines.items():
      # For update pipelines, we need to iterate through the plugins and instances
      for plugin in pipeline['plugins']:
        plugin_signature = plugin['SIGNATURE']
        for instance in plugin['INSTANCES']:
          self.cmdapi_update_instance_config(
            pipeline=pipeline['app_id'],
            signature=plugin_signature,
            instance_id=instance['INSTANCE_ID'],
            instance_config=instance,
            node_address=node,
          )
    return

  def _submit_bc_job_confirmation(self, str_status, dct_status, nodes, job_id, is_confirmable_job):
    """
    Submit the BC job confirmation.

    Args:
        str_status (str): The status of the job.
        dct_status (dict): The status details of the job.
        nodes (list): The nodes that are being confirmed.
        job_id (int): The ID of the job.
        is_confirmable_job (bool): Whether the job is confirmable.

    Returns:
        _type_: _description_
    """
    try:
      if str_status in [DEEPLOY_STATUS.SUCCESS, DEEPLOY_STATUS.COMMAND_DELIVERED]:
        if (dct_status is not None and is_confirmable_job and len(nodes) == len(dct_status)) or not is_confirmable_job:
          eth_nodes = [self.bc.node_addr_to_eth_addr(node) for node in nodes]
          eth_nodes = sorted(eth_nodes)
          self.bc.submit_node_update(
            job_id=job_id,
            nodes=eth_nodes,
          )
        #endif
      #endif
    except Exception as e:
      self.P(f"Error submitting BC job confirmation: {e}")
      return False
    return True

  def delete_pipeline_from_nodes(self, app_id=None, job_id=None, owner=None, target_nodes=None, allow_missing=False, discovered_instances=None):
    if not target_nodes:
      target_nodes = None

    if discovered_instances is None:
      discovered_instances = self._discover_plugin_instances(
        app_id=app_id,
        job_id=job_id,
        owner=owner,
        target_nodes=target_nodes,
      )

    if len(discovered_instances) == 0:
      if allow_missing:
        self.Pd(f"Skipping pipeline stop for job_id={job_id} and owner={owner}", color='y')
        return []
      msg = f"{DEEPLOY_ERRORS.NODES3}: No instances found for provided "
      msg += f"{f'app_id {app_id}' if app_id else f'job_id {job_id}'} and owner '{owner}'."
      raise ValueError(msg)
    #endif

    seen_targets = set()
    unique_targets = []
    duplicate_count = 0
    for instance in discovered_instances:
      node = instance[DEEPLOY_PLUGIN_DATA.NODE]
      pipeline_app_id = instance[DEEPLOY_PLUGIN_DATA.APP_ID]
      target_key = (node, pipeline_app_id)
      if target_key in seen_targets:
        duplicate_count += 1
        continue
      seen_targets.add(target_key)
      unique_targets.append(target_key)

    if duplicate_count:
      self.P(
        f"Collapsed {duplicate_count} duplicate Deeploy delete target(s) from "
        f"{len(discovered_instances)} discovered plugin instance(s).",
        color='y',
      )

    for node, pipeline_app_id in unique_targets:
      self.P(f"Stopping pipeline '{pipeline_app_id}' on {node}")
      self.cmdapi_stop_pipeline(
        node_address=node,
        name=pipeline_app_id,
      )
    #endfor each target node
    return discovered_instances

  def _get_online_apps(self, owner=None, target_nodes=None, job_id=None, project_id=None):
    """
    if self.cfg_deeploy_verbose:
      full_data = self.netmon.network_known_nodes()
      self.Pd(
        "Full data:\n{}".format(
          self.json_dumps(self._redact_per_node_config_for_log(full_data), indent=2)
        )
      )
    pipelines = self.netmon.network_known_configs()
    non_admin_pipelines = {
      node : [x for x in pipelines[node] if x['NAME'].lower() != 'admin_pipeline']
      for node in pipelines
    }
    result = {
      'configs': non_admin_pipelines,
      'details': self.netmon.network_known_apps(),
    }

    """
    result = self.netmon.network_known_apps(target_nodes=target_nodes)
    
    # Count nodes and app instances
    node_count = len(result)
    total_pipelines = 0
    
    for node, pipelines in result.items():
      total_pipelines += len(pipelines)
    
    self.Pd(f"Found {node_count} nodes with a total of {total_pipelines} pipelines")
    if owner is not None:
      filtered_result = self.defaultdict(dict)
      for node, apps in result.items():
        for app_name, app_data in apps.items():
          if app_data[NetMonCt.OWNER] != owner:
            continue
          filtered_result[node][app_name] = app_data
      result = filtered_result
    if job_id is not None:
      if isinstance(job_id, int):
        unique_job_ids = {job_id}
      elif isinstance(job_id, list):
        if not all(isinstance(value, int) for value in job_id):
          raise ValueError("job_id must be int or list of int")
        unique_job_ids = set(job_id)
      else:
        raise ValueError("job_id must be int or list of int")
      filtered_result = self.defaultdict(dict)
      for node, apps in result.items():
        for app_name, app_data in apps.items():
          app_job_id = app_data.get(NetMonCt.DEEPLOY_SPECS, {}).get(DEEPLOY_KEYS.JOB_ID, None)
          if app_job_id not in unique_job_ids:
            continue
          filtered_result[node][app_name] = app_data
      result = filtered_result
    if project_id is not None:
      filtered_result = self.defaultdict(dict)
      for node, apps in result.items():
        for app_name, app_data in apps.items():
          if app_data.get(NetMonCt.DEEPLOY_SPECS, {}).get(DEEPLOY_KEYS.PROJECT_ID, None) != project_id:
            continue
          filtered_result[node][app_name] = app_data
      result = filtered_result

    for node, apps in result.items():
      node_alias = self.netmon.network_node_eeid(node)
      for _, app_data in apps.items():
        app_data["node_alias"] = node_alias
    return result

  def _serialize_chain_job(self, raw_job):
    """
    Serialize chain job details for JSON APIs, keeping bigint-like values as strings.
    """
    serialized = {
      "id": str(raw_job.get("jobId", "")),
      "projectHash": raw_job.get("projectHash"),
      "requestTimestamp": str(raw_job.get("requestTimestamp", 0)),
      "startTimestamp": str(raw_job.get("startTimestamp", 0)),
      "lastNodesChangeTimestamp": str(raw_job.get("lastNodesChangeTimestamp", 0)),
      "jobType": str(raw_job.get("jobType", 0)),
      "pricePerEpoch": str(raw_job.get("pricePerEpoch", 0)),
      "lastExecutionEpoch": str(raw_job.get("lastExecutionEpoch", 0)),
      "numberOfNodesRequested": str(raw_job.get("numberOfNodesRequested", 0)),
      "balance": str(raw_job.get("balance", 0)),
      "lastAllocatedEpoch": str(raw_job.get("lastAllocatedEpoch", 0)),
      "activeNodes": [str(node) for node in raw_job.get("activeNodes", [])],
      "network": raw_job.get("network"),
      "escrowAddress": raw_job.get("escrowAddress"),
    }
    return serialized

  def _get_apps_by_escrow_active_jobs(self, sender_escrow, owner, project_id=None):
    """
    Build get_apps payload using active SC job IDs as source of truth,
    with snapshots from online nodes, if any.

    Response shape:
      {
        "<job_id>": {
          "job_id": <int>,
          "pipeline": <dict>,       # raw R1FS payload
          "chain_job": <dict>,      # serialized chain job details
          "online": <dict>,         # online apps snapshot keyed by node
        }
      }
    """
    get_apps_r1fs_timeout = 30
    result = {}
    failed_pipeline_cids = {}

    active_jobs = self.bc.get_escrow_active_jobs(sender_escrow)
    active_job_ids = [int(job["jobId"]) for job in active_jobs]
    self.Pd(f"Fetched {len(active_job_ids)} active jobs from escrow {sender_escrow}, fetching details")

    # Fetch online apps once, then reuse grouped entries per job_id.
    all_online_apps = self._get_online_apps(
      owner=owner,
      job_id=active_job_ids,
      project_id=project_id
    )
    self.Pd(f"Fetched {len(all_online_apps)} online apps snapshot for active jobs")

    online_apps_by_job_id = self.defaultdict(lambda: self.defaultdict(dict))
    for node, apps in all_online_apps.items():
      for app_name, app_data in apps.items():
        app_job_id = int(app_data[NetMonCt.DEEPLOY_SPECS][DEEPLOY_KEYS.JOB_ID])
        online_apps_by_job_id[app_job_id][node][app_name] = app_data

    self.Pd(f"Iterating over active jobs and correlating with online apps")
    for active_job in active_jobs:
      job_id = int(active_job["jobId"])
      chain_job = self._serialize_chain_job(active_job)
      grouped_online_apps = online_apps_by_job_id.get(job_id, {})
      online_apps = {node: dict(apps) for node, apps in grouped_online_apps.items()}
      pipeline_cid = self._get_pipeline_from_cstore(job_id)

      self.Pd(f"Fetching R1FS payload for job {job_id}")
      pipeline = None
      if pipeline_cid:
        try:
          pipeline = self.get_pipeline_from_r1fs(
            pipeline_cid,
            timeout=get_apps_r1fs_timeout,
            pin=False,
            raise_on_error=False,
            show_logs=False,
          )
        except Exception as exc:
          self.Pd(f"Failed to load R1FS payload for job {job_id}: {exc}", color='y')
          pipeline = None

      if pipeline is None:
        if pipeline_cid:
          failed_pipeline_cids[str(job_id)] = pipeline_cid
        if project_id is not None and chain_job.get("projectHash") != project_id:
          self.Pd(
            f"Skipping job {job_id}: project_id mismatch and pipeline payload is unavailable.",
            color='y'
          )
          continue

        self.Pd(
          f"Returning partial get_apps data for job {job_id}: pipeline payload unavailable after "
          f"{get_apps_r1fs_timeout}s R1FS fetch timeout.",
          color='y'
        )
        result[str(job_id)] = {
          DEEPLOY_KEYS.JOB_ID: job_id,
          DEEPLOY_KEYS.PIPELINE: None,
          DEEPLOY_KEYS.ONLINE: online_apps,
          DEEPLOY_KEYS.CHAIN_JOB: chain_job,
          RUNNER_SECURITY_REQUEST_VERSION_KEY: RUNNER_SECURITY_VERSION,
          APP_CONTROL_REQUEST_VERSION_KEY: APP_CONTROL_VERSION,
        }
        continue

      self.Pd(f"Loaded R1FS payload for job {job_id}")
      pipeline_owner = pipeline[NetMonCt.OWNER.upper()]
      if pipeline_owner != owner:
        self.Pd(
          f"Skipping R1FS payload for job {job_id}: owner mismatch "
          f"(expected {owner}, got {pipeline_owner}).",
          color='y'
        )
        continue

      if project_id is not None and pipeline.get(NetMonCt.DEEPLOY_SPECS.upper(), {}).get(DEEPLOY_KEYS.PROJECT_ID) != project_id:
        self.Pd(f"Skipping R1FS payload for job {job_id}: project_id mismatch.", color='y')
        continue

      result[str(job_id)] = {
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.PIPELINE: pipeline,
        DEEPLOY_KEYS.PIPELINE_CID: pipeline_cid,
        DEEPLOY_KEYS.ONLINE: online_apps,
        DEEPLOY_KEYS.CHAIN_JOB: chain_job,
        RUNNER_SECURITY_REQUEST_VERSION_KEY: RUNNER_SECURITY_VERSION,
        APP_CONTROL_REQUEST_VERSION_KEY: APP_CONTROL_VERSION,
      }

    if failed_pipeline_cids:
      self.P(
        f"These job pipeline fetches failed during get_apps: {failed_pipeline_cids}",
        color='r'
      )

    return result

  # TODO: REMOVE THIS, once instance_id is coming from ui for instances that have to be updated
  # Maybe add is_new_instance:bool for native apps, that want to add an extra plugin
  def _ensure_plugin_instance_ids(self, inputs, discovered_plugin_instances, owner=None, app_id=None, job_id=None):
    """
    Backfill missing instance_id values for plugin updates using discovered plugin instances.
    """
    try:
      plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS, None) if hasattr(inputs, 'get') else None
    except Exception:
      plugins_array = None

    if not plugins_array or not isinstance(plugins_array, list):
      return discovered_plugin_instances

    if not discovered_plugin_instances and (app_id or job_id):
      try:
        discovered_plugin_instances = self._discover_plugin_instances(app_id=app_id, job_id=job_id, owner=owner)
      except Exception as exc:
        self.Pd(f"Failed to auto-discover plugin instances for update: {exc}", color='r')
        discovered_plugin_instances = []

    if not discovered_plugin_instances:
      return discovered_plugin_instances

    instance_id_key = ct.BIZ_PLUGIN_DATA.INSTANCE_ID
    chainstore_response_key = ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY
    chainstore_peers_key = ct.BIZ_PLUGIN_DATA.CHAINSTORE_PEERS

    used_instance_ids = set()
    for plugin_entry in plugins_array:
      existing_id = (
        plugin_entry.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
        or plugin_entry.get("instance_id")
        or plugin_entry.get(instance_id_key)
      )
      if existing_id:
        used_instance_ids.add(existing_id)

    discovered_by_signature = self.defaultdict(list)
    for plugin in discovered_plugin_instances:
      signature = plugin.get(DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE)
      instance_id = plugin.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      if not signature or not instance_id:
        continue
      discovered_by_signature[signature.upper()].append(plugin)

    for signature in discovered_by_signature:
      discovered_by_signature[signature] = sorted(
        discovered_by_signature[signature],
        key=lambda item: item.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID) or ""
      )

    for plugin_entry in plugins_array:
      current_id = (
        plugin_entry.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
        or plugin_entry.get("instance_id")
        or plugin_entry.get(instance_id_key)
      )
      if current_id:
        continue

      signature = plugin_entry.get(DEEPLOY_KEYS.PLUGIN_SIGNATURE) or plugin_entry.get("signature")
      if not signature:
        continue

      normalized_signature = signature.upper()
      candidates = discovered_by_signature.get(normalized_signature, [])
      if not candidates:
        continue

      match = self._match_native_plugin_candidate(
        plugin_entry,
        candidates,
        used_instance_ids,
        instance_id_key=instance_id_key,
        chainstore_response_key=chainstore_response_key,
        chainstore_peers_key=chainstore_peers_key,
      )

      if not match:
        continue

      matched_instance_id = match.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      if not matched_instance_id:
        continue

      plugin_entry[DEEPLOY_KEYS.PLUGIN_INSTANCE_ID] = matched_instance_id
      plugin_entry["instance_id"] = matched_instance_id
      used_instance_ids.add(matched_instance_id)

      self.Pd(f"Inferred instance_id '{matched_instance_id}' for plugin '{signature}'.", color='g')

    return discovered_plugin_instances

  def _match_native_plugin_candidate(
    self,
    plugin_entry,
    candidates,
    used_instance_ids,
    instance_id_key,
    chainstore_response_key,
    chainstore_peers_key,
  ):
    """
    Match a plugin update payload without instance_id to an existing discovered instance.
    """
    requested_conf = self._extract_plugin_request_conf(
      plugin_entry,
      instance_id_key=instance_id_key,
      chainstore_response_key=chainstore_response_key,
      chainstore_peers_key=chainstore_peers_key,
    )
    requested_name = requested_conf.get(DEEPLOY_KEYS.PLUGIN_NAME)
    matches = []

    for candidate in candidates:
      candidate_instance_id = candidate.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
      if not candidate_instance_id or candidate_instance_id in used_instance_ids:
        continue
      candidate_conf = self._extract_discovered_plugin_conf(
        candidate,
        instance_id_key=instance_id_key,
        chainstore_response_key=chainstore_response_key,
        chainstore_peers_key=chainstore_peers_key,
      )
      candidate_name = (
        candidate_conf.get(DEEPLOY_KEYS.PLUGIN_NAME)
        or candidate.get(DEEPLOY_KEYS.PLUGIN_NAME)
      )
      if self._plugin_update_request_matches_identity(
        requested_conf,
        discovered_plugin_name=candidate_name,
        discovered_config_hash=compact_canonical_sha256(candidate_conf),
      ):
        matches.append(candidate)

    self._validate_single_plugin_update_match(
      matches,
      requested_name=requested_name,
    )

    return matches[0] if matches else None

  def _plugin_update_request_matches_identity(self, requested_conf, discovered_plugin_name, discovered_config_hash):
    """
    Match an update payload to one discovered logical identity.

    Existing-instance updates without an explicit instance_id are intentionally
    strict: plugin_name wins when present; nameless legacy payloads match only
    by exact sanitized configuration fingerprint.
    """
    requested_name = requested_conf.get(DEEPLOY_KEYS.PLUGIN_NAME)
    if requested_name:
      return discovered_plugin_name == requested_name

    if discovered_plugin_name:
      return False

    return compact_canonical_sha256(requested_conf) == discovered_config_hash

  def _validate_single_plugin_update_match(self, matches, requested_name=None, signature=None):
    if len(matches) <= 1:
      return

    unique_instance_ids = {
      str(candidate.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID))
      for candidate in matches
      if candidate.get(DEEPLOY_PLUGIN_DATA.INSTANCE_ID)
    }
    if len(unique_instance_ids) > 1 or not unique_instance_ids:
      self._raise_ambiguous_plugin_update_match(
        requested_name=requested_name,
        signature=signature,
      )

  def _raise_ambiguous_plugin_update_match(self, requested_name=None, signature=None):
    if requested_name:
      raise ValueError(
        f"{DEEPLOY_ERRORS.PLUGINS3}: Ambiguous update request for plugin_name "
        f"'{requested_name}'."
      )
    msg = f"{DEEPLOY_ERRORS.PLUGINS3}: Ambiguous no-ID/no-name update request"
    if signature:
      msg += f" for plugin signature '{signature}'"
    raise ValueError(f"{msg}.")

  def _extract_plugin_request_conf(self, plugin_entry, instance_id_key, chainstore_response_key, chainstore_peers_key):
    """
    Produce a sanitized configuration dict from the update request plugin payload.
    """
    ignore_keys = {
      DEEPLOY_KEYS.PLUGIN_SIGNATURE,
      DEEPLOY_KEYS.PLUGIN_INSTANCE_ID,
      "signature",
      "instance_id",
      instance_id_key,
      chainstore_response_key,
      chainstore_peers_key,
    }

    result = {}
    for key, value in plugin_entry.items():
      if key in ignore_keys:
        continue
      result[key] = value

    return result

  def _extract_discovered_plugin_conf(self, discovered_plugin, instance_id_key, chainstore_response_key, chainstore_peers_key):
    """
    Produce a sanitized configuration dict from an already running plugin instance.
    """
    plugin_instance = discovered_plugin.get(DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE, {})
    instance_conf = {}
    if isinstance(plugin_instance, dict):
      instance_conf = plugin_instance.get("instance_conf", plugin_instance)
      if not isinstance(instance_conf, dict):
        instance_conf = {}

    ignore_keys = {
      instance_id_key,
      DEEPLOY_KEYS.PLUGIN_SIGNATURE,
      "signature",
      chainstore_response_key,
      chainstore_peers_key,
    }

    result = {}
    for key, value in instance_conf.items():
      if key in ignore_keys:
        continue
      result[key] = value

    return result
