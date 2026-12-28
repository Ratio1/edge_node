"""
container_app_runner.py
A Ratio1 plugin to run a single Docker/Podman container and (if needed) expose it via tunnel engine.

On-init:
  - CR login
  - Port allocation (optional)
  - Volume configuration (including FILE_VOLUMES)
  - Container run
  - tunnel (optional)
  - extra tunnels (optional)

Loop:
  - check and maybe reload container
  - retrieve logs and maybe show them

On-close:
  - stop container
  - stop tunnel (if needed)
  - stop extra tunnels (if configured)
  - stop logs process
  - save logs to disk

FILE_VOLUMES Feature:
  Allows dynamic creation and mounting of files with specified content into containers.

  Example configuration:
    FILE_VOLUMES = {
      "app_config": {
        "content": "server_port=8080\ndebug=true",
        "mounting_point": "/app/config/settings.conf"
      },
      "secret_key": {
        "content": "my-secret-api-key-12345",
        "mounting_point": "/etc/secrets/api.key"
      }
    }

  The plugin will:
    1. Extract filename from mounting_point (e.g., "settings.conf", "api.key")
    2. Create a directory under /edge_node/_local_cache/_data/container_volumes/
    3. Write the content to the file
    4. Mount the file into the container at the specified mounting_point

EXTRA_TUNNELS Feature:
  Allows exposing multiple container ports via Cloudflare tunnels.

  Example configuration:
    EXTRA_TUNNELS = {
      9000: "eyJhIjoiY2xvdWRmbGFyZV90b2tlbl8xIn0=",
      9090: "eyJhIjoiY2xvdWRmbGFyZV90b2tlbl8yIn0=",
    }

  Notes:
    - Dict keys can be strings or integers (container ports)
    - Values are Cloudflare tunnel tokens
    - Ports can be defined only in EXTRA_TUNNELS (not in CONTAINER_RESOURCES)
    - If TUNNEL_ENGINE_ENABLED=False, all tunnels (main + extra) are disabled
    - Each extra tunnel runs independently and auto-restarts on failure
    - URLs are extracted from logs and included in payloads


"""

import docker
import json
import os
import requests
import re
import shlex
import shutil
import signal
import threading
import time
import socket
import subprocess
from pathlib import Path
from posixpath import normpath
from naeural_core.utils.process_credentials import child_environment, launch_with_tunnel_token, redact_command
from extensions.utils.runtime_dauth import dauth_redaction_values
from enum import Enum
from dataclasses import dataclass
from typing import Optional

from docker.types import DeviceRequest

from naeural_core.business.base.web_app.base_tunnel_engine_plugin import BaseTunnelEnginePlugin as BasePlugin

from .container_utils import _ContainerUtilsMixin, image_repository
from .runner_security import (
  authorized_app_control, DEEPLOY_GENERATED_SEMAPHORE_WAITS, RUNNER_SECURITY_GRANTS_KEY, RUNNER_SECURITY_VERSION_KEY, edge_networking_enabled,
  explicit_semaphore_wait_keys, runner_identity, runner_security_grants, runner_uses_current_security,
  semaphore_network_participants, semaphore_wait_keys,
)
from .restricted_network import ensure_restricted_network, maintain_restricted_network
from .fixed_volume import safe_path_component
from .docker_store import uses_store
from .cockroachdb_readiness import is_cockroachdb_service, probe_cockroachdb_readiness
from .mixins import (
  _FixedSizeVolumesMixin,
  _ImagePullBackoffMixin,
  _RestartBackoffMixin,
  _TunnelBackoffMixin,
)
from .env_overrides import _EnvOverridesMixin
from .env_overrides.constants import ENV_OVERRIDES_SUBDIR
from .reset import _ResetMixin
from .reset.constants import RESET_SUBDIR
from .sync import _SyncMixin
# The 64-hex pattern that checks a set's sync secret, and the two archive format tags the "SYNC enabled" line names.
from .sync.constants import (
  ARCHIVE_ENCRYPTION, ARCHIVE_ENCRYPTION_SET, HEX64_RE, SYSTEM_VOLUME_MOUNT, VOLUME_SYNC_SUBDIR,
)
from .sync.control_files import write_json_atomic

__VER__ = "0.7.1"

from extensions.utils.memory_formatter import docker_memory_limits, parse_memory_to_mb
from extensions.utils.per_node_config import (
  CANONICAL_PER_NODE_CONFIG_KEY,
  PER_NODE_TARGET_NODES_KEY,
  deep_merge_config,
  lookup_keys,
  normalize_config,
  overlay_for_node,
)

# Persistent state filename (stored under the plugin's auto-routed plugin_data/ folder)
_PERSISTENT_STATE_FILE = "persistent_state.pkl"

# Container logs filename (stored under the plugin's logs/ sibling folder)
_CONTAINER_LOGS_FILE = "container_logs.pkl"

# Pre-refactor persistent-state / logs subfolder relative to the data folder.
# Kept here only so we can migrate content once; do not use for new writes.
_LEGACY_CONTAINER_APPS_SUBFOLDER = "container_apps"




class ContainerState(Enum):
  """Container lifecycle states for proper state machine management."""
  UNINITIALIZED = "uninitialized"  # Container not yet created
  STARTING = "starting"             # Container is being launched
  RUNNING = "running"               # Container is running normally
  STOPPING = "stopping"             # Container is being stopped
  STOPPED = "stopped"               # Container stopped gracefully
  FAILED = "failed"                 # Container crashed or exited with error
  RESTARTING = "restarting"         # Container is being restarted
  PAUSED = "paused"                 # Manual pause requested


class StopReason(Enum):
  """
  Reasons why a container stopped - used for restart policy decisions.

  Two categories of stop reasons:
  1. **Unplanned stops** (subject to RESTART_POLICY):
     - CRASH, NORMAL_EXIT, HEALTH_CHECK_FAILED, UNKNOWN
     - Policy determines if restart happens

  2. **Planned restarts** (bypass RESTART_POLICY):
     - IMAGE_UPDATE, CONFIG_UPDATE, EXTERNAL_UPDATE, MANUAL_STOP
     - These trigger restarts via _perform_periodic_monitoring()
     - Always executed regardless of policy (except MANUAL_STOP which pauses)

  Note: Subclasses can use EXTERNAL_UPDATE for domain-specific triggers
        (e.g., Git updates, database migrations, file changes)
  """
  # Unplanned stops
  UNKNOWN = "unknown"
  CRASH = "crash"                   # Container exited with non-zero code
  NORMAL_EXIT = "normal_exit"       # Container exited with code 0
  HEALTH_CHECK_FAILED = "health_check_failed"  # Health check failures

  # Planned restarts
  MANUAL_STOP = "manual_stop"       # User requested stop via command
  IMAGE_UPDATE = "image_update"     # Restarting for image update
  CONFIG_UPDATE = "config_update"   # Restarting for config change
  EXTERNAL_UPDATE = "external_update"  # Generic external trigger (VCS, DB, file watch, etc.)
  ENV_OVERRIDE = "env_override"     # Restarting for accepted local env override patch
  RESET_FAILED = "reset_failed"     # Reset stopped the app, but volume mutation failed


class RestartPolicy(Enum):
  """
  Container restart policies (Docker-compatible).

  Policies:
    NO: Never restart the container
    ALWAYS: Always restart unless manually stopped
    ON_FAILURE: Only restart on non-zero exit codes
    UNLESS_STOPPED: Always restart unless explicitly stopped by user
  """
  NO = "no"
  ALWAYS = "always"
  ON_FAILURE = "on-failure"
  UNLESS_STOPPED = "unless-stopped"


class HealthCheckMode(Enum):
  """
  Health check modes for determining app readiness before starting tunnels.

  Modes:
    AUTO: Smart detection - uses ENDPOINT if path set, else TCP if port configured, else DELAY
    TCP: TCP port check - works for any protocol (HTTP, WebSocket, gRPC, raw TCP)
    ENDPOINT: HTTP probe to HEALTH_ENDPOINT_PATH - expects 2xx response
    DELAY: Simple time-based delay using TUNNEL_START_DELAY
    DISABLED: No health probing - app is considered ready as soon as container is running
  """
  AUTO = "auto"
  TCP = "tcp"
  ENDPOINT = "endpoint"
  DELAY = "delay"
  DISABLED = "disabled"


@dataclass
class HealthCheckConfig:
  """
  Configuration for health check probing.

  Provides type-safe attribute access instead of dict key access.

  Attributes
  ----------
  mode : str
      Health check mode: "auto", "tcp", "endpoint", or "delay"
  path : str or None
      HTTP endpoint path for "endpoint" mode (e.g., "/health")
  port : int or None
      Container port for health check (None = use main PORT)
  delay : int
      Seconds before first probe / full delay for "delay" mode
  interval : int
      Seconds between probe attempts (tcp/endpoint modes)
  timeout : int
      Max wait time in seconds (0 = unlimited, probe forever)
  on_failure : str
      Behavior when timeout reached: "start" or "skip"
  """
  mode: str = "auto"
  path: Optional[str] = None
  port: Optional[int] = None
  delay: int = 30
  interval: int = 5
  timeout: int = 300
  on_failure: str = "start"

  @classmethod
  def from_dict(cls, config_dict: dict) -> "HealthCheckConfig":
    """
    Create HealthCheckConfig from a configuration dict.

    Parameters
    ----------
    config_dict : dict
        Configuration dict with keys matching attribute names (case-insensitive)

    Returns
    -------
    HealthCheckConfig
        New instance with values from dict (defaults for missing keys)
    """
    # Normalize keys to lowercase
    normalized = {k.lower(): v for k, v in config_dict.items() if v is not None}

    return cls(
      mode=str(normalized.get("mode", "auto")).lower().strip(),
      path=normalized.get("path"),
      port=normalized.get("port"),
      delay=normalized.get("delay", 30),
      interval=normalized.get("interval", 5),
      timeout=normalized.get("timeout", 300),
      on_failure=str(normalized.get("on_failure", "start")).lower().strip(),
    )


_CONFIG = {
  **BasePlugin.CONFIG,

  "PROCESS_DELAY": 5,  # seconds to wait between process calls
  "ALLOW_EMPTY_INPUTS": True,

  "NGROK_EDGE_LABEL": None,  # Optional ngrok edge label for the tunnel
  "NGROK_AUTH_TOKEN" : None,  # Optional ngrok auth token for the tunnel
  "NGROK_USE_API": True,
  'NGROK_DOMAIN': None,
  'NGROK_URL_PING_INTERVAL': 10, # seconds to ping the ngrok URL and to send it in payload
  'NGROK_URL_PING_COUNT': 10, # nr or times we send payload with ngrok url

  # Generic tunnel engine Section
  "TUNNEL_ENGINE": "cloudflare",

  "TUNNEL_ENGINE_ENABLED": True,
  "TUNNEL_ENGINE_PING_INTERVAL": 30,  # seconds
  "EXTRA_TUNNELS_PING_INTERVAL": 30,  # seconds to ping extra tunnel URLs


  # TODO: this flag needs to be renamed both here and in the ngrok mixin
  "DEBUG_WEB_APP": False,  # If True, will run the web app in debug mode
  "CAR_VERBOSE": 1,

  # Container-specific config options
  "IMAGE": None,            # Required container image, e.g. "my_repo/my_app:latest"
  "CONTAINER_ENTRYPOINT": None,        # Optional entrypoint override for the container
  "CONTAINER_START_COMMAND": None,  # Optional command list executed when launching the container
  "CONTAINER_USER": None,          # Optional user override for the container (e.g. "root", "0:0")
  "BUILD_AND_RUN_COMMANDS": [],     # Optional commands executed inside the running container
  "CR_DATA": {              # dict of container registry data
    "SERVER": 'docker.io',  # Optional container registry URL
    "USERNAME": None,       # Optional registry username
    "PASSWORD": None,       # Optional registry password or token
  },
  "ENV": {},                # dict of env vars for the container
  "DYNAMIC_ENV": {},        # backend dynamic env definition; Deeploy may compile DYNAMIC_ENV_UI into this
  "R1FS_ENABLED": False,    # Opt in to the node's R1FS endpoints in this container.
  "CSTORE_ENABLED": False,  # Opt in to the node's ChainStore endpoints, peers, and managed auth environment.
  "WRITABLE_ROOT": False,             # Mount the image filesystem read-only by default.
  "FULL_CONTAINER_CAPABILITIES": False,  # Drop all capabilities unless the Docker default set is requested.
  "ALLOW_NEW_PRIVILEGES": False,       # Prevent processes from acquiring privileges through exec by default.
  # EDGE_NODE_NETWORKING is optional. Its absence permits local dependency inference.
  "PER_NODE_CONFIG": {},    # Deeploy per-node overlays; materialized locally by node address/index
  "PER_NODE_TARGET_NODES": [], # Full Deeploy target order used for PER_NODE_CONFIG.byIndex
  "ENV_OVERRIDES": {
    "ENABLED": False,       # app-local request.json patches under /r1en_system/env-overrides
  },
  "RESET": {
    "ENABLED": False,       # app-local request.json reset under /r1en_system/reset
  },
  "EXPOSED_PORTS": {},      # normalized container-port config keyed by internal container port
  "CONTAINER_RESOURCES" : {
    "cpu": 1,          # e.g. "0.5" for half a CPU, or "1.0" for one CPU core
    "gpu": 0,          # 0 - no GPU, 1 - use GPU
    "memory": "512m",  # e.g. "512m" for 512MB,
    "ports": []        # dict of host_port: container_port mappings (e.g. {8080: 8081}) or list of container ports (e.g. [8080, 9000])
  },
  "RESTART_POLICY": "always",  # "always", "on-failure", "unless-stopped", "no"
  "PINNED_VERSION": False,  # Pin requests include a commit or a registry digest.
  "IMAGE_DIGEST": None,
  "IMAGE_PULL_POLICY": "always",  # "always" will always pull the image
  "DEEPLOY_RUNTIME_ARTIFACTS": None,  # Immutable node-local bindings for restoration
  "AUTOUPDATE" : True, # If True, will check for image updates and pull them if available
  "AUTOUPDATE_INTERVAL": 100,

  # Image pull retry configuration (exponential backoff with jitter)
  # Failed pulls after which an untracked app gives up (0 = unlimited); a tracked deployment never gives up.
  "IMAGE_PULL_MAX_RETRIES": 100,
  "IMAGE_PULL_BACKOFF_BASE": 20,      # Base delay in seconds for exponential backoff

  # Restart retry configuration (exponential backoff)
  "RESTART_MAX_RETRIES": 5,     # Max consecutive restart attempts before giving up (0 = unlimited)
  "RESTART_BACKOFF_INITIAL": 10,  # Initial backoff delay in seconds
  "RESTART_BACKOFF_MAX": 600,    # Maximum backoff delay in seconds (5 minutes)
  "RESTART_BACKOFF_MULTIPLIER": 2,  # Backoff multiplier for exponential backoff
  "RESTART_RESET_INTERVAL": 300,  # Reset retry count after this many seconds of successful run

  # Tunnel restart retry configuration (exponential backoff)
  "TUNNEL_RESTART_MAX_RETRIES": 5,     # Max consecutive tunnel restart attempts (0 = unlimited)
  "TUNNEL_RESTART_BACKOFF_INITIAL": 2,  # Initial tunnel backoff delay in seconds
  "TUNNEL_RESTART_BACKOFF_MAX": 60,     # Maximum tunnel backoff delay in seconds (1 minute)
  "TUNNEL_RESTART_BACKOFF_MULTIPLIER": 2,  # Tunnel backoff multiplier
  "TUNNEL_RESTART_RESET_INTERVAL": 300,  # Reset tunnel retry count after successful run

  "VOLUMES": {},                # @deprecated -- use FIXED_SIZE_VOLUMES instead. Dict mapping host paths to container paths.
  "FILE_VOLUMES": {},           # dict mapping host paths to file configs: {"host_path": {"content": "...", "mounting_point": "..."}}
  "FIXED_SIZE_VOLUMES": {},     # dict mapping logical names to fixed-size volume configs:
                                #   {"vol_name": {"SIZE": "100M", "MOUNTING_POINT": "/app/data", "FS_TYPE": "ext4",
                                #                 "OWNER_UID": None, "OWNER_GID": None, "FORCE_RECREATE": False}}

  # Volume-sync (cross-node state replication). Always-on /r1en_system system
  # volume is provisioned regardless; SYNC.ENABLED only controls the
  # provider/consumer orchestration on top of it. See the sync/ subpackage
  # (constants.py + manager.py + mixin.py) for the full contract.
  "SYNC": {
    "ENABLED": False,             # master switch
    "KEY": None,                  # shared UUID across the sync set (provider+consumer)
    "TYPE": None,                 # "provider" | "consumer"
    "POLL_INTERVAL": 10,          # seconds between sync ticks
    "ALLOW_ONLINE_PROVIDER_CAPTURE": False,  # provider-local opt-in for live container fs capture
    "CONSUMER_APPLY_MODE": "offline_restart",  # consumer-local apply lifecycle policy
    "HSYNC_POLL_INTERVAL": 60,    # seconds between chainstore_hsync refreshes
                                  # (consumer only; provider only calls hset, never hsync).
                                  # Clamped to min 10s. The cheap local-replica hget
                                  # still runs on every tick; only the network round-trip
                                  # is rate-limited here. Failed hsync attempts retry
                                  # sooner than the full interval.
  },

  # Health check configuration (consolidated)
  # Controls how app readiness is determined before starting tunnels
  #
  # Usage examples:
  #   "HEALTH_CHECK": {}                           # TCP check with all defaults
  #   "HEALTH_CHECK": {"PATH": "/health"}          # HTTP endpoint check
  #   "HEALTH_CHECK": {"MODE": "delay", "DELAY": 60}  # Simple delay, no probing
  #   "HEALTH_CHECK": {"PATH": "/health", "TIMEOUT": 0}  # Probe forever until success
  #
  "HEALTH_CHECK": {
    "MODE": "auto",        # "auto" | "tcp" | "endpoint" | "delay"
                           #   "auto": Smart detection (default)
                           #     - If PATH set -> HTTP probe to that path
                           #     - Else if PORT configured -> TCP port check
                           #     - Else -> no delay (immediate ready)
                           #   "tcp": TCP port check (works for any protocol)
                           #   "endpoint": HTTP probe to PATH (requires PATH)
                           #   "delay": Simple wait, no probing
    "PATH": None,          # HTTP endpoint path (e.g., "/health", "/api/ready")
    "PORT": None,          # Container port for health check (None = use main PORT)
    "DELAY": 30,           # Seconds before first probe / full delay for "delay" mode
    "INTERVAL": 5,         # Seconds between probe attempts (tcp/endpoint modes)
    "TIMEOUT": 300,        # Max wait time in seconds (0 = unlimited, probe forever)
    "ON_FAILURE": "start", # "start" | "skip" - behavior when timeout reached
  },

  #### Logging
  "SHOW_LOG_EACH" : 60,       # seconds to show logs
  "SHOW_LOG_LAST_LINES" : 5,  # last lines to show
  "MAX_LOG_LINES" : 10_000,   # max lines to keep in memory
  # When container is STOPPED_MANUALLY (PAUSED state), this will define how often we log its existance
  "PAUSED_STATE_LOG_INTERVAL": 60,
  # Container apps can need more than the core plugin default to stop Docker,
  # tunnel processes, runtime readers, and loop-backed fixed volumes safely.
  "PLUGIN_STOP_TIMEOUT": 45,

  # Semaphore synchronization for paired plugins
  # List of semaphore keys to wait for before starting container
  "SEMAPHORED_KEYS": [],
  # How often to log waiting status (seconds)
  "SEMAPHORE_LOG_INTERVAL": 10,

  # end of container-specific config options

  # @deprecated — Legacy fields superseded by EXPOSED_PORTS.
  # Kept for backward compatibility. New deployments should use EXPOSED_PORTS.
  "PORT": None,                    # Use EXPOSED_PORTS[port].is_main_port
  "CLOUDFLARE_TOKEN": None,        # Use EXPOSED_PORTS[port].token
  "CLOUDFLARE_PROTOCOL": "http",   # Use EXPOSED_PORTS[port].protocol
  "EXTRA_TUNNELS": {},             # Use EXPOSED_PORTS with per-port token
  "TUNNEL_ENGINE_PARAMETERS": {},  # Use EXPOSED_PORTS[port].engine

  'VALIDATION_RULES': {
    **BasePlugin.CONFIG['VALIDATION_RULES'],
  },
}


class ContainerAppRunnerPlugin(
  _RestartBackoffMixin,
  _ImagePullBackoffMixin,
  _TunnelBackoffMixin,
  _FixedSizeVolumesMixin,
  _EnvOverridesMixin,
  _ResetMixin,
  _SyncMixin,
  _ContainerUtilsMixin,
  BasePlugin,
):
  """
  A Ratio1 plugin to run a single Docker/Podman container.

  This plugin:
    - Logs in to a container registry if CR_USER and CR_PASSWORD are provided.
    - Allocates a host port if PORT is provided and exposes it via cloudflare using an access token.
    - Runs the container with optional CPU and memory constraints.
    - Captures logs in real-time using the LogReader class.
    - Stores logs to disk upon plugin close using diskapi_save_pickle_to_output.
    - Supports a restart policy: "always" or ... not
    - Supports pull policy: "always" or ... not
  """

  CONFIG = _CONFIG
  _runner_signature = "CONTAINER_APP_RUNNER"

  @property
  def port(self):
      return getattr(self, '_port', None)


  @port.setter
  def port(self, value):
      self._port = value


  def Pd(self, s, *args, score=-1, **kwargs):
    """
    Print debug message if verbosity level allows.

    Parameters
    ----------
    s : str
        Message to print
    score : int, optional
        Verbosity threshold (default: -1). Message prints if cfg_car_verbose > score
    *args
        Additional positional arguments passed to P()
    **kwargs
        Additional keyword arguments passed to P()

    Returns
    -------
    None
    """
    if self.cfg_car_verbose > score:
      s = "[DEBUG] " + s
      self.P(s, *args, **kwargs)
    return


  # Docker can outlive the Python plugin and must have independent stop proof.
  _deployment_external_workload = True
  _deployment_source_mode = None  # Core sets this from the canonical pipeline before startup.

  @classmethod
  def cleanup_deployment_instance(cls, app_id, instance_id):
    """Reap only this instance's deterministic container, preserving volumes."""
    client = docker.from_env(timeout=10)
    try:
      name = cls._compute_container_name(app_id, instance_id)
      try:
        container = client.containers.get(name)
      except docker.errors.NotFound:
        return True
      container.stop(timeout=5)
      container.remove()
      try:
        client.containers.get(name)
      except docker.errors.NotFound:
        return True
      return False
    except docker.errors.DockerException:
      return False
    finally:
      client.close()

  @staticmethod
  def _compute_container_name(stream_id, instance_id):
    # Qualify with stream_id so two pipelines that happen to reuse the same
    # INSTANCE_ID get distinct container names and cannot stomp each other
    # through _ensure_no_stale_container's force-remove-by-name path. The
    # "car_" prefix guarantees a Docker-valid leading character even when
    # stream_id / instance_id are empty or sanitized down to "_".
    return "car_" + safe_path_component(f"{stream_id}_{instance_id}")


  def _migrate_legacy_car_data(self):
    """One-shot move from the pre-refactor CAR data location to the new
    auto-routed plugin_data/ folder.

    Pre-refactor, persistent state and logs lived under
      {data_folder}/container_apps/{plugin_id}/
    Current layout auto-routes them to
      {data_folder}/pipelines_data/{sid}/{iid}/plugin_data/

    Without migration, `manually_stopped` flags and any co-located logs
    reset on upgrade. This method moves each legacy entry once, deletes
    the legacy directory, and is idempotent (the `is_dir()` guard
    short-circuits on every subsequent run). Failure-tolerant: any
    exception is logged and container startup proceeds.
    """
    try:
      get_df = getattr(self, 'get_data_folder', None)
      if get_df is None:
        return
      data_folder = get_df()
      plugin_id = getattr(self, 'plugin_id', None)
      if not plugin_id:
        return
      legacy_dir = os.path.join(data_folder, _LEGACY_CONTAINER_APPS_SUBFOLDER, plugin_id)
      if not os.path.isdir(legacy_dir):
        return  # nothing to migrate -- idempotent no-op

      # Resolve the new auto-routed plugin_data/ directory and the sibling
      # logs/ directory. Persistent state (persistent_state.pkl) lives in
      # plugin_data/ at the new layout; container_logs.pkl is written to
      # the sibling logs/ folder (see _stop_container_and_save_logs_to_disk).
      # Routing the legacy log file into plugin_data/ would strand it under
      # a subfolder nothing reads or rewrites. Prefer the plugin-base
      # accessor from the diskapi mixin; fall back to the subfolder resolver
      # when unavailable (plain tests).
      new_dir = None
      logs_dir = None
      get_base = getattr(self, '_get_plugin_absolute_base', None)
      if callable(get_base):
        base = get_base()
        if base:
          new_dir = os.path.join(base, 'plugin_data')
          logs_dir = os.path.join(base, 'logs')
      if new_dir is None:
        sub_fn = getattr(self, '_resolve_data_subfolder', None)
        if callable(sub_fn):
          resolved = sub_fn(None)
          if resolved:
            new_dir = os.path.join(data_folder, resolved)
            logs_resolved = sub_fn('logs')
            if logs_resolved:
              logs_dir = os.path.join(data_folder, logs_resolved)
      if new_dir is None:
        self.P(
          f"Legacy CAR data migration skipped: cannot resolve new plugin_data dir",
          color='y',
        )
        return
      os.makedirs(new_dir, exist_ok=True)

      moved = 0
      for entry in sorted(os.listdir(legacy_dir)):
        src = os.path.join(legacy_dir, entry)
        if entry == _CONTAINER_LOGS_FILE and logs_dir is not None:
          dest_dir = logs_dir
          os.makedirs(dest_dir, exist_ok=True)
        else:
          dest_dir = new_dir
        dest = os.path.join(dest_dir, entry)
        if os.path.exists(dest):
          self.P(
            f"Legacy CAR data migration: destination {dest} already exists, "
            f"keeping new and discarding legacy {src}",
            color='y',
          )
          continue
        shutil.move(src, dest)
        moved += 1

      shutil.rmtree(legacy_dir, ignore_errors=True)
      # Drop the empty wrapper dir too if no other plugin's data lives there.
      parent = os.path.dirname(legacy_dir)
      try:
        os.rmdir(parent)
      except OSError:
        pass

      self.P(
        f"Legacy CAR data migration complete: moved {moved} entries from {legacy_dir}"
      )
    except Exception as exc:
      self.P(f"Legacy CAR data migration skipped: {exc}", color='y')


  def __reset_vars(self):
    """
    Reset the runtime state of the plugin to its initial values.

    Called by `on_init` and by `_restart_container` before every start from scratch: it creates a new
    Docker client, empties the container, port, volume, tunnel and log state, and resets the restart and
    image pull counters. It ends with `_after_reset`, where a subclass resets its own state.

    Returns
    -------
    None

    Raises
    ------
    RuntimeError
      When the Docker daemon cannot be reached.

    Examples
    --------
    >>> self.__reset_vars()
    >>> self.container is None
    True
    """
    self.container = None
    self.container_id = None
    self.container_name = self._compute_container_name(
      self._stream_id, self.cfg_instance_id,
    )

    # One-shot migration from pre-refactor container_apps/{plugin_id}/ to
    # the auto-routed plugin_data/. Runs before any diskapi read/write so
    # legacy persistent_state.pkl / container_logs.pkl are in place at the
    # new location by the time we load them.
    self._migrate_legacy_car_data()

    # Initialize Docker client with proper error handling
    try:
      self.docker_client = docker.from_env()
      # Verify Docker daemon is accessible by pinging it
      self.docker_client.ping()
    except docker.errors.DockerException as e:
      raise RuntimeError(
        f"Failed to connect to Docker daemon: {e}\n"
        "Please ensure Docker is installed and running:\n"
        "  - Check: systemctl status docker (Linux) or Docker Desktop (Windows/Mac)\n"
        "  - Start: systemctl start docker (Linux) or start Docker Desktop\n"
        "  - Verify: docker ps"
      ) from e
    except Exception as e:
      raise RuntimeError(
        f"Unexpected error initializing Docker client: {e}\n"
        "Please verify Docker installation and permissions."
      ) from e

    self.container_logs = self.deque(maxlen=self.cfg_max_log_lines)

    # Handle port allocation for main port and additional ports
    self.extra_ports_mapping = {}  # Dictionary to store host_port -> container_port mappings
    self.inverted_ports_mapping = {} # inverted mapping for docker-py container_port -> host_port

    self.volumes = {}
    self._fixed_volumes = []  # list of FixedVolume instances for cleanup tracking
    self.env = {}
    self.dynamic_env = {}
    self._runtime_edge_networking = None  # Resolve permissions again after the target config is materialized.
    self._runtime_semaphore_waits = None
    self._normalized_exposed_ports = {}
    self._normalized_main_exposed_port = None

    # Container state machine
    self.container_state = ContainerState.UNINITIALIZED
    self.stop_reason = StopReason.UNKNOWN
    self._cleanup_failed = False
    self._cleanup_retry_abandoned_logged = False
    self._manual_stop_pending = False

    # Restart policy and retry logic
    self._consecutive_failures = 0
    self._last_failure_time = 0
    self._next_restart_time = 0
    self._restart_backoff_seconds = 0
    self._last_successful_start = None

    # Initialize tunnel process
    self.tunnel_process = None

    # Extra tunnels management
    self.extra_tunnel_processes = {}  # Dict: {container_port: process_handle}
    self.extra_tunnel_urls = {}       # Dict: {container_port: public_url}
    self.extra_tunnel_log_readers = {}  # Dict: {container_port: {"stdout": reader, "stderr": reader}}
    self.extra_tunnel_configs = {}    # Dict: {container_port: token}
    self.extra_tunnel_start_times = {}  # Dict: {container_port: timestamp}

    # Tunnel restart backoff tracking (per port)
    self._tunnel_consecutive_failures = {}  # Dict: {container_port: failure_count}
    self._tunnel_last_failure_time = {}     # Dict: {container_port: timestamp}
    self._tunnel_next_restart_time = {}     # Dict: {container_port: timestamp}
    self._tunnel_last_successful_start = {} # Dict: {container_port: timestamp}

    # Log streaming
    self.log_thread = None
    self.exec_threads = []
    self._stop_event = threading.Event()

    # Container start time tracking
    self.container_start_time = None

    # Periodic intervals
    self._last_image_check = 0
    self._last_extra_tunnels_ping = 0
    self._last_paused_log = 0  # Track when we last logged the paused message
    self._last_sync_check = 0  # _SyncMixin throttle

    # Volume-sync state. SyncManager is lazy-init'd by _ensure_sync_manager
    # the first time a tick fires (or on_init for early provisioning).
    self._sync_manager = None
    self._sync_unavailable = False
    self._sync_control_unavailable = False
    self._runtime_stop_degraded = False
    self._env_overrides_manager = None
    self._env_overrides_unavailable = False
    self._reset_manager = None
    self._reset_unavailable = False

    # Image update tracking
    self.current_image_hash = None
    self._launch_image = {}  # Exact image resolved for this start, independent of mutable local tags.
    self._prepared_update_image = None  # Handed off from a live tag update to its next launch only.

    # Image pull backoff tracking
    self._image_pull_failures = 0
    self._next_image_pull_time = 0
    self._fixed_volume_setup_pending = False
    # The id this Docker store gives the bound image of a tracked container app, set by `_ensure_bound_image` before
    # each launch and restart of the launch path, and kept by `_restart_container`; the inline restarts of volume
    # sync and reset reuse it. Until one is set the container is started by the bound id (`_get_full_image_ref`).
    self._bound_image_store_id = None

    # Command execution state
    self._commands_started = False
    self._workload_failure_counted = False
    self._commands_failed = False

    # App readiness tracking (for tunnel startup gating)
    self._app_ready = False
    self._health_probe_start = None
    self._last_health_probe = 0
    self._health_probing_disabled = False  # Set True if health config is invalid

    # Tunnel startup gating
    self._tunnel_start_allowed = False

    self._after_reset()

    return


  def _after_reset(self):
    """
    Hook for subclasses to reset additional state.

    Called after parent reset to allow subclasses to initialize
    their own state variables.

    Returns
    -------
    None
    """
    return

  # ============================================================================
  # Persistent State Management (General Purpose)
  # ============================================================================


  def _load_persistent_state(self):
    """
    Load persistent state from disk.

    Returns
    -------
    dict
        Persistent state dictionary (empty dict if no state exists)
    """
    state = self.diskapi_load_pickle_from_data(_PERSISTENT_STATE_FILE)
    return state if state is not None else {}


  def _save_persistent_state(self, **kwargs):
    """
    Save or update persistent state fields.

    Parameters
    ----------
    **kwargs
        State fields to save/update (e.g., manually_stopped=True)

    Returns
    -------
    None

    Examples
    --------
    >>> self._save_persistent_state(manually_stopped=True, last_config_hash="abc123")
    """
    # Load existing state
    state = self._load_persistent_state()
    # Update with new values
    state.update(kwargs)
    # Save back to disk (diskapi auto-routes to pipelines_data/{sid}/{iid}/plugin_data/)
    self.diskapi_save_pickle_to_data(state, _PERSISTENT_STATE_FILE)
    return

  def _deployment_tracks_runtime(self):
    return bool(getattr(self, "_deployment_operation_key", None) or
                getattr(self, "cfg_deeploy_runtime_artifacts", None))

  def _follows_image(self):
    # Workers set _deployment_pins_image to False: their source is Git, regardless of the base image.
    return self._deployment_source_mode == "following" and self._deployment_pins_image()

  def _deployment_pins_image(self):
    """
    Whether a pinned revision identifies its workload by Docker image.

    Container apps run the requested image. Workers override this because their payload is a Git
    checkout and their base image has its own pull policy.

    Returns
    -------
    bool
      True for a container app: its saved image id is a requirement for starting. False for a runner
      whose saved image id is only information.

    Examples
    --------
    >>> ContainerAppRunnerPlugin._deployment_pins_image(app)
    True
    >>> WorkerAppRunnerPlugin._deployment_pins_image(worker)
    False
    """
    # When a container app is pinned, the pin selects its Docker image.
    return True

  def _get_pinned_deployment_artifacts(self):
    """
    Return the identifiers this deployment is bound to.

    They come from the restoration command (`DEEPLOY_RUNTIME_ARTIFACTS`) when the coordinator restores
    a previous revision, otherwise from the state this plugin saved for its current operation. A
    restoration command without a registry reference (one made from a record older than that
    reference) is completed with the reference this node saved for the same operation and image.

    Returns
    -------
    dict
      The keys that are known among `image_id` (the image's id in the local Docker store,
      `sha256:...`), `image_ref` (where a registry serves exactly that image,
      `repository@sha256:...`) and, for a worker, `git_commit`. Empty for a deployment that is not
      tracked or has not started yet.

    Raises
    ------
    ValueError
      When the restoration command carries a malformed binding, a registry reference outside the
      repository this app is configured with, or no image id for a runner that is bound to its image.
    TypeError
      When the restoration command's `image_ref`, `image_id` or `git_commit` holds a value that is not
      a string (the format checks pass it to `re.fullmatch`); a null `git_commit` is ignored.

    Notes
    -----
    The command's registry reference passes `_is_configured_registry_ref`, the same test by which
    this node picks the reference it saves and reports, so a reference this node reported for the
    same configuration always passes. It is checked before anything is pulled: every pull of the
    bound image takes its references from this binding.

    Examples
    --------
    >>> plugin._get_pinned_deployment_artifacts()
    {'image_id': 'sha256:9f2c...'}
    >>> plugin.cfg_deeploy_runtime_artifacts = {"image_id": "sha256:9f2c...", "image_ref": "other-registry:5000/acme/shop@sha256:4f1c..."}
    >>> plugin._get_pinned_deployment_artifacts()   # the app is configured with ghcr.io/acme/shop
    Traceback (most recent call last):
    ValueError: Invalid immutable deployment image binding
    """
    if self._deployment_source_mode == "following":
      # Old deployments can have both a retired binding and a saved binding. Neither governs a new start.
      return {}
    explicit = getattr(self, "cfg_deeploy_runtime_artifacts", None)
    if explicit is not None:
      if not isinstance(explicit, dict):
        # Not a binding at all: refuse the restoration command, as before.
        raise ValueError("Invalid immutable deployment image binding")
      # An image id is required only where the image is what gets restored. A worker is restored from
      # its Git commit on a base image it pulls again; an image id sent along is checked for form only.
      if (self._deployment_pins_image() or "image_id" in explicit) and not re.fullmatch(
          r"sha256:[0-9a-f]{64}", explicit.get("image_id", "")):
        # A missing or malformed image id where one is needed: nothing can be restored from it.
        raise ValueError("Invalid immutable deployment image binding")
      # The registry reference is optional, but what is pulled from it must be a repository (with an
      # optional registry host and port) and a digest and nothing else, in the repository this app is
      # configured with: the node pulls only where its configuration says, never where a command
      # says. It is the same test by which this node chose the reference it saved and reported.
      if "image_ref" in explicit and not self._is_configured_registry_ref(explicit["image_ref"]):
        # Refuse the whole restoration command: a reference of any other shape or repository is never pulled.
        raise ValueError("Invalid immutable deployment image binding")
      commit = explicit.get("git_commit")
      if commit is not None and not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Invalid immutable deployment Git binding")
      # A copy of the command's binding, completed below; the configuration itself is not changed.
      artifacts = dict(explicit)
      if self._deployment_pins_image() and "image_ref" not in artifacts:
        # A restoration made from a record older than the registry reference carries none. Returned as
        # sent, the binding read before each start would lack the exact reference this node saved earlier
        # (`_capture_deployment_image` adds it again from the running image's RepoDigests only once the
        # container runs, and for an image loaded by hand it would save the binding without it), so a lost
        # image could be fetched again only through the configured tag. Read back what this node saved.
        saved = self._load_persistent_state().get("deployment_runtime_artifacts", {})
        # The saved reference, used only when it was saved for this operation and for this image.
        image_ref = saved.get("artifacts", {}).get("image_ref")
        if image_ref and saved.get("operation_key") == getattr(self, "_deployment_operation_key", None) \
            and saved["artifacts"].get("image_id") == artifacts["image_id"]:
          # With it the next loss of the Docker store is repaired by an exact pull, not through the tag.
          artifacts["image_ref"] = image_ref
      # The command's binding, with the registry reference when this node knows it.
      return artifacts
    operation_key = getattr(self, "_deployment_operation_key", None)
    if not operation_key:
      # A directly configured pin still starts by immutable id after the requested digest was pulled.
      return self.get_deployment_runtime_artifacts() if self._deployment_source_mode == "pinned" else {}
    saved = self._load_persistent_state().get("deployment_runtime_artifacts", {})
    if saved.get("operation_key") == operation_key:
      return dict(saved.get("artifacts", {}))
    return {}

  def _save_deployment_artifacts(self, artifacts):
    self._deployment_runtime_artifacts = dict(artifacts)
    if getattr(self, "_deployment_operation_key", None) and self._deployment_source_mode != "following":
      binding = {
        "operation_key": self._deployment_operation_key, "artifacts": dict(artifacts),
      }
      self._save_persistent_state(deployment_runtime_artifacts=binding)
      if self._load_persistent_state().get("deployment_runtime_artifacts") != binding:
        raise RuntimeError("Immutable runtime binding could not be persisted")

  def get_deployment_runtime_artifacts(self):
    """Expose immutable identifiers only; never Docker environment or credentials."""
    return dict(getattr(self, "_deployment_runtime_artifacts", {}))

  def _capture_deployment_image(self):
    """
    Record the id of the image the started container really runs.

    Called once on the plugin thread right after the container starts, so that publishing the node's
    status needs no Docker call. For a runner bound to its image the running image must be the bound
    one (`_is_bound_image`): the saved id, or, when this Docker store gives the image another id, the
    image listed under the saved registry reference; the saved id is kept either way. For a worker the
    id is only information: after its base image was pulled again the id can be a new one, and that
    must not fail the start.

    A runner bound to its image also gets its registry reference here when the binding has none (a
    binding made before the reference existed, or restored from such a record). It is added at the
    start and not while the plugin initializes: a failed save then fails this start, which is tried
    again, and not the whole plugin. When the image has no reference in the configured repository
    (built or loaded locally, or pulled from another repository), one red line says so at each start.

    Returns
    -------
    None

    Raises
    ------
    RuntimeError
      When a tracked deployment's container has no usable image id, when a runner bound to its image
      runs a different one, or when the binding cannot be saved.

    Examples
    --------
    >>> plugin._capture_deployment_image()
    >>> plugin.get_deployment_runtime_artifacts()
    {'image_id': 'sha256:9f2c...', 'image_ref': 'ghcr.io/acme/shop@sha256:4f1c...'}
    """
    artifacts = self._get_pinned_deployment_artifacts()
    # One Docker call for the image of the running container: its id, and where registries serve it.
    image = self.container.image
    # Its id in the local Docker store: what the binding is compared with below.
    image_id = image.id
    if not isinstance(image_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
      if self._deployment_tracks_runtime():
        raise RuntimeError("Running container image identity is unavailable")
      return
    # Only a runner bound to its image must run exactly the saved one. A worker's base image may be a
    # newer pull of the same tag: its id is recorded below, replacing the one that was lost.
    if self._deployment_source_mode == "pinned" and getattr(self, "_launch_image", None):
      artifacts = dict(self._launch_image)
    if self._deployment_pins_image() and artifacts.get("image_id"):
      # Only a runner bound to its image must run exactly the saved one; under another image store than
      # the one that made the binding, that image has another id and is known by its registry reference.
      # The saved id is not rewritten: the binding the node reports and a restoration brings stays the same.
      if not self._is_bound_image(image, artifacts):
        # Any other image fails this start, as before: nothing but the bound image runs for this deployment.
        raise RuntimeError("Running container does not match the immutable image binding")
    else:
      # A worker's base image may be a newer pull of the same tag: its id is recorded, replacing the one
      # that was lost. A runner bound to its image records here the id of its first start, as before.
      artifacts["image_id"] = image_id
    if self._follows_image():
      # Use the registry digest resolved for this launch: RepoDigests can include several tags' digests.
      launched = getattr(self, "_launch_image", {})
      if launched.get("image_id") != image_id:
        raise RuntimeError("Running container does not match the image resolved for launch")
      artifacts.update(launched)
      self.current_image_hash = launched["image_ref"]
    if self._deployment_tracks_runtime() and self._deployment_pins_image() and not artifacts.get("image_ref"):
      # A binding without a registry reference: add it now that the container is known to run the
      # bound image, so the next loss of the Docker store can be repaired by an exact pull.
      image_ref = self._get_image_registry_ref(image)
      if image_ref:
        # Kept with the binding from now on, and reported with it.
        artifacts["image_ref"] = image_ref
      else:
        self.P(
          "The bound image {} has no registry reference in the configured repository (built or loaded locally, "
          "or pulled from another repository). If it is lost from the local Docker store, it can be found again "
          "only through the configured tag '{}'.".format(image_id, super()._get_full_image_ref()),
          color='r'
        )
    self._save_deployment_artifacts(artifacts)

  def _get_full_image_ref(self):
    """Return the image reference for the current operation.

    A following container uses the local ID of the selected launch image.
    A bound container uses the image ID in this Docker store when known,
    or its saved binding. Worker base images use the configured reference.

    Parameters
    ----------
    None

    Returns
    -------
    str
      Resolved local image ID or the configured reference.

    Raises
    ------
    ValueError
      An explicit image binding is invalid.

    Notes
    -----
    Fixed-volume metadata inspects the resolved launch ID because pulling
    a digest need not update the local tag. A newer store can also list
    the bound digest under a different local ID.

    Examples
    --------
    >>> tracked_app._get_full_image_ref()
    'sha256:9f2c...'
    >>> tracked_worker._get_full_image_ref()
    'node:22'
    """
    if not self._deployment_pins_image():
      # Not bound to an image: the configured reference is the only thing a registry can serve.
      return super()._get_full_image_ref()
    if self._deployment_source_mode == "following" and getattr(self, "_launch_image", None):
      # Also inspect this id when provisioning fixed volumes: pulling by digest need not update a local tag.
      return self._launch_image["image_id"]
    artifacts = self._get_pinned_deployment_artifacts()
    if not artifacts.get("image_id"):
      # Not bound yet: the configured reference, which the first start resolves once.
      return super()._get_full_image_ref()
    # The id under which the last image check that found the bound image (`_ensure_bound_image`, run before each
    # launch and restart of the launch path; the inline restarts of volume sync and reset reuse its last value)
    # found it in this Docker store, or the saved id until one did; both name the bound image.
    return self._bound_image_store_id or artifacts["image_id"]


  def _load_manual_stop_state(self):
    """
    Load manual stop state from persistent storage.

    Returns
    -------
    bool
        True if container was manually stopped, False otherwise
    """
    state = self._load_persistent_state()
    return state.get("manually_stopped", False)


  def _clear_manual_stop_state(self):
    """
    Clear manual stop state (called on RESTART command).

    Returns
    -------
    None
    """
    self._save_persistent_state(manually_stopped=False)
    return

  # ============================================================================
  # End of Persistent State Management
  # ============================================================================

  # ============================================================================
  # Restart Policy and Retry Logic
  # ============================================================================


  def _normalize_restart_policy(self, policy):
    """
    Normalize restart policy to RestartPolicy enum.

    Parameters
    ----------
    policy : str, RestartPolicy, or None
        Policy string, enum, or None

    Returns
    -------
    RestartPolicy
        Normalized RestartPolicy enum value
    """
    if policy is None:
      return RestartPolicy.NO

    # Already an enum
    if isinstance(policy, RestartPolicy):
      return policy

    # Convert string to enum (case-insensitive)
    if isinstance(policy, str):
      policy_str = policy.lower().strip()
      try:
        return RestartPolicy(policy_str)
      except ValueError:
        self.P(f"Unknown restart policy '{policy}', defaulting to 'no'", color='r')
        return RestartPolicy.NO

    # Unknown type
    self.P(f"Invalid restart policy type {type(policy)}, defaulting to 'no'", color='r')
    return RestartPolicy.NO


  def _should_restart_container(self, stop_reason=None):
    """
    Determine if container should be restarted based on RESTART_POLICY and stop reason.

    Implements Docker-style restart policies:
    - NO: Never restart
    - ALWAYS: Always restart (unless manually stopped)
    - ON_FAILURE: Restart only on non-zero exit code
    - UNLESS_STOPPED: Always restart unless explicitly stopped by user

    Parameters
    ----------
    stop_reason : StopReason, optional
        StopReason enum value indicating why container stopped

    Returns
    -------
    bool
        True if container should be restarted
    """
    policy = self._normalize_restart_policy(self.cfg_restart_policy)
    stop_reason = stop_reason or self.stop_reason

    # Never restart if manually stopped (user sent STOP command)
    if stop_reason == StopReason.MANUAL_STOP:
      self.Pd(f"Container manually stopped, restart policy '{policy.value}' will not trigger restart")
      return False

    if stop_reason == StopReason.RESET_FAILED:
      self.Pd("Container stopped after failed reset; restart policy will not trigger restart")
      return False

    # Check if we're in PAUSED state
    if self.container_state == ContainerState.PAUSED:
      self.Pd("Container is paused, restart policy will not trigger restart")
      return False

    # Policy: NO - never restart
    if policy == RestartPolicy.NO:
      return False

    # Policy: ALWAYS - restart unless manually stopped
    if policy == RestartPolicy.ALWAYS:
      return True

    # Policy: UNLESS_STOPPED - same as always in this implementation
    if policy == RestartPolicy.UNLESS_STOPPED:
      return True

    # Policy: ON_FAILURE - only restart on crashes
    if policy == RestartPolicy.ON_FAILURE:
      return stop_reason in [
        StopReason.CRASH,
        StopReason.HEALTH_CHECK_FAILED,
        StopReason.UNKNOWN,
      ]

    # Fallback (should never reach here due to normalization)
    self.P(f"Unhandled restart policy '{policy}', defaulting to no restart", color='r')
    return False


  def _set_container_state(self, new_state, stop_reason=None):
    """
    Update container state and optionally stop reason.

    Parameters
    ----------
    new_state : ContainerState
        ContainerState enum value
    stop_reason : StopReason, optional
        Optional StopReason enum value

    Returns
    -------
    None
    """
    old_state = self.container_state
    self.container_state = new_state

    if stop_reason:
      self.stop_reason = stop_reason
    # end if

    if new_state == ContainerState.PAUSED and self._deployment_source_mode == "following":
      # An owner stop keeps the pipeline but removes the workload. Keep the last failed checkout
      # for failed builds only; there is no running artifact for a confirmed manual pause.
      self._deployment_runtime_artifacts = {}
      self._deployment_source_error = None  # A paused worker has also stopped polling its branch.
      self.report_deployment_status("stopped")

    self.Pd(f"Container state: {old_state.value} -> {new_state.value}", score=0)
    return


  def _is_reset_failure_halt_active(self):
    """Return True when a failed reset must block implicit container starts."""
    return (
      getattr(self, "container_state", None) == ContainerState.FAILED
      and getattr(self, "stop_reason", None) == StopReason.RESET_FAILED
    )


  def _mark_reset_volume_reset_failed(self, error=None):
    """Keep the app stopped after reset volume mutation fails."""
    message = "Reset volume mutation failed; keeping container stopped until explicit RESTART"
    if error:
      message = f"{message}: {error}"
    self.P(message, color='r')
    self._set_container_state(ContainerState.FAILED, StopReason.RESET_FAILED)
    return

  # ============================================================================
  # End of Restart Policy Logic
  # ============================================================================

  # ============================================================================
  # Health Check Configuration
  # ============================================================================


  def _get_health_config(self) -> HealthCheckConfig:
    """
    Get effective health check configuration with defaults.

    Merges HEALTH_CHECK dict values with defaults.

    Returns
    -------
    HealthCheckConfig
        Complete health check configuration with attributes:
        - mode: "auto" | "tcp" | "endpoint" | "delay"
        - path: HTTP endpoint path or None
        - port: Container port or None (uses main PORT)
        - delay: Seconds before first probe
        - interval: Seconds between probes
        - timeout: Max wait time (0 = unlimited)
        - on_failure: "start" | "skip"
    """
    health_check_dict = getattr(self, 'cfg_health_check', None) or {}
    return HealthCheckConfig.from_dict(health_check_dict)


  def _get_effective_health_mode(self, health_config: HealthCheckConfig = None) -> HealthCheckMode:
    """
    Determine the effective health check mode based on configuration.

    For "auto" mode, determines the best check method:
    - If PATH set -> ENDPOINT
    - Else if PORT configured -> TCP
    - Else -> DELAY (no ports to check)

    Parameters
    ----------
    health_config : HealthCheckConfig, optional
        Health config (from _get_health_config). If None, fetches it.

    Returns
    -------
    HealthCheckMode
        Effective health check mode enum value
    """
    if health_config is None:
      health_config = self._get_health_config()

    # Try to convert string to enum
    try:
      mode_enum = HealthCheckMode(health_config.mode)
    except ValueError:
      self.P(f"Unknown HEALTH_CHECK MODE '{health_config.mode}', using 'auto'", color='y')
      mode_enum = HealthCheckMode.AUTO

    # Validate endpoint mode has required path
    if mode_enum == HealthCheckMode.ENDPOINT:
      if not health_config.path:
        self.P(
          "HEALTH_CHECK MODE='endpoint' requires PATH to be set. "
          "Falling back to 'tcp' mode.",
          color='y'
        )
        return HealthCheckMode.TCP if self._get_main_container_port() else HealthCheckMode.DELAY
      return HealthCheckMode.ENDPOINT

    # Direct modes pass through
    if mode_enum in (HealthCheckMode.TCP, HealthCheckMode.DELAY, HealthCheckMode.DISABLED):
      return mode_enum

    # Auto mode: smart detection
    if health_config.path:
      return HealthCheckMode.ENDPOINT
    elif self._get_main_container_port():
      return HealthCheckMode.TCP
    return HealthCheckMode.DELAY

  # ============================================================================
  # End of Health Check Configuration
  # ============================================================================

  def _normalize_container_command(self, value, *, field_name):
    """
    Normalize a container command into a Docker-compatible representation.

    Parameters
    ----------
    value : str, list, tuple, or None
        Command to normalize
    field_name : str
        Name of the configuration field (for error messages)

    Returns
    -------
    str, list, or None
        Normalized command ready for Docker

    Raises
    ------
    ValueError
        If command format is invalid
    """
    if value is None:
      return None

    if isinstance(value, str):
      normalized = value.strip()
      return normalized or None

    if isinstance(value, (list, tuple)):
      command = [str(part).strip() for part in value]
      if not all(command):
        raise ValueError(f"{field_name} entries must be non-empty strings")
      return command

    raise ValueError(f"{field_name} must be None, a string, or a list/tuple of strings")


  def _normalize_command_sequence(self, value, *, field_name):
    """
    Normalize build/run command sequences into a list of shell fragments.

    Parameters
    ----------
    value : str, list, tuple, or None
        Command sequence to normalize
    field_name : str
        Name of the configuration field (for error messages)

    Returns
    -------
    list of str
        Normalized command list

    Raises
    ------
    ValueError
        If command sequence format is invalid
    """
    if value is None:
      return []

    if isinstance(value, str):
      normalized = value.strip()
      return [normalized] if normalized else []

    if isinstance(value, (list, tuple)):
      commands = [str(cmd).strip() for cmd in value if str(cmd).strip()]
      if len(commands) != len(value):
        raise ValueError(f"{field_name} entries must be non-empty strings")
      return commands

    raise ValueError(f"{field_name} must be a string or an iterable of strings")


  def _validate_runner_config(self):
    """
    Validate configuration and prepare normalized command data.

    Returns
    -------
    None

    Raises
    ------
    ValueError
        If configuration is invalid
    """
    self._apply_per_node_config()
    image = getattr(self, 'cfg_image', None)
    if not image or not isinstance(image, str) or not image.strip():
      raise ValueError("IMAGE is required and must be a non-empty string")

    self._entrypoint = self._normalize_container_command(
      getattr(self, 'cfg_container_entrypoint', None),
      field_name='CONTAINER_ENTRYPOINT',
    )

    self._start_command = self._normalize_container_command(
      getattr(self, 'cfg_container_start_command', None),
      field_name='CONTAINER_START_COMMAND',
    )

    self._build_commands = self._normalize_command_sequence(
      getattr(self, 'cfg_build_and_run_commands', None),
      field_name='BUILD_AND_RUN_COMMANDS',
    )

    self._refresh_normalized_exposed_ports_state()

    # Validate health endpoint port (soft error - disables health probing if invalid)
    self._validate_health_endpoint_port()

    self._validate_subclass_config()
    return


  def _validate_sync_config(self):
    """
    Validate the SYNC config block when ENABLED.

    Disables SYNC with a red log line rather than raising; the system volume itself is independent and the
    rest of the plugin must keep running. Checked in this order: ``SYNC.KEY`` is a non-empty string,
    ``SYNC.TYPE`` is ``provider`` or ``consumer``, and the set's secret (``ENV.R1EN_SYNC_SECRET``), when the
    job has one, is exactly 64 lowercase hex characters. A secret in any other form (a passphrase, uppercase
    hex, an empty string, a number) disables SYNC on this job: there is no fallback to the shared key, because
    a job that was given a secret must never publish or apply under the key every node holds.

    Returns
    -------
    None
      The verdict is kept in ``_sync_config_refused`` (True when a check fails), which ``_sync_enabled``
      reads. The configuration is not changed.

    Notes
    -----
    Runs at init and at every restart, config edits included. Each run decides again from the current
    configuration: a refused block logs its red line once per run and keeps SYNC off (no provider or consumer
    tick work, no ``R1_SYNC_TYPE`` or ``R1_SYNC_KEY`` for the app), and the run after a corrected
    configuration turns SYNC back on. The verdict is not written into ``SYNC.ENABLED``: on a node
    ``cfg_sync`` is a copy of the block, so that write would be lost. The log lines never contain the secret:
    the refusal names the variable, and the green line names the archive format (``r1fs-set-v1`` with a
    secret, ``r1fs-default`` without).

    Examples
    --------
    >>> plugin.config_data["SYNC"] = {"ENABLED": True, "KEY": "k", "TYPE": "provider"}
    >>> plugin.config_data["ENV"] = {"R1EN_SYNC_SECRET": "not-64-hex"}
    >>> plugin._validate_sync_config()
    >>> plugin._sync_enabled(), plugin.cfg_sync["ENABLED"]
    (False, True)
    """
    # Each run decides again: without this a block refused once would stay refused after it was corrected.
    self._sync_config_refused = False
    if not self._sync_requested():
      return
    sync = self._sync_cfg()
    key = sync.get("KEY")
    role = sync.get("TYPE")
    if not key or not isinstance(key, str):
      self.P(
        "[sync] SYNC.ENABLED but SYNC.KEY missing/empty; disabling SYNC.",
        color="r",
      )
      # Kept on the plugin: `sync` is a copy of the block on a node, so a write to it left SYNC on.
      self._sync_config_refused = True
      return
    if role not in ("provider", "consumer"):
      self.P(
        f"[sync] SYNC.TYPE must be 'provider' or 'consumer' (got {role!r}); disabling SYNC.",
        color="r",
      )
      # Kept on the plugin for the same reason; before, the app still got this TYPE and the KEY in its env.
      self._sync_config_refused = True
      return
    # The set's secret from the job's configured ENV; None means a set that uses the shared key.
    secret = self.cfg_sync_secret
    # A configured secret must be 64 lowercase hex characters, whole string (fullmatch: the pattern is unanchored).
    if secret is not None and not (isinstance(secret, str) and HEX64_RE.fullmatch(secret)):
      self.P(
        "[sync] R1EN_SYNC_SECRET must be 64 lowercase hex characters; disabling SYNC.",
        color="r",
      )
      # No shared-key fallback: with a malformed secret this job neither publishes nor applies. Kept on the
      # plugin: written into the copy `sync`, the refusal was lost and the job went on publishing or applying.
      self._sync_config_refused = True
      return
    self.P(
      f"[sync] SYNC enabled: role={role}, key={key}, "
      f"poll={self._sync_poll_interval()}s, "
      f"encryption={ARCHIVE_ENCRYPTION_SET if secret is not None else ARCHIVE_ENCRYPTION}",
      color="g",
    )
    return


  def _validate_subclass_config(self):
    """
    Hook for subclasses to enforce additional validation.

    Allows subclasses to add their own configuration validation
    beyond the base container configuration checks.

    Returns
    -------
    None

    Raises
    ------
    ValueError
        If subclass-specific validation fails
    """
    return

  def _normalize_per_node_config(self, raw_config):
    return normalize_config(
      raw_config,
      label=CANONICAL_PER_NODE_CONFIG_KEY,
      config_keys=(CANONICAL_PER_NODE_CONFIG_KEY,),
    )


  def _apply_per_node_config(self):
    config_data = getattr(self, "config_data", None)
    if not isinstance(config_data, dict):
      return False

    raw_config = config_data.get(CANONICAL_PER_NODE_CONFIG_KEY)
    if raw_config is None:
      return False

    fallback_targets = (
      getattr(self, f"cfg_{PER_NODE_TARGET_NODES_KEY.lower()}", [])
      or getattr(self, "cfg_chainstore_peers", [])
    )
    overlay, node_index = self._local_config_overlay(config_data, fallback_targets)
    config_data.pop(CANONICAL_PER_NODE_CONFIG_KEY, None)

    if not overlay:
      return False

    for key, value in overlay.items():
      config_data[key] = deep_merge_config(config_data.get(key), value)
      try:
        setattr(self, f"cfg_{str(key).lower()}", config_data[key])
      except AttributeError:
        # Runtime cfg_* accessors may be read-only properties backed by config_data.
        pass
    self.Pd(
      f"Applied PER_NODE_CONFIG overlay for node={getattr(self, 'ee_addr', None)} index={node_index}",
      score=1,
    )
    return True

  def _local_config_overlay(self, config, fallback_targets=()):
    target_nodes = config.get(PER_NODE_TARGET_NODES_KEY) or config.get("CHAINSTORE_PEERS") or fallback_targets
    if not isinstance(target_nodes, (list, tuple)):
      target_nodes = []
    address = getattr(self, "ee_addr", None)
    node_index = next((target_nodes.index(key) for key in lookup_keys(address) if key in target_nodes), None)
    return overlay_for_node(
      config.get(CANONICAL_PER_NODE_CONFIG_KEY), address, node_index,
      label=CANONICAL_PER_NODE_CONFIG_KEY, config_keys=(CANONICAL_PER_NODE_CONFIG_KEY,),
    ), node_index

  def _runner_network_config(self):
    config = getattr(self, "config_data", None)
    if isinstance(config, dict):
      return config
    keys = (RUNNER_SECURITY_GRANTS_KEY, RUNNER_SECURITY_VERSION_KEY, "DYNAMIC_ENV", "SEMAPHORE", "SEMAPHORED_KEYS", "INSTANCE_ID")
    return {key: getattr(self, f"cfg_{key.lower()}") for key in keys if hasattr(self, f"cfg_{key.lower()}")}

  def _resolve_runner_network(self):
    # Core provides the actual local pipeline as a redacted snapshot. Only relationship metadata is consulted.
    current = self._runner_network_config()
    identity = runner_identity(getattr(self, "_signature", self._runner_signature),
                               current.get("INSTANCE_ID", getattr(self, "cfg_instance_id", None)))
    pipeline = next((row for row in (getattr(self, "node_pipelines", None) or [])
                     if isinstance(row, dict) and row.get("NAME") == getattr(self, "_stream_id", None)), {})
    fallback_targets = (pipeline.get("DEEPLOY_SPECS") or {}).get("current_target_nodes", [])
    groups = []
    instance = None
    for group in pipeline.get("PLUGINS", []):
      group_signature = str(group.get("SIGNATURE", "")).upper()
      instances = []
      for raw in group.get("INSTANCES", []):
        desired = current if runner_identity(group_signature, raw.get("INSTANCE_ID")) == identity else raw
        overlay, _ = self._local_config_overlay(desired, fallback_targets)
        effective = deep_merge_config(desired, overlay)
        # A local update may already have applied its overlay. Get legacy wait provenance from the original row.
        source = raw if raw.get("SEMAPHORED_KEYS") == desired.get("SEMAPHORED_KEYS") else desired
        effective["SEMAPHORED_KEYS"] = explicit_semaphore_wait_keys(source)
        effective[DEEPLOY_GENERATED_SEMAPHORE_WAITS] = []
        instances.append(effective)
        if desired is current:
          instance = effective
      groups.append({"SIGNATURE": group_signature, "INSTANCES": instances})
    if instance is None:
      overlay, _ = self._local_config_overlay(current, fallback_targets)
      instance = deep_merge_config(current, overlay)
      instance["INSTANCE_ID"] = identity[1]
      instance["SEMAPHORED_KEYS"] = explicit_semaphore_wait_keys(current)
      instance[DEEPLOY_GENERATED_SEMAPHORE_WAITS] = []
      groups.append({"SIGNATURE": identity[0], "INSTANCES": [instance]})
    provider_keys = {
      row["SEMAPHORE"] for group in groups for row in group["INSTANCES"]
      if isinstance(row.get("SEMAPHORE"), str) and row["SEMAPHORE"]
    }
    waits = semaphore_wait_keys(instance, provider_keys)
    raw_config = getattr(self, "_upstream_config", current)
    # An old or invalid preference resets to Automatic. Real local dependencies still determine the network.
    grants = runner_security_grants(instance) if (
      isinstance(raw_config, dict) and runner_uses_current_security(raw_config) and runner_uses_current_security(instance)
    ) else {}
    required = identity in semaphore_network_participants(groups)
    return edge_networking_enabled(grants, semaphore_required=required), waits

  def _refresh_runner_network(self):
    if self._storage_env_opt_in:  # Keep the separate admin runner's previous network and wait behavior.
      self._runtime_edge_networking, self._runtime_semaphore_waits = self._resolve_runner_network()

  def _edge_networking_enabled(self):
    if not self._storage_env_opt_in:
      return True
    stored = getattr(self, "_runtime_edge_networking", None)
    return stored if stored is not None else self._resolve_runner_network()[0]

  def _semaphore_get_keys(self):
    if not self._storage_env_opt_in:
      return super()._semaphore_get_keys()
    waits = getattr(self, "_runtime_semaphore_waits", None)
    return waits if waits is not None else self._resolve_runner_network()[1]

  def _read_only_tmpfs(self, explicit_mounts):
    return {} if "/tmp" in explicit_mounts else {"/tmp": "rw,exec,nosuid,nodev,mode=1777"}

  def _apply_runner_security_options(self, run_kwargs):
    if not self._storage_env_opt_in:
      return
    if not self._edge_networking_enabled():
      run_kwargs["network"] = ensure_restricted_network(self.docker_client)
    if not self._runner_permission_enabled("WRITABLE_ROOT"):
      run_kwargs["read_only"] = True
      explicit_mounts = {normpath(spec["bind"]) for spec in self.volumes.values()}
      tmpfs = self._read_only_tmpfs(explicit_mounts)
      if tmpfs:
        run_kwargs["tmpfs"] = tmpfs
    if not self._runner_permission_enabled("FULL_CONTAINER_CAPABILITIES"):
      run_kwargs["cap_drop"] = ["ALL"]
    if not self._runner_permission_enabled("ALLOW_NEW_PRIVILEGES"):
      run_kwargs["security_opt"] = ["no-new-privileges"]

  def _preflight_runner_policy(self):
    if not self._storage_env_opt_in:
      return True
    try:
      networking, _ = self._resolve_runner_network()
      if not networking:
        ensure_restricted_network(self.docker_client)
    except Exception as exc:
      self.P(f"Cannot apply the container network settings: {exc}", color="r")
      return False
    return True

  def _app_control_enabled(self, key):
    config = getattr(self, "_upstream_config", getattr(self, "config_data", None))
    return isinstance(config, dict) and authorized_app_control(config.get(key)) is True

  def _requested_system_controls(self):
    role = self._sync_role() if self._sync_requested() and not self._sync_config_refused else None
    return {ENV_OVERRIDES_SUBDIR: self._env_overrides_enabled(), RESET_SUBDIR: self._reset_enabled(),
            VOLUME_SYNC_SUBDIR: role}

  def _system_control_state_path(self):
    # Store continuity outside the app-writable filesystem so off also works without provisioning it.
    return Path(self.get_data_folder()) / self._get_instance_data_subfolder() / "plugin_data" / "app_controls.json"

  def _record_system_control_revocations(self):
    path = self._system_control_state_path()
    try:
      state = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
      state = {}  # An unreadable schema cannot authorize processing an earlier queue.
    if not isinstance(state, dict):
      state = {}
    desired = self._requested_system_controls()
    retained = {name: grant for name, grant in state.items() if grant and grant == desired.get(name)}
    if state != retained:
      write_json_atomic(path, retained)  # Persist withdrawal even when all control mounts are disabled.
    return retained

  def _disable_revoked_system_controls(self):
    try:
      self._validate_sync_config()  # Evaluate SYNC before recording a withdrawal or role change.
      retained = self._record_system_control_revocations()
    except OSError as exc:
      self._sync_unavailable = True  # Stop servicing controls while a withdrawal cannot be recorded.
      self.P(f"Cannot record app control revocation: {exc}", color="r")
      return
    if VOLUME_SYNC_SUBDIR not in retained:
      self._sync_control_unavailable = True
    if ENV_OVERRIDES_SUBDIR not in retained:
      self._env_overrides_unavailable = True
    if RESET_SUBDIR not in retained:
      self._reset_unavailable = True

  def _activate_system_control(self, control_file):
    name = control_file.root.name
    grant = self._requested_system_controls().get(name)
    if not grant:
      raise ValueError("app control is disabled")
    if self._active_system_controls.get(name) != grant:
      control_file.discard_requests()  # Never revive pending or processing files from a previous permission period.
      active = {**self._active_system_controls, name: grant}
      write_json_atomic(self._system_control_state_path(), active)
      self._active_system_controls = active  # Retain queued work across restarts with a continuous grant.

  def _configure_app_control_plane(self):
    self._validate_sync_config()  # An unconfigured or invalid sync block must never expose an app mount.
    if self._storage_env_opt_in:
      for source, spec in list(self.volumes.items()):
        target = normpath("/" + spec["bind"].lstrip("/"))
        if target == SYSTEM_VOLUME_MOUNT or target.startswith(SYSTEM_VOLUME_MOUNT + "/"):
          self.volumes.pop(source)  # The control namespace cannot be backed by ordinary workload volumes.
      try:
        self._active_system_controls = self._record_system_control_revocations()
      except OSError as exc:
        self._sync_unavailable = True  # Fail closed if previous control requests cannot be safely retired.
        self.P(f"Cannot load app control state: {exc}", color="r")
        return
      desired = {name: grant for name, grant in self._requested_system_controls().items() if grant}
      if not desired:
        return
      if desired != self._active_system_controls and not self._ensure_no_stale_container():
        self._sync_unavailable = True  # A prior container must stop writing before its queue can be retired.
        return
    self._configure_system_volume()
    if self._storage_env_opt_in and self._requested_system_controls()[VOLUME_SYNC_SUBDIR] and not self._sync_unavailable:
      self._sync_control_unavailable = not self._configure_sync_control_dir()
    self._configure_env_overrides_control_dir()
    self._configure_reset_control_dir()
    self._recover_stale_processing()
    self._recover_env_overrides_processing()
    self._recover_reset_processing()

  def _assemble_launch_env(self):
    self._configure_dynamic_env()
    self._setup_env_and_ports()
    self._inject_sync_env_vars()
    self._inject_env_overrides_env_vars()
    self._inject_reset_env_vars()


  @uses_store
  def on_init(self):
    """
    Lifecycle hook called once the plugin is initialized.

    Performs initial setup including:
    - Container registry authentication
    - Docker client initialization
    - Dynamic environment variable configuration
    - Resource limits and port allocation
    - Volume and file volume configuration
    - Extra tunnels validation
    - Manual stop state checking

    Returns
    -------
    None

    Raises
    ------
    RuntimeError
        If Docker daemon is not accessible, or registry authentication fails for a deployment that
        is not bound to an image yet (a bound one keeps trying; see `_ensure_bound_image`)
    """
    self.__reset_vars()

    super(ContainerAppRunnerPlugin, self).on_init()
    self._apply_per_node_config()
    self._refresh_runner_network()
    if self._storage_env_opt_in:
      self._disable_revoked_system_controls()  # Applies even when an image or volume delays the first launch.

    # Defer chainstore response until container is healthy
    self.set_plugin_ready(False)

    self.container_start_time = self.time()

    # Login to container registry if credentials are provided
    if not self._login_to_registry():
      # A container app already bound to its image goes on without the login: the image may be in
      # the local store, and when it is not, the recovery logs in again before every registry
      # attempt. Raising here ended the plugin for good when the registry or the credentials were
      # unavailable at the moment of start, which is the moment after a node's container is replaced.
      if not self._follows_image() and not (self._deployment_tracks_runtime() and self._deployment_pins_image()
              and self._get_pinned_deployment_artifacts().get("image_id")):
        # Not bound yet (a first start, a worker, an app outside Deeploy): fail at once, as before.
        raise RuntimeError("Failed to login to container registry. Cannot proceed without authentication.")

    self.reset_tunnel_engine()

    self._setup_resource_limits_and_ports() # setup container resource limits (CPU, GPU, memory, ports)

    # Bound images and worker base images supply volume ownership during setup. A following
    # container resolves its tag after any semaphore wait, immediately before it starts.
    if not self._follows_image() and not self._ensure_image_available():
      self._fixed_volume_setup_pending = True
      self.P(
        f"Image '{self.cfg_image}' not available; deferring fixed-volume setup."
      )

    self._configure_volumes() # setup container volumes (deprecated)
    self._configure_file_volumes() # setup file volumes with dynamic content
    if not self._fixed_volume_setup_pending:
      self._configure_initial_volume_state()

    # Validate extra tunnels configuration
    self._validate_extra_tunnels_config()

    self._validate_runner_config()

    # Check if container was manually stopped in a previous session
    if self._load_manual_stop_state():
      self.P("Container was manually stopped in previous session. Keeping container paused.")
      self._set_container_state(ContainerState.PAUSED, StopReason.MANUAL_STOP)

    self._extra_on_init()
    self.P(f"{self.__class__.__name__} initialized (version {__VER__})")
    return


  def _configure_initial_volume_state(self):
    # Fixed-volume recovery runs first so control mounts survive retries with volume reconfiguration.
    self._configure_fixed_size_volumes()
    self._configure_app_control_plane()

    # If we have semaphored keys, defer _setup_env_and_ports() until semaphores are ready
    # This ensures we get the env vars from provider plugins before starting the container
    if not self._semaphore_get_keys():
      self._assemble_launch_env()
    else:
      self.Pd("Deferring _setup_env_and_ports() until semaphores are ready")

  
  def _extra_on_init(self):
    """
    Hook for subclasses to perform additional initialization.

    Called at the end of on_init() to allow subclasses to add
    their own initialization logic.

    Returns
    -------
    None
    """
    return


  @uses_store
  def on_command(self, data, **kwargs):
    """
    Handle instance commands sent to the plugin.

    Processes commands sent via cmdapi_send_instance_command from
    commanding nodes. Supported commands:
    - RESTART: Restart the container
    - STOP: Stop container and enter paused state

    Parameters
    ----------
    data : str
        Command string to execute
    **kwargs
        Additional command parameters

    Returns
    -------
    None

    Examples
    --------
    Sending a command from another plugin:
        >>> plugin.cmdapi_send_instance_command(
        ...     pipeline="app_pipeline",
        ...     signature="CONTAINER_APP_RUNNER",
        ...     instance_id="CONTAINER_APP_1e8dac",
        ...     instance_command="RESTART",
        ...     node_address="0xai_..."
        ... )
    """
    self.P(f"Received a command: {data}")
    self.P(f"Command kwargs: {kwargs}")

    if data == "RESTART":
      if not self._preflight_runner_policy():
        return
      self.P("Restarting container...")
      self._clear_manual_stop_state()  # Clear persistent stop state
      # RESTART is an explicit operator override for a previously failed STOP.
      # Clear the in-memory pause intent too, otherwise a later cleanup retry
      # could incorrectly persist PAUSED instead of relaunching the container.
      self._manual_stop_pending = False
      self._set_container_state(ContainerState.RESTARTING, StopReason.CONFIG_UPDATE)
      self._restart_container(StopReason.CONFIG_UPDATE)
      return

    elif data == "STOP":
      self.P("Stopping container (manual stop - restart policy will not trigger)...")
      self._manual_stop_pending = True
      cleanup_ok = self._stop_container_and_save_logs_to_disk()
      if cleanup_ok:
        self._save_persistent_state(manually_stopped=True)  # Persist only after cleanup succeeds.
        self._manual_stop_pending = False
        self._set_container_state(ContainerState.PAUSED, StopReason.MANUAL_STOP)
      else:
        # Keep the failed cleanup retryable without persisting a paused state
        # that would later make config restarts look intentionally ignored.
        self._clear_manual_stop_state()
        self._set_container_state(ContainerState.FAILED, StopReason.UNKNOWN)
      return
    else:
      self.P(f"Unknown plugin command: {data}")
    return


  def _handle_config_restart(self, restart_callable):
    """
    Handle container restart when configuration changes.

    Stops the current container and invokes the provided restart callable
    to reinitialize with new configuration.

    Parameters
    ----------
    restart_callable : callable
        Function to call after stopping container to perform restart

    Returns
    -------
    None

    Notes
    -----
    If the container is in PAUSED state (manual stop), this method will NOT
    restart the container. The user must send a RESTART command to resume.
    """
    self.P(f"Received an updated config for {self.__class__.__name__}")
    if self._storage_env_opt_in:
      self._disable_revoked_system_controls()

    # Check if container is paused (manual stop) - do NOT restart
    if self.container_state == ContainerState.PAUSED:
      self.P(
        "Container is in PAUSED state (manual stop). "
        "Ignoring config restart. Send RESTART command to resume.",
        color='y'
      )
      return

    if self._manual_stop_pending:
      self.P(
        "Manual STOP cleanup is still pending. Ignoring config restart; "
        "send RESTART to override the pending stop intent.",
        color='y',
      )
      if self._cleanup_failed:
        self._retry_failed_cleanup()
      return

    if self._is_reset_failure_halt_active():
      self.P(
        "Container is stopped after a failed reset. Ignoring config restart; "
        "send RESTART to resume after inspecting the reset error.",
        color='y',
      )
      return

    # Check persistent state as fallback (in case container_state not yet set)
    if self._load_manual_stop_state():
      self.P(
        "Container was manually stopped (persistent state). "
        "Ignoring config restart. Send RESTART command to resume.",
        color='y'
      )
      return

    if not self._preflight_runner_policy():
      return  # Keep the current container when the requested replacement cannot be protected.
    cleanup_ok = self._stop_container_and_save_logs_to_disk()
    if not cleanup_ok:
      self.P("Config restart aborted because previous runtime cleanup failed.", color='r')
      self._set_container_state(ContainerState.FAILED, StopReason.UNKNOWN)
      self._record_restart_failure()
      return
    restart_callable()
    return


  @uses_store  # Keep the reservation across cleanup, image resolution and immediate restart.
  def on_config(self, *args, **kwargs):
    """
    Lifecycle hook called when configuration changes.

    Stops current container and restarts with new configuration.

    Parameters
    ----------
    *args
        Positional arguments (unused)
    **kwargs
        Keyword arguments (unused)

    Returns
    -------
    None
    """
    return self._handle_config_restart(lambda: self._restart_container(StopReason.CONFIG_UPDATE, cleanup_first=False))


  def _on_config(self, *args, **kwargs):
    """Compatibility alias for runtimes that call the underscored hook."""
    return self.on_config(*args, **kwargs)


  def on_post_container_start(self):
    """
    Lifecycle hook called after container starts.

    Runs commands in the container if specified in the config.
    Called both after initial start and after restarts.

    Returns
    -------
    None

    Notes
    -----
    This is a hook method that subclasses can override to add
    custom post-start behavior.
    """
    self.P("Container started, running post-start commands...")
    return


  def start_tunnel_engine(self):
    """
    Start the main tunnel engine (Cloudflare or ngrok).

    Initiates tunnel process using base tunnel engine functionality
    to expose container ports via public URL.

    Returns
    -------
    None

    Notes
    -----
    Only starts if TUNNEL_ENGINE_ENABLED is True. Tunnel type
    is determined by use_cloudflare() method.
    """
    if self.cfg_tunnel_engine_enabled:
      engine_name = "Cloudflare" if self.use_cloudflare() else "ngrok"
      self.P(f"Starting {engine_name} tunnel...")
      self.tunnel_process = self.run_tunnel_engine()
      if self.tunnel_process:
        self.P(f"{engine_name} tunnel started successfully")
      else:
        self.P(f"Failed to start {engine_name} tunnel", color='r')
      # end if
    # end if
    return


  def run_tunnel_command(self, command, *, token=None):
    """Start the main tunnel as a direct subprocess.

    A managed Cloudflare connection receives its credential on stdin.

    Parameters
    ----------
    command : str or list or tuple
      Tunnel invocation after selecting its origin and protocol.
    token : str or None, optional
      Managed Cloudflare credential for the one-use pipe.

    Returns
    -------
    subprocess.Popen or None
      Started connector, or None for an empty or invalid command or a launch failure.

    Notes
    -----
    The command log redacts credentials. For a managed connection the
    process receives its token through a fresh, one-use pipe.

    Examples
    --------
    >>> plugin.run_tunnel_command(["cloudflared", "--version"])  # doctest: +SKIP
    """
    if not command:
      return None

    try:
      if isinstance(command, str):
        command = shlex.split(command)
      elif isinstance(command, (list, tuple)):
        command = [str(part) for part in command]
      else:
        raise ValueError("tunnel command must be a string or argument sequence")
    except ValueError as exc:
      self.P(f"Invalid tunnel command: {exc}", color='r')
      return None

    if not command:
      return None

    # Cover credentials in both managed and explicitly supplied tunnel commands.
    protected_values = (token, *dauth_redaction_values(getattr(self, "global_shmem", None)))
    safe_command = redact_command(command, os.environ, extra_values=protected_values)

    try:
      self.P(f"Running tunnel command: {' '.join(safe_command)}")
      # A managed connector receives its scoped credential only through the pipe below.
      popen_kwargs = dict(
        args=command,
        env=child_environment(os.environ, extra_values=protected_values),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
      )
      if os.name != "nt":
        popen_kwargs["start_new_session"] = True
      # Do not expose the credential as an argument or subprocess environment value.
      process = launch_with_tunnel_token(token, **popen_kwargs)
      self._remember_process_group(process)

      logs_reader = self.LogReader(process.stdout, size=100, daemon=None)
      err_logs_reader = self.LogReader(process.stderr, size=100, daemon=None)
      if not hasattr(self, "dct_logs_reader"):
        self.dct_logs_reader = {}
      if not hasattr(self, "dct_err_logs_reader"):
        self.dct_err_logs_reader = {}
      self.dct_logs_reader["tunnel"] = logs_reader
      self.dct_err_logs_reader["tunnel"] = err_logs_reader
      return process
    except Exception as exc:
      self.P(f"Error running tunnel command: {type(exc).__name__}")
      return None


  def run_tunnel_engine(self):
    """Launch the main configured tunnel for the selected engine.

    Cloudflare's normalized main-port credential travels on stdin.

    Parameters
    ----------
    None

    Returns
    -------
    subprocess.Popen or None
      Started connector process, when configured.

    Notes
    -----
    Cloudflare requires a normalized main port and token. Other engines
    use their inherited launcher.

    Examples
    --------
    >>> plugin.run_tunnel_engine()  # doctest: +SKIP
    """
    if not self.use_cloudflare():
      return super(ContainerAppRunnerPlugin, self).run_tunnel_engine()

    normalized = self._normalized_exposed_ports or self._normalize_exposed_ports_config()
    main_container_port = self._get_main_container_port(normalized)
    tunnel_config = self._get_main_tunnel_config()
    if main_container_port is None or not tunnel_config:
      return None

    command = self._build_tunnel_command(
      main_container_port,
      tunnel_config.get("token"),
      tunnel_config.get("protocol", "http"),
    )
    # Ship the credential on stdin independently of the CLI arguments.
    return self.run_tunnel_command(command, token=tunnel_config["token"])

  def _get_main_tunnel_config(self):
    """
    Return the normalized tunnel config for the main exposed port, if enabled.
    Reads flat fields (token, protocol, engine) from the normalized main port entry.
    """
    main = self._normalized_main_exposed_port
    if not main:
      return None
    token = main.get("token")
    if not token:
      return None
    return {
      "token": token,
      "protocol": main.get("protocol", "http"),
      "engine": main.get("engine", "cloudflare"),
    }

  def get_cloudflare_token(self):
    """
    Prefer the normalized main-port tunnel token over legacy config fields.
    """
    tunnel_config = self._get_main_tunnel_config()
    if tunnel_config and tunnel_config.get("engine") == "cloudflare":
      return tunnel_config.get("token")
    return super(ContainerAppRunnerPlugin, self).get_cloudflare_token()

  def get_cloudflare_protocol(self):
    """
    Return the protocol for the main tunnel from normalized config,
    falling back to the base class implementation.
    """
    main = self._normalized_main_exposed_port
    if main:
      return main.get("protocol", "http")
    return super(ContainerAppRunnerPlugin, self).get_cloudflare_protocol()


  def _remember_process_group(self, process):
    """
    Record tunnel process-group ids even when deployed with an older core.

    Newer cores provide this on ``BaseTunnelEnginePlugin``. Keeping a local
    fallback lets the edge PR roll out before the matching core PR without
    breaking extra tunnel startup after ``subprocess.Popen`` succeeds.
    """
    base_method = getattr(super(ContainerAppRunnerPlugin, self), "_remember_process_group", None)
    if callable(base_method):
      return base_method(process)
    if process is not None and os.name != "nt":
      try:
        process._r1_process_group_id = os.getpgid(process.pid)
      except Exception as exc:
        self.P(f"Could not record tunnel process group: {exc}", color='r')
    return process


  def _terminate_subprocess_tree(self, process, label="subprocess", terminate_timeout=5, kill_timeout=5):
    """
    Terminate a tunnel subprocess tree with edge-local compatibility behavior.

    Keep this implementation local instead of delegating to core. Deployed edge
    images can temporarily run with an older core that has a process-group helper
    but does not understand zombie-only tunnel groups, which was enough to keep
    cleanup permanently latched on drs1.
    """
    if process is None:
      return True

    pgid = getattr(process, "_r1_process_group_id", None)

    def process_group_has_live_members():
      """
      Return True only when the process group still has non-zombie members.

      POSIX reports zombie members through ``killpg(pgid, 0)`` until their
      parent reaps them. Zombie-only tunnel groups cannot serve traffic or be
      killed again, so treating them as alive would keep cleanup retries stuck.
      """
      proc_root = "/proc"
      if os.name == "nt" or pgid is None or not os.path.isdir(proc_root):
        return None
      try:
        pid_names = os.listdir(proc_root)
      except OSError as exc:
        self.P(f"Could not inspect {label} process group {pgid}: {exc}", color='r')
        return None

      found_member = False
      for pid_name in pid_names:
        if not pid_name.isdigit():
          continue
        try:
          with open(os.path.join(proc_root, pid_name, "stat"), "r") as fh:
            stat = fh.read()
          stat_tail = stat.rsplit(")", 1)[1].strip().split()
          state = stat_tail[0]
          member_pgid = int(stat_tail[2])
        except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
          continue
        except Exception as exc:
          self.P(f"Could not inspect {label} process {pid_name}: {exc}", color='r')
          continue
        if member_pgid != pgid:
          continue
        found_member = True
        # Stopped/traced members can resume later, so only zombies are treated as inert.
        if state != "Z":
          return True
      return False if found_member else None

    def is_process_group_alive():
      if os.name == "nt" or pgid is None:
        return False
      try:
        os.killpg(pgid, 0)
      except ProcessLookupError:
        return False
      except Exception as exc:
        self.P(f"Could not probe {label} process group {pgid}: {exc}", color='r')
        return True
      live_members = process_group_has_live_members()
      if live_members is not None:
        return live_members
      return True

    def wait_process_tree(timeout):
      deadline = time.monotonic() + timeout
      process_stopped = process.poll() is not None
      if not process_stopped:
        try:
          process.wait(timeout=timeout)
          process_stopped = True
        except subprocess.TimeoutExpired:
          process_stopped = False
        except Exception as exc:
          self.P(f"Error waiting for {label}: {exc}", color='r')
          process_stopped = process.poll() is not None
      if os.name == "nt" or pgid is None:
        return process_stopped
      while time.monotonic() < deadline:
        if not is_process_group_alive():
          return process_stopped
        time.sleep(0.05)
      return process_stopped and not is_process_group_alive()

    def send_signal(sig, fallback):
      if os.name != "nt" and pgid is not None and sig is not None:
        try:
          os.killpg(pgid, sig)
          return True
        except ProcessLookupError:
          return True
        except Exception as exc:
          self.P(f"Error signaling {label} process group {pgid}: {exc}", color='r')
      if process.poll() is None:
        try:
          fallback()
          return True
        except Exception as exc:
          self.P(f"Error signaling {label}: {exc}", color='r')
          return False
      return True

    if process.poll() is None or is_process_group_alive():
      if not send_signal(signal.SIGTERM, process.terminate):
        return False
    if wait_process_tree(terminate_timeout):
      return True

    self.P(f"{label} did not stop after terminate; killing it.", color='r')
    kill_signal = getattr(signal, "SIGKILL", None)
    if not send_signal(kill_signal, process.kill):
      return False
    if wait_process_tree(kill_timeout):
      return True
    self.P(f"{label} did not exit after kill; continuing shutdown.", color='r')
    return False


  def _schedule_abandoned_cleanup_probe(self):
    """
    Schedule a low-noise cleanup probe after retry exhaustion.

    Max restart retries should stop aggressive relaunch attempts, not freeze the
    cleanup state forever. A stale live tunnel can disappear later, and the app
    should self-heal without requiring a node restart.
    """
    configured_delay = self.cfg_restart_backoff_max
    if configured_delay is None:
      configured_delay = self.cfg_restart_backoff_initial
    if configured_delay is None:
      configured_delay = 1.0
    probe_delay = max(1.0, float(configured_delay))
    self._restart_backoff_seconds = probe_delay
    self._next_restart_time = self.time() + probe_delay
    self.Pd(
      "Abandoned cleanup probe scheduled in {:.1f}s".format(probe_delay)
    )
    return


  def stop_tunnel_engine(self):
    """
    Stop the main tunnel engine.

    Terminates the running tunnel process and cleans up resources.

    Returns
    -------
    bool
        True when the tunnel process and log readers stopped, False otherwise.
    """
    if self.tunnel_process:
      engine_name = "Cloudflare" if self.use_cloudflare() else "ngrok"
      self.P(f"Stopping {engine_name} tunnel...")
      process = self.tunnel_process
      result = True
      try:
        result = self.stop_tunnel_command(process)
      except Exception as exc:
        result = False
        self.P(f"Error stopping {engine_name} tunnel: {exc}", color='r')
      finally:
        if result:
          self.tunnel_process = None
          self.P(f"{engine_name} tunnel stopped")
        else:
          self.P(f"{engine_name} tunnel did not fully stop; preserving process handle for retry.", color='r')
      return result
    # end if
    return True


  def get_tunnel_engine_ping_data(self):
    """
    Get tunnel data including main app_url and extra tunnel URLs.

    Returns
    -------
    dict
        Tunnel data including:
        - app_url: Main tunnel URL (if available)
        - extra_tunnel_urls: Dict mapping container ports to URLs
        - extra_tunnel_status: Status of each extra tunnel
    """
    result = {}

    # Main tunnel URL (backward compatible)
    if self.app_url is not None:
      result['app_url'] = self.app_url

    # Extra tunnel URLs
    if self.extra_tunnel_urls:
      result['extra_tunnel_urls'] = self.deepcopy(self.extra_tunnel_urls)
      # Format: {8080: "https://xxx.trycloudflare.com", 9000: "https://yyy.trycloudflare.com"}

    # Extra tunnel status
    if self.extra_tunnel_processes:
      tunnel_status = {}
      for container_port, process in self.extra_tunnel_processes.items():
        tunnel_status[container_port] = {
          "running": process.poll() is None,
          "url": self.extra_tunnel_urls.get(container_port),
          "start_time": self.time_to_str(self.extra_tunnel_start_times.get(container_port)),
          "uptime_seconds": int(self.time() - self.extra_tunnel_start_times.get(container_port, self.time())),
        }
      result['extra_tunnel_status'] = tunnel_status

    return result


  def maybe_extra_tunnels_ping(self):
    """
    Emit periodic pings with extra tunnel URLs and status.

    Sends heartbeat payloads containing extra tunnel URLs and
    their operational status at configured intervals.

    Returns
    -------
    None
    """
    if not self.extra_tunnel_urls:
      return

    ping_interval = self.cfg_extra_tunnels_ping_interval
    if ping_interval is None or not isinstance(ping_interval, (int, float)):
      return

    ping_interval = max(ping_interval, 0)
    current_time = self.time()

    if current_time - self._last_extra_tunnels_ping >= ping_interval:
      ping_data = {}

      # Add extra tunnel URLs
      if self.extra_tunnel_urls:
        ping_data['extra_tunnel_urls'] = self.deepcopy(self.extra_tunnel_urls)

      # Add status for each tunnel
      if self.extra_tunnel_processes:
        tunnel_status = {}
        for container_port, process in self.extra_tunnel_processes.items():
          tunnel_status[container_port] = {
            "running": process.poll() is None,
            "url": self.extra_tunnel_urls.get(container_port),
            "uptime_seconds": int(current_time - self.extra_tunnel_start_times.get(container_port, current_time)),
          }
        ping_data['extra_tunnel_status'] = tunnel_status

      if ping_data:
        self.add_payload_by_fields(**ping_data)
        self._last_extra_tunnels_ping = current_time
        self.Pd(f"Extra tunnels ping sent: {len(self.extra_tunnel_urls)} tunnel(s)")

    return


  def _get_host_port_for_container_port(self, container_port):
    """
    Get the host port mapped to a container port.

    Parameters
    ----------
    container_port : int
        Container port to look up

    Returns
    -------
    int or None
        Host port if found, None otherwise
    """
    for host_port, c_port in self.extra_ports_mapping.items():
      if c_port == container_port:
        return host_port
    return None


  def _get_valid_container_ports(self):
    """
    Get set of valid container ports for health checking.

    Valid ports are:
    1. Main port (cfg_port)
    2. Extra ports from ports_mapping (container ports)

    Returns
    -------
    set of int
        Set of valid container ports
    """
    valid_ports = set(self.extra_ports_mapping.values())
    normalized_exposed_ports = self._normalized_exposed_ports or self._normalize_exposed_ports_config()
    if normalized_exposed_ports:
      valid_ports.update(normalized_exposed_ports.keys())
    return valid_ports


  def _validate_health_endpoint_port(self):
    """
    Validate HEALTH_CHECK.PORT is a configured container port.

    Soft error handling: If port is invalid, logs error and disables
    health probing (falls back to DELAY mode).

    Returns
    -------
    bool
        True if valid or not configured, False if invalid (probing disabled)
    """
    health = self._get_health_config()
    if health.port is None:
      return True  # Will use main port

    valid_ports = self._get_valid_container_ports()

    if health.port not in valid_ports:
      self.P(
        f"HEALTH_CHECK.PORT {health.port} is not a configured container port. "
        f"Valid ports: {sorted(valid_ports)}. "
        f"Health probing DISABLED - using DELAY mode instead.",
        color='r'
      )
      self._health_probing_disabled = True
      return False

    return True


  def _build_tunnel_command(
    self, container_port, token, protocol="http", no_tls_verify=False
  ):
    """
    Build Cloudflare tunnel command for a specific port.

    Use the host port mapped to the requested container port as the
    connector's origin.

    Parameters
    ----------
    container_port : int
        Container port to tunnel
    token : str
        Managed tunnel credential. Its presence selects the token-file form.
    protocol : str, optional
        Tunnel origin protocol (default "http")
    no_tls_verify : bool, optional
        Disable Cloudflare origin TLS verification for this HTTPS tunnel

    Returns
    -------
    list or None
        Argument list, or None if the port has no mapping or token is absent.

    Notes
    -----
    The credential selects the stdin token-file argument. The caller
    supplies its value when starting the process.

    Examples
    --------
    >>> plugin._build_tunnel_command(8080, "configured")  # doctest: +SKIP
    """
    host_port = self._get_host_port_for_container_port(container_port)
    if not host_port:
      self.P(f"No host port found for container port {container_port}", color='r')
      return None

    if not token:
      return None

    # Preserve individual argument boundaries and send the credential on stdin.
    command = [
      "cloudflared",
      "tunnel",
      "--no-autoupdate",
      "run",
      "--token-file",
      "/dev/stdin",
      "--url",
      f"{protocol}://127.0.0.1:{host_port}"
    ]
    if no_tls_verify:
      command.append("--no-tls-verify")
    return command


  def _should_start_main_tunnel(self):
    """
    Determine if the main tunnel should be started.

    Main tunnel starts if:
    1. TUNNEL_ENGINE_ENABLED=True (checked by caller)
    2. PORT is defined OR CLOUDFLARE_TOKEN is defined
    3. Main PORT is not handled by EXTRA_TUNNELS

    Returns
    -------
    bool
        True if main tunnel should start
    """
    main_container_port = self._get_main_container_port(
      self._normalized_exposed_ports or self._normalize_exposed_ports_config()
    )
    if main_container_port is None:
      return False

    if main_container_port in self.extra_tunnel_configs:
      self.P(f"Main PORT {main_container_port} is defined in EXTRA_TUNNELS, using extra tunnel instead")
      return False

    return self._get_main_tunnel_config() is not None


  def _start_extra_tunnel(self, container_port, tunnel_config):
    """
    Start a single extra tunnel for a specific container port.

    Resolve the normalized config or legacy token and start the connector
    against the mapped origin.

    Parameters
    ----------
    container_port : int
        Container port to expose
    tunnel_config : dict or str
        Tunnel config dict with token/protocol/engine keys, or legacy string token

    Returns
    -------
    bool
        True once the process and its readers are registered. False if
        the token or port mapping is missing, or starting the process fails.

    Notes
    -----
    Each launch or restart passes the token through a new pipe. Diagnostic
    commands are redacted, and launch exceptions update restart backoff.

    Examples
    --------
    >>> plugin._start_extra_tunnel(8081, {"token": "configured"})  # doctest: +SKIP
    """
    if isinstance(tunnel_config, dict):
      token = tunnel_config.get("token")
      protocol = tunnel_config.get("protocol", "http")
      no_tls_verify = tunnel_config.get("no_tls_verify", False)
    else:
      token = tunnel_config  # legacy compat
      protocol = "http"
      no_tls_verify = False

    if not token:
      self.P(f"No token provided for extra tunnel on port {container_port}", color='r')
      return False

    # Build tunnel command
    command = self._build_tunnel_command(
      container_port, token, protocol, no_tls_verify=no_tls_verify
    )
    if not command:
      return False

    # Start tunnel process
    try:
      host_port = self._get_host_port_for_container_port(container_port)
      self.P(f"Starting Cloudflare tunnel for container port {container_port} (host port {host_port})...")
      # Use the same private literal filter as the main container tunnel.
      protected_values = (token, *dauth_redaction_values(getattr(self, "global_shmem", None)))
      self.Pd(f"  Command: {' '.join(redact_command(command, os.environ, extra_values=protected_values))}")

      # Preserve argument boundaries and pass the scoped credential through stdin.
      popen_kwargs = dict(
        args=command,
        env=child_environment(os.environ, extra_values=protected_values),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
      )
      if os.name != "nt":
        popen_kwargs["start_new_session"] = True
      # Each initial launch and restart receives a fresh one-use pipe.
      process = launch_with_tunnel_token(token, **popen_kwargs)
      self._remember_process_group(process)

      # Create log readers for this tunnel
      logs_reader = self.LogReader(process.stdout, size=100, daemon=None)
      err_logs_reader = self.LogReader(process.stderr, size=100, daemon=None)

      # Store process and log readers
      self.extra_tunnel_processes[container_port] = process
      self.extra_tunnel_log_readers[container_port] = {
        "stdout": logs_reader,
        "stderr": err_logs_reader,
      }
      self.extra_tunnel_start_times[container_port] = self.time()

      # Record successful start for backoff tracking
      self._record_tunnel_restart_success(container_port)

      self.P(f"Extra tunnel for port {container_port} started (PID: {process.pid})")
      return True

    except Exception as exc:
      self.P(f"Failed to start extra tunnel for port {container_port}: {type(exc).__name__}", color='r')
      # Record failure for backoff tracking
      self._record_tunnel_restart_failure(container_port)
      return False


  def start_extra_tunnels(self):
    """
    Start all configured extra Cloudflare tunnels.

    Iterates through extra_tunnel_configs and starts a tunnel
    process for each configured port.

    Returns
    -------
    None

    Notes
    -----
    Logs the number of successfully started tunnels.
    Failed tunnels are tracked for exponential backoff retry.
    """
    if not self.extra_tunnel_configs:
      self.Pd("No extra tunnels configured")
      return

    self.P(f"Starting {len(self.extra_tunnel_configs)} extra tunnel(s)...")

    started_count = 0
    for container_port, tunnel_config in self.extra_tunnel_configs.items():
      if self._start_extra_tunnel(container_port, tunnel_config):
        started_count += 1

    self.P(f"Started {started_count}/{len(self.extra_tunnel_configs)} extra tunnels")
    return


  def _stop_extra_tunnel(self, container_port):
    """
    Stop a single extra tunnel.

    Parameters
    ----------
    container_port : int
        Container port whose tunnel should be stopped

    Returns
    -------
    bool
        True when the tunnel process and log readers stopped, False otherwise.
    """
    process = self.extra_tunnel_processes.get(container_port)
    if not process:
      return True

    result = True
    process_stopped = process.poll() is not None
    readers_stopped = True
    try:
      self.P(f"Stopping extra tunnel for port {container_port}...")

      # Read remaining logs before stopping
      self._read_extra_tunnel_logs(container_port)

      # Stop the recorded process group even if the Popen parent has exited:
      # shell wrappers can leave live tunnel descendants behind.
      process_stopped = self._terminate_subprocess_tree(
        process,
        label=f"Extra tunnel for port {container_port}",
      )
      result = process_stopped and result

      # Clean up log readers (following base class pattern)
      log_readers = self.extra_tunnel_log_readers.get(container_port, {})

      # Stop stdout reader and read remaining logs
      stdout_reader = log_readers.get("stdout")
      if stdout_reader:
        try:
          reader_stopped = stdout_reader.stop()
          readers_stopped = reader_stopped and readers_stopped
          result = reader_stopped and result
          # Read any remaining logs before cleanup
          remaining_logs = stdout_reader.get_next_characters()
          if remaining_logs:
            self._process_extra_tunnel_log(container_port, remaining_logs, is_error=False)
        except Exception as e:
          readers_stopped = False
          result = False
          self.Pd(f"Error stopping stdout reader: {e}")

      # Stop stderr reader and read remaining logs
      stderr_reader = log_readers.get("stderr")
      if stderr_reader:
        try:
          reader_stopped = stderr_reader.stop()
          readers_stopped = reader_stopped and readers_stopped
          result = reader_stopped and result
          # Read any remaining error logs before cleanup
          remaining_err_logs = stderr_reader.get_next_characters()
          if remaining_err_logs:
            self._process_extra_tunnel_log(container_port, remaining_err_logs, is_error=True)
        except Exception as e:
          readers_stopped = False
          result = False
          self.Pd(f"Error stopping stderr reader: {e}")

      if result:
        self.extra_tunnel_processes.pop(container_port, None)
        self.extra_tunnel_log_readers.pop(container_port, None)
        self.extra_tunnel_urls.pop(container_port, None)
        self.extra_tunnel_start_times.pop(container_port, None)

      if result:
        self.P(f"Extra tunnel for port {container_port} stopped")
      else:
        self.P(f"Extra tunnel for port {container_port} did not fully stop; preserving live handles for retry.", color='r')

    except Exception as e:
      result = False
      self.P(f"Error stopping extra tunnel for port {container_port}: {e}", color='r')
    return result


  def stop_extra_tunnels(self):
    """
    Stop all running extra tunnels.

    Iterates through all extra tunnel processes and stops each one,
    reading remaining logs before termination.

    Returns
    -------
    bool
        True when all extra tunnels stopped, False otherwise.
    """
    if not self.extra_tunnel_processes:
      return True

    self.P(f"Stopping {len(self.extra_tunnel_processes)} extra tunnel(s)...")

    result = True
    for container_port in list(self.extra_tunnel_processes.keys()):
      result = self._stop_extra_tunnel(container_port) and result

    if result:
      self.P("All extra tunnels stopped", color='g')
    else:
      self.P("One or more extra tunnels failed to stop; preserving live handles for retry.", color='r')
    return result


  def _read_extra_tunnel_logs(self, container_port):
    """
    Read and process logs from an extra tunnel.

    Parameters
    ----------
    container_port : int
        Container port whose tunnel logs to read

    Returns
    -------
    None
    """
    log_readers = self.extra_tunnel_log_readers.get(container_port, {})

    # Read stdout
    stdout_reader = log_readers.get("stdout")
    if stdout_reader:
      try:
        logs = stdout_reader.get_next_characters()
        if logs:
          self._process_extra_tunnel_log(container_port, logs, is_error=False)
      except Exception as e:
        self.Pd(f"Error reading stdout for tunnel {container_port}: {e}")

    # Read stderr
    stderr_reader = log_readers.get("stderr")
    if stderr_reader:
      try:
        err_logs = stderr_reader.get_next_characters()
        if err_logs:
          self._process_extra_tunnel_log(container_port, err_logs, is_error=True)
      except Exception as e:
        self.Pd(f"Error reading stderr for tunnel {container_port}: {e}")


  def _process_extra_tunnel_log(self, container_port, text, is_error=False):
    """
    Process tunnel logs and extract URL.

    For Cloudflare tunnels, extracts URL matching pattern
    https://*.trycloudflare.com from the log output.

    Parameters
    ----------
    container_port : int
        Container port for this tunnel
    text : str
        Log text to process
    is_error : bool, optional
        Whether this is error output (default: False)

    Returns
    -------
    None
    """
    log_prefix = f"[TUNNEL:{container_port}]"

    # Log the output
    for line in text.split('\n'):
      if line.strip():
        self.Pd(f"{log_prefix} {line}", score=0)
      # endif
    # endfor line in text

    # Extract URL if not already found
    if container_port not in self.extra_tunnel_urls:
      # Extract Cloudflare URL: https://xxx.trycloudflare.com
      url_pattern = r'https://[a-z0-9-]+\.trycloudflare\.com'
      match = self.re.search(url_pattern, text)
      if match:
        url = match.group(0)
        self.extra_tunnel_urls[container_port] = url
        self.P(f"Extra tunnel URL for port {container_port}: {url}")
      # endif
    # endif container_port
    return

  def read_all_extra_tunnel_logs(self):
    """
    Read and process logs from all running extra tunnels.

    Iterates through all extra tunnel processes and reads their
    stdout/stderr logs, extracting public URLs when found.

    Returns
    -------
    None
    """
    for container_port in list(self.extra_tunnel_processes.keys()):
      try:
        self._read_extra_tunnel_logs(container_port)
      except Exception as e:
        self.Pd(f"Error reading logs for tunnel {container_port}: {e}")


  def _ensure_no_stale_container(self):
    """
    Remove any existing Docker container with this plugin's name.

    Queries Docker by container name (not by self.container object reference,
    which is lost after a crash). Force-removes any existing container regardless
    of its state (running, stopped, created). This is a guardrail for deterministic
    container naming -- it handles crash recovery, incomplete cleanup, and any state
    where self.container is None but a Docker container still exists.

    Returns
    -------
    bool
      True if no stale app remains. Logs the error and returns False if it cannot remove the container.

    Notes
    -----
    The node's Docker store is kept across node restarts, so the container a killed node left is still there at
    the next start, with the anonymous volumes Docker created for it (one per `VOLUME` of the image that no
    configured app volume covers). The container is removed together with those volumes: the runner never gives
    them to a later container, and left behind they would add up, one set per node restart, until the store sweep.

    Examples
    --------
    >>> self._ensure_no_stale_container()   # before every `containers.run`; does nothing when the name is free
    """
    try:
      stale = self.docker_client.containers.get(self.container_name)
      self.P(
        f"Found stale container '{self.container_name}' "
        f"(id={stale.short_id}, status={stale.status}), removing..."
      )
      # Forced, whatever its state, and with its anonymous volumes (v): no later container gets them. Without v,
      # every node restart left one more set of them in the kept store.
      stale.remove(force=True, v=True)
      self.P("Stale container removed.")
    except docker.errors.NotFound:
      pass  # The name is already free.
    except Exception as exc:
      self.P(f"Failed to remove stale container: {exc}", color='r')
      return False
    return True


  def start_container(self):
    """
    Start the Docker container with configured settings.

    Creates and starts a Docker container with the configured image,
    ports, volumes, environment variables, and resource limits.

    Returns
    -------
    docker.models.containers.Container or None
        Container object if started successfully, None otherwise

    Notes
    -----
    Updates container state to RUNNING on success or FAILED on error.
    Records restart success/failure for backoff tracking.
    """
    previous_networking = getattr(self, "_runtime_edge_networking", None)
    previous_waits = getattr(self, "_runtime_semaphore_waits", None)
    try:
      self._refresh_runner_network()  # Direct reset/sync starts must use the current target relationships too.
      if previous_networking is not None and (
        previous_networking != self._runtime_edge_networking or previous_waits != self._runtime_semaphore_waits
      ):
        self._assemble_launch_env()  # Replace any cached host fragments and semaphore exports.
    except ValueError as exc:
      self.P(f"Cannot apply the container network settings: {exc}", color="r")
      self.report_deployment_status("failed", error_code="WORKLOAD_START_FAILED")
      return None
    if self._deployment_source_mode == "following":
      self._deployment_runtime_artifacts = {}  # The previous checkout/image is no longer running.
    if self._follows_image() and not self._ensure_image_available():
      # Also resolve the tag for starts performed directly by volume sync or reset.
      return None
    self._commands_failed = False  # A fresh container gets a fresh build attempt.
    self._workload_failure_counted = False
    self._set_container_state(ContainerState.STARTING)

    log_str = f"Launching container with image '{self.cfg_image}'...\n"

    log_str += f"Container data:\n"
    log_str += f"  Image: {self.cfg_image}\n"
    log_str += f"  Ports: {self.json_dumps(self.inverted_ports_mapping) if self.inverted_ports_mapping else 'None'}\n"
    env_names = sorted(self.env) if self.env else []
    log_str += f"  Env vars: {len(env_names)} configured\n"
    log_str += f"  Volumes: {self.json_dumps(self.volumes) if self.volumes else 'None'}\n"
    log_str += f"  Resources: {self.json_dumps(self.cfg_container_resources) if self.cfg_container_resources else 'None'}\n"
    log_str += f"  Restart policy: {self.cfg_restart_policy}\n"
    log_str += f"  Pull policy: {self.cfg_image_pull_policy}\n"
    log_str += f"  Entrypoint: {self._entrypoint if self._entrypoint else 'Image default'}\n"
    log_str += f"  Start command: {'configured' if self._start_command else 'Image default'}\n"
    log_str += f"  User: {self.cfg_container_user if self.cfg_container_user else 'Image default'}\n"

    self.P(log_str)

    nano_cpu_limit = int(self._cpu_limit * 1_000_000_000)
    try:
      # Docker treats a bare limit as bytes. Preserve that unit when deriving the soft reservation.
      mem_limit, mem_reservation = docker_memory_limits(self._mem_limit)  # Share the signed admission conversion.
    except ValueError:
      # Existing noncanonical runner configs keep their former Docker SDK validation path.
      mem_limit = self._mem_limit  # Preserve the SDK fallback for legacy values outside the signed grammar.
      mem_reservation = f"{parse_memory_to_mb(self._mem_limit, 0.9)}m"

    # Intentionally NO auto_remove=True: exited containers stay inspectable
    # in `docker ps -a` until the next start cycle, which preserves
    # post-mortem observability. `_ensure_no_stale_container()` force-removes
    # any prior container with this name before each launch, and
    # stop_container() explicitly removes on graceful stop -- so the
    # cleanup story is covered without Docker auto-removing.
    # Reset and sync can start with a cached environment, so recheck exact exclusions before passing it to Docker.
    disabled_env_keys = self._disabled_workload_env_keys()
    run_kwargs = dict(
      detach=True,
      ports=self.inverted_ports_mapping,
      environment={key: value for key, value in self.env.items() if key not in disabled_env_keys},
      volumes=self.volumes,
      name=self.container_name,
      nano_cpus=nano_cpu_limit,
      mem_limit=mem_limit,
      mem_reservation=mem_reservation,
      # pids_limit=
    )

    if self._gpu_limit:
      gpus_info = self.log.gpu_info()
      if len(gpus_info) > 0:
        self.P(f"GPU is requested and NVIDIA GPUs found, starting container with 1 GPU.")
        run_kwargs["device_requests"] = [DeviceRequest(
          count=1,  # -1 = "all" devices
          capabilities=[['gpu']],  # what kind of device we want
          # optionally:
          # device_ids=['0', '1'],
          # options={'compute': 'all'}
        )]
      else:
        self.P("Warning! GPU is requested but no NVIDIA GPUs found, starting container without GPU")
      # endif available GPUs
    else:
      self.P(f"Starting container without GPU")
    # endif

    try:
      self._apply_runner_security_options(run_kwargs)
      if self._entrypoint:
        run_kwargs['entrypoint'] = self._entrypoint

      if self._start_command:
        run_kwargs['command'] = self._start_command

      if self.cfg_container_user:
        run_kwargs['user'] = self.cfg_container_user

      # Guardrail: remove any stale container with the same name (crash recovery)
      self._ensure_no_stale_container()
      if self._follows_image():
        self._apply_launch_volume_owners()  # Inspect the immutable id selected after the semaphore wait.

      self.container = self.docker_client.containers.run(
        # Starting by id prevents another deployment's tag pull from racing this launch.
        self._get_full_image_ref(),
        **run_kwargs,
      )

      self._active_restricted_network_id = run_kwargs.get("network")  # Record the network actually used by this launch.
      self.container_id = self.container.short_id
      self._capture_deployment_image()
      self.P(f"Container started (ID: {self.container.short_id})")

      # Get container IP now that the container is running
      self._update_container_ip()

      # Container started successfully
      self._set_container_state(ContainerState.RUNNING)
      self._record_restart_success()

      # Docker startup is not application readiness. Health checks and build
      # commands below determine when the workload can serve its contract.
      self.set_plugin_ready(False)
      self.report_deployment_status("starting")

      return self.container

    except Exception as e:
      self.P(f"Could not start container: {e}", color='r')
      self.container = None
      self._set_container_state(ContainerState.FAILED, StopReason.CRASH)
      self._record_restart_failure()
      self.report_deployment_status("failed", error_code="WORKLOAD_START_FAILED")
    return None


  def stop_container(self):
    """
    Stop and remove the Docker container.

    Gracefully stops the container with a 5-second timeout,
    then removes it from the Docker daemon.

    Returns
    -------
    bool
      True when there is no container or the container was removed from Docker.
      False when Docker reported a remove failure and the container may still
      exist/running.

    Notes
    -----
    Without a local container handle, check the exact Docker name before
    treating the workload as absent.
    Clears container and container_id attributes after successful removal.
    The container is removed with its anonymous volumes (one per `VOLUME` of the image that no configured app
    volume covers). The next container gets new ones, so the old ones would only fill the node's Docker store,
    which is kept across node restarts. App volumes are host folders and are not touched.

    Examples
    --------
    >>> self.stop_container()   # a running app: stopped within 5 s, removed, `self.container` is None
    True
    """
    if not self.container:
      try:
        self.container = self.docker_client.containers.get(self.container_name)
      except docker.errors.NotFound:
        self.container_id = None
        return True
      except Exception as exc:
        self.P(f"Cannot confirm the container is absent before cleanup: {exc}", color='r')
        return False

    stopped_ok = True
    removed_ok = True
    try:
      # Stop the container (gracefully)
      self.P(f"Stopping container {self.container.short_id}...")
      self.container.stop(timeout=5)
      self.P(f"Container {self.container.short_id} stopped successfully")
    except Exception as e:
      stopped_ok = False
      self.P(f"Error stopping container: {e}", color='r')
    # end try

    try:
      self.P(f"Removing container {self.container.short_id}...")
      # With its anonymous volumes (v): a later container never gets them, and without v each restart or update of
      # the app left one more set in the kept store until the next store sweep.
      self.container.remove(v=True)
      self.P(f"Container {self.container.short_id} removed successfully")
    except Exception as e:
      removed_ok = False
      self.P(f"Error removing container: {e}", color='r')
    if removed_ok:
      if not stopped_ok:
        self.P(
          "Container stop reported an error, but remove succeeded; treating "
          "container as stopped for restart/cleanup purposes.",
          color='y',
        )
      self.container = None
      self.container_id = None
    else:
      # Keep the handle so a later cleanup retry can remove the same Docker
      # object instead of losing track of a possibly still-running container.
      self.P("Preserving container handle after failed stop/remove for retry.", color='r')
    # end try
    return removed_ok


  def _stream_logs(self, log_stream, stop_event=None):
    """
    Consume a log iterator from container logs and print its output.

    Parameters
    ----------
    log_stream : iterator
        Log stream iterator from container.logs()

    Returns
    -------
    None
    """
    if not log_stream:
      self.P("No log stream provided", color='r')
      return

    if stop_event is None:
      stop_event = self._stop_event

    try:
      for log_bytes in log_stream:
        if log_bytes is None:
          break
        try:
          log_str = log_bytes.decode("utf-8", errors="replace")
        except Exception as e:
          self.P(f"Warning: Could not decode log bytes: {e}", color='r')
          log_str = str(log_bytes)

        self.P(f"[CONTAINER] {log_str}", end='')
        self.container_logs.append(log_str)

        if stop_event.is_set():
          self.P("Log streaming stopped by stop event")
          break
    except Exception as e:
      self.P(f"Exception while streaming logs: {e}", color='r')
    # end try
    return


  def _start_container_log_stream(self):
    """
    Start following container logs if not already streaming.

    Returns
    -------
    None
    """
    if not self.container:
      return

    if self.log_thread and self.log_thread.is_alive():
      return

    try:
      log_stream = self.container.logs(stream=True, follow=True)
      self.log_thread = threading.Thread(
        target=self._stream_logs,
        args=(log_stream, self._stop_event),
        daemon=True,
      )
      self.log_thread.start()
    except Exception as exc:
      self.P(f"Could not start container log stream: {exc}", color='r')
    return


  def _collect_exec_commands(self):
    """
    Return the list of commands to execute inside the container.

    Returns
    -------
    list of str
        Commands to execute, or empty list if none configured
    """
    return list(self._build_commands) if getattr(self, '_build_commands', None) else []


  def _compose_exec_shell(self, commands):
    """
    Compose a shell command string out of the command fragments.

    Parameters
    ----------
    commands : list of str
        Command fragments to chain together

    Returns
    -------
    str or None
        Shell command string with commands chained by &&, or None if empty
    """
    if not commands:
      return None
    return " && ".join(commands)


  def _run_container_exec(self, shell_cmd):
    """
    Run a shell command inside the container and stream its output.

    The command (BUILD_AND_RUN_COMMANDS, or a worker's clone and build) runs in a Docker exec whose
    output a thread streams; that thread reports "failed" when the command exits with an error or its
    exit code cannot be read. When the exec cannot be created or started, "failed" is reported and
    `_commands_started` is cleared, so the next lap tries again. Once an exec has started, "starting"
    is reported before the thread begins: that takes back the start failure an earlier try of this
    exec reported, so a tracked app leaves "failed" once it is ready (the node's lifecycle keeps a
    start failure while the plugin still holds its error code).

    Parameters
    ----------
    shell_cmd : str
        Shell command to execute inside container

    Returns
    -------
    None

    Examples
    --------
    >>> self._run_container_exec("npm install && npm start")   # lap 1: exec_create fails, "failed" is reported
    >>> self._run_container_exec("npm install && npm start")   # lap 2: the exec starts, "starting" is reported
    """
    if not self.container or not shell_cmd:
      return

    try:
      # Refresh container status and verify it's running before exec
      # This prevents race condition where container exits before exec can run
      self.container.reload()
      if self.container.status != "running":
        self.P(
          f"Cannot execute command: container is not running (status: {self.container.status})",
          color='r'
        )
        self._commands_started = False
        # Update state machine to reflect actual container status
        if self.container_state == ContainerState.RUNNING:
          exit_code = self.container.attrs.get('State', {}).get('ExitCode', -1)
          stop_reason = StopReason.NORMAL_EXIT if exit_code == 0 else StopReason.CRASH
          self._set_container_state(ContainerState.FAILED, stop_reason)
          self._record_restart_failure()
        return

      self.P("Running configured container exec command")
      exec_kwargs = {}
      if self.cfg_container_user:
        exec_kwargs['user'] = self.cfg_container_user
      execution = self.docker_client.api.exec_create(
        self.container.id, ["sh", "-c", shell_cmd], **exec_kwargs,
      )
      execution_id = execution["Id"]
      output = self.docker_client.api.exec_start(execution_id, stream=True, detach=False)
      # The command runs: "starting" takes back a start failure that an earlier try of this exec reported, so the
      # app leaves "failed" once it is ready. Reported before the thread starts, so it never hides that the command
      # itself failed; before, the failure of a retried exec stayed although the app ran.
      self.report_deployment_status("starting")
      thread = threading.Thread(
        target=self._stream_deployment_exec,
        args=(execution_id, output, self._stop_event),
        daemon=True,
      )
      thread.start()
      self.exec_threads.append(thread)
    except Exception as exc:
      self.P(f"Container exec command failed: {exc}", color='r')
      self._report_exec_failure()
      self._commands_started = False
    return


  def _stream_deployment_exec(self, execution_id, output, stop_event):
    """Observe command exit independently of the long-running container."""
    self._stream_logs(output, stop_event)
    if stop_event.is_set():
      return
    try:
      execution = self.docker_client.api.exec_inspect(execution_id)
      if execution.get("ExitCode") == 0:
        return True
      if execution.get("ExitCode") is not None:
        self._report_exec_failure()
    except Exception:
      self._report_exec_failure()

  def _report_exec_failure(self):
    self._commands_failed = True  # Survives health and Docker exit observations for this container.
    self.report_deployment_status("failed", error_code="WORKLOAD_START_FAILED")

  def _maybe_execute_build_and_run(self):
    """
    Execute configured build/run commands if necessary.

    Returns
    -------
    None
    """
    if self._commands_started or (
        self._deployment_source_mode == "following"
        and getattr(self, "_commands_failed", False)):
      # A following worker waits for a changed commit. A container retries through its policy.
      return

    if not self.container:
      return

    commands = self._collect_exec_commands()
    if not commands:
      return

    shell_cmd = self._compose_exec_shell(commands)
    if not shell_cmd:
      return

    self._commands_started = True
    self._run_container_exec(shell_cmd)
    return


  def _get_health_check_url(self):
    """
    Get the full URL for health checking.

    Always constructs: http://{localhost_ip}:{host_port}{path}
    - Path from HEALTH_CHECK.PATH
    - Port from HEALTH_CHECK.PORT or main PORT
    - Port is validated and mapped to host port
    - IP from self.log.get_localhost_ip() for consistency with other host URLs

    Security: No external URLs, no arbitrary ports (SSRF prevention).

    Returns
    -------
    str or None
        Full URL for health check, or None if not configured
    """
    health = self._get_health_config()
    if not health.path:
      self.Pd("Health URL: no HEALTH_CHECK.PATH configured")
      return None

    # Ensure path starts with /
    path = health.path if health.path.startswith('/') else '/' + health.path

    # Get container port (default to main port)
    container_port = health.port or self._get_main_container_port()
    if not container_port:
      self.Pd("Health URL: no container port (HEALTH_CHECK.PORT or PORT not set)")
      return None

    # Look up host port from container port mapping
    host_port = self._get_host_port_for_container_port(container_port)
    if not host_port:
      self.Pd(f"Health URL: no host port mapping for container port {container_port}")
      return None

    # Use localhost IP for consistency with other host URLs in the codebase
    localhost_ip = self.log.get_localhost_ip()
    return f"http://{localhost_ip}:{host_port}{path}"


  def _probe_health_endpoint(self):
    """
    Probe health endpoint for app readiness.

    Returns
    -------
    bool
        True if health check passed (2xx response), False otherwise
    """
    url = self._get_health_check_url()
    if not url:
      self.Pd("Health probe skipped: no URL (check HEALTH_CHECK.PATH and PORT config)")
      return False

    try:
      resp = requests.get(url, timeout=5)
      if 200 <= resp.status_code < 300:
        self.Pd(f"Health probe OK: {url} -> {resp.status_code}")
        return True
      self.Pd(f"Health probe failed: {url} -> HTTP {resp.status_code}")
    except requests.exceptions.ConnectionError as e:
      self.Pd(f"Health probe connection error: {url} -> {e}")
    except requests.exceptions.Timeout as e:
      self.Pd(f"Health probe timeout: {url} -> {e}")
    except requests.RequestException as e:
      self.Pd(f"Health probe error: {url} -> {e}")
    return False


  def _get_health_check_port(self):
    """
    Get the host port for health checking.

    Determines the appropriate port based on configuration:
    - Uses HEALTH_CHECK.PORT if specified
    - Otherwise uses main PORT

    Returns
    -------
    int or None
        Host port for health checking, or None if not configured
    """
    health = self._get_health_config()
    container_port = health.port or self._get_main_container_port()
    if not container_port:
      self.Pd("Health check port: no container port configured (HEALTH_CHECK.PORT or PORT)")
      return None

    host_port = self._get_host_port_for_container_port(container_port)
    if not host_port:
      self.Pd(f"Health check port: no host port mapping for container port {container_port}")
      return None

    return host_port


  def _probe_tcp_port(self):
    """
    Probe TCP port to check if app is accepting connections.

    This is a universal health check that works for any protocol
    (HTTP, WebSocket, gRPC, raw TCP, etc.) - it simply checks if
    the port is accepting TCP connections.

    Returns
    -------
    bool
        True if port is accepting connections, False otherwise
    """
    host_port = self._get_health_check_port()
    if not host_port:
      self.Pd("TCP probe skipped: no port configured")
      return False

    try:
      with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        result = sock.connect_ex(('127.0.0.1', host_port))
        if result == 0:
          self.Pd(f"TCP probe OK: port {host_port} is accepting connections")
          return True
        self.Pd(f"TCP probe failed: port {host_port} refused connection (error code: {result})")
    except socket.timeout:
      self.Pd(f"TCP probe timeout: port {host_port}")
    except socket.error as e:
      self.Pd(f"TCP probe error: port {host_port} -> {e}")
    except Exception as e:
      self.Pd(f"TCP probe unexpected error: port {host_port} -> {e}")
    return False


  def _confirm_app_readiness(self):
    """Publish readiness only after subclasses capture required runtime bindings."""
    self._app_ready = True
    self._semaphore_set_ready_flag()
    return True

  def _is_app_ready(self):
    """
    Check if app is ready for tunnel startup.

    Uses consolidated HEALTH_CHECK configuration:
    - AUTO: Smart detection (endpoint if path set, else tcp if port, else delay)
    - TCP: TCP port check (works for any protocol)
    - ENDPOINT: HTTP probe to HEALTH_CHECK.PATH
    - DELAY: Simple delay using HEALTH_CHECK.DELAY

    Supports TIMEOUT=0 for unlimited probing (probe forever until success).

    Returns
    -------
    bool
        True if app is ready, False otherwise
    """
    if self._deployment_source_mode == "following" and getattr(self, "_deployment_error_code", None):
      # A permissive delay/disabled probe cannot make a failed command ready again.
      return False
    if self._app_ready:
      return True

    # Container must be running
    if not self.container or self.container_state != ContainerState.RUNNING:
      return False

    if not self.container_start_time:
      return False

    current_time = self.time()

    # Managed SQL services must authenticate against this certificate generation.
    # Generic TCP/delay/disabled health settings cannot prove recovered credentials.
    if is_cockroachdb_service(self.cfg_image, self.env):
      if current_time - getattr(self, "_last_cockroachdb_probe", 0) < 5:
        return False
      self._last_cockroachdb_probe = current_time
      if probe_cockroachdb_readiness(self.container, self.env):
        self._confirm_app_readiness()
      return self._app_ready

    # Get consolidated health config
    health = self._get_health_config()
    mode = self._get_effective_health_mode(health)

    # Mode: DISABLED - app is ready immediately when container is running
    if mode == HealthCheckMode.DISABLED:
      return self._confirm_app_readiness()

    # Mode: DELAY - simple time-based waiting
    if mode == HealthCheckMode.DELAY or self._health_probing_disabled:
      elapsed = current_time - self.container_start_time
      if elapsed >= health.delay:
        if health.delay > 0:
          self.P(f"Health check delay ({health.delay}s) elapsed - app assumed ready")
        self._confirm_app_readiness()
      return self._app_ready

    # Mode: TCP or ENDPOINT - active probing with delay/interval/timeout
    # Initialize probe timing on first call
    if self._health_probe_start is None:
      self._health_probe_start = current_time
      mode_desc = "TCP port" if mode == HealthCheckMode.TCP else "HTTP endpoint"
      timeout_desc = "unlimited" if health.timeout == 0 else f"{health.timeout}s"
      self.P(
        f"Starting {mode_desc} probing "
        f"(delay={health.delay}s, interval={health.interval}s, timeout={timeout_desc})"
      )

    probe_elapsed = current_time - self._health_probe_start

    # Wait for initial delay before probing
    if probe_elapsed < health.delay:
      self.Pd(
        f"Health probe waiting for delay: elapsed={probe_elapsed:.1f}s < delay={health.delay}s"
      )
      return False

    # Check timeout (0 = unlimited, probe forever)
    if health.timeout > 0 and probe_elapsed > health.timeout:
      if health.on_failure != "start":
        self.report_deployment_status("failed", error_code="WORKLOAD_UNHEALTHY")
      self.P(f"Health probe timeout ({health.timeout}s) exceeded", color='r')
      if health.on_failure == "start":
        self.P("Starting tunnel anyway per HEALTH_CHECK.ON_FAILURE='start'", color='y')
        self._confirm_app_readiness()
      else:
        self.P("Tunnel startup skipped per HEALTH_CHECK.ON_FAILURE='skip'", color='y')
        self._app_ready = False  # Stay false, but stop probing
        self._health_probe_start = float('inf')  # Prevent further probing
      return self._app_ready

    # Rate-limit probing
    time_since_last_probe = current_time - self._last_health_probe
    if time_since_last_probe < health.interval:
      self.Pd(
        f"Health probe rate-limited: {time_since_last_probe:.1f}s since last probe "
        f"(interval={health.interval}s)"
      )
      return False
    self._last_health_probe = current_time

    # Execute probe based on mode
    timeout_desc = "unlimited" if health.timeout == 0 else f"{health.timeout}s"
    if mode == HealthCheckMode.TCP:
      host_port = self._get_health_check_port()
      self.Pd(
        f"Probing TCP port: {host_port} "
        f"(elapsed={probe_elapsed:.1f}s, timeout={timeout_desc})"
      )
      probe_result = self._probe_tcp_port()
      success_msg = "TCP port check passed - app is ready!"
    else:  # mode == HealthCheckMode.ENDPOINT
      health_url = self._get_health_check_url()
      self.Pd(
        f"Probing health endpoint: {health_url} "
        f"(elapsed={probe_elapsed:.1f}s, timeout={timeout_desc})"
      )
      probe_result = self._probe_health_endpoint()
      success_msg = "Health check passed - app is ready!"

    if probe_result:
      self.P(success_msg, color='g')
      self._confirm_app_readiness()
    else:
      self.Pd(f"Health probe returned False, will retry in {health.interval}s")

    return self._app_ready

  def _setup_semaphore_env(self):
    """
    Set semaphore environment variables for bundled plugins.

    Legacy keys stay unchanged for compatibility. New code should prefer the
    explicit host/container keys added here.
    """
    localhost_ip = self.log.get_localhost_ip()
    container_port = self._get_main_container_port()
    host_port = self._get_host_port_for_container_port(container_port) if container_port else None
    self.semaphore_set_env('HOST', localhost_ip)
    self.semaphore_set_env('HOST_IP', localhost_ip)
    if container_port:
      # Keep legacy PORT/URL semantics unchanged.
      self.semaphore_set_env('PORT', str(container_port))
      self.semaphore_set_env('URL', 'http://{}:{}'.format(localhost_ip, container_port))
      self.semaphore_set_env('CONTAINER_PORT', str(container_port))
    # Derive protocol from main port config
    main_port_config = self._normalized_main_exposed_port or {}
    protocol = main_port_config.get("protocol", "http")
    self.semaphore_set_env('HOST_PROTOCOL', protocol)
    if host_port:
      self.semaphore_set_env('HOST_PORT', str(host_port))
      self.semaphore_set_env('HOST_URL', '{}://{}:{}'.format(protocol, localhost_ip, host_port))
    container_ip = self._get_container_ip()
    self.Pd(f"Container IP address: {container_ip}")
    if container_ip:
      self.semaphore_set_env('CONTAINER_IP', container_ip)
    return


  def _check_container_status(self):
    """
    Check container status and update state machine.

    Returns
    -------
    bool
        True if container is running normally, False if stopped/failed

    Notes
    -----
    Side effects:
    - Updates container_state based on container status
    - Sets stop_reason based on exit code
    - Does NOT trigger restart - that's handled by process()
    """
    try:
      if not self.container:
        self.set_plugin_ready(False)
        return False

      # Refresh container status from Docker
      # @see https://docker-py.readthedocs.io/en/stable/containers.html#docker.models.containers.Container.reload
      self.container.reload()

      if self.container.status == "running":
        # Container running normally
        if self.container_state != ContainerState.RUNNING:
          self._set_container_state(ContainerState.RUNNING)
        return True

      # Container is not running - determine why
      exit_code = self.container.attrs.get('State', {}).get('ExitCode', -1)

      # Determine stop reason based on exit code
      if exit_code == 0:
        stop_reason = StopReason.NORMAL_EXIT
      else:
        stop_reason = StopReason.CRASH

      # Only record failure if transitioning from RUNNING to FAILED (not already failed)
      # This ensures we count each crash/exit only once
      was_running = self.container_state == ContainerState.RUNNING

      # Update state
      self.set_plugin_ready(False)
      self.report_deployment_status("failed", error_code="WORKLOAD_UNHEALTHY")
      self._set_container_state(ContainerState.FAILED, stop_reason)

      self.P(
        f"Container stopped (exit code: {exit_code}, reason: {stop_reason.value})",
        color='r' if exit_code != 0 else 'b'
      )

      # Record restart failure for unplanned stops (affects backoff and retry limits)
      # Only record if we were previously running to avoid double-counting
      if was_running:
        self._record_restart_failure()

      self._commands_started = False
      # Reset app readiness state for fresh probing on restart
      self._app_ready = False
      self._health_probe_start = None
      self._last_health_probe = 0
      self._tunnel_start_allowed = False
      return False

    except Exception as e:
      self.P(f"Could not check container status: {e}", color='r')
      self.set_plugin_ready(False)
      self.report_deployment_status("failed", error_code="WORKLOAD_UNHEALTHY")
      self.container = None
      self._commands_started = False
      self._set_container_state(ContainerState.FAILED, StopReason.UNKNOWN)
      return False


  def _check_extra_tunnel_health(self):
    """
    Check health of extra tunnels and restart if needed with exponential backoff.

    Returns
    -------
    None
    """
    for container_port, process in list(self.extra_tunnel_processes.items()):
      # Check if tunnel is still running
      if process.poll() is not None:  # Process exited
        exit_code = process.returncode
        self.P(f"Extra tunnel for port {container_port} exited (code {exit_code})", color='r')

        # Clean up dead tunnel
        self._stop_extra_tunnel(container_port)

        # Record failure for backoff tracking
        self._record_tunnel_restart_failure(container_port)

        # Check if we've exceeded max retries
        if self._has_tunnel_exceeded_max_retries(container_port):
          failures = self._tunnel_consecutive_failures.get(container_port, 0)
          max_retries = self.cfg_tunnel_restart_max_retries
          self.P(
            f"Tunnel for port {container_port} restart abandoned after {failures} "
            f"consecutive failures (max: {max_retries})",
            color='r'
          )
          continue

        # Check if we're in backoff period
        if self._is_tunnel_backoff_active(container_port):
          self.Pd(f"Tunnel {container_port} restart delayed due to active backoff period")
          continue

        # All checks passed - attempt restart
        tunnel_config = self.extra_tunnel_configs.get(container_port)
        if tunnel_config:
          failures = self._tunnel_consecutive_failures.get(container_port, 0)
          self.P(
            f"Restarting extra tunnel for port {container_port} (attempt {failures})...",
            color='r'
          )
          self._start_extra_tunnel(container_port, tunnel_config)
      else:
        # Tunnel is running - maybe reset retry counter
        self._maybe_reset_tunnel_retry_counter(container_port)


  def _stop_container_runtime_for_restart(self):
    """
    Preflight the replacement before stopping the runtime for reset or sync.

    Parameters
    ----------
    None

    Returns
    -------
    bool
      Whether policy verification and runtime stop both succeeded.

    Examples
    --------
    >>> runner._stop_container_runtime_for_restart()  # doctest: +SKIP
    True
    """
    return self._preflight_runner_policy() and self._stop_container_runtime()

  def _stop_container_runtime(self):
    """
    Stop runtime sidecars and remove the Docker container without launch checks.

    Performs the shared shutdown sequence:
    - Clears semaphore (signals dependent plugins container is stopping)
    - Stops log streaming threads
    - Stops main tunnel engine
    - Stops all extra tunnels
    - Stops and removes container

    Parameters
    ----------
    None

    Returns
    -------
    bool
      True when all runtime cleanup steps completed. False can mean either the
      Docker container may still be present (tracked by ``_runtime_stop_degraded``)
      or a sidecar/log-reader step still needs retry after Docker removal.

    Examples
    --------
    >>> runner._stop_container_runtime()  # doctest: +SKIP
    True
    """
    self._runtime_stop_degraded = True  # Never infer Docker removal from a skipped or failed call.
    self.P(f"Stopping container app '{self.container_id}' ...")

    cleanup_errors = []

    def safe_cleanup_step(step_name, callback):
      try:
        result = callback()
        if result is False:
          cleanup_errors.append(step_name)
          self.P(f"Container cleanup step '{step_name}' reported failure.", color='r')
      except Exception as exc:
        cleanup_errors.append(step_name)
        self.P(f"Container cleanup step '{step_name}' failed: {exc}", color='r')

    # Clear semaphore and reset signaling state for potential restart
    safe_cleanup_step("semaphore reset", self._semaphore_reset_signal)

    def signal_runtime_threads():
      self._stop_event.set()
      self._commands_started = False
      return True

    def join_runtime_threads():
      result = True
      stop_deadline = time.monotonic() + 5

      if self.log_thread:
        self.log_thread.join(timeout=max(0, stop_deadline - time.monotonic()))
        if self.log_thread.is_alive():
          result = False
          self.P("Container log thread is still alive after stop timeout.", color='r')
        else:
          self.log_thread = None

      if getattr(self, 'exec_threads', None):
        alive_threads = []
        for thread in self.exec_threads:
          remaining = max(0, stop_deadline - time.monotonic())
          if thread and thread.is_alive() and remaining > 0:
            thread.join(timeout=remaining)
          if thread and thread.is_alive():
            result = False
            alive_threads.append(thread)
        self.exec_threads = alive_threads

      if result:
        self._stop_event = threading.Event()
      self._commands_started = False
      return result

    # Signal log/exec readers early, but join after Docker stop; quiet Docker
    # streams usually unblock only when the container stops.
    safe_cleanup_step("runtime thread signal", signal_runtime_threads)

    # Stop tunnel engine if needed
    safe_cleanup_step("main tunnel", self.stop_tunnel_engine)

    # Stop extra tunnels
    safe_cleanup_step("extra tunnels", self.stop_extra_tunnels)

    def stop_runtime_container():
      stopped = self.stop_container()
      self._runtime_stop_degraded = not stopped
      if not stopped:
        self.P(
          "Container runtime stop failed after sidecars were stopped; container "
          "may still be running and volume mutation/cleanup must be skipped.",
          color='r',
        )
      return stopped

    # Stop the container if it's running. A false result preserves the Docker
    # handle for retry and prevents volume mutation against a possibly live app.
    safe_cleanup_step("docker container", stop_runtime_container)

    # Stop log streaming threads after Docker stop has had a chance to unblock
    # the log/exec streams.
    safe_cleanup_step("runtime threads", join_runtime_threads)

    if cleanup_errors:
      self._cleanup_failed = True
      self.P("Container runtime cleanup completed with failed step(s): {}.".format(", ".join(cleanup_errors)), color='r')
      return False
    self._runtime_stop_degraded = False
    self._cleanup_failed = False
    return True


  def _stop_container_and_save_logs_to_disk(self):
    """
    Stop the container, all tunnels, fixed volumes, then save logs to disk.

    Returns
    -------
    bool
        True when cleanup completed without required-step failures, False otherwise.
    """
    runtime_ok = self._stop_container_runtime()
    cleanup_errors = []

    if not self._runtime_stop_degraded and self.container is None:
      try:
        if not runtime_ok:
          # Fixed-size volume mutation only depends on the Docker container no
          # longer owning the mount. Tunnel/log-reader failures remain retryable,
          # but they should not keep loop devices mounted after Docker removal.
          cleanup_errors.append("runtime")
          self.P(
            "Fixed-size volume cleanup is safe because Docker container stop/remove "
            "succeeded; runtime sidecar cleanup still needs retry.",
            color='y',
          )
        if self._cleanup_fixed_size_volumes() is False:
          cleanup_errors.append("fixed-size volumes")
      except Exception as exc:
        cleanup_errors.append("fixed-size volumes")
        self.P(f"Container cleanup step 'fixed-size volumes' failed: {exc}", color='r')
    else:
      cleanup_errors.append("runtime")
      self.P(
        "Skipping fixed-size volume cleanup because container stop/remove failed.",
        color='r',
      )

    # Save logs to disk even when cleanup is degraded; logs are diagnostic data
    # and should not be lost just because Docker/tunnel teardown needs a retry.
    try:
      self.diskapi_save_pickle_to_data(
        obj=list(self.container_logs),
        filename=_CONTAINER_LOGS_FILE,
        subfolder="logs",
      )
      self.P("Container logs saved to disk.")
    except Exception as exc:
      self.P(f"Failed to save logs: {exc}", color='r')

    if cleanup_errors:
      self._cleanup_failed = True
      self._cleanup_retry_abandoned_logged = False
      self.P("Container cleanup completed with failed step(s): {}.".format(", ".join(cleanup_errors)), color='r')
      return False
    self._cleanup_failed = False
    self._cleanup_retry_abandoned_logged = False
    return True


  def on_close(self):
    """
    Lifecycle hook called when plugin is stopping.

    Performs cleanup including:
    - Stopping container
    - Stopping all tunnels (main and extra)
    - Terminating log processes
    - Saving container logs to disk

    Returns
    -------
    None
    """
    self.report_deployment_status("stopping")
    if self._stop_container_and_save_logs_to_disk():
      # A lost Python handle is not proof that an orphaned Docker workload
      # disappeared. Verify the deterministic identity before acknowledging.
      if self.cleanup_deployment_instance(self.get_stream_id(), self.get_instance_id()):
        self.set_deployment_stopped()
    else:
      self.report_deployment_status("failed", error_code="PLUGIN_STOP_FAILED")

    super(ContainerAppRunnerPlugin, self).on_close()


  def _get_local_image(self):
    """
    Get the local Docker image if it exists.

    Returns
    -------
    Image or None
        Image object or None if image doesn't exist locally
    """
    if not self.cfg_image:
      return None

    full_image = self._get_full_image_ref()
    try:
      img = self.docker_client.images.get(full_image)
      return img
    except Exception:
      return None


  def _pull_image_from_registry(self):
    """
    Pull image from registry with exponential backoff and jitter.

    Implements rate-limit-aware pulling: when a pull fails (e.g. DockerHub 429),
    subsequent attempts are delayed with exponential backoff plus random jitter.
    This prevents multiple plugins on the same edge node from hammering the
    registry simultaneously (thundering herd).

    A tracked deployment (one that belongs to a Deeploy operation: a worker pulling its base image, or
    a container app before its first start) is never abandoned. IMAGE_PULL_MAX_RETRIES does not apply
    to it and its pause is at most one hour, as for a container app bound to its image
    (`_ensure_bound_image`), so after a registry outage of any length it is pulled within the hour
    after the registry is back. An untracked app keeps the retry limit and the uncapped pause.

    Returns
    -------
    Image or None
        Image object, or None if the pull failed, a pause is running, or an untracked app gave up
        after IMAGE_PULL_MAX_RETRIES failures

    Examples
    --------
    >>> img = self._pull_image_from_registry()
    >>> img is None   # True when the pull failed or the pause after a failure is not over yet
    False
    """
    if not self.cfg_image:
      self.P("No Docker image configured", color='r')
      return None

    # An untracked app gives up after IMAGE_PULL_MAX_RETRIES failures, as before. A tracked one does not: a
    # registry outage longer than those attempts must not leave it down for good.
    if not self._deployment_tracks_runtime() and self._has_exceeded_image_pull_retries():
      self.report_deployment_status("failed", error_code="IMAGE_PULL_FAILED")
      self.P(
        f"Image pull abandoned after {self._image_pull_failures} consecutive failures "
        f"(max: {self.cfg_image_pull_max_retries})",
        color='r'
      )
      return None

    # Check if we're in backoff period
    if self._is_image_pull_backoff_active():
      remaining = self._next_image_pull_time - self.time()
      self.Pd(f"Image pull backoff active: {remaining:.1f}s remaining")
      return None

    full_image = self._get_full_image_ref()
    try:
      self.report_deployment_status("pulling_image")
      self.P(f"Pulling image '{full_image}'...")
      img = self.docker_client.images.pull(full_image)

      # docker-py may return Image or list[Image]
      if isinstance(img, list) and img:
        img = img[-1]

      self.P(f"Successfully pulled image '{full_image}'")
      self._record_image_pull_success()
      return img

    except Exception as e:
      self.P(f"Image pull failed: {e}", color='r')
      # The pause before the next attempt. A tracked deployment asks without end, so at most one hour apart:
      # uncapped, the doubling puts the attempts 3-6 h apart at failure 10 and 1-2 days apart at failure 13.
      # An untracked app keeps the uncapped pause it has always had.
      self._record_image_pull_failure(max_backoff=3600 if self._deployment_tracks_runtime() else None)
      return None


  def _pull_image_with_fallback(self):
    """
    Pull image from registry with fallback to local image.

    This is the main image acquisition method that:
    1. Authenticates with registry
    2. Attempts to pull from registry
    3. Falls back to local image if pull fails
    4. Returns None only if both pull and local check fail

    Returns
    -------
    Image or None
        Image object or None if no image is available

    Raises
    ------
    RuntimeError
        If authentication fails and no local image exists
    """
    full_image = self._get_full_image_ref()

    # Step 1: Authenticate with registry
    if not self._login_to_registry():
      self.P("Registry authentication failed", color='r')
      # Try to use local image if authentication fails
      local_img = self._get_local_image()
      if local_img:
        self.P(f"Using local image (registry login failed): {full_image}", color='r')
        return local_img
      raise RuntimeError("Failed to authenticate with registry and no local image available.")

    # Step 2: Attempt to pull from registry
    img = self._pull_image_from_registry()
    if img:
      return img

    # Step 3: Fallback to local image
    self.P(f"Pull failed, checking for local image: {full_image}", color='r')
    local_img = self._get_local_image()
    if local_img:
      self.P(f"Using local image as fallback: {full_image}", color='r')
      return local_img

    # Step 4: No image available
    self.P(f"No image available (pull failed and no local image): {full_image}", color='r')
    return None


  def _get_image_digest(self, img):
    """
    Extract digest hash from image object.

    Parameters
    ----------
    img : Image
        Docker image object

    Returns
    -------
    str or None
        Digest hash (sha256:...) or None
    """
    if not img:
      return None

    try:
      img.reload()
    except Exception as e:
      self.Pd(f"Warning: Could not reload image attributes: {e}")

    attrs = getattr(img, "attrs", {}) or {}
    repo_digests = attrs.get("RepoDigests") or []
    if repo_digests:
      # 'repo@sha256:...'
      digest = repo_digests[0].split("@")[-1]
      return digest
    # Fallback to image id (sha256:...)
    return getattr(img, "id", None)


  def _get_latest_image_hash(self):
    """
    Get the latest identifier for the configured Docker image tag.

    This method pulls the image and extracts its digest for version tracking.
    Used by AUTOUPDATE feature to detect image changes.

    Returns
    -------
    str or None
      A digest like ``sha256:<hex>`` (preferred) or the local image ID. Returns
      ``None`` if neither can be obtained.

    Notes
    -----
    - Works for public and private registries as long as the Docker daemon has
      credentials configured.
    - This call contacts the registry; tune ``poll_interval`` appropriately.
    """
    img = self._pull_image_with_fallback()
    return self._get_image_digest(img)


  def _has_image_hash_changed(self, latest_hash):
    """
    Check if the image the registry serves is another one than the app runs.

    The version the app is on (`current_image_hash`) is unknown after every start. The first check of a run takes
    it from the image the running container was started from, then compares as every later check does.

    Parameters
    ----------
    latest_hash : str or None
        Latest image hash from registry; None when the pull that reads it failed

    Returns
    -------
    bool
        True if hash changed and update needed, False otherwise (also when `latest_hash` is None)

    Raises
    ------
    docker.errors.APIError, requests.exceptions.RequestException
        On the first check of a run only: reading the image of the running container (`self.container.image`) is
        a request to the Docker daemon, which can refuse it or not answer within the client timeout. The baseline
        then stays unset and the next check reads it again.

    Notes
    -----
    The node's Docker store is kept across node restarts, so an app starts from the stored image without a pull,
    and its tag may have moved while the node was down. Before, the first check took the image it had just pulled
    as the version the app is on and never compared it with the running one: such an app kept the old image until
    the tag moved again. Only the caller runs with a container: `_check_image_updates`, from the monitoring of a
    running app.

    Examples
    --------
    >>> self.current_image_hash is None            # first check; the container runs sha256:aaa...
    True
    >>> self._has_image_hash_changed("sha256:bbb...")
    True
    """
    if not latest_hash:
      # Pull failed, can't determine if update needed
      return False

    if not self.current_image_hash:
      # First check of this run: the version the app is on is the image its running container was started from, read
      # from the store by the same rule as the pulled one (registry digest, else image id). Before, it was the image
      # just pulled, which is right only when every start pulls.
      self.current_image_hash = self._get_image_digest(self.container.image)
      self.P(f"Establishing baseline image hash: {self.current_image_hash}")

    # Compare hashes
    return latest_hash != self.current_image_hash


  def _handle_image_update(self, new_hash, prepared_image=None):
    """
    Restart the workload for a detected image update.

    Parameters
    ----------
    new_hash : str
        New image hash detected
    prepared_image : dict, optional
        Immutable image already pulled while the previous container was running.

    Returns
    -------
    None

    Examples
    --------
    >>> runner._handle_image_update(new_digest, prepared_image)
    """
    self.P(f"New image version detected ({new_hash} != {self.current_image_hash}). Restarting container...")

    if prepared_image is None:
      # Legacy updates and stopped apps remember the candidate before starting another attempt.
      self.current_image_hash = new_hash

    try:
      if prepared_image is None:
        self._restart_container(StopReason.IMAGE_UPDATE)
      else:
        self._restart_container(StopReason.IMAGE_UPDATE, prepared_image=prepared_image)
    except Exception as e:
      self.P(f"Container restart failed after image update: {e}", color='r')


  def _check_image_updates(self, current_time=None, *, stopped=False):
    """
    Check for a newer image at the configured update interval.

    A live source-following app pulls the replacement before starting its restart.

    Parameters
    ----------
    current_time : float, optional
        Current timestamp (for interval checking)
    stopped : bool, optional
        Whether the caller is looking for a replacement for a stopped or failed workload.

    Returns
    -------
    bool or None
        True after handling a source change.

    Examples
    --------
    >>> runner._check_image_updates(runner.time())
    """
    if not self.cfg_autoupdate:
      return
    mode = self._deployment_source_mode
    if mode == "following" and not self._deployment_pins_image() and getattr(self, "_commands_failed", False):
      return  # A failed worker build is retried when its branch changes.
    if (mode == "pinned" and self._deployment_pins_image()
        or mode in ("service", None) and self._deployment_tracks_runtime()):
      return

    # Check if update check is due
    if current_time - self._last_image_check < self.cfg_autoupdate_interval:
      return

    follows_image = self._follows_image()
    if follows_image and not stopped and self._is_image_pull_backoff_active():
      return  # Resume checking as soon as the replacement's pull backoff expires.
    self._last_image_check = current_time

    # Get latest image hash
    if follows_image:
      try:
        latest_hash = self._source_image_ref()
      except Exception:
        # The running workload and its readiness survive a failed background registry check.
        self.P("Could not resolve the image tag. Will check again at the next interval.", color='y')
        return
    else:
      latest_hash = self._get_latest_image_hash()
    if not latest_hash:
      self.P("Failed to check for image updates (pull failed). Container continues running.")
      return

    # Check if update is needed
    if self._has_image_hash_changed(latest_hash):
      prepared_image = None
      if follows_image:
        if not stopped:
          prepared_image = self._pull_source_image(latest_hash, report_progress=False)
          if prepared_image is None:
            return  # Preserve the running image and its readiness on pull failure.
        self._consecutive_failures = 0  # A new image gets its own restart budget.
      self._handle_image_update(latest_hash, prepared_image)
      return True
    else:
      self.Pd(f"Image up to date: {self.current_image_hash}")

    return


  def _reset_runtime_state_post_start(self):
    """Bring per-restart runtime markers back to a fresh-boot baseline.

    Called after a successful ``start_container()`` to:
      - stamp ``container_start_time`` so health-probe elapsed timers measure
        from this new boot
      - clear readiness gates (``_app_ready``, ``_health_probe_start``,
        ``_tunnel_start_allowed``) so health checks re-run against the new
        container's state and tunnels gate on the new readiness probe
      - clear the command-rerun gate (``_commands_started``) so
        BUILD_AND_RUN_COMMANDS rerun against the new container
      - re-attach log capture (the prior log thread was stopped at
        ``stop_container`` time)
      - run image-defined build/run commands

    Shared between ``_restart_container`` and the volume-sync ticks
    (``_SyncMixin._sync_safe_start_container``) so they stay in lockstep;
    sync slices stop+start the container inline (to keep the system volume
    mounted), and without this helper the readiness/probe state would still
    point at the previous container instance.
    """
    self.container_start_time = self.time()
    self._app_ready = False
    self._health_probe_start = None
    self._tunnel_start_allowed = False
    self._commands_started = False
    self._start_container_log_stream()
    self._maybe_execute_build_and_run()


  def _restart_container(self, stop_reason=None, cleanup_first=True, *, prepared_image=None):
    """
    Restart the container from scratch.

    Stops the running container (unless the caller already did), resets the runtime state with
    `__reset_vars`, configures volumes, ports and environment again, makes the image available and
    starts a new container; a container that waits for semaphores is started later by the launch
    path. The restart counters, the last image check, the current image hash and the id this Docker
    store gives the bound image are kept across the reset.

    Parameters
    ----------
    stop_reason : StopReason, optional
        Optional StopReason enum indicating why restart was triggered
    cleanup_first : bool, optional
        If True, stop the existing runtime before resetting state. Set to False
        when the caller already performed cleanup and checked its result.
    prepared_image : dict, optional
        Image already pulled by a live tag update, including its local ID and registry reference.

    Returns
    -------
    bool
        True when restart setup succeeded or was deferred waiting for
        semaphores, False when cleanup or start failed.

    Examples
    --------
    >>> self._restart_container(StopReason.CRASH)
    True
    >>> runner._restart_container(StopReason.IMAGE_UPDATE, prepared_image=image)
    """
    if self._fixed_volume_setup_pending:
      self.P("Container initialization is waiting for its image; restart deferred.")
      return False
    if cleanup_first and not self._preflight_runner_policy():
      return False

    self.P("Restarting container from scratch...")

    # Preserve state before reset (prevents redundant operations after restart)
    preserved_failures = self._consecutive_failures
    preserved_last_success = self._last_successful_start
    preserved_last_image_check = self._last_image_check
    preserved_current_hash = self.current_image_hash
    # The id this Docker store gives the bound image: the fixed-size volume owner lookup below runs before the image
    # check sets it again, and under another type of image store the bound id names nothing there.
    preserved_bound_store_id = self._bound_image_store_id

    if not cleanup_first and stop_reason == StopReason.IMAGE_UPDATE:
      # Cleanup just recovered from a partial stop. Launch the image already downloaded for it.
      prepared_image = self._prepared_update_image
    if cleanup_first:
      cleanup_ok = self._stop_container_and_save_logs_to_disk()
      if not cleanup_ok:
        self._prepared_update_image = prepared_image  # The follow-up cleanup owns the same replacement.
        if prepared_image is not None and self.container is None:
          # Docker stopped the workload even though part of cleanup still needs a retry.
          self._deployment_runtime_artifacts = {}
          self.report_deployment_status("starting")
        self.P("Restart aborted because previous runtime cleanup failed.", color='r')
        self._set_container_state(ContainerState.FAILED, stop_reason or StopReason.UNKNOWN)
        self._record_restart_failure()
        return False

    self.__reset_vars()
    self._apply_per_node_config()
    self._refresh_runner_network()

    # Reset chainstore response for restart cycle
    self.reset_chainstore_response()
    self.set_plugin_ready(False)

    # Restore preserved state (reset_vars clears it)
    self._consecutive_failures = preserved_failures
    self._last_successful_start = preserved_last_success
    self._last_image_check = preserved_last_image_check
    self.current_image_hash = preserved_current_hash
    # Kept across the reset, so that lookup inspects the image the stopped container ran; before, it used the bound id.
    self._bound_image_store_id = preserved_bound_store_id
    self._prepared_update_image = prepared_image  # Keep it across deferred semaphore waits.
    if prepared_image is not None:
      # The previous container is gone. Report the replacement only after it starts.
      self._deployment_runtime_artifacts = {}
      self.report_deployment_status("starting")

    # Set state after reset
    self._set_container_state(ContainerState.RESTARTING, stop_reason or StopReason.UNKNOWN)

    # Re-login to registry (reset_vars creates a new Docker client, losing the session)
    self._login_to_registry()

    self._setup_resource_limits_and_ports()
    self._configure_volumes()
    self._configure_file_volumes()
    self._configure_fixed_size_volumes()
    self._configure_app_control_plane()

    # For semaphored containers (consumers), defer env setup and container start
    # to _handle_initial_launch() which properly waits for provider semaphores.
    # This is critical when all containers in a pipeline restart simultaneously
    # (e.g., via RESTART command) — providers need time to publish shmem values.
    if self._semaphore_get_keys():
      # Reset semaphore wait state so _wait_for_semaphores logs fresh status
      if hasattr(self, '_semaphore_wait_logged'):
        del self._semaphore_wait_logged

      self._validate_extra_tunnels_config()
      self._validate_runner_config()
      self.P("Consumer container with semaphore dependencies: deferring start until providers are ready")
      return True

    # Non-semaphored containers (providers): configure env and start immediately
    self._assemble_launch_env()

    # Revalidate extra tunnels
    self._validate_extra_tunnels_config()

    self._validate_runner_config()

    # Ensure image is available (respecting AUTOUPDATE and IMAGE_PULL_POLICY)
    if not self._follows_image() and not self._ensure_image_available():
      self.P("Failed to ensure image availability during restart, cannot start container", color='r')
      self._set_container_state(ContainerState.FAILED, StopReason.CRASH)
      self._record_restart_failure()
      return False

    self.container = self.start_container()
    if not self.container:
      # start_container already recorded the failure
      return False

    self._reset_runtime_state_post_start()
    return True


  def _ensure_image_always_pull(self):
    """
    Ensure image is available with 'always' pull policy.

    Pulls image without tracking hash.

    Returns
    -------
    bool
        True if image pulled successfully, False otherwise
    """
    self.Pd("IMAGE_PULL_POLICY is 'always', pulling image")
    img = self._pull_image_with_fallback()
    return img is not None


  def _ensure_image_if_not_present(self):
    """
    Ensure image is available with 'if-not-present' policy.

    Only pulls if image doesn't exist locally.

    Returns
    -------
    bool
        True if image is available (locally or after pull), False otherwise
    """
    full_image = self._get_full_image_ref()
    # Check if image exists locally
    local_img = self._get_local_image()
    if local_img:
      self.P(f"Image '{full_image}' found locally")
      return True

    # Image not found locally, pull it
    self.P(f"Image not found locally, pulling '{full_image}'...")
    img = self._pull_image_with_fallback()
    return img is not None


  def _get_image_registry_ref(self, image):
    """
    Return where a registry serves exactly this image, as `repository@sha256:<digest>`.

    Docker keeps this for every image it pulled (`RepoDigests`). Unlike a tag it cannot move, and
    unlike the image id it can be pulled again by any Docker store.

    Parameters
    ----------
    image : docker.models.images.Image
      An image of the local Docker store.

    Returns
    -------
    str or None
      The reference of the repository this app is configured with. None for an image that was never
      pulled from that repository (built or loaded locally, or present only as a copy from another
      repository) or whose reference is not a plain repository and digest.

    Notes
    -----
    The Docker store of a node is shared by all its apps, and one image can be listed under several
    repositories. Only the configured one is returned: the app's registry credentials apply there,
    and the reference is reported with the deployment, where the repository of another deployment
    that happens to hold the same image must not appear.

    Examples
    --------
    >>> self._get_image_registry_ref(self.docker_client.images.get("ghcr.io/acme/shop:stable"))
    'ghcr.io/acme/shop@sha256:4f1c...'
    """
    # Every repository this image was pulled from, each with the digest that names it there.
    references = (image.attrs or {}).get("RepoDigests") or []
    # Only the configured repository, and only a plain repository and digest; any other is not saved.
    for reference in references:
      if self._is_configured_registry_ref(reference):
        # A reference any Docker store can pull, and that can only ever name this image.
        return reference
    # Built or loaded locally, or not from this repository: nothing to fetch it again by.
    return None

  def _is_configured_registry_ref(self, reference):
    """
    Whether a reference is a plain `repository@sha256:<digest>` in the configured repository.

    This one test decides which reference this node saves for its image (`_get_image_registry_ref`)
    and which reference a restoration command may bring (`_get_pinned_deployment_artifacts`). A
    reference this node saved and reported therefore always passes when it comes back, and a
    reference that names any other registry or repository is never pulled.

    Parameters
    ----------
    reference : str
      A registry reference, as Docker lists it in `RepoDigests` or as a restoration command sends it.

    Returns
    -------
    bool
      True when the reference is an optional registry host with port, a repository and a digest and
      nothing else (no tag, no credentials, no second "@"), and its repository is the configured one.

    Raises
    ------
    TypeError
      When the reference is not a string; a malformed restoration command then fails loudly.

    Notes
    -----
    The configured repository is the configured image reference (with the `CR_DATA` registry server
    in front when it is not Docker Hub) without its tag or digest, and a Docker Hub image is written
    without `index.docker.io/`, `docker.io/` and `library/`, as Docker lists it. The comparison is
    exact text: another spelling of the same repository (a Docker Hub image written with
    `docker.io/`, a host in other upper or lower case) does not pass and is never rewritten.

    Examples
    --------
    >>> self.cfg_image = "ghcr.io/acme/shop:stable"
    >>> self._is_configured_registry_ref("ghcr.io/acme/shop@sha256:4f1c...")
    True
    >>> self._is_configured_registry_ref("other-registry:5000/acme/shop@sha256:4f1c...")
    False
    """
    repository = self._image_repository()
    return bool(re.fullmatch(r"(?:[\w.\-]+(?::\d+)?/)?[\w.\-/]+@sha256:[0-9a-f]{64}", reference, re.ASCII)) \
      and reference.split("@")[0] == repository

  def _is_bound_image(self, image, artifacts):
    """
    Whether an image of the local Docker store is the image this deployment is bound to.

    It is when its id is the saved one, or when the store lists it under the saved registry reference
    (`RepoDigests`). The id is a content hash only within one type of image store: in Docker's classic
    store it is the hash of the image's configuration, in the containerd store the manifest digest, so
    the same image has another id when the node's nested Docker uses another store than the one that
    made the binding. A `repository@sha256:...` reference names one content in every store.

    Parameters
    ----------
    image : docker.models.images.Image
      An image of the local Docker store.
    artifacts : dict
      The binding: `image_id`, and `image_ref` when it is known.

    Returns
    -------
    bool
      True for the saved id, or for an image listed under the saved registry reference. False for any
      other image, and for an image with another id when the binding has no registry reference.

    Notes
    -----
    A tag is never part of this test. What a pull of the configured tag returns is accepted, in that
    attempt, only with the saved id (`_recover_bound_image`), because a tag can move to another image.
    An image the store lists under the saved registry reference is the bound content however it came
    into the store, a tag pull included, so a later local lookup by that reference accepts it.

    Examples
    --------
    >>> self._is_bound_image(image, {"image_id": "sha256:9f2c...", "image_ref": "acme/shop@sha256:4f1c..."})
    True
    """
    # The saved id, or the saved exact reference among those the store lists the image under; an id-only
    # binding (no reference) is never matched through the second test.
    return image.id == artifacts["image_id"] or \
      artifacts.get("image_ref") in ((image.attrs or {}).get("RepoDigests") or [])

  def _image_repository(self):
    return image_repository(super()._get_full_image_ref())

  def _source_image_ref(self):
    # Docker's distribution inspect returns the registry manifest/index digest without downloading layers.
    digest = self.cfg_image_digest if self._deployment_source_mode == "pinned" else (
      self.docker_client.images.get_registry_data(super()._get_full_image_ref()).id
    )
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
      raise ValueError("Missing or invalid registry digest")
    return f"{self._image_repository()}@{digest}"

  def _pull_source_image(self, reference=None, *, report_progress=True):
    """Pull an immutable image for launch or prepare a background replacement.

    Parameters
    ----------
    reference : str, optional
        An immutable registry reference already resolved during the update check.
    report_progress : bool, optional
        Publish startup progress when the pull is part of launching a workload.

    Returns
    -------
    dict or None
        The registry reference and its local Docker image ID, or None while the pull is unavailable.

    Examples
    --------
    >>> runner._pull_source_image(next_reference, report_progress=False)
    """
    # An available local tag cannot prove what the registry serves now.
    if self._is_image_pull_backoff_active():
      return None
    if report_progress:
      self.report_deployment_status("pulling_image")
    try:
      if not self._login_to_registry():
        raise RuntimeError("Registry authentication failed")
      reference = reference or self._source_image_ref()
      image = self.docker_client.images.pull(reference)
      if not re.fullmatch(r"sha256:[0-9a-f]{64}", image.id):
        raise ValueError("Pulled image identity is unavailable")
    except Exception:
      if report_progress:
        self.report_deployment_status("failed", error_code="IMAGE_PULL_FAILED")
      else:
        self.P("Could not pull the replacement image. The current container stays running.", color='y')
      self._record_image_pull_failure(max_backoff=3600)
      return None
    self._record_image_pull_success()
    return {"image_id": image.id, "image_ref": reference}

  def _recover_bound_image(self, artifacts):
    """
    Fetch from the registry the exact image this deployment is bound to.

    Tried in order: the saved registry reference (`repository@sha256:...`, which can only be that
    image), then the configured image reference. What the saved reference gives is accepted when it is
    the bound image by `_is_bound_image`: the saved id, or listed under that reference, whatever id this
    image store gives it. A deployment bound before the registry reference was saved has only the
    configured reference; its tag may have moved, so whatever it gives is accepted only if its id
    equals the bound image id. Nothing else is ever returned.

    Parameters
    ----------
    artifacts : dict
      The binding: `image_id`, and `image_ref` when it is known.

    Returns
    -------
    tuple of (docker.models.images.Image or None, bool)
      The bound image when it was found. Otherwise None and whether the answer is final for now: True
      when every reference was pulled and each gave another image, False when a pull or the registry
      login failed, a "not found" answer included, and a later try may succeed.

    Notes
    -----
    The configured reference is usually a tag. It is pulled only to look for the bound image under
    it; what it gives is never run unless its id equals the bound one. An image that came back with
    another id stays in the local Docker store, unused by this deployment.

    Examples
    --------
    >>> image, final = self._recover_bound_image({"image_id": "sha256:9f2c...", "image_ref": "acme/shop@sha256:4f1c..."})
    >>> image.id
    'sha256:9f2c...'
    """
    # The same status a first pull reports, so the coordinator sees that the node is fetching.
    self.report_deployment_status("pulling_image")
    if not self._login_to_registry():
      self.P("Registry login failed; the bound image cannot be fetched now.", color='r')
      # Not final: the credentials or the registry may be back at the next attempt.
      return None, False
    # Whether any pull raised: then the outcome says nothing final about the registry's content.
    failed = False
    # The exact reference first; the configured one once, also when both are the same text.
    references = (artifacts.get("image_ref"), super()._get_full_image_ref())
    if self._deployment_source_mode == "pinned":
      references = (self._source_image_ref(),)  # The deployment request authorizes only this digest.
    for reference in dict.fromkeys(filter(None, references)):
      try:
        self.P("Fetching the bound image {} from '{}'...".format(artifacts["image_id"], reference))
        # Pull exactly this reference; the id check below decides whether it is the bound image.
        image = self.docker_client.images.pull(reference)
      except Exception as exc:
        self.P("Pull of '{}' failed: {}".format(reference, exc), color='r')
        # Remember that this reference was not looked at, so the outcome is not reported as final.
        failed = True
        continue
      # A pull by the saved exact reference is the bound image when the store lists it under that reference,
      # whatever id this store gives it (`_is_bound_image`); what the configured tag gives must have the bound
      # id, since a tag can move.
      if (self._is_bound_image(image, artifacts) if reference == artifacts.get("image_ref")
          else image.id == artifacts["image_id"]):
        # The image the deployment was started with.
        return image, False
      self.P("'{}' gives an image with another id ({}); it is not run in place of the bound one.".format(reference, image.id), color='r')
    # Nothing matched. Final only if every reference could be pulled and looked at.
    return None, not failed

  def _ensure_bound_image(self, artifacts):
    """
    Make the exact image a tracked container app is bound to available, or say that it is not.

    The image is looked up in the local Docker store on every call, which is cheap: by the bound id,
    then, when the binding has a registry reference, by that reference (another type of image store
    gives the same image another id). When it is not there (the node's own container was replaced and
    its Docker store is empty, or the image was removed), it is fetched again from the registry and
    accepted only when it is the bound image (`_recover_bound_image`). So an app whose image was lost
    comes back by itself when the registry serves that image under its saved reference, or still under
    the configured one, and never runs anything else. The attempts do not end: an app whose image is
    not there now is asked for again every hour. The id under which the image was found is the one
    the following launch starts the container by (`_get_full_image_ref`).

    Parameters
    ----------
    artifacts : dict
      The binding of this deployment; must hold `image_id`.

    Returns
    -------
    bool
      True when the bound image is in the local store. False when it is not and could not be
      fetched now; the next registry attempt comes after a pause.

    Notes
    -----
    Only the registry attempts are paced: after the first failure by IMAGE_PULL_BACKOFF_BASE plus up to
    as much again of random jitter (20-40 s with the default base of 20 s), doubling, at most one hour
    apart, so that a registry that was down for a day is asked again within the hour and many apps on
    one node stay under registry rate limits. The launch path calls this about every 5 s; between
    attempts it only does the local lookups (two local Docker calls while the bound id is not found
    and the binding has a reference, one otherwise), so an image loaded onto the node by hand is used
    at once. "failed" is reported only when every known reference was pulled and gave another image
    (a tag that moved). A pull that raises, a "not found" answer included, is reported as
    "pulling_image" and tried again: a failed report that the coordinator reads ends the rollout of
    that attempt.
    The attempts also go on when the image disappears under a running app: the restart that finds
    it missing counts one failed restart and leaves no container, so the following laps take the
    launch path. RESTART_MAX_RETRIES ends only the restarts of a container that exists and has stopped.

    Examples
    --------
    >>> self._ensure_bound_image({"image_id": "sha256:9f2c...", "image_ref": "acme/shop@sha256:4f1c..."})
    True
    """
    try:
      # The cheap check, on every lap: the exact image in the local store.
      image = self.docker_client.images.get(artifacts["image_id"])
    except Exception:
      # Not in this Docker store under the bound id.
      image = None
    if image is None and artifacts.get("image_ref"):
      try:
        # Under another type of image store than the one that made the binding the same image has another id;
        # it is found by its exact registry reference, which Docker resolves only to the image listed under it.
        # One more local call, only while the bound id is not found.
        image = self.docker_client.images.get(artifacts["image_ref"])
      except Exception:
        # Not in this Docker store under that reference either.
        image = None
    if image is None:
      if self._is_image_pull_backoff_active():
        # A registry attempt failed a moment ago: wait for the next one without asking the registry
        # or reporting again on every lap.
        return False
      self.P("The image this deployment is bound to is not in the local Docker store: {}".format(artifacts["image_id"]), color='r')
      # Ask the registry for exactly that image; before, a lost image meant the app stayed down.
      image, final = self._recover_bound_image(artifacts)
      if image is None:
        if final:
          self.P(
            "The registry no longer serves the bound image under the known references. The app stays stopped and "
            "is not replaced by another image. Push that image again, load it on this node, or deploy a new revision.",
            color='r'
          )
          # Report the failure only now that it is known the registry cannot provide the image.
          self.report_deployment_status("failed", error_code="WORKLOAD_START_FAILED")
        # Pause before the next registry attempt: 20-40 s with the default base (base plus jitter),
        # doubling, never more than an hour. These attempts never end, and an app must not wait days
        # for an image that is back on the registry.
        self._record_image_pull_failure(max_backoff=3600)
        # Nothing to start on this lap; the local lookup still runs on every lap.
        return False
      # Found again: clear the pause so a later loss starts with short waits.
      self._record_image_pull_success()
    # The launch that follows starts the container by the id this Docker store gives the image found here
    # (`_get_full_image_ref`): under another type of image store the bound id names nothing.
    self._bound_image_store_id = image.id
    # The exact bound image is in the local store.
    return True

  def _ensure_image_available(self):
    """Find or obtain the image selected for the next container launch.

    A following container uses a prepared replacement once, or resolves
    and pulls the current tag by digest. A pinned container pulls the
    requested digest on first binding and reuses a matching binding.

    Parameters
    ----------
    None

    Returns
    -------
    bool
        True if the selected image is available, False if it could not be prepared.

    Raises
    ------
    ValueError
        An explicit binding is invalid or differs from the requested digest.

    Notes
    -----
    Other tracked container apps save the first resolved image ID and
    subsequently recover that exact image. Worker base images and untracked
    apps use the ordinary pull policy. For those apps, AUTOUPDATE uses a
    local-first startup. Otherwise an explicit always policy tries to pull.

    Examples
    --------
    >>> if not self._ensure_image_available():
    ...   return   # nothing to start yet; the next lap tries again
    """
    if self._follows_image():
      prepared_image = self._prepared_update_image
      self._prepared_update_image = None  # Consume it once. Later restarts resolve the registry again.
      self._launch_image = prepared_image or self._pull_source_image() or {}
      if self._launch_image:
        # Remember the attempted image even when Docker cannot create the container.
        self.current_image_hash = self._launch_image["image_ref"]
      return bool(self._launch_image)
    if self._deployment_source_mode == "pinned" and self._deployment_pins_image():
      artifacts = self._get_pinned_deployment_artifacts()
      if artifacts.get("image_ref") and artifacts["image_ref"] != self._source_image_ref():
        raise ValueError("Image binding differs from requested registry digest")
      if artifacts.get("image_ref") and artifacts.get("image_id"):
        self._launch_image = artifacts
        return self._ensure_bound_image(artifacts)
      # A local image id on its own cannot identify the registry digest requested by the owner.
      artifacts = self._pull_source_image()
      if artifacts:
        self._launch_image = artifacts
        # Replace any launch ID kept across restart with the result of the exact pull.
        self._bound_image_store_id = artifacts["image_id"]
        self._save_deployment_artifacts(artifacts)
      return bool(artifacts)
    if self._deployment_tracks_runtime() and self._deployment_pins_image():
      artifacts = self._get_pinned_deployment_artifacts()
      if artifacts.get("image_id"):
        # Already bound: only that exact image may run, from the local store or back from the registry.
        return self._ensure_bound_image(artifacts)
      # Resolve a requested tag once, before any container is launched. Internal
      # restarts and restored attempts must never resolve that mutable tag again.
      image = self._pull_image_with_fallback() if self.cfg_image_pull_policy == "always" else self._get_local_image()
      if image is None:
        image = self._pull_image_with_fallback()
      if image is None:
        return False
      image_id = image.id
      if not isinstance(image_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        self.report_deployment_status("failed", error_code="WORKLOAD_START_FAILED")
        return False
      artifacts["image_id"] = image_id
      # Where a registry serves exactly this image. With it, the image can be fetched again when the
      # local Docker store is lost; the id alone names it only inside the store that is gone.
      image_ref = self._get_image_registry_ref(image)
      if image_ref:
        # Saved together with the id, before any container is launched.
        artifacts["image_ref"] = image_ref
      self._save_deployment_artifacts(artifacts)
      return True

    # Strategy 1: AUTOUPDATE (takes precedence)
    # When AUTOUPDATE is enabled, just ensure image exists locally
    # Update checking and pulling happens in _check_image_updates()
    if self.cfg_autoupdate:
      return self._ensure_image_if_not_present()

    # Strategy 2: Always pull policy
    if self.cfg_image_pull_policy == "always":
      return self._ensure_image_always_pull()

    # Strategy 3: If-not-present policy (default)
    return self._ensure_image_if_not_present()


  def _wait_for_semaphores(self):
    """
    Wait for all configured semaphores to be ready.

    This method implements a non-blocking wait that integrates with the
    plugin's process() loop. It starts a wait timer on first call and
    returns False while waiting. Once all semaphores are ready, it returns True.
    Waits indefinitely until all semaphores are ready.

    Returns
    -------
    bool
      True if all semaphores are ready, False if still waiting
    """
    # Log initial wait state on first call
    if not hasattr(self, '_semaphore_wait_logged'):
      self._semaphore_wait_logged = True
      required_keys = self._semaphore_get_keys()
      log_msg = "\n".join([
        "=" * 60,
        "SEMAPHORE WAIT - Consumer Mode",
        "=" * 60,
        f"  Waiting for semaphores: {required_keys}",
        f"  Container will NOT start until all semaphores are ready",
        "=" * 60,
      ])
      self.Pd(log_msg)

    # Start waiting timer on first call
    self.semaphore_start_wait()

    # Check if all semaphores are ready
    if self.semaphore_check_with_logging():
      # All ready - log detailed info and proceed
      log_lines = [
        "=" * 60,
        "ALL SEMAPHORES READY!",
        "=" * 60,
      ]

      # Log semaphore status details
      status = self.semaphore_get_status()
      for key, info in status.items():
        log_lines.extend([
          f"  Semaphore '{key}':",
          f"    Ready: {info['ready']}",
          f"    Provider: {info['provider']}",
          f"    Env vars: {info['env_count']} variables",
        ])

      log_lines.extend([
        "=" * 60,
        "Proceeding with container launch...",
      ])
      self.Pd("\n".join(log_lines))
      return True

    # Still waiting - log periodically
    elapsed = self.semaphore_get_wait_elapsed()
    if int(elapsed) % self.cfg_semaphore_log_interval == 0 and elapsed > 0:
      missing = self.semaphore_get_missing()
      log_lines = [f"Waiting for semaphores ({elapsed:.0f}s elapsed): {missing}"]
      # Log current status of each semaphore
      for key in self._semaphore_get_keys():
        is_ready = self.semaphore_is_ready(key)
        log_lines.append(f"  - {key}: {'READY' if is_ready else 'NOT READY'}")
      self.Pd("\n".join(log_lines))

    return False


  def _handle_initial_launch(self):
    """
    Handle the initial container launch.

    If SEMAPHORED_KEYS is configured, waits for all semaphores to be ready
    before starting the container. Environment variables from provider plugins
    are automatically merged into the container's environment.

    Returns
    -------
    None
    """
    # Check if we need to wait for semaphores
    if self._semaphore_get_keys():
      if not self._wait_for_semaphores():
        return  # Still
      # end if
      # Semaphores ready - dynamic env to resolve shmem values, then setup env
      self._assemble_launch_env()
    # end if

    try:
      self.P("Initial container launch...")

      # Ensure image is available before starting container
      if not self._follows_image() and not self._ensure_image_available():
        if not self._is_image_pull_backoff_active():
          self.P("Failed to ensure image availability, cannot start container", color='r')
        return

      self.container = self.start_container()
      if not self.container:
        return

      self.container_start_time = self.time()
      self._start_container_log_stream()
      self._maybe_execute_build_and_run()

      self._last_image_check = self.time()
      self.P("Container launched successfully")
      self.P(self.container)
      if self.current_image_hash:
        self.P(f"Current image hash: {self.current_image_hash}")
    except Exception as e:
      self.P(f"Could not start container: {e}", color='r')
    # end try
    return


  def _check_stopped_source(self):
    # Poll only when an image has been attempted. Initial pull failures have their own retry timer.
    if self.current_image_hash and self._follows_image() and self._prepared_update_image is None:
      return self._check_image_updates(self.time(), stopped=True)
    return False

  def _perform_periodic_monitoring(self):
    """
    Perform periodic monitoring tasks.

    Executes image update checks, tunnel health checks, and any subclass-defined additional checks. It is called
    only while the app's container is running; the sweep of the node's Docker store is not here for that reason
    (`process` calls it in every lap).

    Returns
    -------
    None

    Examples
    --------
    >>> self._perform_periodic_monitoring()   # one lap of a running app: update check, tunnels, subclass checks
    """
    current_time = self.time()

    if self.cfg_autoupdate:
      if self._check_image_updates(current_time) and self._follows_image():
        return  # Let this restart finish before running other lifecycle checks.

    # Check extra tunnel health
    if self.extra_tunnel_processes:
      self._check_extra_tunnel_health()

    restart_stop_reason = self._perform_additional_checks(current_time)

    if restart_stop_reason:
      self._restart_container(restart_stop_reason)
    return


  def _perform_additional_checks(self, current_time):
    """
    Hook for subclasses to implement additional monitoring checks.

    This hook is called during periodic monitoring to check for conditions
    that require container restart. Use StopReason.EXTERNAL_UPDATE for
    domain-specific triggers (Git updates, database changes, file watches, etc.)

    Note: Restarts triggered here BYPASS restart policy - they always execute.
    This is intentional for planned updates vs unplanned crashes.

    Returns
    -------
    StopReason or None
      StopReason if container restart is required, None otherwise.

    Examples
    --------
    # Git-based updates (WorkerAppRunner)
    def _perform_additional_checks(self, current_time):
      if self._check_git_updates():
        return StopReason.EXTERNAL_UPDATE
      return None

    # File watch updates
    def _perform_additional_checks(self, current_time):
      if self._config_file_changed():
        return StopReason.EXTERNAL_UPDATE
      return None

    # Database schema updates
    def _perform_additional_checks(self, current_time):
      if self._schema_version_changed():
        return StopReason.EXTERNAL_UPDATE
      return None
    """
    # Volume-sync drives stop_container/start_container INLINE so the loopback
    # mount survives the archive/extract window. We must not return a
    # StopReason from here because that would route through _restart_container,
    # which calls _cleanup_fixed_size_volumes() and unmounts before our work
    # can run.
    self._reset_processed_this_tick = False
    if self._env_overrides_tick(current_time):
      return StopReason.ENV_OVERRIDE

    if self._reset_tick(current_time):
      self._reset_processed_this_tick = True
      return None

    if self._sync_enabled():
      role = self._sync_role()
      if role == "provider":
        self._sync_provider_tick(current_time)
      elif role == "consumer":
        self._sync_consumer_tick(current_time)
    return None


  def _retry_failed_cleanup(self):
    """
    Retry a previously failed cleanup cycle from the normal process loop.

    Cleanup failure is a backoff/retry state, not a permanent latch. This keeps
    transient Docker, tunnel, log-reader, or fixed-volume failures visible while
    still giving the plugin an automatic recovery path.
    """
    if not self._cleanup_failed:
      return True

    if self._has_exceeded_max_retries():
      if not self._cleanup_retry_abandoned_logged:
        self.P(
          "Container cleanup retry abandoned after {} consecutive failure(s).".format(
            self._consecutive_failures
          ),
          color='r',
        )
        self._cleanup_retry_abandoned_logged = True
      if self._is_restart_backoff_active():
        return False
      self.P("Rechecking abandoned container cleanup after backoff...", color='y')
      cleanup_ok = self._stop_container_and_save_logs_to_disk()
      if cleanup_ok:
        self._cleanup_failed = False
        self._cleanup_retry_abandoned_logged = False
        # Cleanup recovered after max-retry abandonment; clear retry accounting before relaunch.
        self._consecutive_failures = 0
        self._last_failure_time = 0
        self._restart_backoff_seconds = 0
        self._next_restart_time = 0
        self.P("Previously abandoned container cleanup succeeded.", color='g')
        if self._manual_stop_pending:
          self._save_persistent_state(manually_stopped=True)
          self._manual_stop_pending = False
          self._set_container_state(ContainerState.PAUSED, StopReason.MANUAL_STOP)
          return False
        return True
      self._schedule_abandoned_cleanup_probe()
      self._set_container_state(ContainerState.FAILED, self.stop_reason or StopReason.UNKNOWN)
      return False

    if self._is_restart_backoff_active():
      return False

    self.P("Retrying previously failed container cleanup...", color='y')
    cleanup_ok = self._stop_container_and_save_logs_to_disk()
    if cleanup_ok:
      self._cleanup_failed = False
      self.P("Previously failed container cleanup succeeded.", color='g')
      if self._manual_stop_pending:
        self._save_persistent_state(manually_stopped=True)
        self._manual_stop_pending = False
        self._set_container_state(ContainerState.PAUSED, StopReason.MANUAL_STOP)
        return False
      return True

    self._record_restart_failure()
    self._set_container_state(ContainerState.FAILED, self.stop_reason or StopReason.UNKNOWN)
    return False


  @uses_store
  def process(self):
    """
    Main process loop for the plugin.

    Called every PROCESS_DELAY seconds. Performs:
    1. Check for paused state (manual stop)
    2. Handle initial launch if container not started
    3. Initialize and start tunnel engine if needed
    4. Start main and extra tunnels
    5. Check container status and restart if needed
    6. Perform periodic monitoring (health checks, image updates)
    7. Send tunnel engine pings

    Returns
    -------
    None

    Notes
    -----
    The process loop implements a state machine for container lifecycle
    management with automatic restart based on configured policies.

    Examples
    --------
    >>> self.process()   # Start, monitor or restart the app container.
    """
    # Use state machine instead of deprecated _is_manually_stopped flag
    if self.container_state == ContainerState.PAUSED:
      # Log paused message periodically instead of every process cycle
      current_time = self.time()
      if current_time - self._last_paused_log >= self.cfg_paused_state_log_interval:
        self.P("Container is paused (manual stop). Send RESTART command to resume.")
        self._last_paused_log = current_time
      return

    if self._fixed_volume_setup_pending:
      if not self._ensure_image_available():
        if self._deployment_source_mode == "following":
          self._check_stopped_source()  # Workers keep checking the branch while waiting for their base image.
        return
      self._configure_initial_volume_state()
      self._fixed_volume_setup_pending = False

    if self._cleanup_failed:
      if not self._retry_failed_cleanup():
        return
      if not self.container:
        self._restart_container(self.stop_reason or StopReason.UNKNOWN, cleanup_first=False)
        return

    if not self.container:
      if self._is_reset_failure_halt_active():
        self.Pd(
          "Container remains stopped after failed reset; send RESTART to resume "
          "after inspecting response.json."
        )
        return
      if self._deployment_source_mode == "following":
        if self._check_stopped_source():
          return
        # A prepared tag update gets one launch even if its cleanup retry spent the automatic budget.
        if self._prepared_update_image is None and not self._image_pull_failures and self._consecutive_failures and (
            not self._should_restart_container() or self._has_exceeded_max_retries()):
          return
      # Check if we're in backoff period
      if self._is_restart_backoff_active():
        self.Pd("Container initial launch delayed due to active backoff period")
        return
      self._handle_initial_launch()
      # If still no container (e.g., waiting for semaphores), return early
      # to avoid triggering restart logic
      if not self.container:
        return

    network_id = getattr(self, "_active_restricted_network_id", None)
    if network_id:
      maintain_restricted_network(self.docker_client, network_id, self.P)  # Share verification across running CARs and WARs.

    # Readiness applies to private workloads as well as tunneled apps.
    self._maybe_execute_build_and_run()
    app_ready = self._is_app_ready()
    self.set_plugin_ready(app_ready)

    # Tunnel management (only if TUNNEL_ENGINE_ENABLED=True)
    if self.cfg_tunnel_engine_enabled:
      self.maybe_init_tunnel_engine()
      self.maybe_start_tunnel_engine()

      # Gate tunnel startup on app readiness
      if app_ready:
        if not self._tunnel_start_allowed:
          self.P("App is ready, enabling tunnel startup", color='g')
          self._tunnel_start_allowed = True

        # Start main tunnel if configured and not already running
        if not self.tunnel_process and self._should_start_main_tunnel():
          self.start_tunnel_engine()

        # Start extra tunnels if configured and not already running
        if self.extra_tunnel_configs and not self.extra_tunnel_processes:
          self.start_extra_tunnels()

      # Read logs from all extra tunnels (always, for monitoring)
      if self.extra_tunnel_processes:
        self.read_all_extra_tunnel_logs()

    # ============================================================================
    # Container Status Check and Restart Logic
    # ============================================================================
    container_is_running = self._check_container_status()
    if container_is_running and self._follows_image() and getattr(self, "_deployment_error_code", None) in (
        "WORKLOAD_START_FAILED", "WORKLOAD_UNHEALTHY"):
      # The container can be alive after its build fails or its application fails a readiness probe.
      if not getattr(self, "_workload_failure_counted", False):
        self._record_restart_failure()
        self._workload_failure_counted = True
      self.stop_reason = StopReason.HEALTH_CHECK_FAILED
      container_is_running = False

    if not container_is_running:
      # Container has stopped - decide if we should restart based on policy
      if self._deployment_source_mode == "following" and self._check_stopped_source():
        return
      policy = self._normalize_restart_policy(self.cfg_restart_policy)

      # Check if restart policy allows restart
      if not self._should_restart_container():
        self.Pd(f"Container stopped. Restart policy '{policy.value}' does not allow restart.")
        return

      # Check if we've exceeded max retry attempts
      if self._has_exceeded_max_retries():
        self.P(
          f"Container restart abandoned after {self._consecutive_failures} consecutive failures "
          f"(max: {self.cfg_restart_max_retries})",
          color='r'
        )
        return

      # Check if we're in backoff period
      if self._is_restart_backoff_active():
        self.Pd("Container restart delayed due to active backoff period")
        return

      # All checks passed - attempt restart
      self.P(
        f"Container stopped. Restarting per policy '{policy.value}' "
        f"(attempt {self._consecutive_failures + 1})",
        color='r'
      )
      self._restart_container(self.stop_reason)
      return

    # Container is running normally - reset retry counter if appropriate
    self._maybe_reset_retry_counter()

    # ============================================================================
    # End of Restart Logic
    # ============================================================================

    self._start_container_log_stream()
    self._maybe_execute_build_and_run()

    self._perform_periodic_monitoring()

    # Only ping if tunneling is enabled
    if self.cfg_tunnel_engine_enabled:
      self.maybe_tunnel_engine_ping()
      self.maybe_extra_tunnels_ping()

    return
