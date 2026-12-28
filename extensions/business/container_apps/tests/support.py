import os
import sys
import threading
import types
from collections import deque
# The core builds each `cfg_` property from a partial of its getter; `read_config_like_a_node` does the same.
from functools import partial
from unittest.mock import MagicMock

import numpy as _np

# Keep the real process credential helper when the test substitutes the plugin base.
import naeural_core.utils.process_credentials


def install_docker_stub_if_needed():
  """
  Provide the tiny docker-py surface these unit tests need.

  Installs stand-in `docker`, `docker.errors` and `docker.types` modules unless all three are already loaded. It
  looks at the loaded modules only, so a test module imported before anything loaded docker-py runs on the stand-ins
  even where docker-py is installed: the stand-ins carry what the runner code uses from docker-py.

  Returns
  -------
  None

  Examples
  --------
  >>> install_docker_stub_if_needed()
  >>> import docker
  >>> docker.errors.APIError("refused", response=types.SimpleNamespace(status_code=409)).status_code
  409
  """
  if "docker" in sys.modules and "docker.errors" in sys.modules and "docker.types" in sys.modules:
    return

  docker_mod = types.ModuleType("docker")
  errors_mod = types.ModuleType("docker.errors")
  types_mod = types.ModuleType("docker.types")

  class DockerException(Exception):
    pass

  class NotFound(DockerException):
    pass

  class APIError(DockerException):
    """
    docker-py's error for a request the daemon refused, with the HTTP status of its answer.

    Parameters
    ----------
    message : str
      The text of the error.
    response : object, optional
      The daemon's answer; its `status_code` is the status. None when there is none.
    explanation : str, optional
      What the daemon said.

    Examples
    --------
    >>> APIError("refused", response=types.SimpleNamespace(status_code=409)).status_code
    409
    """

    def __init__(self, message, response=None, explanation=None):
      """
      Keep the answer and the explanation, as docker-py does.

      Parameters
      ----------
      message : str
        The text of the error.
      response : object, optional
        The daemon's answer, with `status_code`; None when there is none.
      explanation : str, optional
        What the daemon said.

      Returns
      -------
      None
      """
      # The text, as the exception's argument.
      super().__init__(message)
      # The answer that `status_code` reads, as docker-py keeps it.
      self.response = response
      # The daemon's own words, as docker-py keeps them.
      self.explanation = explanation

    @property
    def status_code(self):
      """
      The HTTP status of the daemon's answer, as docker-py gives it.

      Returns
      -------
      int or None
        The status, None without an answer.

      Examples
      --------
      >>> APIError("refused").status_code is None
      True
      """
      # docker-py reads the status from the answer and gives None without one.
      return self.response.status_code if self.response is not None else None

  class DeviceRequest:
    def __init__(self, **kwargs):
      self.kwargs = kwargs

  class Mount(dict):
    """Represent the mount fields passed through to the Docker daemon.

    Parameters
    ----------
    target : str
      Container path for the mount.
    source : str
      Mount source, empty for an anonymous volume.
    type : str, optional
      Docker mount type.
    read_only : bool, optional
      Whether writes to the mount are prohibited.

    Returns
    -------
    Mount
      A mapping with the Docker API field names and dictionary equality.

    Examples
    --------
    >>> docker.types.Mount('/cache', '')['Target']
    '/cache'
    """

    def __init__(self, target, source, type="volume", read_only=False):
      # Match the SDK's serialized mount shape so equality reflects the submitted request.
      super().__init__(Target=target, Source=source, Type=type, ReadOnly=read_only)

  errors_mod.DockerException = DockerException
  errors_mod.NotFound = NotFound
  # The error the runner's store sweep reads the status of.
  errors_mod.APIError = APIError
  types_mod.DeviceRequest = DeviceRequest
  types_mod.Mount = Mount  # The test runner constructs mount requests through docker.types.
  docker_mod.errors = errors_mod
  docker_mod.types = types_mod  # Expose the submodule on the package, as a real import does.
  docker_mod.types = types_mod
  docker_mod.from_env = MagicMock()

  sys.modules.setdefault("docker", docker_mod)
  sys.modules.setdefault("docker.errors", errors_mod)
  sys.modules.setdefault("docker.types", types_mod)
  return


install_docker_stub_if_needed()


class _DummyBasePlugin:
  CONFIG = {'VALIDATION_RULES': {}}

  def __init__(self, *args, **kwargs):
    pass

  def on_init(self):
    return

  def on_close(self):
    return

  def reset_tunnel_engine(self):
    return

  def maybe_init_tunnel_engine(self):
    return

  def maybe_start_tunnel_engine(self):
    return

  def maybe_tunnel_engine_ping(self):
    return

  def maybe_extra_tunnels_ping(self):
    return

  def stop_tunnel_engine(self):
    return

  def stop_extra_tunnels(self):
    return

  def start_tunnel_engine(self):
    return

  def start_extra_tunnels(self):
    return

  def read_all_extra_tunnel_logs(self):
    return

  def diskapi_save_pickle_to_output(self, *args, **kwargs):
    return

  def diskapi_save_pickle_to_data(self, *args, **kwargs):
    return

  def diskapi_load_pickle_from_data(self, *args, **kwargs):
    return None

  def chainstore_set(self, *args, **kwargs):
    return

  def get_stream_id(self):
    return self._stream_id

  def get_instance_id(self):
    return self.cfg_instance_id

  def report_deployment_status(self, status, error_code=None):
    return

  def set_deployment_stopped(self):
    return

  def set_plugin_ready(self, ready):
    return

  def reset_chainstore_response(self):
    return

  def use_cloudflare(self):
    return True

  def stop_tunnel_command(self, *args, **kwargs):
    return

  def _terminate_subprocess_tree(self, *args, **kwargs):
    # Tests ensure CAR keeps its own mixed-version fallback instead of trusting
    # whatever tunnel cleanup helper an older core happens to expose.
    return False

  def run_tunnel_engine(self):
    return None

  def get_cloudflare_token(self):
    params = getattr(self, 'cfg_tunnel_engine_parameters', None) or {}
    return getattr(self, 'cfg_cloudflare_token', None) or params.get("CLOUDFLARE_TOKEN")

  def get_data_folder(self):
    return "/tmp/test_data"

  # Semaphore stubs
  def _semaphore_get_keys(self):
    return getattr(self, 'cfg_semaphored_keys', None) or []

  def _semaphore_reset_signal(self):
    return

  def _semaphore_set_ready_flag(self):
    return

  def semaphore_start_wait(self):
    return

  def semaphore_check_with_logging(self):
    return True

  def semaphore_get_status(self):
    return {}

  def semaphore_is_ready(self, key):
    return True

  def semaphore_get_wait_elapsed(self):
    return 0

  def semaphore_get_missing(self):
    return []

  def semaphore_get_env(self):
    return {}

  def semaphore_get_env_value(self, key, env_key):
    return None

  def semaphore_get_env_value_by_path(self, path):
    return None

  def time(self):
    return 0

  def get_node_running_time(self):
    """
    Seconds since the node started, as the plugin base gives it.

    Returns
    -------
    int
      0: the node has just started, so nothing that waits for a later moment of the node run happens.

    Examples
    --------
    >>> _DummyBasePlugin().get_node_running_time()
    0
    """
    # A node that has just started.
    return 0

  def sleep(self, *args, **kwargs):
    return

  def deepcopy(self, obj):
    return obj

  def json_dumps(self, obj):
    return str(obj)

  def sanitize_name(self, name):
    return name.replace('/', '_')

  def _safe_path_component(self, raw):
    from extensions.business.container_apps.fixed_volume import safe_path_component
    return safe_path_component(raw)

  def _get_instance_data_subfolder(self):
    # Mirror BasePluginExecutor._get_instance_data_subfolder so the CAR
    # plugin (which no longer overrides it) resolves correctly in tests.
    sid = self._safe_path_component(getattr(self, '_stream_id', 'test_stream'))
    iid = self._safe_path_component(getattr(self, 'cfg_instance_id', 'test_instance'))
    return "pipelines_data/{}/{}".format(sid, iid)


def install_dummy_base_plugin():
  module_hierarchy = [
    ('naeural_core', types.ModuleType('naeural_core')),
    ('naeural_core.business', types.ModuleType('naeural_core.business')),
    ('naeural_core.business.base', types.ModuleType('naeural_core.business.base')),
    ('naeural_core.business.base.web_app', types.ModuleType('naeural_core.business.base.web_app')),
  ]

  missing = object()
  previous_modules = {
    name: sys.modules.get(name, missing)
    for name, _module in module_hierarchy
  }
  for name, module in module_hierarchy:
    sys.modules[name] = module

  leaf_name = 'naeural_core.business.base.web_app.base_tunnel_engine_plugin'
  previous_modules[leaf_name] = sys.modules.get(leaf_name, missing)
  base_tunnel_mod = types.ModuleType('naeural_core.business.base.web_app.base_tunnel_engine_plugin')
  base_tunnel_mod.BaseTunnelEnginePlugin = _DummyBasePlugin
  sys.modules[leaf_name] = base_tunnel_mod

  def restore_modules():
    for name, previous_module in previous_modules.items():
      if previous_module is missing:
        sys.modules.pop(name, None)
      else:
        sys.modules[name] = previous_module

  return restore_modules


_restore_core_modules = install_dummy_base_plugin()
try:
  from extensions.business.container_apps.container_app_runner import ContainerAppRunnerPlugin
finally:
  _restore_core_modules()


def make_container_app_runner():
  """
  Create a container app runner plugin without a node around it.

  The plugin is built without `__init__`; what the plugin base and the configuration give on a node is
  set as plain attributes, and log lines are collected in `plugin.logged_messages`.

  Returns
  -------
  ContainerAppRunnerPlugin
    A plugin with a default test configuration, a placeholder container and its own, empty, memory
    shared between plugins.

  Examples
  --------
  >>> plugin = make_container_app_runner()
  >>> plugin.cfg_image
  'test/image:latest'
  """
  plugin = ContainerAppRunnerPlugin.__new__(ContainerAppRunnerPlugin)
  plugin.logged_messages = []

  def _log(*args, **kwargs):
    if args:
      plugin.logged_messages.append(str(args[0]))
    return

  plugin.P = _log
  plugin.Pd = _log
  plugin.deque = deque
  plugin.os_path = os.path
  plugin.os = os
  plugin.np = _np
  plugin._stream_id = "test_stream"
  plugin.cfg_instance_id = "car_instance"
  # The memory all plugins of one node share; a test with several apps of one node gives them the same dict.
  plugin.plugins_shmem = {}
  plugin.uuid = lambda *a, **k: "efgh"
  plugin.time = lambda: 0
  plugin.cfg_max_log_lines = 10
  plugin.cfg_image = "test/image:latest"
  plugin.cfg_env = {}
  plugin.cfg_dynamic_env = {}
  plugin.cfg_env_overrides = {"ENABLED": True}
  plugin.cfg_reset = {"ENABLED": True}
  plugin.cfg_exposed_ports = {}
  plugin.cfg_container_resources = {}
  plugin.cfg_volumes = {}
  plugin.cfg_file_volumes = {}
  plugin.cfg_port = None
  plugin.cfg_autoupdate = True
  plugin.cfg_autoupdate_interval = 10
  plugin.cfg_image_poll_interval = 10
  plugin.cfg_chainstore_response_key = None
  plugin.cfg_chainstore_peers = []
  plugin.cfg_car_verbose = 10
  plugin.cfg_cloudflare_token = None
  plugin.cfg_tunnel_engine_enabled = True
  plugin.cfg_tunnel_engine_parameters = {}
  plugin.cfg_extra_tunnels = {}
  plugin.cfg_extra_tunnels_ping_interval = 30
  plugin.cfg_health_check = {}
  plugin.cfg_restart_policy = "always"
  plugin.cfg_plugin_stop_timeout = 45
  plugin.volumes = {}
  plugin.extra_ports_mapping = {}
  plugin.inverted_ports_mapping = {}
  plugin.extra_tunnel_configs = {}
  plugin.extra_tunnel_processes = {}
  plugin.extra_tunnel_urls = {}
  plugin.extra_tunnel_log_readers = {}
  plugin.extra_tunnel_start_times = {}
  plugin._tunnel_consecutive_failures = {}
  plugin._tunnel_last_failure_time = {}
  plugin._tunnel_next_restart_time = {}
  plugin._tunnel_last_successful_start = {}
  plugin._health_probing_disabled = False
  plugin._normalized_exposed_ports = {}
  plugin._normalized_main_exposed_port = None
  plugin._cleanup_failed = False
  plugin._cleanup_retry_abandoned_logged = False
  plugin._manual_stop_pending = False
  plugin.container = object()
  plugin.container_name = "car_instance"
  plugin.log = types.SimpleNamespace(get_localhost_ip=lambda: "127.0.0.1")
  plugin.bc = types.SimpleNamespace(eth_address="0x0", get_evm_network=lambda: "testnet")
  plugin.re = __import__("re")
  plugin.json_dumps = lambda obj: str(obj)
  plugin.deepcopy = lambda obj: obj
  plugin.semaphore_env = {}
  plugin.semaphore_set_env = lambda key, value: plugin.semaphore_env.__setitem__(key, str(value))
  plugin._get_container_ip = lambda: "172.18.0.5"

  next_dynamic_port = {'value': 20000}

  def allocate_port(required_port=0, allow_dynamic=False, sleep_time=5):
    if required_port:
      return required_port
    next_dynamic_port['value'] += 1
    return next_dynamic_port['value']

  plugin._allocate_port = allocate_port
  return plugin


def make_mock_container(status="running", exit_code=0):
  """Create a mock Docker container with realistic attributes."""
  container = MagicMock()
  container.short_id = "abc1234567"
  container.id = "abc1234567890abcdef"
  container.name = "car_instance"
  container.status = status
  container.attrs = {
    "State": {"ExitCode": exit_code, "Running": status == "running"},
    "NetworkSettings": {"IPAddress": "172.18.0.5", "Networks": {}},
  }
  container.reload = MagicMock()
  container.logs = MagicMock(return_value=iter([]))
  container.stop = MagicMock()
  container.remove = MagicMock()
  container.exec_run = MagicMock(
    return_value=MagicMock(output=iter([b""]), exit_code=0)
  )
  return container


def make_mock_docker_client(container=None):
  """
  Create a mock Docker client with all required methods.

  The client finds and pulls one image, starts one container from it, and has no container with the
  runner's name yet.

  Parameters
  ----------
  container : MagicMock, optional
    The container `containers.run` returns; a new one from make_mock_container() when omitted.

  Returns
  -------
  tuple
    `(client, container)`. `container.image` is the image the client finds and pulls, as docker-py
    gives it for a container that was started from that image.

  Examples
  --------
  >>> client, container = make_mock_docker_client()
  >>> container.image is client.images.pull.return_value
  True
  """
  import docker.errors

  client = MagicMock()
  client.ping.return_value = None

  if container is None:
    container = make_mock_container()

  client.containers.run.return_value = container
  client.containers.get.side_effect = docker.errors.NotFound("Not found")

  mock_image = MagicMock()
  mock_image.short_id = "img123"
  mock_image.id = "sha256:abc123"
  mock_image.tags = ["test/image:latest"]
  mock_image.attrs = {"RepoDigests": ["test/image@sha256:abc123"]}
  client.images.get.return_value = mock_image
  client.images.pull.return_value = mock_image
  # The container was started from that image: docker-py resolves `container.image` to it, and the first update
  # check of a run reads the app's version from there.
  container.image = mock_image
  client.login.return_value = {"Status": "Login Succeeded"}
  return client, container


def make_lifecycle_runner(docker_client=None, mock_container=None, **cfg_overrides):
  """
  Create a plugin fully wired for lifecycle testing.

  Extends make_container_app_runner() with all attributes needed to call
  on_init(), process(), _handle_initial_launch(), _restart_container(),
  stop_container(), on_close(), and _check_container_status(), set as
  `__reset_vars` and the configuration would set them on a node.

  Parameters
  ----------
  docker_client : MagicMock, optional
    The mocked Docker client; a new one from make_mock_docker_client() when omitted.
  mock_container : MagicMock, optional
    The container that client starts, used only when `docker_client` is omitted.
  **cfg_overrides : dict
    Attributes set on the plugin last, for example `cfg_health_check={...}`.

  Returns
  -------
  tuple
    `(plugin, docker_client, mock_container)`.

  Examples
  --------
  >>> plugin, client, container = make_lifecycle_runner(cfg_restart_policy="no")
  >>> plugin.container is None
  True
  """
  from extensions.business.container_apps.container_app_runner import (
    ContainerState, StopReason,
  )

  if docker_client is None:
    docker_client, mock_container = make_mock_docker_client(mock_container)

  plugin = make_container_app_runner()

  # Override container to None (lifecycle starts with no container)
  plugin.container = None
  plugin.container_id = None
  # Mirror what __reset_vars does in production: qualify + sanitize.
  plugin.container_name = ContainerAppRunnerPlugin._compute_container_name(
    plugin._stream_id, plugin.cfg_instance_id,
  )
  plugin.docker_client = docker_client
  # Lifecycle unit tests use an engine mock with no private Linux bridge. Explicitly select the legacy bridge there.
  if isinstance(docker_client, MagicMock):
    plugin.cfg_edge_node_networking = True
  plugin.container_logs = deque(maxlen=plugin.cfg_max_log_lines)

  # Environment and ports (normally populated by _setup_env_and_ports)
  plugin.env = {}
  plugin.dynamic_env = {}

  # State machine
  plugin.container_state = ContainerState.UNINITIALIZED
  plugin.stop_reason = StopReason.UNKNOWN
  plugin._cleanup_failed = False
  plugin._cleanup_retry_abandoned_logged = False
  plugin._manual_stop_pending = False

  # Restart/backoff
  plugin._consecutive_failures = 0
  plugin._last_failure_time = 0
  plugin._next_restart_time = 0
  plugin._restart_backoff_seconds = 0
  plugin._last_successful_start = None
  plugin.cfg_restart_max_retries = 5
  plugin.cfg_restart_backoff_initial = 2
  plugin.cfg_restart_backoff_max = 300
  plugin.cfg_restart_backoff_multiplier = 2
  plugin.cfg_restart_reset_interval = 300

  # Image pull backoff
  plugin._image_pull_failures = 0
  plugin._next_image_pull_time = 0
  plugin._fixed_volume_setup_pending = False
  # As `__reset_vars` leaves it: no image check has found a bound image yet, so a launch would use the bound id.
  plugin._bound_image_store_id = None
  plugin.cfg_image_pull_max_retries = 100
  plugin.cfg_image_pull_backoff_base = 20

  # Tunnel (disabled for lifecycle tests by default)
  plugin.cfg_tunnel_engine_enabled = False
  plugin.cfg_tunnel_engine = "cloudflare"
  plugin.cfg_tunnel_engine_ping_interval = 30
  plugin.tunnel_process = None

  # Tunnel restart backoff
  plugin.cfg_tunnel_restart_max_retries = 5
  plugin.cfg_tunnel_restart_backoff_initial = 2
  plugin.cfg_tunnel_restart_backoff_max = 60
  plugin.cfg_tunnel_restart_backoff_multiplier = 2
  plugin.cfg_tunnel_restart_reset_interval = 300

  # Log streaming
  plugin.log_thread = None
  plugin.exec_threads = []
  plugin._stop_event = threading.Event()

  # Timing
  plugin.container_start_time = None
  plugin._last_image_check = 0
  plugin._last_extra_tunnels_ping = 0
  plugin._last_paused_log = 0
  plugin.cfg_paused_state_log_interval = 60
  plugin.cfg_plugin_stop_timeout = 45
  plugin.cfg_show_log_each = 60
  plugin.cfg_show_log_last_lines = 5
  plugin.cfg_semaphore_log_interval = 10

  # Image update
  plugin.current_image_hash = None
  plugin._prepared_update_image = None
  plugin.cfg_image_pull_policy = "always"

  # Commands
  plugin._commands_started = False
  plugin.cfg_build_and_run_commands = []
  plugin.cfg_container_entrypoint = None
  plugin.cfg_container_start_command = None
  plugin.cfg_container_user = None

  # Derived command attributes (normally set by _validate_runner_config)
  plugin._entrypoint = None
  plugin._start_command = None
  plugin._build_commands = []

  # Resource limits (normally set by _setup_resource_limits_and_ports)
  plugin._cpu_limit = 1.0
  plugin._gpu_limit = 0
  plugin._mem_limit = "512m"

  # Health check
  plugin._app_ready = False
  plugin._health_probe_start = None
  plugin._last_health_probe = 0
  plugin._tunnel_start_allowed = False

  # Semaphore (disabled)
  plugin.cfg_semaphored_keys = []

  # Fixed-size volumes
  plugin._fixed_volumes = []
  plugin.cfg_fixed_size_volumes = {}

  # Persistent state / identity
  plugin.plugin_id = "test_stream__CAR__car_instance"
  plugin.ee_id = "test_edge_node"
  plugin.ee_addr = "0xTestAddr"

  # CR data (container registry)
  plugin.cfg_cr_data = {"SERVER": "docker.io", "USERNAME": None, "PASSWORD": None}

  # Ngrok / tunnel config
  plugin.cfg_ngrok_edge_label = None
  plugin.cfg_ngrok_auth_token = None
  plugin.cfg_ngrok_use_api = True
  plugin.cfg_ngrok_domain = None
  plugin.cfg_ngrok_url_ping_interval = 10
  plugin.cfg_ngrok_url_ping_count = 10
  plugin.cfg_debug_web_app = False
  plugin.cfg_cloudflare_protocol = "http"

  # Log config
  plugin.cfg_show_log_each = 60
  plugin.cfg_show_log_last_lines = 5

  # Apply overrides
  for key, value in cfg_overrides.items():
    setattr(plugin, key, value)

  return plugin, docker_client, mock_container


def read_config_like_a_node(plugin, **config_data):
  """
  Make a runner read the given configuration keys the way a node does: through the core's `cfg_` getters.

  On a node the core gives the plugin class one read-only `cfg_<key>` property per configuration key
  (`create_config_handlers`), each built from the core's `getter`, and that getter returns a copy of a dict
  value. A runner whose `cfg_*` are plain attributes hands out the same dict on every read, so a write into
  it lasts there while a node loses it. A test of code that reads a dict-valued key and must not depend on
  such a write takes its runner through this helper.

  Parameters
  ----------
  plugin : ContainerAppRunnerPlugin
    A runner from `make_container_app_runner()` or `make_lifecycle_runner()`.
  **config_data : dict
    Configuration keys as the node stores them (upper case) with their values, for example
    `SYNC={"ENABLED": True}, ENV={}`. They become `plugin.config_data`.

  Returns
  -------
  ContainerAppRunnerPlugin
    The same runner. Its class is now a subclass that carries the properties, and they hide any plain
    attribute of the same name; `plugin.config_data` is the dict to change when a test edits the configuration.

  Raises
  ------
  ImportError
    When the core (`naeural_core`) is not on the path: the getter under test is the core's own.

  Examples
  --------
  >>> plugin, _client, _container = make_lifecycle_runner()
  >>> plugin = read_config_like_a_node(plugin, SYNC={"ENABLED": True})
  >>> plugin.cfg_sync["ENABLED"] = False
  >>> plugin.cfg_sync["ENABLED"]
  True
  """
  # The core's own getter, imported here so this module still loads where only the dummy base plugin exists.
  from naeural_core.local_libraries.config_handler_mixin import getter
  if isinstance(getattr(plugin, "docker_client", None), MagicMock) and hasattr(plugin, "cfg_edge_node_networking"):
    config_data.setdefault("EDGE_NODE_NETWORKING", plugin.cfg_edge_node_networking)
  # One property per key, named and built as `create_config_handlers` does (`cfg_` plus the key in lower case).
  handlers = {"cfg_" + key.lower(): property(fget=partial(getter, key=key)) for key in config_data}
  # On a node the properties sit on the plugin class; here on a subclass, so other tests keep plain attributes.
  plugin.__class__ = type(type(plugin).__name__, (type(plugin),), handlers)
  # What the getters read: the node's configuration of this plugin.
  plugin.config_data = config_data
  # The same runner, now reading these keys as a node does.
  return plugin
