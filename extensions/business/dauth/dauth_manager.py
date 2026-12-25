"""
dauth_manager.py
================

This module implements the dAuth Manager plugin for the Ratio1e ecosystem. It provides a FastAPI web app
for decentralized authentication. The plugin is responsible for handling authentication requests and
providing authentication data to other nodes in the network using the dAuth protocol mainly defined in the
`extensions/business/dauth/dauth_mixin.py` module.





EE_HB_CONTAINS_PIPELINES=0
EE_HB_CONTAINS_ACTIVE_PLUGINS=1
EE_EPOCH_MANAGER_DEBUG=1
WHITELIST (oracles)




"""
# The call path of a failed secret reconciliation is logged (function names only).
import traceback
# The registry read is timed on the monotonic clock, the one the SDK times its memory of a failed read on: on the
# wall clock, a forward step during a failed read lengthened the retry's wait by three times the step.
from time import monotonic

from extensions.business.mixins.node_tags_mixin import _NodeTagsMixin
from naeural_core.business.default.web_app.supervisor_fast_api_web_app import SupervisorFastApiWebApp as BasePlugin
from extensions.business.mixins.request_tracking_mixin import _RequestTrackingMixin
from extensions.business.dauth.dauth_grants import MQTT_JWT_SIGNING_KEY, MQTT_JWT_TTL
from extensions.business.dauth.dauth_mixin import (
  DAUTH_JOB_SECRETS_CSTORE_HKEY,
  DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY,
  _DauthMixin,
)
from extensions.business.dauth.dauth_registry import (
  dauth_registry_write_kwargs,
  load_dauth_registry_snapshot,
)
# The type of a refusal that is dAuth's verdict on the requester; get_secrets logs it in yellow.
# The label says which sender and job a refused request names. Imported on a line of its own,
# apart from the block above.
from extensions.business.dauth.dauth_mixin import DauthRefused, dauth_request_label
from extensions.business.dauth.dauth_revoked_nodes import _DauthRevokedNodesMixin

# The custody mixin, and the one failure of a reconciliation whose cause the caller is told.
from extensions.business.dauth.deployment_secrets import _DauthDeploymentSecretsMixin, DeploymentSecretRecordTooLarge
# The name of the reason field of a refusal and its one code, shared with the client that reads them.
from ratio1.const.base import dAuth
# How many times a failed registry read's time the SDK answers that read's error without a read; its public name,
# which the SDK keeps for this caller (a private name could be renamed there and fail this plugin at import).
from ratio1.bc.evm import ORACLE_REGISTRY_FAILURE_FACTOR
from extensions.business.deeploy.deeploy_mixin import _DeeployMixin
from extensions.business.deeploy.deeploy_job_mixin import _DeeployJobMixin

__VER__ = '0.3.5'

_CONFIG = {
  **BasePlugin.CONFIG,

  # A fixed port instead of a drawn one. With the generator seeded the same way on every node, this
  # app drew 31731 everywhere; the value is kept, so whatever reaches the app on that local port (a
  # tunnel ingress set to it) still does once the draws differ per node. A fixed port that is taken
  # is retried every 5 s; it is not drawn again.
  'PORT': 31731,
  
  'ASSETS' : 'nothing', # TODO: this should not be required in future
  'REQUEST_TIMEOUT': 600,
  # Requests that waited longer in the queue are answered with a 503 without running:
  # SDK clients stop reading after 120 s, the Cloudflare tunnel after 100 s, and
  # get_secrets nonces expire after 120 s. 90 s leaves the handler time to answer.
  'MAX_QUEUE_WAIT': 90,
  
  'DAUTH_VERBOSE' : False,
  'DAUTH_LOG_RESPONSE' : True,
  # One thread answers dAuth. Each generic "Received"/"processed" line also asks the IPC manager
  # process for its queue size, so it is turned off; dAuth's own per-sender log lines stay.
  'LOG_REQUESTS' : False,
  # Each profiled request sends a timing report that takes its own place in the request FIFO,
  # competing with real dAuth requests. Profile only a 10 % sample so the timing logs keep working.
  'PROFILE_RATE' : 0.1,
  
  'REQUESTS_CSTORE_HKEY': 'DAUTH_REQUESTS',
  # No dAuth endpoint is recorded: dAuth answers requests continuously and the write of its record is
  # switched off in process(). An empty list also stops the bookkeeping in memory for every request.
  'REQUESTS_TRACKED_ENDPOINTS': [],
  # Same bound as in Deeploy, for the day the record is switched on again: at most one write every 30 s.
  'REQUESTS_SAVE_INTERVAL': 30,
  'REQUESTS_MAX_RECORDS': 2,
  'REQUESTS_LOG_INTERVAL': 5 * 60,

  'DAUTH_JOB_SECRETS_HSYNC_INTERVAL': 10 * 60,
  'DAUTH_REGISTRY_REFRESH_INTERVAL': 60 * 60,
  'DAUTH_REGISTRY_REFRESH_RETRY_INTERVAL': 60,

  'SUPRESS_LOGS_AFTER_INTERVAL' : 300,
  
  # required ENV keys are defined in plugin template and should be added here  
  "AUTH_ENV_KEYS" : [
  ],

  # node-only ENV keys should be added in this list - these are keys that should
  # not get to the non-nodes
  "AUTH_NODE_ENV_KEYS" : [
  ],

  
  "AUTH_PREDEFINED_KEYS" : {
  },
  
  "COMMS_HOST_KEY" : "EE_MQTT_HOST",          # key to use for the comms host
  "COMMS_HOSTS_KEY" : "EE_MQTT_HOSTS",        # ordered connection candidates
  "COMMS_HOST_SEED_KEY" : "EE_MQTT_HOST_SEED", # key to use for the comms host seed

  "SUPERVISOR_KEYS" : [
    "EE_NGROK_EDGE_LABEL_EPOCH_MANAGER",
    "EE_NGROK_EDGE_LABEL_RELEASE_APP",
    "EE_NGROK_EDGE_LABEL_DAUTH_MANAGER",
    "EE_NGROK_EDGE_LABEL_DEEPLOY_MANAGER",
    "EE_NGROK_EDGE_LABEL_TUNNELS_MANAGER",
    
    "EE_TUNNEL_ENGINE",

    "EE_CLOUDFLARE_TOKEN_EPOCH_MANAGER",
    "EE_CLOUDFLARE_TOKEN_RELEASE_APP",
    "EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER",
    "EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER",
    "EE_CLOUDFLARE_TOKEN_TUNNELS_MANAGER",
    "EE_CLOUDFLARE_TOKEN_LIVENESS_API",
    
    "EE_MQTT_HOST_SEED", # this generates dynamically the EE_MQTT_HOST
    MQTT_JWT_SIGNING_KEY,  # The dAuth-only subset below also applies.
    MQTT_JWT_TTL,  # This is an ordinary setting that partner issuers read at startup.

    "EE_REVOKED_NODE_ADDRESSES",
  ],

  # subset of SUPERVISOR_KEYS sent only to oracles listed in the dAuth registry
  "DAUTH_ORACLE_ONLY_SUPERVISOR_KEYS": [
    "EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER",
    MQTT_JWT_SIGNING_KEY,  # The signing key is never a general supervisor grant.
  ],

  'VALIDATION_RULES': {
    **BasePlugin.CONFIG['VALIDATION_RULES'],
  },
}



class DauthManagerPlugin(
  BasePlugin,
  _DauthMixin,
  _DauthRevokedNodesMixin,
  _DauthDeploymentSecretsMixin,
  _DeeployMixin,
  _DeeployJobMixin,
  _NodeTagsMixin,
  _RequestTrackingMixin,
  ):
  """
  This plugin is the dAuth FastAPI web app that provides an endpoints for decentralized authentication.
  """
  CONFIG = _CONFIG

  def __init__(self, **kwargs):
    """
    Create the dAuth manager plugin and its per-instance dAuth state.

    Passes every argument to the base web-app plugin, then creates the fields the
    dAuth mixins use: the dAuth server enablement and its message, the dAuth
    registry oracles and internal peers with their refresh time and failure flag,
    the time of the last job-secrets sync, the web-app and pause-teardown flags, and
    the memo of old-style pipeline documents read by ``_load_legacy_pipeline``.
    That memo is created here, with the other fields, so a missing field fails at
    once instead of being recreated on first use.

    Parameters
    ----------
    **kwargs : dict
        Plugin construction arguments supplied by the plugin runtime; passed
        unchanged to the base plugin constructor.

    Returns
    -------
    None
        The instance is initialized in place.

    Examples
    --------
    >>> plugin = DauthManagerPlugin(**plugin_kwargs)  # built by the plugin runtime
    >>> plugin._dauth_legacy_pipelines
    {}
    """
    super(DauthManagerPlugin, self).__init__(**kwargs)
    self._dauth_server_enabled = None
    self._dauth_server_enabled_message = None
    self._dauth_registry_eth_oracles = None
    self._dauth_registry_internal_peers = None
    self._last_dauth_registry_refresh = None
    self._dauth_registry_refresh_failed = False
    self._last_dauth_job_secrets_hsync = None
    self._dauth_web_app_initialized = False
    self._dauth_pause_teardown_succeeded = True
    # Memo of old-style pipeline documents, cid -> (retry_at, document); retry_at is None while
    # a helper read runs. It lets each immutable document be read once, off the request thread.
    self._dauth_legacy_pipelines = {}
    return
  
  

  def on_init(self):
    self._load_dauth_revoked_nodes()
    self._check_dauth_server_enabled_on_start()
    self._init_dauth_mqtt_jwt()  # Capture the issuer settings before the HTTP server starts.
    if self._is_dauth_server_enabled():
      self._require_dauth_revoked_nodes()
      self._start_dauth_revoked_recorder()
    super(DauthManagerPlugin, self).on_init()
    self._dauth_web_app_initialized = True
    if not self._is_dauth_server_enabled():
      self.on_pause()
    else:
      self._maybe_hsync_dauth_job_secrets()
    # endif
    my_address = self.bc.address
    my_eth_address = self.bc.eth_address
    self.P("Started {} plugin on {} / {}\n - Auth keys: {}\n - Predefined keys: {}".format(
      self.__class__.__name__, my_address, my_eth_address,
      self.cfg_auth_env_keys, list(self.cfg_auth_predefined_keys or {}))  # Report override names without their values.
    )
    self._init_request_tracking()
    return

  def _check_dauth_server_enabled_on_start(self):
    if getattr(self, "_dauth_server_enabled", None) is not None:
      return self._dauth_server_enabled
    # endif

    return self._refresh_dauth_registry(force=True)

  def _refresh_dauth_registry(self, force=False):
    """
    Read the dAuth registry when a refresh is due and enable or disable this node's dAuth server by it.

    A refresh is due every ``DAUTH_REGISTRY_REFRESH_INTERVAL`` seconds after a refresh that read the registry,
    and after a failed read once ``DAUTH_REGISTRY_REFRESH_RETRY_INTERVAL`` seconds have passed or, if later, once
    three times the failed read's time has passed (the SDK's ``ORACLE_REGISTRY_FAILURE_FACTOR``), both counted
    from the end of the read. The read's time is taken on the monotonic clock, as the SDK takes it, so a step
    of the wall clock during the read does not change it. The server is enabled when this node's address is in
    the registry and the registry's peers resolve; a failed read disables it.

    Parameters
    ----------
    force : bool, optional
      True reads the registry whatever the time since the last refresh (the start-up check). Default False.

    Returns
    -------
    bool
      Whether this node's dAuth server is enabled after the call.

    Notes
    -----
    The SDK answers every read of a registry within three times a failed read's time after that failure with
    the error of that read, without a read. A retry inside that time failed without a read and paused the
    server for another retry interval: a read that hung 20.2 s, retried 60 s after its start (40 s after it
    failed), kept a dAuth server paused up to 99 s after its RPC endpoint answered again. Counted from the end
    of the read and no sooner than the SDK reads again, the retry finds the endpoint as it is: such a server
    resumes about 60 s after the failure, the SDK's memory being the floor (120 s for a read of 40 s). A
    refresh that gets the remembered failure of another thread's read takes no time: it is tried again one
    retry interval later, and again while that memory lasts.

    The read's time was first the difference of two wall clock readings. A forward step of S seconds during a
    failed read (an NTP step after boot) then paused the server for three times the read plus S: 1800 s for a
    600 s step after a read of 0.13 s, whose memory in the SDK had ended within a second. On the monotonic
    clock the wait is what it is without the step: the retry interval, 60 s, for that read.

    Examples
    --------
    >>> plugin._refresh_dauth_registry(force=True)   # this node is registered and its peers resolve
    True
    """
    now = self.time()
    # The read's start on the monotonic clock: its time decides the retry's wait after a failure, and a wall clock
    # step during the read must not count as read time.
    read_started = monotonic()
    last_refresh = getattr(self, "_last_dauth_registry_refresh", None)
    refresh_interval = (
      # After a failed read, the retry interval or, if longer, as long as the SDK answers that read's error from
      # its memory: a retry inside it fails without a read. Before, only the retry interval, from the read's start.
      max(self.cfg_dauth_registry_refresh_retry_interval, ORACLE_REGISTRY_FAILURE_FACTOR * self._dauth_registry_read_seconds)
      if getattr(self, "_dauth_registry_refresh_failed", False)
      else self.cfg_dauth_registry_refresh_interval
    )
    if (
      not force
      and last_refresh is not None
      and now - last_refresh < refresh_interval
    ):
      return self._is_dauth_server_enabled()
    # endif

    previous_enabled = getattr(self, "_dauth_server_enabled", None)
    previous_eth_oracles = getattr(self, "_dauth_registry_eth_oracles", None)

    error = None
    try:
      peers, eth_oracles = load_dauth_registry_snapshot(self)
      enabled = self.bc.eth_address.lower() in [
        address.lower() for address in eth_oracles
      ]
    except Exception as e:
      enabled = False
      error = str(e)
    # end try

    # The next refresh is timed from the end of this read, no longer from its start: a read that hangs 20 s ends
    # a third of the way into a retry interval counted from its start.
    self._last_dauth_registry_refresh = self.time()
    # How long the read took, for the retry after a failed one, on the monotonic clock as the SDK counts it. On the
    # wall clock, a 600 s forward step during a failed read paused the server 1800 s instead of 60 s.
    self._dauth_registry_read_seconds = monotonic() - read_started
    message = None if enabled else error or "current node is not registered as a dAuth oracle"
    self._dauth_registry_eth_oracles = eth_oracles if enabled else None
    self._dauth_registry_internal_peers = peers if enabled else None
    self._dauth_registry_refresh_failed = error is not None
    self._dauth_server_enabled = enabled
    self._dauth_server_enabled_message = message
    registry_changed = previous_eth_oracles != self._dauth_registry_eth_oracles
    if enabled and (previous_enabled is not True or registry_changed):
      self.P(
        f"{self.__class__.__name__} dAuth registry gate is enabled "
        f"with {len(eth_oracles)} registered oracle(s)"
      )
    elif not enabled and (previous_enabled is not False or error is not None):
      self.P(
        f"{self.__class__.__name__} dAuth registry gate is disabled. "
        f"(cause: {message})",
        color='r',
        boxed=True
      )
    # endif
    return enabled

  def _is_dauth_server_enabled(self):
    return getattr(self, "_dauth_server_enabled", None) is True

  def should_pause(self):
    self._refresh_dauth_registry()
    return not self._is_dauth_server_enabled()

  def should_resume(self):
    self._refresh_dauth_registry()
    return self._is_dauth_server_enabled()

  def on_pause(self):
    if not getattr(self, "_dauth_web_app_initialized", False):
      return
    # endif

    self.set_plugin_ready(False)
    self._dauth_pause_teardown_succeeded = False
    self._stop_request_monitor.set()
    if self._request_monitor_thread is not None:
      self._request_monitor_thread.join(timeout=1.0)
    # endif

    self._maybe_close_start_commands()
    running_commands = [
      idx for idx, process in enumerate(self.start_commands_processes)
      if process is not None and process.poll() is None
    ]
    if running_commands:
      raise RuntimeError(f"Failed to stop start commands {running_commands} while pausing")
    if self._request_monitor_thread is not None and self._request_monitor_thread.is_alive():
      raise RuntimeError("Failed to stop the FastAPI request monitor while pausing")
    # endif

    with self._incoming_lock:
      self._incoming_requests.clear()
    # endwith
    self.postponed_requests.clear()
    while True:
      try:
        self._server_queue.get(False)
      except Exception:
        break
    # endwhile

    self._maybe_read_and_stop_all_log_readers()
    self.maybe_stop_tunnel_engine()
    tunnel_stop_started = self.time()
    while getattr(self, "tunnel_engine_started", False):
      if self.time() - tunnel_stop_started >= 1.0:
        raise RuntimeError("Failed to stop tunnel engine while pausing")
      self.sleep(0.01)
    # endwhile
    self.reset_tunnel_engine()

    nr_commands = len(self.get_start_commands())
    self.start_commands_started = [False] * nr_commands
    self.start_commands_finished = [False] * nr_commands
    self.start_commands_processes = [None] * nr_commands
    self.start_commands_start_time = [None] * nr_commands
    self._dauth_pause_teardown_succeeded = True
    return

  def on_resume(self):
    if not self._is_dauth_server_enabled():
      raise RuntimeError("Cannot resume an ineligible dAuth server")
    if not self._dauth_pause_teardown_succeeded:
      raise RuntimeError("Cannot resume after an incomplete web app teardown")
    # endif
    self._require_dauth_revoked_nodes()
    self._start_dauth_revoked_recorder()

    self.failed = False
    self._stop_request_monitor.clear()
    self._start_request_monitor_thread()
    return

  def on_close(self):
    self._stop_dauth_revoked_recorder()
    super(DauthManagerPlugin, self).on_close()
    return

  def on_log_handler(self, text, key=None):
    super(DauthManagerPlugin, self).on_log_handler(text, key=key)
    if self._is_dauth_server_enabled() and "Uvicorn running on " in text:
      self.set_plugin_ready(True)
    # endif
    return
    
  
  def on_request(self, request):
    self._track_request(request)
    return

  def on_response(self, method, response):
    self._track_response(method, response)
    return

  def process(self):
    """
    The end of each plugin lap: sync the job-secret namespaces when due and write pending unlicensed tries.

    On a registered dAuth oracle each lap syncs the two job-secret namespaces from the dAuth registry peers
    once per ``DAUTH_JOB_SECRETS_HSYNC_INTERVAL`` and writes at most one pending record of a revoked node that
    asked without a license. On any other node nothing is done.

    Returns
    -------
    None

    Notes
    -----
    The periodic log of every node's request trace is switched off here (the ``if False`` below). dAuth
    tracks no endpoint, so it has no trace to write either.

    Examples
    --------
    >>> plugin.process()   # called by the plugin loop after the lap's queued requests
    """
    self._maybe_hsync_dauth_job_secrets()
    if self._is_dauth_server_enabled():
      self._maybe_publish_dauth_revoked_unlicensed_tries()
    # TODO: this will be re-enabled in the future.
    if False:
      # The mixin's periodic log under its new name (it no longer writes the trace); still switched off.
      self._maybe_log_tracked_requests()
    return

  def _maybe_hsync_dauth_job_secrets(self):
    if not self._is_dauth_server_enabled():
      return None

    now = self.time()
    last_sync = getattr(self, "_last_dauth_job_secrets_hsync", None)
    if (
      last_sync is not None
      and now - last_sync < self.cfg_dauth_job_secrets_hsync_interval
    ):
      return None

    self._last_dauth_job_secrets_hsync = now
    for hkey in (DAUTH_JOB_SECRETS_CSTORE_HKEY, DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY):
      try:
        self.chainstore_hsync(
          hkey=hkey,
          timeout=5,
          **dauth_registry_write_kwargs(self),
        )
      except Exception as exc:
        self.P(f"Could not sync dAuth job secrets: {exc}", color="y")
    return None

  def __get_current_epoch(self):
    """
    Get the current epoch of the node.

    Returns
    -------
    int
        The current epoch of the node.
    """    
    return self.netmon.epoch_manager.get_current_epoch()
    
  
  def __sign(self, data):
    """
    Sign the given data using the blockchain engine.
    Returns the signature. 
    Use the data param as it will be modified in place.
    """
    signature = self.bc.sign(data, add_data=True, use_digest=True)
    return signature

  def __get_response(self, dct_data: dict):
    """
    TODO: move __get_response to base as a _get_response method or similar
    
    Create a response dictionary with the given data.

    Parameters
    ----------
    dct_data : dict
        The data to include in the response - data already prepared 

    Returns
    -------
    dict
        The input dictionary with the following keys added:
        - server_alias: str
            The literal alias of the current node.

        - server_time: str
            The current time in UTC of the current node.

        - server_current_epoch: int
            The current epoch of the current node.

        - server_uptime: str
            The time that the current node has been running.
    """
    try:
      str_utc_date = self.datetime.now(self.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
      # dct_data['server_id'] = self.node_addr # redundant due to the EE_SENDER
      dct_data['server_alias'] = self.node_id
      dct_data['server_version'] = self.ee_ver
      dct_data['server_time'] = str_utc_date
      dct_data['server_current_epoch'] = self.__get_current_epoch()
      dct_data['server_uptime'] = str(self.timedelta(seconds=int(self.time_alive)))
      self.__sign(dct_data) # add the signature over full data
    except Exception as e:
      self.P("Error in `get_response`: {}".format(e), color='r')
      preexisting_error = dct_data.get('error', "")
      dct_data['error'] = f"{preexisting_error} - {e}"
    return dct_data
   
  

  @BasePlugin.endpoint(method="post")
  # /get_auth_data
  def get_auth_data(self, body: dict):
    """
    Receive a request for authentication data from a node and return the data if the request is valid.

    Parameters
    ----------
    {
      "body" : {
        "EE_SENDER" : "sender node address",
        "EE_SIGN" : "sender signature on the message",
        "EE_HASH" : "message hash",
        "nonce" : "some-nonce"
        ... other data
      }      
    }    
    """
    if not self._is_dauth_server_enabled():
      response = self.__get_response({
        'error': 'dAuth server is not registered as a dAuth oracle'
      })
      return response

    # An ordinary pipeline can run the plugin but cannot issue the node's authentication grants.
    if not self._is_admin_dauth_issuer():
      error = 'Use the DAUTH_MANAGER endpoint on admin_pipeline for dAuth grants.'
      # The SDK reads refusals from the signed auth object. Preserve the endpoint-level error as well.
      return self.__get_response({'error': error, dAuth.DAUTH_SUBKEY: {'error': error}})

    try:
      data = self.process_dauth_request(body)
    except Exception as e:
      self.P("Error processing request from {}: {}".format(self.get_request_client_ip(), e), color='r')
      data = {
        'error' : str(e)
      }
    
    response = self.__get_response({
      **data
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /announce_node_key
  def announce_node_key(self, body: dict):
    """
    A node whose key dAuth reported as revoked announces its new key. The request is
    signed by the new key and carries the announcement signed by the revoked key; only
    the first new key per revoked key is kept (see `dauth_revoked_nodes.py`).
    """
    if not self._is_dauth_server_enabled():
      return self.__get_response({
        'error': 'dAuth server is not registered as a dAuth oracle'
      })
    nonce = body.get("nonce") if isinstance(body, dict) else None
    try:
      data = self._announce_node_key(body)
    except Exception as e:
      self.P("Node key announcement from {} refused: {}".format(self.get_request_client_ip(), e), color='r')
      data = {'error': str(e)}
    return self.__get_response({'nonce': nonce, **data})

  @BasePlugin.endpoint(method="post")
  # /add_secrets
  def add_secrets(self, body: dict):
    """
    Store a full job secret bundle from a protocol oracle.

    The signed request must include a hex-millisecond timestamp nonce no older
    than 120 seconds.
    """
    request_nonce = body.get("nonce") if isinstance(body, dict) else None
    if not self._is_dauth_server_enabled():
      response = self.__get_response({
        'error': 'dAuth server is not registered as a dAuth oracle',
        'nonce': request_nonce,
      })
      return response

    try:
      data = self.process_dauth_add_secrets_request(body)
    except Exception as e:
      self.P("Error processing add_secrets request from {}: {}".format(
        self.get_request_client_ip(), e), color='r'
      )
      data = {
        'error' : str(e)
      }

    response = self.__get_response({
      'nonce': request_nonce,
      **data
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /reconcile_job_secrets
  def reconcile_job_secrets(self, body: dict):
    """
    Reconcile hidden secrets for a signed protocol-oracle pipeline update.

    Two kinds of request are served, both signed by a protocol oracle. A lifecycle request carries `job_id`,
    the coordinator's signed `operation` and an `action` ("prepare", "status", "commit", "revoke" or "delete").
    An old-style job update carries `job_id`, `expected_pipeline_cid` and `pipeline_configs` (optionally
    `identity_aliases`). Only a registered dAuth oracle serves either; any other node answers the error
    'dAuth server is not registered as a dAuth oracle'.

    Parameters
    ----------
    body : dict
      The signed request: `nonce`, the sender fields, `job_id`, and either `operation` with `action` (plus the
      coordinator-signed `pointer` for "commit" and "delete") or the old-style `expected_pipeline_cid` and
      `pipeline_configs`; it can carry new secret values.

    Returns
    -------
    dict
      The signed response with the request's `nonce`, the server fields this node adds (alias, version,
      time, epoch, uptime) and either the reconciliation result or `error`. When reconciliation fails, the
      caller is told only that it failed, never why, with one exception: when the chain store refused the
      job's secret record for its size, the response also carries `reason` with the code `record_too_large`.

    Notes
    -----
    A failure is logged in red with the sender and the job the request names (see `dauth_request_label`),
    the type of the error, the functions it passed through, outermost first and cut to 300 characters, and
    the line of the innermost function, where it was raised. The failing check can so be told from the log:
    one function holds several checks that raise the same type. The error text is not logged: new secret
    values can be present in the request or in a dependency's error.

    The reason code is a constant from a closed set of one (`DAUTH_REASON_RECORD_TOO_LARGE`), given for the
    error type `DeploymentSecretRecordTooLarge` and for nothing else. No text of an error and no value, key or
    size is answered; from the code the caller's client tells the job's owner that the new revision, or the
    current one kept for a rollback, has too many nodes or too large configurations (either copy can be the
    one refused). The type is raised in one place, at the write of a secret-revision record
    during a "prepare", which a request reaches only after every earlier check passed: this node is a
    registered dAuth oracle, the body is signed
    by a key that is not revoked, its nonce is fresh, the sender is a protocol oracle, the operation is signed
    by that same sender as its coordinator, its plan matches it and holds no plaintext secret, and the job's
    active revision is the one the operation was built on. A caller that fails any of them gets the answer
    of every other failure. A dAuth server of an earlier release never sends `reason`, and a client of an
    earlier release does not read it: the `error` text is the same as before.

    Examples
    --------
    >>> body = {"nonce": "n1", "EE_SENDER": "0xai_...", "action": "prepare"}  # unsigned: refused
    >>> response = plugin.reconcile_job_secrets(body)  # on a registered dAuth oracle
    >>> response["nonce"], response["error"], "reason" in response
    ('n1', 'dAuth secret reconciliation failed', False)
    """
    nonce = body.get("nonce") if isinstance(body, dict) else None
    if not self._is_dauth_server_enabled():
      data = {'error': 'dAuth server is not registered as a dAuth oracle'}
    else:
      try:
        data = self.process_dauth_reconcile_secrets_request(body)
      except Exception as exc:
        # New values can be present in the request or dependency exceptions, so the error text stays out of
        # the log. Its type and the functions it passed through are logged: before, the line said only that
        # the reconciliation failed, and a plan that could not be read looked like any other failure. The
        # path, outermost first, is cut to 300 characters to bound the log line: on a very deep path the
        # innermost names (where the error was raised) are the ones cut.
        frames = traceback.extract_tb(exc.__traceback__)
        # The same path as before, built from the frames kept above.
        path = " > ".join(frame.name for frame in frames)[:300]
        # The line also names who asked for which job and the line that raised, by the innermost
        # function's name and line number: a location in the code, never the error text. Before,
        # several checks of one function could not be told apart and the requester was not named.
        self.P("dAuth secret reconciliation failed for request from {} ({}): {} in {} (line {} of {}).".format(
          self.get_request_client_ip(), dauth_request_label(body), type(exc).__name__, path,
          frames[-1].lineno, frames[-1].name), color='r')
        data = {'error': 'dAuth secret reconciliation failed'}
        if isinstance(exc, DeploymentSecretRecordTooLarge):
          # The one cause the caller is told, as a fixed code and by the error's type alone: the chain store
          # refused the job's secret record for its size, so the job's owner can be told what to change.
          # Before, this answer was the same as for a write that was only not confirmed yet.
          data[dAuth.DAUTH_REASON] = dAuth.DAUTH_REASON_RECORD_TOO_LARGE
    return self.__get_response({'nonce': nonce, **data})

  @BasePlugin.endpoint(method="post")
  # /get_secrets
  def get_secrets(self, body: dict):
    """
    Return an encrypted secret revision to a node in its immutable execution plan.

    The signed request must include a hex-millisecond timestamp nonce no older
    than 120 seconds and the required secret revision. The signed response
    echoes both and the encrypted bundle is bound to the revision.

    Parameters
    ----------
    body : dict
      The signed request: the sender fields, `nonce`, `job_id` and, for a versioned job,
      `revision`.

    Returns
    -------
    dict
      The signed response with the request's `nonce` and either the encrypted bundle or
      `error` with `retryable` (False for a ``ValueError``, which is final for the requester).

    Notes
    -----
    A failed request writes one line with the source address, the sender and the job the
    request names (see `dauth_request_label`) and the error text. The line is
    yellow when the error is a ``DauthRefused``, dAuth's verdict on the requester (a revoked
    key or revision, a node outside the job's placement or the revision's plan), and red for
    everything else. Red lines are also copied to the error log.

    Examples
    --------
    >>> response = plugin.get_secrets(body)   # signed by a node that does not run the job
    >>> response["error"], response["retryable"]
    ('Sender is not running the existing job.', False)
    """
    request_nonce = body.get("nonce") if isinstance(body, dict) else None
    if not self._is_dauth_server_enabled():
      response = self.__get_response({
        'error': 'dAuth server is not registered as a dAuth oracle',
        'nonce': request_nonce,
      })
      return response

    try:
      data = self.process_dauth_get_secret_request(body)
    except Exception as e:
      self.P("Error processing get_secrets request from {} ({}): {}".format(
        self.get_request_client_ip(), dauth_request_label(body), e), color='y' if isinstance(e, DauthRefused) else 'r'
      )
      data = {
        'error': str(e),
        'retryable': not isinstance(e, ValueError),
      }

    response = self.__get_response({
      'nonce': request_nonce,
      **data
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /reveal_job_secrets
  def reveal_job_secrets(self, body: dict):
    """Relay a wallet-authorized job-secret reveal to a Deeploy oracle."""
    request_nonce = body.get("nonce") if isinstance(body, dict) else None
    if not self._is_dauth_server_enabled():
      return self.__get_response({
        'error': 'dAuth server is not registered as a dAuth oracle',
        'nonce': request_nonce,
      })

    try:
      data = self.process_dauth_reveal_secret_request(body)
    except Exception as e:
      self.P("Error processing reveal_job_secrets request from {}: {}".format(
        self.get_request_client_ip(), e), color='r'
      )
      data = {'error': str(e)}
    return self.__get_response({
      'nonce': request_nonce,
      **data,
    })
