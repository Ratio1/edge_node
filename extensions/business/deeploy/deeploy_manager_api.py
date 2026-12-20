"""

Needs configuration based on injected `EE_NGROK_EDGE_LABEL_DEEPLOY_MANAGER`

"""
import re
import threading

from naeural_core.main.net_mon import NetMonCt
from naeural_core import constants as ct
from .deeploy_job_mixin import _DeeployJobMixin
from .deployment_operations import (
  FAILED_CREATE_REPLACEMENT, FORCE_EDIT_MODE, STATELESS_REPLACEMENT, deployment_operation_phase,
  _DeploymentOperationsMixin, DeploymentAuthenticationError, DeploymentConflictError, DeploymentCustodyError, StaleReplacementReviewError,
  only_published_replacement_stops, outstanding_handoffs,
)

from .deployment_mutations import _DeploymentMutationsMixin, DeleteScopeUnavailable
from .failed_create_recovery import failed_create_proposal
from .job_repair import _JobRepairMixin, MUTATION as SAME_HOST_REPAIR
from .repair_relay import _RepairRelayMixin
from .deeploy_mixin import _DeeployMixin
from .delegate_aliases import _DelegateAliasesMixin  # Optional metadata stays separate from deployment behavior.
from .selected_secrets import compile_request_selections
from .container_allocations import prepare_native_omissions, restore_native_omissions
from extensions.business.container_apps.runner_security import (
  APP_CONTROL_REQUEST_VERSION_KEY, APP_CONTROL_VERSION, RUNNER_SECURITY_REQUEST_VERSION_KEY, RUNNER_SECURITY_VERSION,
)
from .deeploy_chainstore_response_mixin import _DeeployChainstoreResponseMixin
from .deeploy_target_nodes_mixin import _DeeployTargetNodesMixin
from extensions.business.mixins.node_tags_mixin import _NodeTagsMixin
from extensions.business.mixins.request_tracking_mixin import _RequestTrackingMixin
from .deeploy_const import (
  DEEPLOY_CREATE_REQUEST, DEEPLOY_CREATE_REQUEST_MULTI_PLUGIN, DEEPLOY_GET_APPS_REQUEST, DEEPLOY_DELETE_REQUEST,
  DEEPLOY_ERRORS, DEEPLOY_KEYS, DEEPLOY_SCALE_UP_JOB_WORKERS_REQUEST, DEEPLOY_STATUS, DEEPLOY_INSTANCE_COMMAND_REQUEST,
  DEEPLOY_APP_COMMAND_REQUEST, DEEPLOY_GET_ORACLE_JOB_DETAILS_REQUEST, DEEPLOY_GET_R1FS_JOB_PIPELINE_REQUEST,
  DEEPLOY_NODE_SPECS_REQUEST, DEEPLOY_PLUGIN_DATA, JOB_APP_TYPES, JOB_APP_TYPES_ALL,
  DEEPLOY_GET_PREFERRED_NODES_REQUEST, DEEPLOY_SAVE_PREFERRED_NODES_REQUEST,
)
  

from naeural_core.business.default.web_app.supervisor_fast_api_web_app import SupervisorFastApiWebApp as BasePlugin

__VER__ = '0.6.0'


_CONFIG = {
  **BasePlugin.CONFIG,

  # A fixed port instead of a drawn one. With the generator seeded the same way on every node, this
  # app drew 31653 everywhere; the value is kept, so whatever reaches the app on that local port (a
  # tunnel ingress set to it) still does once the draws differ per node. A fixed port that is taken
  # is retried every 5 s; it is not drawn again.
  'PORT': 31653,
  'NETWORK_ROUTE_BY_HANDLER': True,  # Queue only Deeploy peer payloads from the shared admin listener.
  
  'ASSETS' : 'nothing', # TODO: this should not be required in future
  'REQUEST_TIMEOUT': 600,
  'DEPLOYMENT_READINESS_TIMEOUT': 900,
  'BASE_CLOUDFLARE_URL': 'https://api.cloudflare.com',  # Same trusted provider endpoint used by Tunnel Manager.

  'DEEPLOY_VERBOSE' : 10,
  'LOG_REQUESTS': True,

  'SUPRESS_LOGS_AFTER_INTERVAL' : 300,
  'WARMUP_DELAY' : 300,
  'MIN_ETH_BALANCE' : 0.0003,

  'REQUESTS_CSTORE_HKEY': 'DEEPLOY_REQUESTS',
  # The endpoints that change state are recorded under this oracle's id, so that the other oracles can see the
  # requests it received (the request-tracking mixin says when a write happens): deploy, update, scale up,
  # delete, the commands to a running app, the CSP escrow reconciliation and the preferred-node save. Reads are
  # not recorded: the status poll that a client repeats every 2 s used to be one chain-store write per poll,
  # stored and saved again by every oracle.
  'REQUESTS_TRACKED_ENDPOINTS': ['create_pipeline', 'update_pipeline', 'scale_up_job_workers', 'delete_pipeline', 'send_instance_command', 'send_app_command', 'reconcile_csp_escrow_jobs', 'save_preferred_nodes'],
  # At most one write of the record every 30 s (two a minute), however often the endpoints above are called.
  # A change after a quiet period is written at the request monitor's next turn (within about 0.25 s), also
  # while an endpoint holds the plugin thread and during WARMUP_DELAY; the write does not wait for the other
  # oracles. Before, process() wrote it at the end of the plugin lap, past WARMUP_DELAY, and waited for them.
  'REQUESTS_SAVE_INTERVAL': 30,
  'REQUESTS_LOG_INTERVAL' : 5 * 60,
  'REQUESTS_MAX_RECORDS' : 2,

  'VALIDATION_RULES': {
    **BasePlugin.CONFIG['VALIDATION_RULES'],
  },
}



class DeeployManagerApiPlugin(
  BasePlugin,
  _DeeployMixin,
  _DelegateAliasesMixin,  # Share alias validation and CStore persistence across both endpoints.
  _DeeployChainstoreResponseMixin,
  _DeeployTargetNodesMixin,
  _NodeTagsMixin,
  _DeeployJobMixin,
  _DeploymentOperationsMixin,
  _DeploymentMutationsMixin,
  _JobRepairMixin,
  _RepairRelayMixin,
  _RequestTrackingMixin,
  ):
  """
  This plugin is the dAuth FastAPI web app that provides an endpoints for decentralized authentication.
  """
  CONFIG = _CONFIG
  _create_claim_init_lock = threading.Lock()

  def __init__(self, **kwargs):
    super(DeeployManagerApiPlugin, self).__init__(**kwargs)
    self._create_job_claim_lock = threading.Lock()
    self._active_create_job_ids = set()
    return

  def check_debug_logging_enabled(self):
    return self.cfg_deeploy_verbose or super(DeeployManagerApiPlugin, self).check_debug_logging_enabled()

  def get_registered_payload_signatures(self):
    # The business manager uses this filter before adding admin payloads to the API's input queue.
    return {"DEEPLOY_MANAGER_API"}

  def on_init(self):
    """
    Start the Deeploy API: the request trace's state, the web app, the balance check and the operations worker.

    The trace state is created first. The base ``on_init`` starts the web app's request monitor thread, which
    calls ``on_request`` and ``on_request_monitor_tick`` from its first turn on; both use the trace state. The
    rest runs as before: the ETH balance check (the tunnel engine is stopped when the balance is too low), the
    managed-update bookkeeping and the deployment operations worker.

    Returns
    -------
    None

    Notes
    -----
    Until this method returns, the request monitor already admits requests and writes the trace, while the
    fields created after the base ``on_init`` do not exist yet.

    Examples
    --------
    >>> plugin.on_init()   # called once by the plugin runtime, after the configuration was loaded
    """
    # The trace state before the base on_init: that call starts the request monitor thread, which records
    # requests and writes the trace at once. Before, the state was created after it and after the web3
    # balance check below, so a request that arrived in between raised AttributeError in on_request.
    self._init_request_tracking()
    super(DeeployManagerApiPlugin, self).on_init()
    my_address = self.bc.address
    my_eth_address = self.bc.eth_address
    # supported_evm_types = self.bc.eth_types
    self.P("Started {} plugin on {} / {}".format(
        self.__class__.__name__, my_address, my_eth_address,
      )
    )
    self.__warmup_start_time = self.time()
    if not self.__check_eth_balance():
      self.P(
        f"Shutting down tunnel engine for {self.__class__.__name__} due to insufficient ETH balance "
        f"on {my_eth_address}. Please top up and restart the node.",
        color='r', boxed=True
      )
      self.maybe_stop_tunnel_engine()
    self._pending_managed_update_actions = {}
    self._applied_managed_update_actions = {}
    self._managed_update_action_lock = threading.Lock()
    self._repair_relay_pending = {}  # Pending HTTP replies live only on the receiving API's process loop.
    self._init_deployment_operations()
    return

  def on_close(self):
    """Stop deployment dispatch before shutting down this API instance."""
    self._deployment_operations_stop.set()
    self._deployment_operations_event.set()
    self._deployment_operations_thread.join()
    attempt = getattr(self, "_r1db_provider_attempt", None)
    if attempt is not None:
      attempt[2].join()  # A replacement plugin cannot start while a previous provider request still has authority.
    super(DeeployManagerApiPlugin, self).on_close()

  def _claim_managed_update_action(self, owner, app_id, action):
    if not action:
      return None
    action_kind = action.get("kind")
    operation_id = action.get("operation_id")
    intent_hash = action.get("intent_hash")
    if not action_kind or not operation_id:
      raise ValueError("Managed service update action is missing its kind or operation id.")
    lock = getattr(self, "_managed_update_action_lock", None)
    if lock is None:
      lock = threading.Lock()
      self._managed_update_action_lock = lock
    with lock:
      pending = getattr(self, "_pending_managed_update_actions", None)
      if not isinstance(pending, dict):
        pending = {}
        self._pending_managed_update_actions = pending
      key = (owner, app_id)
      existing = pending.get(key)
      if existing:
        if existing == (action_kind, operation_id, intent_hash):
          raise ValueError(f"{action.get('label', 'Managed service update action')} is already in progress.")
        raise ValueError("Another managed service update action is already in progress for this job.")
      pending[key] = (action_kind, operation_id, intent_hash)
    return key

  def _claim_create_job(self, job_id):
    job_id = str(job_id)
    if not hasattr(self, "_create_job_claim_lock"):
      with self._create_claim_init_lock:
        if not hasattr(self, "_create_job_claim_lock"):
          self._create_job_claim_lock = threading.Lock()
          self._active_create_job_ids = set()
    with self._create_job_claim_lock:
      if job_id in self._active_create_job_ids:
        raise ValueError(f"A create for job {job_id} is already in progress on this manager.")
      self._active_create_job_ids.add(job_id)
    return job_id

  def _release_create_job(self, job_id):
    if job_id is not None:
      with self._create_job_claim_lock:
        self._active_create_job_ids.discard(job_id)

  def _release_managed_update_action(self, claim_key):
    lock = getattr(self, "_managed_update_action_lock", None)
    if claim_key is not None and lock is not None:
      with lock:
        pending = getattr(self, "_pending_managed_update_actions", None)
        if isinstance(pending, dict):
          pending.pop(claim_key, None)
    elif claim_key is not None:
      pending = getattr(self, "_pending_managed_update_actions", None)
      if isinstance(pending, dict):
        pending.pop(claim_key, None)

  def _get_applied_managed_update_action(self, owner, app_id, action_kind):
    lock = getattr(self, "_managed_update_action_lock", None)
    if lock is None:
      return None
    with lock:
      applied = getattr(self, "_applied_managed_update_actions", None)
      return applied.get((owner, app_id, action_kind)) if isinstance(applied, dict) else None

  def _mark_managed_update_action_applied(self, operation):
    if not operation:
      return
    owner = operation.get("owner")
    app_id = operation.get("app_id")
    action_kind = operation.get("kind")
    operation_id = operation.get("operation_id")
    intent_hash = operation.get("intent_hash")
    if not owner or not app_id or not action_kind or not operation_id:
      return
    lock = getattr(self, "_managed_update_action_lock", None)
    if lock is None:
      lock = threading.Lock()
      self._managed_update_action_lock = lock
    with lock:
      applied = getattr(self, "_applied_managed_update_actions", None)
      if not isinstance(applied, dict):
        applied = {}
        self._applied_managed_update_actions = applied
      applied[(owner, app_id, action_kind)] = (operation_id, intent_hash)

  def _get_persisted_deeploy_specs(self, job_id, owner, app_id, action_label="Managed service update"):
    pipeline = self.get_job_pipeline_from_cstore(
      job_id,
      timeout=30,
      pin=False,
      raise_on_error=False,
      show_logs=False,
    )
    if not isinstance(pipeline, dict):
      raise ValueError(
        f"{action_label} requires the persisted pipeline metadata."
      )
    pipeline_owner = pipeline.get(NetMonCt.OWNER.upper()) or pipeline.get(NetMonCt.OWNER)
    pipeline_app_id = pipeline.get("NAME") or pipeline.get("name")
    if str(pipeline_owner).lower() != str(owner).lower():
      raise ValueError("Persisted Deeploy pipeline owner does not match the update request.")
    if str(pipeline_app_id).lower() != str(app_id).lower():
      raise ValueError("Persisted Deeploy pipeline app id does not match the update request.")
    deeploy_specs = (
      pipeline.get(NetMonCt.DEEPLOY_SPECS.upper())
      or pipeline.get(NetMonCt.DEEPLOY_SPECS)
    )
    if not isinstance(deeploy_specs, dict):
      raise ValueError(
        f"{action_label} requires persisted Deeploy specifications."
      )
    if str(deeploy_specs.get(DEEPLOY_KEYS.JOB_ID)).lower() != str(job_id).lower():
      raise ValueError("Persisted Deeploy pipeline job id does not match the update request.")
    return deeploy_specs


  def on_request(self, request):
    self._track_request(request)
    return

  def on_response(self, method, response):
    self._track_response(method, response)
    return

  def on_request_monitor_tick(self):
    """
    Write the request trace from the request monitor thread.

    The web-app base calls this hook at each turn of its request monitor: about every 0.25 s while no request
    comes and right after each request was queued or refused. The trace (which tracked requests this oracle
    received, and whether it answered them) is written here when it changed, at most once per
    ``REQUESTS_SAVE_INTERVAL``, with a chain-store write that does not wait for the other oracles.

    Returns
    -------
    None

    Notes
    -----
    The monitor thread is not held by an endpoint. A request whose endpoint hangs holds the plugin thread, and
    with it ``process()``, where the trace was written before: the other oracles then never learned that this
    oracle held the request. The monitor admits no request while this runs, so the work here stays short.

    Examples
    --------
    >>> plugin.on_request_monitor_tick()   # nothing changed since the last write: nothing is written
    """
    # The trace's write, moved here from process(): this thread still turns while an endpoint hangs.
    self._maybe_publish_tracked_requests()
    return


  def __check_eth_balance(self):
    """
    Check if the oracle has enough ETH to cover gas fees for web3 transactions.
    Returns True if balance is sufficient, False otherwise.
    """
    try:
      eth_address = self.bc.eth_address
      balances = self.bc.get_addresses_balances([eth_address])
      eth_balance = balances.get(eth_address, {}).get("ethBalance", 0)
      if eth_balance < self.cfg_min_eth_balance:
        self.P(
          f"Insufficient ETH balance for oracle {eth_address}: "
          f"{eth_balance:.6f} ETH < {self.cfg_min_eth_balance} ETH minimum.",
          color='r'
        )
        return False
      return True
    except Exception as e:
      self.P(f"Failed to check ETH balance: {e}", color='r')
      return False

  def __ensure_eth_balance(self):
    """
    Check ETH balance and raise ValueError if insufficient for web3 transactions.
    Called at the top of mutating endpoints.
    """
    if not self.__check_eth_balance():
      raise ValueError(
        f"{DEEPLOY_ERRORS.GENERIC}: Oracle {self.bc.eth_address} does not have enough ETH "
        f"to cover gas fees. Please top up the address and retry."
      )

  def _redact_failed_request_payload(self, payload):
    """
    Redact request fields that can carry large or sensitive values.
    """
    return self._redact_per_node_config_for_log(payload)

  def _gather_persisted_pipeline_update_context(self, owner, app_id, job_id, project_id=None):
    pipeline_cid = self._get_pipeline_from_cstore(job_id) if job_id is not None else None
    if not pipeline_cid:
      raise ValueError(
        f"{DEEPLOY_ERRORS.NODES3}: No running workers or persisted pipeline found for "
        f"{f'app_id {app_id}' if app_id else f'job_id {job_id}'} and owner '{owner}'."
      )

    pipeline = self.get_pipeline_from_r1fs(
      pipeline_cid,
      timeout=30,
      pin=False,
      raise_on_error=False,
      show_logs=False,
    )
    if not isinstance(pipeline, dict):
      raise ValueError(f"{DEEPLOY_ERRORS.NODES3}: Persisted pipeline '{pipeline_cid}' is unavailable.")

    pipeline_owner = pipeline.get(NetMonCt.OWNER.upper())
    if str(pipeline_owner).lower() != str(owner).lower():
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST3}. Persisted pipeline owner does not match request owner.")

    pipeline_app_id = pipeline.get("NAME")
    if str(pipeline_app_id).lower() != str(app_id).lower():
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST3}. Persisted pipeline app_id does not match request app_id.")

    deeploy_specs = pipeline.get(NetMonCt.DEEPLOY_SPECS.upper()) or {}
    if not isinstance(deeploy_specs, dict):
      deeploy_specs = {}

    if str(deeploy_specs.get(DEEPLOY_KEYS.JOB_ID)).lower() != str(job_id).lower():
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST3}. Persisted pipeline job_id does not match request job_id.")
    if project_id is not None and str(deeploy_specs.get(DEEPLOY_KEYS.PROJECT_ID)).lower() != str(project_id).lower():
      raise ValueError(f"{DEEPLOY_ERRORS.REQUEST3}. Persisted pipeline project_id does not match request project_id.")

    nodes = deeploy_specs.get(DEEPLOY_KEYS.CURRENT_TARGET_NODES) or []
    if not isinstance(nodes, list):
      nodes = []

    discovered_instances = []
    plugins = pipeline.get(NetMonCt.PLUGINS.upper()) or []
    if not isinstance(plugins, list):
      plugins = []

    for plugin in plugins:
      if not isinstance(plugin, dict):
        continue
      signature = plugin.get(ct.CONFIG_PLUGIN.K_SIGNATURE) or plugin.get("signature")
      if not signature:
        continue
      instances = plugin.get(ct.CONFIG_PLUGIN.K_INSTANCES, [])
      if not isinstance(instances, list):
        continue
      for instance in instances:
        if not isinstance(instance, dict):
          continue
        instance_id = instance.get(ct.CONFIG_INSTANCE.K_INSTANCE_ID) or instance.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
        discovered_instances.append({
          DEEPLOY_PLUGIN_DATA.APP_ID: pipeline_app_id,
          DEEPLOY_PLUGIN_DATA.INSTANCE_ID: instance_id,
          DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE: signature,
          DEEPLOY_PLUGIN_DATA.PLUGIN_INSTANCE: {
            "instance_conf": self.deepcopy(instance),
          },
          DEEPLOY_PLUGIN_DATA.NODE: nodes[0] if nodes else None,
          DEEPLOY_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY: instance.get(ct.BIZ_PLUGIN_DATA.CHAINSTORE_RESPONSE_KEY),
        })

    if not discovered_instances:
      raise ValueError(f"{DEEPLOY_ERRORS.NODES3}: Persisted pipeline '{pipeline_cid}' has no plugin instances.")

    return {
      "discovered_instances": discovered_instances,
      "nodes": nodes,
      "discovered_nodes": [],
      "deeploy_specs": deeploy_specs,
      "from_persisted_pipeline": True,
    }

  def _implicit_current_placement(self, owner, app_id, job_id):
    """Resolve omitted update targets after a successful reviewed placement change.

    Parameters
    ----------
    owner, app_id, job_id
      Authenticated request scope.

    Returns
    -------
    dict or None
      Verified published configuration when previous reviewed workers are still unresolved.

    Examples
    --------
    >>> oracle._implicit_current_placement(owner, 'app', 31)  # doctest: +SKIP
    """
    pending = outstanding_handoffs(row for row in self._operation_records(job_id=job_id).values()
                                  if row.get("owner", "").lower() == owner.lower())
    if not pending or not only_published_replacement_stops(pending):
      return None  # The ordinary discovery path still applies outside acknowledged replacement history.
    pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
    if not isinstance(pointer, dict) or not self._history_pointer(pointer, job_id, pointer.get("pipeline_cid")):
      raise DeploymentConflictError("The published placement could not be verified. Refresh before updating.")
    pipeline = self.get_pipeline_from_r1fs(pointer["pipeline_cid"], timeout=30, pin=False, raise_on_error=False, show_logs=False)
    specs = pipeline.get("DEEPLOY_SPECS") if isinstance(pipeline, dict) else None
    specs = specs if isinstance(specs, dict) else {}
    targets = specs.get("current_target_nodes")
    if (not isinstance(pipeline, dict) or pipeline.get("NAME") != app_id
        or str(pipeline.get("OWNER", "")).lower() != owner.lower() or str(specs.get("job_id")) != str(job_id)
        or not isinstance(targets, list) or not targets
        or any(not isinstance(node, str) or not node for node in targets) or len(targets) != len(set(targets))
        or self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id)) != pointer):
      raise DeploymentConflictError("The published placement could not be verified. Refresh before updating.")
    return pipeline

  def __handle_error(self, exc, request, extra_error_code=DEEPLOY_ERRORS.GENERIC):
    """
    Handle the error and return a response.
    """
    redacted_request = self._redact_failed_request_payload(request)
    self.Pd("Error processing request: {}, Inputs: {}".format(exc, redacted_request), color='r')
    result = {
      DEEPLOY_KEYS.STATUS : DEEPLOY_STATUS.FAIL,
      DEEPLOY_KEYS.ERROR : str(exc),
      DEEPLOY_KEYS.REQUEST : redacted_request,
    }
    if self.cfg_deeploy_verbose > 1:
      lines = self.trace_info().splitlines()
      result[DEEPLOY_KEYS.TRACE] = lines[-20:-1]
    return result
    

  @BasePlugin.endpoint(method="post")
  def get_delegate_aliases(self, request: dict):
    """
    Read optional aliases for active delegates of the authenticated CSP.

    Parameters
    ----------
    request : dict
        Signed Deeploy payload with ``delegate_addresses`` (at most 10).

    Returns
    -------
    dict
        Standard Deeploy response with ``aliases`` on success or ``error``
        on failure. Missing aliases are omitted.

    Examples
    --------
    >>> plugin.get_delegate_aliases(signed_request)['aliases']
    {}
    """
    try:
      _, inputs = self.deeploy_verify_and_get_inputs(request, request_type="get delegate aliases")  # Authenticate the complete read payload and active CSP membership.
      auth_result = self.deeploy_get_auth_result(inputs)  # Reuse the established escrow resolution contract.
      aliases = self.deeploy_load_delegate_aliases(auth_result, inputs.get("delegate_addresses"))  # Verify targets and read only this CSP's metadata.
      result = {DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS, "aliases": aliases}
    except Exception as exc:
      result = self.__handle_error(exc, request)  # Preserve the existing API failure envelope.
    return self._get_response(result)  # Keep response signing and server metadata unchanged.

  @BasePlugin.endpoint(method="post")
  def set_delegate_alias(self, request: dict):
    """
    Set or clear one optional delegate alias as the escrow owner.

    Parameters
    ----------
    request : dict
        Signed Deeploy payload with ``delegate_address`` and string ``alias``.
        A blank alias clears the label without touching permissions.

    Returns
    -------
    dict
        Standard Deeploy response with normalized ``delegate_address`` and
        ``alias`` on success, or ``error`` on failure.

    Examples
    --------
    >>> plugin.set_delegate_alias(signed_clear_request)['alias']
    ''
    """
    try:
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="set delegate alias")  # Verify the signature before using any caller-supplied fields.
      auth_result = self.deeploy_get_auth_result(inputs)  # Resolve scope from the signer, not request parameters.
      saved = self.deeploy_set_delegate_alias(sender, auth_result, inputs.get("delegate_address"), inputs.get("alias"))  # Owner and membership checks precede the per-address write.
      result = {DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS, **saved}
    except Exception as exc:
      result = self.__handle_error(exc, request)  # Storage, validation, and auth failures use the standard envelope.
    return self._get_response(result)  # Preserve the established response wrapper.


  @BasePlugin.endpoint(method="post")
  # /get_apps
  def get_apps(
    self, 
    request: dict = DEEPLOY_GET_APPS_REQUEST
  ):
    """
    Get the list of apps that are running on the node.
    
    Parameters
    ----------
    
    nonce : str
        The nonce used for signing the request
        
    EE_ETH_SIGN : str
        The signature of the request
        
    EE_ETH_SENDER : str
        The sender of the request
        

    Returns
    -------
    dict
        
    """
    try:
      self.Pd(f"Called Deeploy get_apps endpoint")
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="get apps")
      auth_result = self.deeploy_get_auth_result(inputs)
      
      apps = self._get_apps_by_escrow_active_jobs(
        sender_escrow=auth_result[DEEPLOY_KEYS.SENDER_ESCROW],
        owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
        project_id=inputs.get(DEEPLOY_KEYS.PROJECT_ID, None)
      )
      
      result = {
        DEEPLOY_KEYS.STATUS : DEEPLOY_STATUS.SUCCESS,
        DEEPLOY_KEYS.APPS: apps,
        DEEPLOY_KEYS.AUTH : auth_result,
        RUNNER_SECURITY_REQUEST_VERSION_KEY: RUNNER_SECURITY_VERSION,
        APP_CONTROL_REQUEST_VERSION_KEY: APP_CONTROL_VERSION,
      }
    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry
    response = self._get_response({
      **result
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /reconcile_csp_escrow_jobs
  def reconcile_csp_escrow_jobs(self, request: dict = None):
    """
    Reconcile Deeploy pipeline ownership after a CSP escrow owner transfer.
    """
    if request is None:
      request = {}

    try:
      tx_hash = request.get(DEEPLOY_KEYS.TX_HASH, request.get("txHash", None))
      log_index = request.get(DEEPLOY_KEYS.LOG_INDEX, request.get("logIndex", None))

      transfer = self.bc.get_csp_escrow_owner_transfer_from_tx(
        tx_hash=tx_hash,
        log_index=log_index,
      )
      escrow = transfer["escrow"]
      old_owner = transfer["old_owner"]
      new_owner = transfer["new_owner"]
      active_jobs = self.bc.get_escrow_active_jobs(escrow)

      try:
        preferred_nodes_result = self.migrate_preferred_nodes_for_csp_owner_transfer(
          old_owner=old_owner,
          new_owner=new_owner,
        )
      except Exception as exc:
        preferred_nodes_result = {
          DEEPLOY_KEYS.STATUS: "failed",
          DEEPLOY_KEYS.ERROR: str(exc),
        }

      job_results = {}
      for active_job in active_jobs:
        job_id = int(active_job["jobId"])
        try:
          job_results[str(job_id)] = self._reconcile_csp_escrow_job_owner(
            job_id=job_id,
            old_owner=old_owner,
            new_owner=new_owner,
            transfer_id="{}:{}".format(transfer["tx_hash"], transfer["log_index"]),
          )
        except Exception as exc:
          job_results[str(job_id)] = {
            DEEPLOY_KEYS.STATUS: "failed",
            DEEPLOY_KEYS.JOB_ID: job_id,
            DEEPLOY_KEYS.ERROR: str(exc),
          }

      failed_jobs = [
        job_result for job_result in job_results.values()
        if job_result.get(DEEPLOY_KEYS.STATUS) == "failed"
      ]
      preferred_nodes_failed = preferred_nodes_result.get(DEEPLOY_KEYS.STATUS) == "failed"
      if not failed_jobs and not preferred_nodes_failed:
        status = DEEPLOY_STATUS.SUCCESS
      elif preferred_nodes_failed and len(failed_jobs) == len(job_results):
        status = DEEPLOY_STATUS.FAIL
      else:
        status = DEEPLOY_STATUS.PARTIAL_SUCCESS

      result = {
        DEEPLOY_KEYS.STATUS: status,
        DEEPLOY_KEYS.TRANSFER: transfer,
        "preferred_nodes_migration": preferred_nodes_result,
        DEEPLOY_KEYS.RESULTS: job_results,
      }
    except Exception as e:
      result = self.__handle_error(e, request)

    response = self._get_response({
      **result
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /node_specs
  def node_specs(
    self,
    request: dict = DEEPLOY_NODE_SPECS_REQUEST
  ):
    """
    Return total and live-available resource specs for requested nodes.

    This read-only endpoint is intentionally narrow: callers provide the node
    addresses already visible in Deeploy, and the API returns capacity telemetry
    keyed by normalized node address.
    """
    try:
      target_nodes = request.get(DEEPLOY_KEYS.TARGET_NODES, request.get("nodes", []))
      node_specs = self._get_node_specs(target_nodes)
      result = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS,
        "node_specs": node_specs,
        APP_CONTROL_REQUEST_VERSION_KEY: APP_CONTROL_VERSION,
      }
    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry

    response = self._get_response({
      **result
    })
    return response


  def _get_request_plus_level(self, sender, auth_result):
    """
    Resolve and validate Plus+ entitlement for a signed Deeploy request.

    Parameters
    ----------
    sender : str
        Wallet address recovered and validated by Deeploy auth.
    auth_result : dict
        Deeploy auth result containing `sender_escrow` and `escrow_owner`.

    Returns
    -------
    int
        Plus+ level for the CSP. Values greater than zero enable Plus+.

    Raises
    ------
    ValueError
        If the CSP does not have a Plus+ level above zero.
    """
    plus_level = self.get_plus_level_for_escrow(
      sender=sender,
      sender_escrow=auth_result[DEEPLOY_KEYS.SENDER_ESCROW],
      escrow_owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
    )
    if plus_level <= 0:
      raise ValueError("Plus+ access is required for Preferred Nodes.")
    return plus_level


  @BasePlugin.endpoint(method="post")
  # /get_preferred_nodes
  def get_preferred_nodes(
    self,
    request: dict = DEEPLOY_GET_PREFERRED_NODES_REQUEST
  ):
    """
    Return the authenticated CSP's Plus+ Preferred Nodes list.

    Parameters
    ----------
    request : dict
        Signed Deeploy request containing `nonce`, `EE_ETH_SENDER`, and
        `EE_ETH_SIGN`.

    Returns
    -------
    dict
        Deeploy response with `status`, `plus_level`, `preferred_nodes`, and
        `auth`. Missing CStore data returns an empty list.

    Raises
    ------
    ValueError
        Converted to a fail response when signature, escrow, Plus+ entitlement,
        or CStore payload validation fails.
    """
    try:
      self.Pd("Called Deeploy get_preferred_nodes endpoint")
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="get preferred nodes")
      auth_result = self.deeploy_get_auth_result(inputs)
      plus_level = self._get_request_plus_level(sender, auth_result)
      preferred_nodes = self.deeploy_load_preferred_nodes(auth_result)
      result = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS,
        DEEPLOY_KEYS.PLUS_LEVEL: plus_level,
        DEEPLOY_KEYS.PREFERRED_NODES: preferred_nodes,
        DEEPLOY_KEYS.AUTH: auth_result,
      }
    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry

    response = self._get_response({
      **result
    })
    return response


  @BasePlugin.endpoint(method="post")
  # /save_preferred_nodes
  def save_preferred_nodes(
    self,
    request: dict = DEEPLOY_SAVE_PREFERRED_NODES_REQUEST
  ):
    """
    Replace the authenticated CSP's Plus+ Preferred Nodes list.

    Parameters
    ----------
    request : dict
        Signed Deeploy request containing `nonce`, `EE_ETH_SENDER`,
        `EE_ETH_SIGN`, and a full `preferred_nodes` replacement list.

    Returns
    -------
    dict
        Deeploy response with `status`, `plus_level`, normalized
        `preferred_nodes`, and `auth`.

    Raises
    ------
    ValueError
        Converted to a fail response when signature, escrow, Plus+ entitlement,
        preferred-node validation, or CStore write validation fails.
    """
    try:
      self.Pd("Called Deeploy save_preferred_nodes endpoint")
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="save preferred nodes")
      auth_result = self.deeploy_get_auth_result(inputs)
      plus_level = self._get_request_plus_level(sender, auth_result)
      if DEEPLOY_KEYS.PREFERRED_NODES not in inputs:
        raise ValueError("'preferred_nodes' is required for save_preferred_nodes.")
      preferred_nodes = self.deeploy_save_preferred_nodes(
        sender=sender,
        auth_result=auth_result,
        preferred_nodes=inputs.get(DEEPLOY_KEYS.PREFERRED_NODES),
      )
      result = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS,
        DEEPLOY_KEYS.PLUS_LEVEL: plus_level,
        DEEPLOY_KEYS.PREFERRED_NODES: preferred_nodes,
        DEEPLOY_KEYS.AUTH: auth_result,
      }
    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry

    response = self._get_response({
      **result
    })
    return response
  

  def _validate_service_update_plugin_instance_ids(self, inputs, job_app_type):
    """
    Require stable plugin identity for every managed-service update entry.

    This runs before legacy ID backfill and after request/persisted job-type
    reconciliation. Native updates remain free to submit new no-ID plugins.
    """
    if job_app_type != JOB_APP_TYPES.SERVICE:
      return True

    plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
    missing_indexes = []
    for index, plugin_entry in enumerate(plugins_array or []):
      if not isinstance(plugin_entry, dict):
        continue
      instance_id = plugin_entry.get(DEEPLOY_KEYS.PLUGIN_INSTANCE_ID)
      if not instance_id or not str(instance_id).strip():
        missing_indexes.append(index)

    if missing_indexes:
      raise ValueError(
        f"{DEEPLOY_ERRORS.PLUGINS3}: Service update plugins must include instance_id "
        f"after identity resolution. Missing for plugin indexes {missing_indexes}."
      )
    return True


  def _process_pipeline_request(
    self,
    request: dict,
    is_create: bool = True,
    repair_update: bool = False,
    recover_create: bool = False,
    relayed_placement: bool = False,
    stateless_presence: tuple | None = None,
  ):
    """Authorize and admit a pipeline create or update request.

    Validate the wallet, job scope and placement before saving an operation.
    
    Parameters
    ----------
    request : dict
        Signed payload. Updates require a valid ``job_app_type`` and service
        updates also require ``instance_id`` for every plugin.
    is_create : bool, optional
        Choose create or update admission.
    repair_update, recover_create : bool, optional
        Choose the signed domain for an update repair or a paid-create recovery.
    relayed_placement : bool, optional
        Continue a placement update relayed by another oracle.
    stateless_presence : tuple or None
        Original coordinator and probe ID supplied by this admission's live continuation.

    Returns
    -------
    dict or PostponedRequest
        Admission response or continuation for a peer reply.

    Examples
    --------
    >>> response = oracle._process_pipeline_request(request, is_create=False)  # doctest: +SKIP
    """
    managed_action_claim_key = None
    managed_action = None
    service_kind = None
    cockroachdb_legacy_compat_contexts = None
    create_job_claim_key = None
    replacing = False
    force_edit = False
    try:
      self.__ensure_eth_balance()
      request_type = "create pipeline" if is_create else "update pipeline"
      if recover_create:
        approval = request.get("repair")
        if (not request.get("EE_HASH") or not isinstance(approval, dict) or approval.get("recover_failed_create") is not True
            or approval.get("accept_unconfirmed_stop") is not True or not isinstance(approval.get("proposal"), dict)
            or not isinstance(approval["proposal"].get("parent"), dict) or request.get("allow_unpaid_job")):
          raise ValueError("Confirm the reviewed stateless recovery and the possibility that the old copy is running.")
        proposal = approval["proposal"]  # The wallet signs the entire source, placement and fresh create configuration.
        request_type = "recover failed create"
      elif repair_update:
        if not request.get("EE_HASH") or not isinstance(request.get("repair"), dict):
          raise ValueError("The repair requires a versioned signed wallet update.")
        if not isinstance(request["repair"].get("proposal"), dict):
          raise ValueError("A reviewed repair proposal is required.")
        approval = request["repair"]
        force_edit = approval.get("force_edit") is True
        if ("force_edit" in approval or "accept_data_loss" in approval or approval["proposal"].get("mode") is not None):
          if (not force_edit or "replace_stateless" in approval or approval.get("accept_data_loss") is not True
              or approval.get("accept_unconfirmed_stop") is not True or approval["proposal"].get("mode") != FORCE_EDIT_MODE
              or type(request.get("job_id")) is not int or request["job_id"] < 1):
            raise ValueError("Force edit requires the reviewed proposal and explicit acceptance of data loss and unconfirmed stops.")
        replacing = force_edit or approval.get("replace_stateless") is True
        request_type = "force edit pipeline" if force_edit else "repair update pipeline"
      elif "repair" in request:
        raise ValueError("Send a reviewed recovery only to the signed repair endpoint.")
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type=request_type)
      normalized_request = self._normalize_plugins_input(
        self.deepcopy(request),
        preserve_legacy_instance_id=not is_create or recover_create,
      )
      self._normalize_signed_runner_security(normalized_request, allow_network_reset=not is_create)
      compile_request_selections(request, normalized_request)
      self._sync_normalized_plugins_input(inputs, normalized_request)
      submitted_job_app_type = inputs.get(DEEPLOY_KEYS.JOB_APP_TYPE, None)
      if not is_create:
        if not isinstance(submitted_job_app_type, str) or not submitted_job_app_type.strip():
          raise ValueError(
            f"{DEEPLOY_ERRORS.REQUEST3}. job_app_type is required for update requests."
          )
        job_app_type = submitted_job_app_type.strip().lower()
        if job_app_type not in JOB_APP_TYPES_ALL:
          raise ValueError(
            f"{DEEPLOY_ERRORS.REQUEST3}. Invalid job_app_type '{submitted_job_app_type}'. "
            f"Expected one of {JOB_APP_TYPES_ALL}."
          )
      else:
        job_app_type = submitted_job_app_type
      auth_result = self.deeploy_get_auth_result(inputs)
      job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)
      repair = None
      if is_create:
        owner = auth_result[DEEPLOY_KEYS.ESCROW_OWNER]
        history = self._operation_records(job_id=job_id)  # Only verified snapshots for this paid job may select an authority.
        previous = max((op for op in history.values() if str(op.get("job_id")) == str(job_id)
                        and op.get("owner", "").lower() == owner.lower()),
                       key=lambda op: op["target_revision"], default={})
        held_parent = previous.get("paid_create_successor")
        paid_successor = previous.get("mutation") == FAILED_CREATE_REPLACEMENT
        if not recover_create and (held_parent or paid_successor) and previous.get("request_id") != request.get("request_id"):
          if previous["coordinator"] != self.bc.address:
            # Even a completed source still names its successor when the child and pointer have not arrived.
            return self._forward_failed_create(request, owner, previous, previous["operation_id"], "paid_retry")
          if held_parent:
            # The signed hold references a higher revision. Seeing only the parent cannot authorize payment reuse.
            return self._repair_relay_unavailable("paid_retry")
      if recover_create:
        source_id = proposal["parent"].get("operation_id")
        if proposal.get("coordinator") != self.bc.address:
          return self._forward_failed_create(request, owner, proposal, source_id, "paid_recover")
        existing_operation = self._find_request_operation(request, owner, "create", repair_parent=source_id)
      elif repair_update:
        proposal = request["repair"].get("proposal") or {}
        if proposal.get("coordinator") != self.bc.address:
          forwarded = self._forward_job_repair(request, auth_result[DEEPLOY_KEYS.ESCROW_OWNER], "update")
          if forwarded is not None:
            return forwarded  # The coordinator returns the normal admission response through the relay.
          raise DeploymentConflictError("Submit recovery to the original coordinator.")
        # The authenticated editor can be a delegate. The saved operation is scoped to the escrow owner.
        existing_operation = self._find_request_operation(
          request, auth_result[DEEPLOY_KEYS.ESCROW_OWNER], "update",
          repair_parent=(proposal.get("parent") or {}).get("operation_id"), stateless_handoff=replacing,
        )
      else:
        existing_operation = self._find_request_operation(
          request, auth_result[DEEPLOY_KEYS.ESCROW_OWNER], "create" if is_create else "update",
          **({"check_current_placement": True} if not is_create else {}))
      resume_paid = (recover_create and existing_operation and existing_operation.get("mutation") == FAILED_CREATE_REPLACEMENT
                     and deployment_operation_phase(existing_operation) == "preparing")
      if existing_operation and not resume_paid:
        return self._accepted_operation_response(existing_operation)
      if replacing:
        owner = auth_result[DEEPLOY_KEYS.ESCROW_OWNER]  # The verified active editor may be an escrow delegate.
        if request["repair"].get("accept_unconfirmed_stop") is not True:
          raise ValueError("Confirm that a previous copy may still be running.")
        refusal = self._refused_replacement_request(request, owner)
        if refusal:
          return self._replacement_refusal_response(refusal)
        current_review, replacement_pipeline = self._stateless_replacement_proposal(
          job_id, owner, **({"force_edit": True} if force_edit else {}),
        )
        preferred = current_review["coordinator"]  # Derive the original from current trusted history, not the wallet's route.
        if not self._matches_stateless_replacement_review(current_review, proposal):
          raise StaleReplacementReviewError("The reviewed job or its operation changed. Review replacement again.")
        original, probe_id = stateless_presence or (None, None)
        if original is not None and original != preferred:
          raise StaleReplacementReviewError("The previous coordinator changed. Review replacement again.")
        if preferred != self.bc.address:
          waiting = self._check_stateless_fallback_presence(request, preferred, probe_id)
          if waiting is not None:
            return waiting  # The live continuation rechecks the wallet and canonical job before custody.
      prior_pipeline = None
      if not is_create and not repair_update and inputs.get(DEEPLOY_KEYS.TARGET_NODES):
        pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
        if isinstance(pointer, dict):
          # Route before local discovery, capacity checks or managed actions. The writer authenticates the wallet again.
          prior_pipeline = self.get_job_pipeline_from_cstore(job_id, timeout=30, pin=False, raise_on_error=False, show_logs=False)
          old_nodes = ((prior_pipeline or {}).get("DEEPLOY_SPECS") or {}).get("current_target_nodes")
          requested = {self._check_and_maybe_convert_address(node) for node in inputs[DEEPLOY_KEYS.TARGET_NODES]}
          if old_nodes and requested != set(old_nodes):
            writer = self._published_placement_writer(job_id, pointer)
            if writer != self.bc.address:
              if relayed_placement or not self._is_repair_relay_oracle(writer):
                return self._repair_relay_unavailable("placement")
              return self._queue_job_repair_request(request, writer, "placement")
          elif relayed_placement:
            return self._repair_relay_unavailable("placement")
        elif relayed_placement:
          return self._repair_relay_unavailable("placement")  # A stale receiver cannot forward the same request again.
      if recover_create and not resume_paid:
        current = failed_create_proposal(self, owner, job_id, source_id, request.get("target_nodes"))
        if current != proposal:
          raise DeploymentConflictError("The reviewed source, placement or licenses changed. Review recovery again.")
      # Readiness is always reported by the node lifecycle service.
      inputs[DEEPLOY_KEYS.CHAINSTORE_RESPONSE] = False
      inputs.chainstore_response = False

      pipeline_params = self._extract_pipeline_params(inputs)
      inputs[DEEPLOY_KEYS.PIPELINE_PARAMS] = pipeline_params

      # Validate plugins array structure and required fields for each plugin
      plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
      omissions = {}
      if plugins_array:
        if not is_create and not repair_update and not replacing and job_app_type == JOB_APP_TYPES.NATIVE:
          omissions = prepare_native_omissions(plugins_array)  # Work on normalized input, never the signed request.
        self._validate_plugins_array(plugins_array)
      else:
        # This shouldn't happen after normalization, but handle as fallback
        raise ValueError(f"{DEEPLOY_ERRORS.REQUEST3}. No plugins array found after normalization.")

      app_alias = inputs.app_alias
      app_type = inputs.pipeline_input_type
      if is_create:
        if job_app_type:
          job_app_type = str(job_app_type).lower()
          if job_app_type not in JOB_APP_TYPES_ALL:
            raise ValueError(f"Invalid job_app_type '{job_app_type}'. Expected one of {JOB_APP_TYPES_ALL}.")
        else:
          plugins_for_detection = self.deeploy_prepare_plugins(inputs)
          job_app_type = self.deeploy_detect_job_app_type(plugins_for_detection)
          if job_app_type not in JOB_APP_TYPES_ALL:
            job_app_type = JOB_APP_TYPES.NATIVE
        service_kind = self._resolve_deeploy_service_kind(inputs=inputs)
        self._validate_managed_service_request_admission(service_kind, inputs)
      self.P(f"Resolved job app type: {job_app_type}")
      # persist job type so downstream mixins can adjust validations (e.g. native app resource checks)
      inputs[DEEPLOY_KEYS.JOB_APP_TYPE] = job_app_type
      inputs.job_app_type = job_app_type
      
      # Generate or get app_id based on operation type
      if is_create:
        app_id = proposal["app_id"] if recover_create else (app_alias.lower()[:13] + "_" + self.uuid(7)).lower()
      else:
        app_id = inputs.get(DEEPLOY_KEYS.APP_ID, None)
        if not app_id:
          msg = f"{DEEPLOY_ERRORS.REQUEST13}: App ID is required."
          raise ValueError(msg)

      # Get nodes based on operation type
      discovered_plugin_instances = []
      deployment_nodes = []
      deeploy_specs_for_update = None
      deeploy_specs_payload = None
      prepared_create_deploy_plan = None
      prepared_pipeline_configs = None
      update_context_from_persisted_pipeline = False
      deferred_capacity = False
      if is_create:
        canonical = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
        reusing_deleted_job = isinstance(canonical, dict) and canonical.get("deleted") is True
        # Independent monitoring may mark a partially started create on chain.
        # Confirmed lifecycle cleanup still permits reuse of that paid job.
        reusing_failed_create = (previous.get("kind") == "create" and previous["phase"] == "completed"
                                 and previous.get("outcome") == "failed" and previous.get("recovery") == "completed")
        if not recover_create and paid_successor:
          if previous.get("outcome") == "succeeded" and not reusing_deleted_job:
            raise DeploymentConflictError("The recovered deployment already owns this paid job.")
          if reusing_failed_create:
            # A failed child and a failed original must each have independently confirmed their own cleanup.
            parent_id = previous["failed_create_review"]["parent"]["operation_id"]
            source = history.get(parent_id) or {}
            if (source.get("coordinator") != self.bc.address or source.get("owner", "").lower() != owner.lower()
                or (source.get("paid_create_successor") or {}).get("operation_id") != previous["operation_id"]):
              return self._repair_relay_unavailable("paid_retry")
            if source.get("recovery") != "completed":
              raise DeploymentConflictError("The original deployment still has unconfirmed cleanup for this paid job.")
        is_valid = self.deeploy_check_payment_and_job_owner(
          inputs, auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
          is_create=not (reusing_deleted_job or reusing_failed_create), debug=self.cfg_deeploy_verbose > 1,
          **({"reuse_paid_create": True} if recover_create else {}),
        )
        if not is_valid:
          msg = f"{DEEPLOY_ERRORS.PAYMENT1}: The request job is not paid, or the job is not sent by the job owner."
          raise ValueError(msg)
        try:
          create_job_claim_key = self._claim_create_job(job_id)
        except ValueError:
          if recover_create:
            raise RuntimeError("A concurrent paid admission is pending. Retry the same signed request.")
          raise
        if self._get_pipeline_from_cstore(job_id):
          raise ValueError(
            f"A previous create for job {job_id} may still be running. "
            "Its staged metadata must be resolved before another create."
          )
        # TODO: Add check if jobType resources match the requested resources.

        deployment_nodes = self._check_nodes_availability(inputs)
        self._validate_managed_service_target_change(
          service_kind=service_kind,
          current_nodes=[],
          requested_nodes=deployment_nodes,
          inputs=inputs,
        )
      else:
        # Discover the live deployment so we can validate node affinity and reuse existing specs.
        implicit_pipeline = None
        if not repair_update and not inputs.get(DEEPLOY_KEYS.TARGET_NODES):
          implicit_pipeline = self._implicit_current_placement(auth_result[DEEPLOY_KEYS.ESCROW_OWNER], app_id, job_id)
          if implicit_pipeline is not None:
            prior_pipeline = implicit_pipeline  # Preserve the signed publication alongside its exact ordered workers.
        try:
          pipeline_context = (self._gather_persisted_pipeline_update_context(
            owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER], app_id=app_id, job_id=job_id,
            project_id=inputs.get(DEEPLOY_KEYS.PROJECT_ID, None),
          ) if replacing else self._gather_running_pipeline_context(
            owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
            app_id=app_id,
            job_id=job_id,
            **({"published_targets": implicit_pipeline["DEEPLOY_SPECS"]["current_target_nodes"]}
               if implicit_pipeline is not None else {}),
          ))
        except ValueError as exc:
          if replacing or DEEPLOY_ERRORS.NODES3 not in str(exc):
            raise
          pipeline_context = self._gather_persisted_pipeline_update_context(
            owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
            app_id=app_id,
            job_id=job_id,
            project_id=inputs.get(DEEPLOY_KEYS.PROJECT_ID, None),
          )
          update_context_from_persisted_pipeline = True
        discovered_plugin_instances = pipeline_context["discovered_instances"]
        if implicit_pipeline is not None:
          deeploy_specs_for_update = self.deepcopy(implicit_pipeline["DEEPLOY_SPECS"])
          current_nodes = deeploy_specs_for_update["current_target_nodes"]
        else:
          current_nodes = pipeline_context["nodes"]
          deeploy_specs_for_update = pipeline_context["deeploy_specs"]
        service_kind = self._resolve_deeploy_service_kind(
          inputs=inputs,
          deeploy_specs=deeploy_specs_for_update,
          discovered_plugin_instances=discovered_plugin_instances,
        )
        if replacing and service_kind and not force_edit:
          raise ValueError("Managed services cannot use stateless replacement.")
        cockroachdb_legacy_compat_contexts = (
          self._get_cockroachdb_legacy_compat_contexts_from_discovered(
            discovered_plugin_instances,
          )
        )
        self._validate_managed_service_request_admission(
          service_kind,
          inputs,
          cockroachdb_legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
        )
        self.P(
          f"Discovered {len(discovered_plugin_instances)} live plugin instance record(s) "
          f"for update job_id={job_id}, app_id={app_id}."
        )

        requested_nodes = inputs.get(DEEPLOY_KEYS.TARGET_NODES, None)
        normalized_requested_nodes = [
          self._check_and_maybe_convert_address(node) for node in requested_nodes or []
        ] if requested_nodes else []
        if force_edit and len(set(normalized_requested_nodes)) != len(normalized_requested_nodes):
          raise ValueError("Force edit requires distinct, explicitly selected workers.")
        if normalized_requested_nodes:
          # preserve order while removing duplicates
          seen = set()
          deployment_targets = []
          for node in normalized_requested_nodes:
            if node not in seen:
              seen.add(node)
              deployment_targets.append(node)
        else:
          deployment_targets = list(current_nodes)

        requested_nodes_count = inputs.get(DEEPLOY_KEYS.TARGET_NODES_COUNT, 0)
        if requested_nodes_count:
          if normalized_requested_nodes and requested_nodes_count != len(deployment_targets):
            msg = (
              f"{DEEPLOY_ERRORS.NODES2}: Update request specifies {requested_nodes_count} nodes "
              f"but {len(deployment_targets)} were provided."
            )
            raise ValueError(msg)
          if not normalized_requested_nodes and requested_nodes_count != len(current_nodes):
            msg = (
              f"{DEEPLOY_ERRORS.NODES2}: Update request must keep the original number of nodes "
              f"({len(current_nodes)}) when no explicit target node list is provided. Received {requested_nodes_count}."
            )
            raise ValueError(msg)

        if not deployment_targets:
          msg = f"{DEEPLOY_ERRORS.NODES2}: Update request must include at least one target node."
          raise ValueError(msg)
        if force_edit and service_kind:
          self._prepare_force_edit_service(inputs, replacement_pipeline, deployment_targets)
        else:
          self._validate_managed_service_target_change(
            service_kind=service_kind,
            current_nodes=current_nodes,
            requested_nodes=deployment_targets,
            inputs=inputs,
            discovered_plugin_instances=discovered_plugin_instances,
          )
        inputs[DEEPLOY_KEYS.TARGET_NODES] = deployment_targets
        inputs.target_nodes = deployment_targets
        inputs[DEEPLOY_KEYS.TARGET_NODES_COUNT] = len(deployment_targets)
        inputs.target_nodes_count = len(deployment_targets)
        if deeploy_specs_for_update is not None and not isinstance(deeploy_specs_for_update, dict):
          msg = (
            f"{DEEPLOY_ERRORS.REQUEST3}. Unexpected 'deeploy_specs' payload type "
            f"{type(deeploy_specs_for_update).__name__}."
          )
          raise ValueError(msg)
        deeploy_specs_payload = (
          self.deepcopy(deeploy_specs_for_update)
          if isinstance(deeploy_specs_for_update, dict)
          else {}
        )
        deeploy_specs_payload = self._ensure_deeploy_specs_job_config(
          deeploy_specs_payload,
          pipeline_params=pipeline_params,
        )
        existing_job_app_type = deeploy_specs_payload.get(DEEPLOY_KEYS.JOB_APP_TYPE)
        if isinstance(existing_job_app_type, str):
          existing_job_app_type = existing_job_app_type.lower()
        if (
          existing_job_app_type in JOB_APP_TYPES_ALL
          and job_app_type != existing_job_app_type
        ):
          msg = (
            f"{DEEPLOY_ERRORS.REQUEST3}. job_app_type cannot be changed for an existing job "
            f"from '{existing_job_app_type}' to '{job_app_type}'."
          )
          raise ValueError(msg)

        plugins_array = inputs.get(DEEPLOY_KEYS.PLUGINS)
        if isinstance(plugins_array, list):
          # The submitted plugins array is the complete desired replacement.
          # Discovery is used only for identity safety and drift diagnostics.
          self._validate_plugins_array(plugins_array)

        self._validate_service_update_plugin_instance_ids(inputs, job_app_type)
        if job_app_type != JOB_APP_TYPES.SERVICE:
          # Legacy non-service updates may still identify an existing plugin by
          # exact identity matching. Service identity is request-authoritative.
          self._ensure_plugin_instance_ids(
            inputs,
            discovered_plugin_instances=discovered_plugin_instances,
            owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
            app_id=app_id,
            job_id=job_id,
          )
        self._validate_update_plugin_identities(
          inputs,
          discovered_plugin_instances=discovered_plugin_instances,
        )
        self._warn_on_live_plugin_config_drift(
          discovered_plugin_instances,
          job_id=job_id,
          app_id=app_id,
        )

        is_valid = self.deeploy_check_payment_and_job_owner(
          inputs, auth_result[DEEPLOY_KEYS.ESCROW_OWNER], is_create=is_create, debug=self.cfg_deeploy_verbose > 1,
          **({"allow_saved_stack_ram": True} if job_app_type == JOB_APP_TYPES.STACK and not repair_update and not replacing else {}),
        )
        if not is_valid:
          msg = f"{DEEPLOY_ERRORS.PAYMENT1}: The request job is not paid, or the job is not sent by the job owner."
          raise ValueError(msg)
        # TODO: Add check if jobType resources match the requested resources.

        action_request = self._get_managed_service_update_action_request(service_kind, inputs)
        action_specs = deeploy_specs_for_update
        applied_operation = None
        if action_request:
          applied_operation = self._get_applied_managed_update_action(
            auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
            app_id,
            action_request["kind"],
          )
          if applied_operation and applied_operation[0] == action_request["operation_id"]:
            action_specs = {}
          else:
            action_specs = self._get_persisted_deeploy_specs(
              job_id,
              auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
              app_id,
              action_label=action_request.get("label", "Managed service update"),
            )
        managed_action = self._prepare_managed_service_update_action(
          service_kind,
          inputs,
          action_specs,
          applied_operation=applied_operation,
        )
        managed_action_claim_key = self._claim_managed_update_action(
          auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
          app_id,
          managed_action,
        )
        if not (force_edit and service_kind):
          self._inherit_managed_service_runtime_config(service_kind, inputs, discovered_plugin_instances, deployment_targets)

        try:
          validated_nodes = self._check_nodes_availability(inputs)
        except ValueError as exc:
          # Only resource pressure on the retained placement is eligible for a post-stop check.
          if (replacing or repair_update or job_app_type not in (JOB_APP_TYPES.STACK, JOB_APP_TYPES.NATIVE)
              or set(current_nodes) != set(deployment_targets) or DEEPLOY_ERRORS.NODERES1 not in str(exc)):
            raise
          deferred_capacity = True
          validated_nodes = self._check_nodes_availability(inputs, skip_resource_check=True)
        if set(validated_nodes) != set(deployment_targets):
          msg = (
            f"{DEEPLOY_ERRORS.NODES2}: Failed to validate requested target nodes. "
            f"Expected {deployment_targets}, validated {validated_nodes}."
          )
          raise ValueError(msg)

        # Validate and prepare the exact create payload before any destructive action.
        prepared_create_deploy_plan = self._prepare_create_pipeline_deploy_plan(
          nodes=validated_nodes,
          inputs=inputs,
          app_id=app_id,
          job_app_type=job_app_type,
          dct_deeploy_specs=deeploy_specs_payload,
          service_kind=service_kind,
          cockroachdb_legacy_compat_contexts=cockroachdb_legacy_compat_contexts,
          **({"force_edit": True} if force_edit and service_kind else {}),
        )
        deployment_nodes = list(validated_nodes)

      inputs[DEEPLOY_KEYS.TARGET_NODES] = deployment_nodes
      inputs.target_nodes = deployment_nodes
      inputs[DEEPLOY_KEYS.TARGET_NODES_COUNT] = len(deployment_nodes)
      inputs.target_nodes_count = len(deployment_nodes)

      if deeploy_specs_payload is None:
        if deeploy_specs_for_update is not None and not isinstance(deeploy_specs_for_update, dict):
          msg = (
            f"{DEEPLOY_ERRORS.REQUEST3}. Unexpected 'deeploy_specs' payload type "
            f"{type(deeploy_specs_for_update).__name__}."
          )
          raise ValueError(msg)
        deeploy_specs_payload = (
          self.deepcopy(deeploy_specs_for_update)
          if isinstance(deeploy_specs_for_update, dict)
          else {}
        )
        deeploy_specs_payload = self._ensure_deeploy_specs_job_config(
          deeploy_specs_payload,
          pipeline_params=pipeline_params,
        )

      if prepared_create_deploy_plan is None:
        prepared_create_deploy_plan = self._prepare_create_pipeline_deploy_plan(
          nodes=deployment_nodes,
          inputs=inputs,
          app_id=app_id,
          job_app_type=job_app_type,
          dct_deeploy_specs=deeploy_specs_payload,
        )
      prepared_pipeline_configs = self._build_create_pipeline_configs(
        inputs=inputs,
        app_id=app_id,
        app_alias=app_alias,
        app_type=app_type,
        owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER],
        prepared_deploy_plan=prepared_create_deploy_plan,
      )
      if omissions:
        restore_native_omissions(prepared_pipeline_configs, omissions)
      if prior_pipeline is None and not is_create and not replacing:
        prior_pipeline = self.get_job_pipeline_from_cstore(job_id, timeout=30, pin=False, raise_on_error=False, show_logs=False)
      if recover_create:
        from naeural_core.business.deployment_lifecycle import stateless_worker_identities
        expected = {tuple(pair) for pair in proposal["components"]}
        if (service_kind or set(prepared_pipeline_configs) != set(proposal["target_nodes"])
            or any(stateless_worker_identities(config) != expected or config["NAME"] != proposal["app_id"]
                   or config.get("DEEPLOY_SPECS", {}).get("service_kind") for config in prepared_pipeline_configs.values())):
          raise ValueError("Recovery must preserve the reviewed stateless components and selected workers.")
        if resume_paid:
          return self._resume_failed_create_preparation(existing_operation, prepared_pipeline_configs)
        # The reviewed source plan preserves owner settings even though its custody was erased.
        recovery_runner_configs = self._load_operation_plan(history[source_id])["configs"]
        return self._admit_prepared_deployment(
          request=request, auth_result=auth_result, app_id=app_id, configs=prepared_pipeline_configs,
          prior_pipeline=None, is_create=True, mutation=FAILED_CREATE_REPLACEMENT, replacement={"proposal": proposal},
          recovery_runner_configs=recovery_runner_configs,
        )
      if replacing:
        replacement = self._prepare_stateless_replacement(
          request, prepared_pipeline_configs, current_review, replacement_pipeline,
        )
        return self._admit_prepared_deployment(
          request=request, auth_result=auth_result, app_id=app_id, configs=prepared_pipeline_configs,
          prior_pipeline=replacement["prior"], is_create=False, mutation=STATELESS_REPLACEMENT, replacement=replacement,
        )
      if repair_update:
        # All ordinary payment, plugin, resource and availability checks have succeeded before inspecting any worker.
        repair = self._prepare_job_repair(request, auth_result[DEEPLOY_KEYS.ESCROW_OWNER])
      return self._admit_prepared_deployment(
        request=request, auth_result=auth_result, app_id=app_id,
        configs=prepared_pipeline_configs, prior_pipeline=prior_pipeline,
        is_create=is_create, **({"repair": repair, "mutation": SAME_HOST_REPAIR} if repair_update else {}),
        **({"deferred_capacity": True} if deferred_capacity else {}),
        **({"resource_tier": inputs.get("_verified_resource_tier", {})}
           if not is_create and not repair_update and job_app_type in (JOB_APP_TYPES.STACK, JOB_APP_TYPES.NATIVE) else {}),
      )
    except StaleReplacementReviewError as exc:
      if recover_create:
        return self._deployment_admission_error(exc)
      try:
        return self._refuse_replacement_request(
          request, auth_result[DEEPLOY_KEYS.ESCROW_OWNER], (proposal.get("parent") or {}).get("operation_id"),
        )
      except Exception:
        return self._deployment_admission_error(RuntimeError("Replacement acceptance could not be verified."))
    except DeploymentConflictError as exc:
      result = {"status_code": 409, "status": "error",
                "error": {"code": "DEPLOYMENT_CONFLICT", "message": str(exc), "retryable": False}}
    except ValueError as exc:
      result = {"status_code": 400, "status": "error",
                "error": {"code": "INVALID_DEPLOYMENT_REQUEST", "message": str(exc), "retryable": False}}
    except Exception:
      result = {"status_code": 503, "status": "error",
                "error": {"code": "ADMISSION_UNAVAILABLE",
                          "message": "Deployment acceptance is uncertain. Retry with the same request_id.",
                          "retryable": True}}
    #endtry
    finally:
      self._release_create_job(create_job_claim_key)
      if managed_action_claim_key is not None:
        self._release_managed_update_action(managed_action_claim_key)
    
    response = self._get_response({
      **result
    })
    return response

  @BasePlugin.endpoint(method="post", forward_accepted_status=True)
  # /create_pipeline
  def create_pipeline(
    self,
    request: dict = DEEPLOY_CREATE_REQUEST
  ):
    """
    Create a new pipeline on target node(s) with support for multiple plugins.

    Supports two request formats:
    1. **Plugin instances array (recommended)**: Use 'plugins' array for pipelines with multiple plugins
    2. **Legacy single-plugin format**: Provide 'plugin_signature'; legacy payloads are normalized into the plugins array

    Parameters
    ----------

    request: dict containing next fields:

      app_alias : str
          The name (alias) of the app to create

      pipeline_input_type : str
          The pipeline type (e.g., 'void', 'JeevesApiListener')

      job_id : int
          The job ID from blockchain

      request_id : str
          Stable request identifier included in the signature.

      target_nodes : list[str] or target_nodes_count : int
          Either specific nodes or count of nodes to deploy on

      job_tags : list
          Tags for filtering target nodes
          Example: ["KYB", "DC:HOSTINGER", "CT:FR|IT|RO", "REG:EU"]
      pipeline_params : dict, optional
          Additional pipeline-level parameters forwarded to the data capture thread. `null` falls back to `{}`.
          The provided keys are merged into the pipeline configuration at the top level.

      service_kind : str, optional
          Stable managed-service identity. Currently supported: `cockroachdb`. Omit for ordinary services.

      nonce : str
          The nonce used for signing the request

      EE_ETH_SIGN : str
          The signature of the request

      EE_ETH_SENDER : str
          The sender wallet address

      **Plugin instances:**
        plugins : list
            Array of plugin instance configurations. Each object represents ONE plugin instance:
            - plugin_signature : str (required)
                The plugin signature (e.g., 'CONTAINER_APP_RUNNER', 'EDGE_NODE_API_TEST')
            - **instance-specific parameters** (varies by plugin type)
                For CONTAINER_APP_RUNNER:
                  - IMAGE : str (required)
                  - CONTAINER_RESOURCES : dict (required)
                      - cpu : int | float
                      - memory : str (e.g., "4096m", "4g")
                  - CR, PORT, ENV, VOLUMES, TUNNEL_ENGINE_ENABLED, etc.
                For native plugins:
                  - Plugin-specific configuration parameters

      **Example request:**
        {
          "app_alias": "EdgeNodeApiTest",
          "pipeline_input_type": "void",
          "job_id": 123,
          "target_nodes_count": 1,
          "plugins": [
            {
              "plugin_signature": "EDGE_NODE_API_TEST"
            },
            {
              "plugin_signature": "CONTAINER_APP_RUNNER",
              "IMAGE": "tvitalii/ratio1-drive:latest",
              "CONTAINER_RESOURCES": {
                "cpu": 2,
                "memory": "4096m"
              },
              "PORT": 8080
            }
          ],
          "nonce": "0x...",
          "EE_ETH_SIGN": "0x...",
          "EE_ETH_SENDER": "0x..."
        }

      **Legacy single-plugin format (deprecated):**
        plugin_signature : str
            The signature of the single plugin to use. Configuration should remain embedded with the
            plugin instance data; legacy `app_params` payloads are normalized into the plugins array
            and omitted from responses.

    Returns
    -------
    dict
        Signed HTTP 202 acceptance with operation, request, job, app and
        target revision identifiers. Invalid requests, conflicts and
        uncertain acceptance use HTTP 400, 409 and 503 respectively.

    Notes
    -----
    Poll get_deployment_status for execution and recovery. For uncertain
    acceptance, retry with the same request ID and input.

    - Multi-plugin pipelines are automatically classified as JOB_APP_TYPE.NATIVE
    - Single CONTAINER_APP_RUNNER is classified as GENERIC or SERVICE
    - Resource requirements are aggregated across all container plugins
    - Multiple instances of the same plugin: Include multiple objects with the same plugin_signature
    - Example: [{"plugin_signature": "PLUGIN_A", ...}, {"plugin_signature": "PLUGIN_A", ...}] creates 2 instances
    - For multi-plugin templates, see DEEPLOY_CREATE_REQUEST_MULTI_PLUGIN in deeploy_const.py

    Examples
    --------
    >>> operation_id = oracle.create_pipeline(signed_request)["operation_id"]  # doctest: +SKIP
    """
    self.Pd(f"Called Deeploy create_pipeline endpoint")
    return self._process_pipeline_request(request, is_create=True)

  @BasePlugin.endpoint(method="post", forward_accepted_status=True)
  # /update_pipeline
  def update_pipeline(
    self,
    request: dict = DEEPLOY_CREATE_REQUEST
  ):
    """
    Accept an asynchronous pipeline update with multiple plugins.

    The signed request requires request_id and integer expected_revision.
    HTTP 202 acknowledges durable acceptance; polling reports completion.

    Supports the same formats as create_pipeline:
    1. **Plugin instances array**: Use 'plugins' array for pipelines with multiple plugins
    2. **Legacy format**: Provide 'plugin_signature'; legacy payloads are normalized into the plugins array

    Parameters
    ----------

    request: dict containing next fields:

      app_id : str
          The ID of the app to update (required for updates)

      app_alias : str
          The name (alias) of the app

      pipeline_input_type : str
          The pipeline type

      job_id : int
          The job ID from blockchain

      job_app_type : str
          Required for every update. Must be one of generic, native, service, or stack.
          The submitted value is authoritative and is not inferred from plugin configuration.

      pipeline_params : dict, optional
          Additional pipeline-level parameters forwarded to the data capture thread. `null` falls back to `{}`.
          The provided keys are merged into the pipeline configuration at the top level.

      service_kind : str, optional
          Stable managed-service identity. Existing legacy R1DB jobs are detected and backfilled on update.

      cockroachdb_certificate_regeneration_id : str, optional
          UUIDv4 operation id for an explicit full-fleet R1DB TLS certificate regeneration.
          Valid only for R1DB service updates with all-node response confirmation enabled.

      nonce : str
          The nonce used for signing the request

      EE_ETH_SIGN : str
          The signature of the request

      EE_ETH_SENDER : str
          The sender wallet address

      **Plugin instances:**
        plugins : list
            Complete desired replacement set. Each object represents ONE plugin instance:
            - plugin_signature : str (required)
            - instance_id : str (required when updating an existing plugin instance)
              - Required on every submitted service plugin and never inferred by the backend
            - **instance-specific parameters** (payload merged into the instance configuration)
              - Omit instance_id to attach a brand new plugin instance; supported for ordinary running Native and Stack container membership edits
            - Omit a live plugin from this array to remove it from the replacement deployment

      **Legacy format:**
        plugin_signature : str
            The signature of the single plugin. Legacy payloads without the plugins array are
            normalized internally; any deprecated `app_params` field is ignored in responses.
        instance_id : str
            Required at the top level for legacy service updates. The value is copied into the
            normalized plugin and validated against the running instance.

    Returns
    -------
    dict
        Signed HTTP 202 acceptance with operation, request, job, app and
        target revision identifiers. Invalid requests, conflicts and
        uncertain acceptance use HTTP 400, 409 and 503 respectively.

    Notes
    -----
    - Existing pipelines are stopped and redeployed in place; requests must reference the active node set.
    - Updates are applied to existing plugin instances on the same nodes
    - The plugins array is a full replacement, not a partial patch; omitted live plugins are removed
    - Resource validation applies the same as create operations
    - The simplified plugins array format is the same as create_pipeline
    - New plugin instances can be introduced by omitting `instance_id` (native job type only)
    - See create_pipeline endpoint for detailed parameter documentation and examples

    Examples
    --------
    >>> operation_id = oracle.update_pipeline(signed_request)["operation_id"]  # doctest: +SKIP
    """
    self.P(
      "Received an update_pipeline request with body: {}".format(
        self.json_dumps(self._redact_failed_request_payload(request))
      )
    )
    return self._process_pipeline_request(request, is_create=False)

  @BasePlugin.endpoint(method="post")
  def get_failed_create_recovery_preview(self, request: dict):
    """Review an unpublished paid create and the owner's selected stateless placement.

    Parameters
    ----------
    request : dict
      Versioned wallet envelope binding network, original coordinator, paid job, source and target nodes.

    Returns
    -------
    dict
      Signed reviewable proposal or a blocked reason.

    Examples
    --------
    >>> preview = api.get_failed_create_recovery_preview(signed)  # doctest: +SKIP
    """
    try:
      if (not request.get("EE_HASH") or request.get("network") != self.evm_network
          or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", str(request.get("nonce", "")))):
        raise ValueError("A fresh signed preview for this network is required.")
      _, inputs = self.deeploy_verify_and_get_inputs(request, request_type="get failed create recovery preview")
      owner = self.deeploy_get_auth_result(inputs)[DEEPLOY_KEYS.ESCROW_OWNER]
      if request.get("coordinator") != self.bc.address:
        return self._forward_failed_create(request, owner, request, request.get("source_operation_id"), "paid_preview")
      proposal = failed_create_proposal(self, owner, request.get("job_id"), request.get("source_operation_id"),
                                        request.get("target_nodes"))
      return self._get_response(dict(status="reviewable", proposal=proposal))
    except (ValueError, DeploymentCustodyError) as exc:
      return self._get_response(dict(status="blocked", reason=str(exc)))
    except Exception:
      return self._get_response(dict(status="blocked", reason="The original job, worker or custody evidence is unavailable."))

  @BasePlugin.endpoint(method="post", forward_accepted_status=True)
  def recover_failed_create(self, request: dict):
    """Admit one reviewed stateless create successor on the original payment.

    Parameters
    ----------
    request : dict
      Fresh signed create configuration and explicit failed-create recovery approval.

    Returns
    -------
    dict
      Signed deployment admission or error using the ordinary asynchronous create contract.

    Examples
    --------
    >>> response = api.recover_failed_create(signed)  # doctest: +SKIP
    """
    return self._process_pipeline_request(request, is_create=True, recover_create=True)

  @BasePlugin.endpoint(method="post")
  def get_job_repair_preview(self, request: dict):
    """Assess an owner-selected job without sending worker commands or changing custody.

    Parameters
    ----------
    request : dict
      Versioned wallet envelope binding a fresh nonce and job ID. A same-host
      preview binds the original coordinator. A replacement preview binds the network.

    Returns
    -------
    dict
      Reviewable correction or reason the current observation blocks recovery.

    Examples
    --------
    >>> preview = oracle.get_job_repair_preview(request)  # doctest: +SKIP
    """
    response_mode = {}
    try:
      job_id, coordinator = request.get("job_id"), request.get("coordinator")
      replacing = request.get("replace_stateless") is True
      mode = request.get("replacement_mode")
      force_edit = mode == FORCE_EDIT_MODE and replacing
      if force_edit:
        response_mode["replacement_mode"] = FORCE_EDIT_MODE  # A released oracle omits this capability response.
      elif mode is not None:
        raise ValueError("Unsupported replacement preview mode.")
      nonce = request.get("nonce")
      if not isinstance(nonce, str) or not nonce.strip():
        raise ValueError("A nonce is required for the repair preview.")
      if not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", nonce):
        raise ValueError("The repair preview nonce must be a hexadecimal timestamp.")
      if replacing and request.get("network") != self.evm_network:
        raise ValueError("The signed replacement preview must name this network.")
      if (not request.get("EE_HASH") or type(job_id) is not int or job_id <= 0
          or (not replacing and (not isinstance(coordinator, str) or not coordinator))):
        raise ValueError("The repair preview requires a signed job ID and coordinator.")
      _, inputs = self.deeploy_verify_and_get_inputs(request, request_type="get job repair preview")
      owner = self.deeploy_get_auth_result(inputs)[DEEPLOY_KEYS.ESCROW_OWNER]
      if replacing:
        proposal, pipeline = self._stateless_replacement_proposal(
          job_id, owner, **({"force_edit": True} if force_edit else {}),
        )
        observed = self._stateless_replacement_observations(pipeline)
        review = dict(status="reviewable", proposal=proposal, observed_previous_nodes=observed, **response_mode)
        preferred = proposal["coordinator"]
        if preferred == self.bc.address:
          return self._get_response(review)
        if not self._is_repair_relay_oracle(self.bc.address):
          if force_edit:
            raise ValueError("Force edit requires a trusted Deeploy coordinator to confirm support.")
          return self._get_response(review)  # This ingress can route the review but cannot become its executor.
        if not self._is_repair_relay_oracle(preferred):
          return self._replacement_fallback_preview(review)  # A departed historical writer cannot accept a new request.
        # A harmless authenticated reply keeps the original route. Only absence permits a new signed route.
        probe = dict(coordinator=preferred, **response_mode)  # No job or wallet data crosses the presence check.
        return self._queue_job_repair_request(probe, preferred, "stateless_presence", presence=review)
      if coordinator != self.bc.address:
        forwarded = self._forward_job_repair(request, owner, "preview")
        if forwarded is not None:
          return forwarded  # Treat a peer preview exactly like a preview completed on this receiver.
        raise DeploymentConflictError("This receiver is not the original coordinator. Check the pinned repair endpoint.")
      proposal = self._assess_job_repair(job_id, owner, coordinator)[0]
      return self._get_response(dict(status="reviewable", proposal=proposal))
    except ValueError as exc:
      return self._get_response(dict(status="blocked", reason=str(exc), **response_mode))
    except Exception:
      return self._get_response(dict(status="blocked", reason="The current job, license or worker evidence is unavailable.", **response_mode))

  @BasePlugin.endpoint(method="post", forward_accepted_status=True)
  def repair_update_pipeline(self, request: dict):
    """Accept a signed deployment repair using its reviewed coordinator.

    Use the reviewed proposal to admit a same-host repair or
    replace a stateless workload through the coordinator named in that
    proposal.

    Parameters
    ----------
    request : dict
      Versioned fix, placement and ordinary edit under a dedicated wallet signature.

    Returns
    -------
    dict
      Signed HTTP 202 acceptance with an operation ID, or a structured
      admission error. A stale replacement review returns HTTP 409.

    Notes
    -----
    Acceptance is separate from worker readiness and recovery. Poll
    get_deployment_status for the accepted operation's outcome.

    Examples
    --------
    >>> result = oracle.repair_update_pipeline(wallet_request)  # doctest: +SKIP
    """
    return self._process_pipeline_request(request, is_create=False, repair_update=True)

  @BasePlugin.endpoint(method="post")
  def get_deployment_status(self, request: dict):
    """Read authorized deployment progress from this oracle's durable replica."""
    try:
      result = self._deployment_status(request)
      coordinator = self._replacement_status_coordinator(request)
      if (coordinator and coordinator != self.bc.address
          and result.get("status") == "synchronizing" and not result.get("non_admission")):
        return self._forward_replacement_status(request, coordinator)
      return self._get_response(result)
    except DeploymentAuthenticationError as exc:
      return self._get_response({"status_code": 401, "status": "error",
                                 "error": {"code": "AUTHENTICATION_FAILED", "message": str(exc), "retryable": False}})
    except ValueError as exc:
      return self._get_response({"status_code": 400, "status": "error",
                                 "error": {"code": "INVALID_REQUEST", "message": str(exc)}})
    except Exception:
      return self._get_response({"status_code": 503, "status": "synchronizing",
                                 "observation_stale": True, "poll_after_ms": 2000})

  def _deployment_admission_error(self, exc):
    """Return stable mutation errors without exposing protected request data."""
    if isinstance(exc, DeleteScopeUnavailable):
      code, name, message, retryable = 503, "ADMISSION_UNAVAILABLE", str(exc), True
    elif isinstance(exc, DeploymentConflictError):
      code, name, message, retryable = 409, "DEPLOYMENT_CONFLICT", str(exc), False
    elif isinstance(exc, ValueError):
      code, name, message, retryable = 400, "INVALID_DEPLOYMENT_REQUEST", str(exc), False
    else:
      code, name, message, retryable = 503, "ADMISSION_UNAVAILABLE", "Acceptance is uncertain. Retry with the same request_id.", True
    return self._get_response(dict(status_code=code, status="error",
                                  error=dict(code=name, message=message, retryable=retryable)))

  @BasePlugin.endpoint(method="post", forward_accepted_status=True)
  def scale_up_job_workers(self, request: dict = DEEPLOY_SCALE_UP_JOB_WORKERS_REQUEST):
    """Accept a full revision rollout to a larger job placement.

    Validate the paid placement change and keep the prior configuration
    available for restoration if the rollout fails.

    Parameters
    ----------
    request : dict
      Signed request with job_id, request_id, expected_revision and the
      existing node-selection and resource fields for the additional nodes.

    Returns
    -------
    dict
      Signed HTTP 202 acceptance with an operation ID. Invalid requests,
      conflicts and uncertain acceptance use HTTP 400, 409 and 503 respectively.

    Notes
    -----
    Poll get_deployment_status for rollout and recovery. Retry uncertain
    acceptance with the same request ID and input.

    Examples
    --------
    >>> operation_id = oracle.scale_up_job_workers(signed_request)["operation_id"]  # doctest: +SKIP
    """
    return self._process_scale_up_request(request)

  def _process_scale_up_request(self, request, relayed=False):
    """Run an owner-signed scale-up on the coordinator that retains the job's placement history.

    Parameters
    ----------
    request, relayed
      Original wallet request and whether it has already crossed the authenticated peer relay.

    Returns
    -------
    dict or PostponedRequest
      Accepted operation, admission result or pending reply from the signed writer.

    Examples
    --------
    >>> oracle._process_scale_up_request(wallet_request)  # doctest: +SKIP
    """
    try:
      self.__ensure_eth_balance()
      _, inputs = self.deeploy_verify_and_get_inputs(request, request_type="scale up workers")
      auth = self.deeploy_get_auth_result(inputs)
      owner = auth[DEEPLOY_KEYS.ESCROW_OWNER]
      existing = self._find_request_operation(request, owner, "update")
      if existing:
        return self._accepted_operation_response(existing)
      pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(inputs.get(DEEPLOY_KEYS.JOB_ID)))
      if isinstance(pointer, dict):
        writer = self._published_placement_writer(inputs.get(DEEPLOY_KEYS.JOB_ID), pointer)
        if writer != self.bc.address:
          if relayed or not self._is_repair_relay_oracle(writer):
            return self._repair_relay_unavailable("scale")
          return self._queue_job_repair_request(request, writer, "scale")
      elif relayed:
        return self._repair_relay_unavailable("scale")
      if not self.deeploy_check_payment_and_job_owner(inputs, owner, is_create=False, debug=False):
        raise ValueError("The job is not paid or the request is not from its owner.")
      new_nodes = self._check_nodes_availability(inputs)
      return self._admit_scale_up_operation(request, auth, new_nodes)
    except Exception as exc:
      return self._deployment_admission_error(exc)

  @BasePlugin.endpoint(method="post", forward_accepted_status=True)
  def delete_pipeline(self, request: dict = DEEPLOY_DELETE_REQUEST):
    """Accept an authenticated request to stop and delete one complete job.

    The coordinator runs retirement independently of the HTTP request.
    It removes published configuration and credentials only after every
    worker in the saved placement confirms shutdown.

    Parameters
    ----------
    request : dict
      Signed request with job_id, request_id and expected_revision. An
      optional app_id must match the job. If supplied, target_nodes must
      contain the full saved placement.

    Returns
    -------
    dict
      A signed accepted result with HTTP 202 and an operation ID to poll
      through get_deployment_status. The HTTP error path returns 400 for
      invalid input, 409 for conflicting work or request ID reuse, and 503
      if acceptance is uncertain. For a 503, retry with the same request ID
      and input.

    Notes
    -----
    The accepted response describes admission. Terminal success or failure
    is available through the status lookup.

    Examples
    --------
    >>> plugin.delete_pipeline(signed_delete_request)["status"]  # doctest: +SKIP
    'accepted'
    """
    try:
      _, inputs = self.deeploy_verify_and_get_inputs(request, request_type="delete pipeline")
      auth = self.deeploy_get_auth_result(inputs)
      return self._admit_delete_operation(request, auth)
    except Exception as exc:
      return self._deployment_admission_error(exc)


  @BasePlugin.endpoint(method="post")
  def send_instance_command(self, 
    request: dict = DEEPLOY_INSTANCE_COMMAND_REQUEST
  ):
    """
    Sends a command to a given app instance on target node(s).
    
    IMPORTANT: This generic command does not make any discovery of the nodes, plugin or instances tied to the given app_id.
    It is the responsibility of the caller to provide the correct target_nodes, instance_id and plugin_signature. 

    Parameters
    ----------
    request: dict containing next keys:
      app_id : str
      target_nodes : list[str]
      plugin_signature : str
      instance_id : str
      instance_command : any
      nonce : str
      EE_ETH_SIGN : str
      EE_ETH_SENDER : str
    Returns
    -------
    dict
        A dictionary with the result of the operation
    """
    try:
      self.__ensure_eth_balance()
      self.Pd(f"Called Deeploy send_instance_command endpoint")
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="send instance command")
      auth_result = self.deeploy_get_auth_result(inputs)
      self._assert_no_active_deployment(inputs.get(DEEPLOY_KEYS.JOB_ID), inputs.get(DEEPLOY_KEYS.APP_ID))

      # Validate the request fields.
      self._validate_send_instance_command_request(inputs)

      self.send_instance_command_to_nodes(inputs, owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER])

      result = {
        DEEPLOY_KEYS.REQUEST : {
          DEEPLOY_KEYS.STATUS : DEEPLOY_STATUS.COMMAND_DELIVERED,
          DEEPLOY_KEYS.APP_ID : inputs.app_id,
          DEEPLOY_KEYS.TARGET_NODES : inputs.target_nodes,
        },
        DEEPLOY_KEYS.AUTH : auth_result,
      }

    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry
    
    response = self._get_response({
      **result
    })
    return response
  

  @BasePlugin.endpoint(method="post")
  def send_app_command(self, 
    request: dict = DEEPLOY_APP_COMMAND_REQUEST
  ):
    """
    Sends a command to a given app on all its target node(s).
    
    IMPORTANT: This function will discover the plugin instances and the nodes where the app is running.

    Parameters
    ----------
    request: dict with keys below:
      app_id : str
      job_id: int
        app_id and job_id are interchangeable identifiers of job / pipeline
      instance_command : any
      nonce : str
      EE_ETH_SIGN : str
      EE_ETH_SENDER : str
    Returns
    -------
    dict
        A dictionary with the result of the operation
    """
    try:
      self.__ensure_eth_balance()
      self.Pd(f"Called Deeploy send_app_command endpoint")
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="send app command")
      auth_result = self.deeploy_get_auth_result(inputs)
      self._assert_no_active_deployment(inputs.get(DEEPLOY_KEYS.JOB_ID), inputs.get(DEEPLOY_KEYS.APP_ID))

      # Validate the request fields.
      self._validate_send_app_command_request(inputs)

      discovered_pipelines = self.discover_and_send_instance_command(inputs, owner=auth_result[DEEPLOY_KEYS.ESCROW_OWNER])
      targets = []
      for discovered_pipeline in discovered_pipelines:
        targets.append([discovered_pipeline[DEEPLOY_PLUGIN_DATA.NODE],
                        discovered_pipeline[DEEPLOY_PLUGIN_DATA.APP_ID],
                        discovered_pipeline[DEEPLOY_PLUGIN_DATA.PLUGIN_SIGNATURE],
                        discovered_pipeline[DEEPLOY_PLUGIN_DATA.INSTANCE_ID]])
      job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)
      app_id = inputs.get(DEEPLOY_KEYS.APP_ID, None)

      request_payload = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.COMMAND_DELIVERED,
      }

      # Prefer JOB_ID if both are present; otherwise use APP_ID; add nothing if neither.
      if job_id is not None:
        request_payload[DEEPLOY_KEYS.JOB_ID] = job_id
      elif app_id is not None:
        request_payload[DEEPLOY_KEYS.APP_ID] = app_id

      result = {
        DEEPLOY_KEYS.REQUEST: request_payload,
        DEEPLOY_KEYS.TARGETS: targets,
        DEEPLOY_KEYS.AUTH: auth_result,
      }

    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry
    
    response = self._get_response({
      **result
    })
    return response

  @BasePlugin.endpoint(method="post")
  def get_oracle_job_details(
    self, 
    request: dict = DEEPLOY_GET_ORACLE_JOB_DETAILS_REQUEST
  ):
    """
    Get the details of a job by its job ID.
    This endpoint is restricted to oracles only.
    
    Parameters
    ----------
    request: dict containing next fields:
      job_id : int
        The job ID to retrieve details for
      nonce : str
      EE_ETH_SIGN : str
      EE_ETH_SENDER : str (must be an oracle)

    Returns
    -------
    dict
        A dictionary containing the job details
    """
    try:
      sender, inputs = self.deeploy_verify_and_get_inputs(
        request,
        require_sender_is_oracle=True,
        no_hash=False,
        request_type="get oracle job details",
      )
      job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)
      if not job_id:
        msg = f"{DEEPLOY_ERRORS.REQUEST11}: Job ID is required."
        raise ValueError(msg)
      
      apps = self._get_online_apps(job_id=job_id)
      found_app = None
      found_app_alias = None
      for node, app in apps.items():
        for pipeline_name, details in app.items():
          found_app = details
          found_app_alias = pipeline_name
          break
      if not found_app:
        msg = f"{DEEPLOY_ERRORS.REQUEST12}: Job with ID {job_id} not found."
        raise ValueError(msg)

      bc_job_details = self.bc.get_job_details(job_id=job_id)
      result = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS,
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.PROJECT_NAME: found_app.get(NetMonCt.DEEPLOY_SPECS, {}).get(DEEPLOY_KEYS.PROJECT_NAME, None),
        'job_name': found_app_alias,
        'job_type': bc_job_details.get("jobType")
      }
    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry
    response = self._get_response({
      **result
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /get_r1fs_job_pipeline
  def get_r1fs_job_pipeline(
    self,
    request: dict = DEEPLOY_GET_R1FS_JOB_PIPELINE_REQUEST
  ):
    """
    Get the stored pipeline payload for a single job ID directly from R1FS/CSTORE.

    Parameters
    ----------
    request: dict containing next fields:
      job_id : int
      nonce : str
      EE_ETH_SIGN : str
      EE_ETH_SENDER : str

    Returns
    -------
    dict
        A dictionary with the stored pipeline payload from R1FS.
    """
    try:
      sender, inputs = self.deeploy_verify_and_get_inputs(request, request_type="get r1fs job pipeline")
      auth_result = self.deeploy_get_auth_result(inputs)
      job_id = inputs.get(DEEPLOY_KEYS.JOB_ID, None)

      if not job_id:
        msg = f"{DEEPLOY_ERRORS.REQUEST11}: Job ID is required."
        raise ValueError(msg)

      pipeline = self.get_job_pipeline_from_cstore(job_id)
      if pipeline is None:
        msg = f"{DEEPLOY_ERRORS.REQUEST12}: Pipeline payload for job {job_id} could not be loaded."
        raise ValueError(msg)

      pipeline_owner = pipeline.get("OWNER", None)
      request_owner = auth_result.get(DEEPLOY_KEYS.ESCROW_OWNER)
      if pipeline_owner != request_owner:
        msg = (
          f"{DEEPLOY_ERRORS.REQUEST13}: Job {job_id} does not belong to requesting owner "
          f"'{request_owner}'."
        )
        raise ValueError(msg)

      result = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS,
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.PIPELINE: pipeline,
        DEEPLOY_KEYS.AUTH: auth_result,
        RUNNER_SECURITY_REQUEST_VERSION_KEY: RUNNER_SECURITY_VERSION,
        APP_CONTROL_REQUEST_VERSION_KEY: APP_CONTROL_VERSION,
      }
    except Exception as e:
      result = self.__handle_error(e, request)
    #endtry

    response = self._get_response({
      **result
    })
    return response

  @BasePlugin.endpoint(method="post")
  # /reveal_job_secrets
  def reveal_job_secrets(self, request: dict = None):
    """Return a transient resolved view of the current persisted pipeline."""
    if request is None:
      request = {}
    try:
      _, inputs = self.deeploy_verify_and_get_inputs(
        request,
        request_type="reveal job secrets",
      )
      auth_result = self.deeploy_get_auth_result(inputs)
      job_id, pipeline_cid, pipeline = self._validate_job_secret_reveal_access(
        inputs=inputs,
        auth_result=auth_result,
      )
      job_secrets = self._request_dauth_job_secret_reveal(
        wallet_request=request,
        job_id=job_id,
        pipeline_cid=pipeline_cid,
      )
      resolved_pipeline = self._resolve_dauth_job_secrets_for_reveal(
        pipeline=pipeline,
        job_secrets=job_secrets,
      )
      final_job_id, final_pipeline_cid, _ = self._validate_job_secret_reveal_access(
        inputs=inputs,
        auth_result=auth_result,
      )
      if final_job_id != job_id or final_pipeline_cid != pipeline_cid:
        raise ValueError("Persisted pipeline changed while revealing job secrets.")
      result = {
        DEEPLOY_KEYS.STATUS: DEEPLOY_STATUS.SUCCESS,
        DEEPLOY_KEYS.JOB_ID: job_id,
        DEEPLOY_KEYS.PIPELINE: resolved_pipeline,
        DEEPLOY_KEYS.AUTH: auth_result,
      }
    except Exception as exc:
      result = self.__handle_error(exc, request)
    return self._get_response(result)

  def is_deeploy_warmed_up(self):
    return (self.time() - self.__warmup_start_time) > self.cfg_warmup_delay

  def process(self):
    """
    The end of each plugin lap: admit the jobs of relinked nodes and log every oracle's request trace.

    Nothing runs before ``WARMUP_DELAY`` seconds have passed since ``on_init``. After that each lap moves the
    jobs of relinked nodes (an error there is logged in red and the lap goes on) and, every
    ``REQUESTS_LOG_INTERVAL`` seconds, logs the request traces of all oracles from the local replica.

    Returns
    -------
    None

    Notes
    -----
    The trace itself is not written here any more: ``on_request_monitor_tick`` writes it, also before
    ``WARMUP_DELAY`` has passed.

    Examples
    --------
    >>> plugin.process()   # called by the plugin loop after the lap's queued requests
    """
    self._process_job_repair_relay()  # Process peer replies before ordinary warmup-gated maintenance.
    if not self.is_deeploy_warmed_up():
      return

    try:
      self._maybe_admit_node_relinks()
    except Exception as e:
      self.P(f"Error moving jobs from relinked nodes: {e}", color='r')

    # Only the periodic log of every oracle's trace is left on the plugin thread: the trace is written from
    # on_request_monitor_tick, where an endpoint that hangs cannot hold it back.
    self._maybe_log_tracked_requests()
    return
