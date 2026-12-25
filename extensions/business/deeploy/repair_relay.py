"""Forward signed Deeploy repairs to the oracle that owns the blocked deployment."""

import json
import time
from itertools import chain
from uuid import uuid4

from naeural_core.utils.fastapi_utils import PostponedRequest

from .deployment_operations import FORCE_EDIT_MODE, StaleReplacementReviewError
from .job_repair import force_edit_runtime_supported
from .r1db_tunnel_rotation import R1DB_TUNNEL_ROTATION


_RELAY_KEY = "DEEPLOY_REPAIR_RELAY_V1"
_RELAY_TIMEOUT = 45
_RELAY_PRESENCE_TIMEOUT = 8
_RELAY_MAX_PENDING = 32
_RELAY_MAX_PENDING_STATUS = 4
_RELAY_MAX_PER_TICK = 32
_RELAY_MAX_BACKLOG = 64
_RELAY_REQUEST_BYTES = 256 * 1024


class _RepairRelayMixin:
  """Deliver a repair and its reply over the existing encrypted admin listener."""

  def _forward_job_repair(self, request, owner, method):
    # These entry points have already checked the signed wallet request and escrow.
    proposal = request["repair"]["proposal"] if method == "update" else request
    coordinator = proposal.get("coordinator")
    parent_id = (proposal.get("parent") or {}).get("operation_id") if method == "update" else None
    replacing = method == "update" and (request["repair"].get("force_edit") is True
                                        or request["repair"].get("replace_stateless") is True)
    if not isinstance(coordinator, str) or (method == "update" and not replacing and not isinstance(parent_id, str)):
      return None
    if not self._is_repair_relay_oracle(coordinator):
      return None  # Only a currently registered coordinator can receive the signed wallet envelope.
    if replacing:
      # The wallet pins the executor. Only that oracle can validate and admit the current replacement.
      return self._queue_job_repair_request(request, coordinator, method)
    records = self._operation_records(job_id=request["job_id"])
    # A signed operation determines the destination. Retried updates can name a parent already superseded.
    matches = [record for record in records.values()
               if record["coordinator"] == coordinator and str(record["job_id"]) == str(request["job_id"])
               and record["owner"].lower() == owner.lower() and record.get("mutation") == "node_relink"
               and (record["operation_id"] == parent_id if method == "update"
                    else record["phase"] == "retiring_previous")]
    if len(matches) != 1:
      return self._repair_relay_unavailable(method)  # A missing replica is not a confirmed rejection.
    return self._queue_job_repair_request(request, coordinator, method)

  def _forward_failed_create(self, request, owner, proposal, source_id, method):
    """Route recovery only to the authenticated coordinator of the signed source.

    Parameters
    ----------
    request, proposal : dict
      Original signed wallet envelope and its routing scope.
    owner, source_id, method : str
      Authenticated owner, source operation and selected relay action.

    Returns
    -------
    object
      Postponed response or a bounded unavailable result.

    Examples
    --------
    >>> result = api._forward_failed_create(req, owner, scope, source_id, "paid_preview")  # doctest: +SKIP
    """
    coordinator = proposal.get("coordinator")
    record = self._operation_records(job_id=request["job_id"]).get(source_id) or {}
    if (record.get("coordinator") != coordinator or record.get("kind") != "create"
        or record.get("job_id") != request["job_id"] or str(record.get("owner", "")).lower() != owner.lower()
        or not self._is_repair_relay_oracle(coordinator)):
      return self._repair_relay_unavailable(method)
    return self._queue_job_repair_request(request, coordinator, method)

  def _forward_replacement_status(self, request, coordinator):
    if not self._is_repair_relay_oracle(coordinator):
      return self._repair_relay_unavailable("status")
    # Forward the authenticated read envelope and selectors only. The coordinator rechecks escrow access.
    fields = ("nonce", "EE_ETH_SIGN", "EE_ETH_SENDER", "job_id", "request_id", "kind", "replacement_coordinator")
    return self._queue_job_repair_request({key: request[key] for key in fields}, coordinator, "status")

  def _queue_job_repair_request(self, request, coordinator, method, *, presence=None):
    if len(json.dumps(request, ensure_ascii=False).encode()) > _RELAY_REQUEST_BYTES:
      raise ValueError("The signed repair is too large to forward.")
    # Never cache a wallet payload or credentials in the relay's pending state.
    now = time.monotonic()
    for relay_id, pending in list(self._repair_relay_pending.items()):
      if pending.get("retain_until", pending["deadline"]) <= now:
        del self._repair_relay_pending[relay_id]
    if len(self._repair_relay_pending) >= _RELAY_MAX_PENDING:
      return self._repair_relay_unavailable(method, presence=presence)
    if (method == "status" and sum(item.get("method") == "status" for item in self._repair_relay_pending.values())
        >= _RELAY_MAX_PENDING_STATUS):
      return self._repair_relay_unavailable(method)  # Keep most relay slots available for mutations.
    relay_id = uuid4().hex
    probing = method in ("stateless_presence", "stateless_admission_presence")
    timeout = _RELAY_PRESENCE_TIMEOUT if probing else min(_RELAY_TIMEOUT, 10) if method == "status" else _RELAY_TIMEOUT
    self._repair_relay_pending[relay_id] = {"coordinator": coordinator, "deadline": now + timeout, "method": method}
    if presence is not None:
      self._repair_relay_pending[relay_id]["retain_until"] = now + timeout + 30
    try:
      self.send_encrypted_payload(node_addr=coordinator, **{_RELAY_KEY: {
        # Released peers immediately answer an existing preview probe that carries no wallet or job data.
        "id": relay_id, "method": "preview" if probing else method,
        "valid_until": int(self.time()) + timeout, "request": request,
      }})
    except Exception:
      self._repair_relay_pending.pop(relay_id, None)  # A send failure may occur after enqueueing.
      return self._repair_relay_unavailable(method, presence=presence)
    kwargs = dict(relay_id=relay_id, method=method)
    if presence is not None:
      kwargs["presence"] = presence  # Only public reviewed scope, never a wallet envelope, is retained locally.
    return self.create_postponed_request(self._wait_job_repair_reply, kwargs)

  def _repair_relay_unavailable(self, method, *, presence=None):
    if method in ("preview", "paid_preview", "stateless_presence"):
      result = {"status": "blocked", "reason": "The repair coordinator did not respond. Try Review repair again."}
      if (presence or {}).get("replacement_mode") == FORCE_EDIT_MODE:
        result["replacement_mode"] = FORCE_EDIT_MODE
      return self._get_response(result)
    if method in ("placement", "scale"):
      return self._get_response({"status_code": 503, "status": "error", "error": {
        "code": "ADMISSION_UNAVAILABLE", "message": "The job coordinator could not confirm the placement update. Retry with the same request_id.",
        "retryable": True,
      }})
    if method == "delete":
      return self._get_response({"status_code": 503, "status": "error", "error": {
        "code": "ADMISSION_UNAVAILABLE", "message": "The job coordinator could not confirm deletion. Retry with the same request_id.",
        "retryable": True,
      }})
    if method == "status":
      return self._get_response({"status_code": 503, "status": "synchronizing", "poll_after_ms": 2000})
    # The client treats a retryable 503 as uncertain and keeps the original signed request ID.
    return self._get_response({"status_code": 503, "status": "error", "error": {
      "code": "ADMISSION_UNAVAILABLE", "message": "Repair acceptance is uncertain. Retry with the same request_id.",
      "retryable": True,
    }})

  def _wait_job_repair_reply(self, relay_id, method, presence=None):
    # Postpone on the FastAPI loop so other HTTP requests and incoming peer messages can advance.
    pending = self._repair_relay_pending.get(relay_id)
    if pending is None:
      return self._repair_relay_unavailable(method, presence=presence)  # Missing local state supplies no peer evidence.
    if presence is not None and "result" in pending:
      del self._repair_relay_pending[relay_id]
      if presence.get("replacement_mode") == FORCE_EDIT_MODE and pending["result"].get("replacement_mode") != FORCE_EDIT_MODE:
        return self._get_response({"status": "blocked", "replacement_mode": FORCE_EDIT_MODE,
                                   "reason": "The current Deeploy coordinator needs an upgrade to support Force edit."})
      if (presence.get("proposal", {}).get(R1DB_TUNNEL_ROTATION) is True
          and pending["result"].get(R1DB_TUNNEL_ROTATION) is not True):
        proposal = dict(presence["proposal"])  # Only the reachable executor can advertise its capabilities.
        proposal.pop(R1DB_TUNNEL_ROTATION)
        return self._get_response(dict(presence, proposal=proposal))
      return self._get_response(presence)  # A verified timely reply remains evidence after the solver's deadline.
    if pending["deadline"] <= time.monotonic():
      self._repair_relay_pending.pop(relay_id, None)
      return self._replacement_fallback_preview(presence) if presence is not None else self._repair_relay_unavailable(method)
    if "result" in pending:
      del self._repair_relay_pending[relay_id]
      return self._get_response(presence) if presence is not None else pending["result"]
    kwargs = dict(relay_id=relay_id, method=method)
    if presence is not None:
      kwargs["presence"] = presence
    return self.create_postponed_request(self._wait_job_repair_reply, kwargs)

  def _check_stateless_fallback_presence(self, request, coordinator, probe_id=None):
    """Refresh the previous oracle's reachability before the first fallback admission.

    Parameters
    ----------
    request, coordinator
      Authenticated signed update and its recomputed preferred oracle.
    probe_id : str or None
      The live continuation's probe, eligible for consumption once it finishes.

    Returns
    -------
    object or None
      A bounded postponed reply while a check runs, or permission to continue the signed request.

    Examples
    --------
    >>> api._check_stateless_fallback_presence(request, 'old')  # doctest: +SKIP
    """
    if not self._is_repair_relay_oracle(coordinator):
      return None  # The historical oracle is absent from the trusted EVM registry.
    key = (coordinator, request["EE_HASH"])
    now = time.monotonic()
    probes = getattr(self, "_stateless_admission_probes", {})
    probes = {scope: probe for scope, probe in probes.items() if probe["expires"] > now}
    self._stateless_admission_probes = probes
    probe = probes.get(key)
    if probe and probe["id"] == probe_id and (probe.get("answered") or probe["deadline"] <= now):
      # Consume only the live continuation's completed probe. A distinct retry needs a new check.
      del probes[key]
      self._repair_relay_pending.pop(probe_id, None)
      if probe.get("answered"):
        raise StaleReplacementReviewError("The previous coordinator is available. Review replacement again.")
      return None  # The registered original failed to answer this attempt's probe.
    if not probe or probe["deadline"] <= now:
      if not probe and len(probes) >= _RELAY_MAX_PENDING:
        return self._repair_relay_unavailable("update")
      if probe:
        del probes[key]  # The expired check stays superseded even if starting its replacement fails.
        self._repair_relay_pending.pop(probe["id"], None)  # This new attempt supersedes the earlier check.
      queued = self._queue_job_repair_request({"coordinator": coordinator}, coordinator, "stateless_admission_presence")
      if not isinstance(queued, PostponedRequest):
        return self._repair_relay_unavailable("update")  # Local queue or transport failure is inconclusive.
      relay_id = queued.get_method_kwargs()["relay_id"]
      pending = self._repair_relay_pending[relay_id]
      pending["admission_probe"] = key
      pending["retain_until"] = pending["deadline"] + 30
      probe = dict(id=relay_id, deadline=pending["deadline"], expires=pending["retain_until"])
      probes[key] = probe
    # The original wallet data stays in the existing postponed HTTP request only.
    return self.create_postponed_request(self._wait_stateless_fallback_presence, dict(request=request, key=key, probe_id=probe["id"]))

  def _wait_stateless_fallback_presence(self, request, key, probe_id):
    # Revalidate the exact original signed envelope once the probe reaches an outcome.
    probe = getattr(self, "_stateless_admission_probes", {}).get(key)
    if not probe or probe["id"] != probe_id or probe.get("answered") or probe["deadline"] <= time.monotonic():
      return self._process_pipeline_request(request, is_create=False, repair_update=True, stateless_presence=(key[0], probe_id))
    return self.create_postponed_request(self._wait_stateless_fallback_presence, dict(request=request, key=key, probe_id=probe_id))

  def _process_job_repair_relay(self):
    fields = self.const.PAYLOAD_DATA  # Use the actual Core wire keys, including EE_DEST.
    backlog = getattr(self, "_repair_relay_backlog", ())
    inputs = self.dataapi_struct_datas(as_list=True)
    registered = None
    handled = 0
    overflow = []
    for payload in chain(backlog, inputs):
      if not isinstance(payload, dict) or payload.get(fields.EE_IS_ENCRYPTED) is not True:
        continue
      path = payload.get(fields.EE_PAYLOAD_PATH)
      if not isinstance(path, list) or len(path) != 4 or str(path[2]).upper() != "DEEPLOY_MANAGER_API":
        continue
      ciphertext = payload.get(fields.EE_ENCRYPTED_DATA)
      if (payload.get(fields.EE_DESTINATION) != self.bc.address or not isinstance(ciphertext, str)
          or len(ciphertext) > 2 * _RELAY_REQUEST_BYTES):
        continue
      if registered is None:
        try:
          registered = {address.lower() for address in self.bc.get_eth_oracles()}
        except Exception:
          self.P("Could not authenticate Deeploy repair relay peers.", color="y")
          return  # Keep authenticated overflow and retry it when authority is available.
      try:
        if not self._is_repair_relay_oracle(payload.get(fields.EE_SENDER), registered):
          continue
        if not self.bc.verify(payload, return_full_info=True).valid:
          continue
        # Only authenticated traffic may use the dispatch budget or the bounded overflow buffer.
        if handled >= _RELAY_MAX_PER_TICK:
          if len(overflow) < _RELAY_MAX_BACKLOG:
            overflow.append(payload)
          continue
        handled += 1
        self._handle_job_repair_peer(payload, registered=registered, authenticated=True)
      except Exception:
        # Never log incoming payloads, decrypted data, or exception text that could echo them.
        self.P("Could not process a Deeploy repair relay message.", color="y")
    self._repair_relay_backlog = overflow
    self._advance_deferred_repair_replies()

  def _advance_deferred_repair_replies(self):
    # A peer's admitted update can await the same bounded presence check as a direct HTTP request.
    waiting = getattr(self, "_deferred_repair_replies", {})
    for (sender, relay_id), (expires, pending) in list(waiting.items()):
      key = (sender, relay_id)
      if self.time() >= expires:
        del waiting[key]
        continue
      try:
        result = pending.get_solver_method()(**pending.get_method_kwargs())
        if isinstance(result, PostponedRequest):
          waiting[key] = (expires, result)
          continue
        del waiting[key]
        self.send_encrypted_payload(node_addr=sender, **{_RELAY_KEY: {"id": relay_id, "method": "reply", "result": result}})
      except Exception:
        waiting.pop(key, None)  # Keep the error out of logs because the request can carry protected inputs.

  def _is_repair_relay_oracle(self, node, registered=None):
    # Resolve the address directly from its public key, independently of the local heartbeat roster.
    if not isinstance(node, str):
      return False
    try:
      eth_address = self.bc.node_address_to_eth_address(node).lower()
      roster = registered if registered is not None else {address.lower() for address in self.bc.get_eth_oracles()}
      return eth_address in roster
    except (AttributeError, TypeError, ValueError):
      return False

  def _handle_job_repair_peer(self, payload, registered=None, authenticated=False):
    sender = payload.get(self.const.PAYLOAD_DATA.EE_SENDER)
    if not authenticated and (
      not self._is_repair_relay_oracle(sender, registered) or not self.bc.verify(payload, return_full_info=True).valid
    ):
      return
    message = self.receive_and_decrypt_payload(payload).get(_RELAY_KEY)
    if not isinstance(message, dict) or not isinstance(message.get("id"), str) or len(message["id"]) != 32:
      return
    relay_id, method = message["id"], message.get("method")
    if method == "reply":
      pending = self._repair_relay_pending.get(relay_id)
      result = message.get("result")
      cutoff = (pending.get("retain_until", pending["deadline"]) if pending.get("admission_probe") else pending["deadline"]) if pending else 0
      if (pending and pending["coordinator"] == sender and cutoff > time.monotonic()
          and "result" not in pending and isinstance(result, dict)):
        pending["result"] = result  # Preserve the original coordinator's signed API response.
        probe = getattr(self, "_stateless_admission_probes", {}).get(pending.get("admission_probe"))
        if probe is not None and probe["id"] == relay_id:
          probe["answered"] = True  # A signed timely reply wins even if the HTTP callback runs later.
      return
    valid_until, request = message.get("valid_until"), message.get("request")
    if type(valid_until) is not int or not 0 < valid_until - self.time() <= 2 * _RELAY_TIMEOUT or not isinstance(request, dict):
      return
    # Accept only requests naming this receiver. The local public handlers reverify the wallet and job authorization.
    if method == "preview" and request.get("coordinator") == self.bc.address:
      if request == {"coordinator": self.bc.address, "replacement_mode": FORCE_EDIT_MODE}:
        # An authenticated presence probe only attests runtime capability. It never authorizes or previews any job.
        result = {"replacement_mode": FORCE_EDIT_MODE, R1DB_TUNNEL_ROTATION: True} if force_edit_runtime_supported() else {"status": "blocked"}
      else:
        result = self.get_job_repair_preview(request)
    elif method == "paid_preview" and request.get("coordinator") == self.bc.address:
      result = self.get_failed_create_recovery_preview(request)
    elif method == "paid_recover" and ((request.get("repair") or {}).get("proposal") or {}).get("coordinator") == self.bc.address:
      result = self.recover_failed_create(request)
    elif method == "scale":
      result = self._process_scale_up_request(request, relayed=True)  # Recheck the distinct scale-up wallet domain.
    elif method == "placement":
      # Preserve the original wallet body and its ordinary update domain. The receiver rechecks the signed writer.
      result = self._process_pipeline_request(request, is_create=False, relayed_placement=True)
    elif method == "delete":
      # Verify the original wallet body again at this job's writer. Prevent relay loops on lagging peers.
      try:
        _, inputs = self.deeploy_verify_and_get_inputs(request, request_type="delete pipeline")
        result = self._admit_delete_operation(request, self.deeploy_get_auth_result(inputs), relayed=True)
      except Exception as exc:
        result = self._deployment_admission_error(exc)
    elif method == "paid_retry":
      # The current local source must still name this coordinator before relaying a legacy signed create.
      latest = max(self._operation_records(job_id=request.get("job_id")).values(),
                   key=lambda op: op["target_revision"], default={})
      if latest.get("coordinator") != self.bc.address or latest.get("kind") != "create":
        return
      result = self.create_pipeline(request)
    elif method == "status" and request.get("replacement_coordinator") == self.bc.address:
      # This exact receiver is the coordinator, so its public handler cannot forward the lookup again.
      result = self.get_deployment_status(request)
    elif method == "update" and isinstance(request.get("repair"), dict):
      proposal = request["repair"].get("proposal")
      if not isinstance(proposal, dict) or proposal.get("coordinator") != self.bc.address:
        return
      result = self.repair_update_pipeline(request)
    else:
      return
    if method == "update" and isinstance(result, PostponedRequest):
      waiting = getattr(self, "_deferred_repair_replies", {})
      if len(waiting) < _RELAY_MAX_PENDING:
        waiting[sender, relay_id] = (valid_until, result)
        self._deferred_repair_replies = waiting
        return
      result = self._repair_relay_unavailable(method)
    self.send_encrypted_payload(node_addr=sender, **{_RELAY_KEY: {"id": relay_id, "method": "reply", "result": result}})
