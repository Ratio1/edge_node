"""dAuth custody for the receiving coordinator's existing deployment lifecycle."""
import copy
import base64
import hashlib
import re

from .dauth_registry import dauth_registry_write_kwargs
from .repair_tunnel import reconcile_restore_tunnel
from extensions.business.deeploy.deployment_operations import (
  BLOCKED_OPERATION_ENDED, check_replacement_placement, check_unconfirmed_stateless_worker, deployment_operation_phase, handoff_retirement, outstanding_handoffs, tracks_placement_handoff, required_instances, ReplacementPlacementMismatch,
  fallback_prior_publication, force_edit_replica_layout, _matches_history_publication, permits_current_placement_edit,
  conflicts_with_ordinary_placement, matches_placement_publication, only_previous_placement_stops,
  canonical_delete_covers_retirement, failed_force_delete_writer,
  ended_before_placement_start, placement_restore_can_pass, restored_placement_settlements, uses_placement_publication,
  CURRENT_PLACEMENT_EDIT_PHASE,
  INDEPENDENT_PLACEMENT_PHASE,
  SIGNATURE_KEYS, FORCE_EDIT_MODE, STATELESS_REPLACEMENT, STATELESS_MUTATIONS, REVIEWED_HANDOFF_MUTATIONS, FAILED_CREATE_REPLACEMENT, RESOURCE_REDISTRIBUTION,
)
from extensions.business.deeploy.failed_create_recovery import check_failed_source, source_components
from extensions.business.deeploy.relink_placement import relink_configs, relink_pipeline
# Use the same key selection and signed-copy marker as the deployment coordinator.
from extensions.business.deeploy import r1fs_documents
from extensions.business.deeploy.r1db_tunnel_rotation import (
  R1DB_TUNNEL_ROTATION, R1DB_TUNNEL_ROTATION_PHASE, R1DB_TUNNEL_ROTATIONS, R1DB_TUNNELS_DISCONNECTED,
  R1DB_TUNNEL_GUARDED_PHASE, R1DB_TUNNEL_WRITE_INTENT,
  R1DB_TUNNEL_FINGERPRINTS, R1DB_SCOPED_PIPELINES, moved_r1db_tunnels, tunnel_token_secret,
  failed_r1db_tunnel_fences, require_r1db_fence_coverage, saved_r1db_tunnel_slots,
)
from extensions.utils.per_node_config import CANONICAL_PER_NODE_CONFIG_KEY


REVISIONS = "DAUTH_JOB_SECRET_REVISIONS"
CURRENT = "DAUTH_JOB_SECRETS"
POINTERS = "DEEPLOY_DEPLOYED_JOBS"
AUTH_FIELDS = SIGNATURE_KEYS | {"EE_ETH_SENDER", "EE_ETH_SIGN"}
STATELESS_FALLBACK_PHASE = "stateless_fallback_v1_"
R1DB_STAGED_PIPELINES = "r1db_rotation_pipelines"
R1DB_ROTATION_STAGE = "r1db_rotation_stage"


class PublicationArtifactUnavailable(RuntimeError):
  """The exact pending publication could not be read before any custody write."""


def _ended_update_before_rollout(operation):
  """Identify a signed queued update that ended before deployment.

  Parameters
  ----------
  operation : dict
    Authenticated operation snapshot.

  Returns
  -------
  bool
    Whether the operation ended at the prior-handoff barrier.

  Examples
  --------
  >>> _ended_update_before_rollout({"kind": "create"})
  False
  """
  return (operation.get("kind") == "update" and operation.get("mutation") not in REVIEWED_HANDOFF_MUTATIONS
          and operation.get("phase") == "completed" and operation.get("blocked_before_rollout") is True
          and operation.get("blocked_phase") in ("accepted", "retiring_previous") and operation.get("outcome") == "failed"
          and operation.get("recovery") == "blocked" and (operation.get("error") or {}).get("code") == BLOCKED_OPERATION_ENDED)


class DeploymentSecretRecordTooLarge(ValueError):
  """
  The chain store refused a deployment's secret record for its size.

  Raised by ``_prepare_deployment_secret_revisions`` when the write of a secret-revision record, the target copy
  or the restoration copy, ends with the chain store's outcome word ``refused_too_large``. It is a
  ``ValueError``, so it is final like the other refusals of a request: the chain store of every oracle of this
  release has the same size cap, and no retry can store the record.

  Notes
  -----
  The type is its own so that the dAuth endpoint can tell this one refusal from every other failure and name
  it to the caller by a fixed reason code (see ``reconcile_job_secrets``). It carries no text: the endpoint
  reads the type only, and the caller's client words the refusal itself.

  Examples
  --------
  >>> issubclass(DeploymentSecretRecordTooLarge, ValueError)
  True
  """


def _revision_ref(operation, attempt):
  """Derive the immutable custody reference for an attempt.

  The repair namespace also prevents an older dAuth from preparing a child with
  legacy rollback semantics.

  Parameters
  ----------
  operation : dict
    Authenticated coordinator operation.
  attempt : str
    Deploy or restore attempt.

  Returns
  -------
  str
    Operation-scoped secret revision.

  Examples
  --------
  >>> _revision_ref({"operation_id": "op", "mutation": "same_host_repair_v1"}, "restore")
  'op:repair_v1:restore'
  """
  scope = ":repair_v1:" if operation.get("mutation") == "same_host_repair_v1" else ":"
  return operation["operation_id"] + scope + attempt


def _stateless_fallback_grant(operation):
  """Derive the private binding shared by offline preparation, status and commit.

  Parameters
  ----------
  operation : dict
    Current signed caller snapshot.

  Returns
  -------
  dict or None
    The accepted request and exact predecessor/plan, or no offline binding for an ordinary operation.

  Examples
  --------
  >>> _stateless_fallback_grant({}) is None
  True
  """
  if operation.get("stateless_fallback") is True:
    # Keep mutable phase, counters and worker reports outside the immutable custody binding.
    grant = {key: copy.deepcopy(operation.get(key)) for key in (
      "request_id", "request_hash", "plan_cid", "previous_pipeline_cid", "previous_revision",
      "predecessor_pointer_signature", "repair_parent",
    )}
    if operation.get("replacement_mode") == FORCE_EDIT_MODE:
      grant["replacement_mode"] = FORCE_EDIT_MODE  # Older custody records keep their exact serialized shape.
    return grant
  return None


class _DauthDeploymentSecretsMixin:
  """Prepare immutable secrets and publish only at lifecycle finalization."""

  def _deployment_secret_context(self, body, requester):
    """
    Authenticate an operation and its immutable, entirely redacted plan.

    Checks that the deployment operation is signed by the requesting coordinator for
    this network, that its identity (job, operation ID prefix, kind, revisions) is
    well formed, and that the requested action fits the operation's phase and kind.
    It then reads the operation's plan from R1FS and checks that every planned
    configuration matches the operation's placement and identity and carries no
    plaintext secret. Every lifecycle custody action starts here, on the single
    dAuth request thread. The plan fetch has a 10-second timeout and skips
    pinning.

    Parameters
    ----------
    body : dict
      The verified ``reconcile_job_secrets`` request body. Uses ``operation`` (the
      coordinator-signed operation snapshot), ``job_id`` and ``action`` (one of
      "prepare", "status", "commit", "revoke" or "delete").
    requester : str
      The verified node address that signed the request; it must be the
      operation's coordinator and sender.

    Returns
    -------
    tuple
      ``(job_id, operation, plan)``: the normalized job ID (str), the operation
      dict and the plan dict read from ``operation["plan_cid"]``.

    Raises
    ------
    ValueError
      When the operation is missing, unsigned, not from ``requester`` or for another
      network, its identity is malformed, the action does not match its phase or
      kind, or the plan's placement, identity, redaction or secret references are
      invalid.
    RuntimeError
      When the plan cannot be read from R1FS, or a newer signed snapshot of the
      same operation is already held on this node (both retryable).

    Notes
    -----
    A completed non-delete operation can request revocation only when its
    signed snapshot records a failed grace expiry and an abandoned deploy
    revision pending revocation. A blocked terminal first create can request a read of its erased deploy
    grant by including a fresh erasure challenge with status. The normal identity and plan checks apply.

    Examples
    --------
    >>> job_id, operation, plan = self._deployment_secret_context(body, requester)
    >>> job_id, operation["phase"], sorted(plan)  # an update in its prepare phase
    ('42', 'preparing', ['configs', 'previous_configs'])
    """
    operation = body.get("operation")
    if not isinstance(operation, dict):
      raise ValueError("A signed deployment operation is required.")
    if (operation.get("coordinator") != requester or operation.get("EE_SENDER") != requester
        or operation.get("network") != self.evm_network
        or not self.bc.verify(operation, return_full_info=True, log_hash_sign_fails=False).valid):
      raise ValueError("Invalid deployment coordinator authentication.")
    job_id = self._normalize_dauth_job_id(body.get("job_id"))
    operation_id = operation.get("operation_id", "")
    prefix = hashlib.sha256(requester.encode()).hexdigest()[:16] + "-"
    if (str(operation.get("job_id")) != job_id or not operation_id.startswith(prefix)
        or not operation.get("request_hash") or not operation.get("owner")
        or operation.get("kind") not in ("create", "update", "delete")
        or type(operation.get("target_revision")) is not int or operation["target_revision"] < 1
        or (operation["kind"] != "create" and (
          type(operation.get("previous_revision")) is not int
          or not 0 <= operation["previous_revision"] < operation["target_revision"]))):
      raise ValueError("Invalid deployment operation identity.")
    if "stateless_fallback" in operation and (operation.get("mutation") != STATELESS_REPLACEMENT
                                                or operation["stateless_fallback"] is not True):
      raise ValueError("Invalid offline stateless custody operation.")
    if "current_placement_edit" in operation:
      phase = operation.get("phase")
      if (operation["current_placement_edit"] is not True or operation["kind"] != "update"
          or operation.get("mutation") is not None or not isinstance(phase, str)
          or (phase != "completed" and not phase.startswith(CURRENT_PLACEMENT_EDIT_PHASE))):
        raise ValueError("Invalid published placement edit.")
      operation = dict(operation, phase=deployment_operation_phase(operation))  # Keep verification on the original wire snapshot.
    if operation.get("mutation") in (None, "scale_up") and (
        operation.get("predecessor_pointer_signature") or str(operation.get("phase")).startswith(INDEPENDENT_PLACEMENT_PHASE)):
      phase = operation.get("phase")
      signature = operation.get("predecessor_pointer_signature")
      if (operation["kind"] != "update" or not isinstance(signature, str) or not signature
          or not isinstance(phase, str) or (phase != "completed" and not phase.startswith(INDEPENDENT_PLACEMENT_PHASE))
          or not tracks_placement_handoff(operation)):
        raise ValueError("Invalid independent placement update.")
      operation = dict(operation, phase=deployment_operation_phase(operation))  # Verify the original wire snapshot before interpreting it.
    if "replacement_mode" in operation and (operation["replacement_mode"] != FORCE_EDIT_MODE
        or operation.get("mutation") != STATELESS_REPLACEMENT or operation["kind"] != "update"
        or body.get("node_aliases") or body.get("identity_aliases") or body.get("active_attempt") == "restore"):
      raise ValueError("Invalid Force edit custody operation.")
    if operation.get("mutation") in ("same_host_repair_v1", *STATELESS_MUTATIONS, RESOURCE_REDISTRIBUTION):
      if not isinstance(operation.get("phase"), str):
        raise ValueError("Invalid repair custody phase.")
      wire_phase = operation["phase"]
      guarded_rotation = wire_phase.startswith(R1DB_TUNNEL_GUARDED_PHASE)
      rotation_prefix = R1DB_TUNNEL_GUARDED_PHASE if guarded_rotation else R1DB_TUNNEL_ROTATION_PHASE
      rotation_wire = wire_phase.startswith(rotation_prefix)
      if R1DB_TUNNEL_ROTATION in operation and (operation[R1DB_TUNNEL_ROTATION] is not True
          or operation.get("replacement_mode") != FORCE_EDIT_MODE
          or rotation_wire != (deployment_operation_phase(operation) in ("preparing", "accepted", "cleaning_up_preparation"))):
        raise ValueError("Invalid R1DB tunnel rotation custody operation.")
      if guarded_rotation and (operation.get(R1DB_TUNNEL_ROTATION) is not True
                               or type(operation.get(R1DB_TUNNEL_WRITE_INTENT)) is not bool
                               or (body.get("r1db_tunnel_tokens") is not None and operation[R1DB_TUNNEL_WRITE_INTENT] is not True)):
        raise ValueError("Invalid guarded R1DB tunnel rotation custody operation.")
      if rotation_wire:
        wire_phase = wire_phase.removeprefix(rotation_prefix)  # Keep existing authenticated fallback checks.
      if "stateless_fallback" in operation:
        # Older custodians will reject this distinct wire phase before staging a grant.
        fallback_wire = wire_phase.startswith(STATELESS_FALLBACK_PHASE)
        phase = wire_phase.removeprefix(STATELESS_FALLBACK_PHASE)
        if not fallback_wire:
          phase = deployment_operation_phase(operation)  # Keep the existing worker and terminal receipt phase contract.
        if operation["kind"] != "update" or fallback_wire != (phase in ("preparing", "cleaning_up_preparation")):
          raise ValueError("Invalid offline stateless custody phase.")
      else:
        phase = deployment_operation_phase(operation)
      if operation["mutation"] == RESOURCE_REDISTRIBUTION and phase == "completed":
        # A rebalance that exhausts its grace period is stored with plain `completed`, even on older coordinators.
        blocked_phase = operation.get("blocked_phase")
        # A redistribution retains its workers, so each missing worker belongs to both attempts of the signed plan.
        targets, previous = operation.get("nodes"), operation.get("previous_nodes")
        # The signed failure records which retained workers never confirmed the required action.
        missing = operation.get("unconfirmed_nodes")
        # Only the pending failed-grace revoke admitted below may use this terminal representation.
        if (operation["phase"] != "completed" or operation["kind"] != "update" or body.get("action") != "revoke"
            or body.get("active_attempt") is not None or operation.get("recovery") != "blocked"
            or blocked_phase not in ("retiring_previous", "stopping_failed_rollout", "restoring_previous")
            or not isinstance(targets, list) or not isinstance(previous, list) or not isinstance(missing, list)
            or (not missing and not _ended_update_before_rollout(operation))
            or any(node not in targets or node not in previous for node in missing)):
          raise ValueError("Invalid terminal redistribution cleanup.")
      elif phase == "completed":
        # Only the signed abandoned deployment may be revoked after a repair or successor expires.
        blocked = operation.get("blocked_phase")
        scope = (operation.get("dispatched_nodes", operation.get("nodes", [])) if blocked == "stopping_failed_rollout"
                 else operation.get("previous_nodes", []))
        missing = operation.get("unconfirmed_nodes")
        if (operation["phase"] != "completed" or body.get("action") != "revoke" or body.get("active_attempt") is not None
            or operation.get("kind") != ("create" if operation["mutation"] == FAILED_CREATE_REPLACEMENT else "update")
            or blocked not in ("stopping_failed_rollout", "retiring_previous", "restoring_previous")
            or operation.get("recovery") != "blocked" or not isinstance(missing, list) or not missing
            or not isinstance(scope, list) or any(node not in scope for node in missing)):
          raise ValueError("Invalid terminal handoff cleanup.")
      elif phase == operation["phase"]:
        # Every active versioned phase still requires its mutation-specific prefix.
        raise ValueError("Invalid repair custody phase.")
      # Normalize a private view only after authenticating the original signed snapshot above.
      operation = dict(operation, phase=phase)
    action, phase = body.get("action"), operation.get("phase")
    phases = {
      "prepare": {"preparing"}, "status": {"preparing"},
      "commit": {"finalizing", "finalizing_recovery"},
      "revoke": {"preparing", "cleaning_up_preparation", "stopping_failed_rollout", "finalizing", "finalizing_recovery", "retiring_previous"},
      "delete": {"retiring_previous"},
    }
    delete_check = (operation["kind"] == "delete" and action == "status"
                    and body.get("check_delete_scope") is True and operation.get("check_delete_scope") is True)
    if delete_check:
      phases["status"].add("retiring_previous")
    if "erasure_challenge" in body:
      # An old custodian refuses status on a completed create. It cannot acknowledge the new check accidentally.
      challenge = body["erasure_challenge"]
      if (action != "status" or not isinstance(challenge, str) or not re.fullmatch(r"[a-f0-9]{32}", challenge)
          or operation.get("recovery") != "blocked" or operation.get("paid_create_successor")):
        raise ValueError("Invalid source erasure status request.")
      check_failed_source(operation, operation["owner"], operation["job_id"], self.evm_network, requester)
      phases["status"].add("completed")
    if operation.get("mutation") in STATELESS_MUTATIONS:
      phases["status"].add("finalizing")  # Reconcile the exact published attempt if the original reply was lost.
    if operation.get(R1DB_TUNNEL_ROTATION) is True:
      phases["status"].add("accepted")  # An older custodian cannot attest before worker start.
    if (operation.get("abandoned_deploy_revocation_pending") is True and operation.get("outcome") == "failed"
        and (operation.get("error") or {}).get("code") == BLOCKED_OPERATION_ENDED):
      # The coordinator persisted the terminal result before revoking its abandoned deployment revision.
      phases["revoke"].add("completed")
    if action not in phases or phase not in phases[action]:
      raise ValueError("Secret action does not match the deployment phase.")
    if (operation.get("kind") == "delete") != (action == "delete" or delete_check or (action == "revoke" and phase == "retiring_previous")):
      raise ValueError("Secret action does not match the deployment kind.")
    # Read the plan within the 10 s timeout and without pinning: this node does not need its own
    # pin of the plan, because the writer and the relays keep theirs.
    # Plans written before activation remain usable by the custodian.
    plan = r1fs_documents.read_r1fs_document(self.r1fs, operation["plan_cid"], timeout=10, pin=False)
    if not isinstance(plan, dict):
      raise RuntimeError("Deployment plan is unavailable.")
    for attempt, key, node_key, instance_key, revision_key in (
      ("deploy", "configs", "nodes", "instances", "target_revision"),
      ("restore", "previous_configs", "previous_nodes", "previous_instances", "previous_revision"),
    ):
      configs = plan.get(key)
      if not isinstance(configs, dict) or set(configs) != set(operation.get(node_key, [])):
        raise ValueError("Deployment plan placement does not match the operation.")
      for node, config in configs.items():
        specs = config.get("DEEPLOY_SPECS", {})
        expected = operation.get(instance_key, {}).get(node, [])
        _, secrets = self._extract_and_redact_deeploy_dauth_secrets(config)
        revision = operation.get(revision_key)
        if operation["kind"] == "delete":
          revision = operation.get("handoff_retirements", {}).get(node, {}).get("revision", revision)
        if (config.get("NAME") != operation.get("app_id") or str(specs.get("job_id")) != job_id
            or str(config.get("OWNER", "")).lower() != operation["owner"].lower()
            or specs.get("revision", 0) != revision
            or [list(item) for item in required_instances(config)] != [list(item) for item in expected]
            or secrets is not None):
          raise ValueError("Deployment plan identity or redaction is invalid.")
        if operation["kind"] != "delete" and specs.get("secret_revision") != _revision_ref(operation, attempt):
          raise ValueError("Deployment secret reference is invalid.")
    # Read persisted/pushed replicas; remote revocations and newer snapshots
    # take effect after reaching this custodian, without request-time repair.
    records = (self.chainstore_hgetall(hkey="DEEPLOY_OPERATIONS") or {}).values()
    if operation.get(R1DB_TUNNEL_ROTATION) is True and phase == "accepted" and not any(
        isinstance(row, dict) and row.get("operation_id") == operation_id and row.get("EE_SIGN") == operation["EE_SIGN"]
        for row in records
    ):
      raise RuntimeError("The admitted R1DB tunnel operation has not reached this custodian.")
    fallback = operation.get("stateless_fallback") is True
    if fallback:
      parent = self._require_stateless_fallback(job_id, operation, plan, records, action, body)
      # Carry only the independently verified parent into the handoff scope check.
      plan = dict(plan, _verified_stateless_parent=parent)
    placement_status = action == "status" and phase == "preparing" and (
      operation.get("current_placement_edit") is True or (
        operation.get("mutation") in (None, "scale_up") and operation.get("predecessor_pointer_signature")))
    if operation["kind"] in ("update", "delete") and (
        action in ("commit", "delete") or delete_check or placement_status or (fallback and action == "status" and phase == "finalizing")):
      historical_grants = self._check_handoff_scope(job_id, operation, plan, records, action)
      if action == "delete":
        plan = dict(plan, _historical_delete_grants=historical_grants)  # Derived from verified history, never supplied by a caller.
    if operation.get("mutation") == FAILED_CREATE_REPLACEMENT:
      self._verify_failed_create_reservation(operation, plan, records, action)
    elif operation.get("kind") == "create" and action == "prepare":
      # Reject stale ordinary ingress even if that oracle has not yet seen the terminal source or its child.
      latest = {}
      for record in records:
        if (isinstance(record, dict) and record.get("job_id") == operation["job_id"]
            and record.get("kind") == "create" and record.get("operation_id") != operation["operation_id"]
            and record.get("EE_SENDER") == record.get("coordinator")
            and self.bc.verify(record, return_full_info=True, log_hash_sign_fails=False).valid):
          key = record["operation_id"]
          if key not in latest or record["sequence"] > latest[key]["sequence"]:
            latest[key] = record
      for source in latest.values():
        hold = source.get("paid_create_successor")
        if hold and self.chainstore_hget(hkey=POINTERS, key=job_id) is None:
          child = latest.get(hold["operation_id"]) or {}
          if (source.get("recovery") != "completed" or child.get("phase") != "completed"
              or child.get("outcome") != "failed" or child.get("recovery") != "completed"
              or operation["coordinator"] != source["coordinator"]):
            raise ValueError("This paid job still has an unresolved stateless successor.")
    if operation.get("mutation") == "same_host_repair_v1":
      self._verify_held_repair_parent(operation, body, plan, records)
    elif operation.get("mutation") == STATELESS_REPLACEMENT and "repair_parent" in operation and not fallback:
      self._require_held_repair_parent(operation, records)
    for record in records:
      if (isinstance(record, dict) and record.get("operation_id") == operation_id
          and record.get("coordinator") == requester and record.get("EE_SENDER") == requester
          and self.bc.verify(record, return_full_info=True, log_hash_sign_fails=False).valid
          and record.get("sequence", 0) > operation.get("sequence", 0)):
        raise RuntimeError("A newer deployment operation snapshot is available.")
    return job_id, operation, plan

  def _require_stateless_fallback(self, job_id, operation, plan, records, action, body):
    """Verify custody authority for an offline coordinator's stateless update.

    The endpoint authenticates the current oracle that accepted the signed edit.
    The original signer and canonical pointer authenticate the historical state.

    Parameters
    ----------
    job_id, operation, plan, records, action, body
      Normalized escrow job, signed replacement, immutable plan, public snapshots and requested custody action.

    Returns
    -------
    dict or None
      The verified blocked parent, or None for a replacement without one.

    Examples
    --------
    >>> dauth._require_stateless_fallback("7", operation, plan, history, "prepare", body)  # doctest: +SKIP
    """
    from naeural_core.business.deployment_lifecycle import stateless_worker_identities

    force_edit = operation.get("replacement_mode") == FORCE_EDIT_MODE
    validation = {"force_edit": True} if force_edit else {}
    previous_cid = operation.get("previous_pipeline_cid")
    if (not previous_cid or not operation.get("request_id") or plan["previous_configs"]
        or body.get("node_aliases") or body.get("identity_aliases") or body.get("active_attempt") == "restore"):
      raise ValueError("Invalid offline stateless custody scope.")
    pointer = self.chainstore_hget(hkey=POINTERS, key=job_id)
    pending = action in ("prepare", "status") and operation["phase"] == "preparing"
    historical = action == "history"
    own_cleanup = action == "revoke" and body.get("active_attempt") is None and not operation.get("dispatched_nodes")
    published = (not pending and isinstance(pointer, dict) and pointer == operation.get("replacement_publication")
                 and pointer.get("operation_id") == operation["operation_id"])
    if not (own_cleanup or published or historical):
      if isinstance(pointer, dict):
        if (str(pointer.get("job_id")) != job_id or pointer.get("deleted") is not False
            or pointer.get("pipeline_cid") != previous_cid or type(pointer.get("revision")) is not int
            or not operation["previous_revision"] <= pointer["revision"] < operation["target_revision"]
            or not pointer.get("EE_SIGN") or pointer["EE_SIGN"] != operation.get("predecessor_pointer_signature")
            or pointer.get("EE_SENDER") != pointer.get("coordinator")
            or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
          raise ValueError("The offline replacement's previous publication changed.")
      elif pointer != previous_cid or operation.get("predecessor_pointer_signature") is not None:
        raise ValueError("The offline replacement's previous publication changed.")
    if pending:
      prior_cid, prior = self._load_dauth_job_pipeline_record(job_id)
      if not isinstance(prior, dict):
        raise RuntimeError("The previous stateless configuration is unavailable.")
      specs = prior.get("DEEPLOY_SPECS") or {}
      if (prior_cid != previous_cid or str(specs.get("job_id")) != job_id
          or prior.get("NAME") != operation["app_id"] or str(prior.get("OWNER", "")).lower() != operation["owner"].lower()
          or specs.get("revision", 0) != operation["previous_revision"]
          or specs.get("secret_revision") != operation.get("previous_secret_revision")):
        raise ValueError("The offline replacement names a different saved job.")
      frozen = plan.get("handoff_previous")
      if (not isinstance(frozen, dict) or set(frozen) != set(specs.get("current_target_nodes") or ())
          or set(frozen) != set(operation.get("handoff_previous_nodes", ()))
          or not set(frozen).issubset(operation.get("reviewed_previous_nodes", ()))):
        raise ValueError("The offline replacement changed the previous worker scope.")
      components = stateless_worker_identities(prior, **validation)
      if force_edit:
        for config in frozen.values():
          stateless_worker_identities(config, **validation)  # Check local data eligibility without trusting archived commands.
          if force_edit_replica_layout(config) != force_edit_replica_layout(prior):
            raise ValueError("Force edit changed the saved worker layout.")
        for node, config in plan["configs"].items():
          if stateless_worker_identities(config, **validation) != stateless_worker_identities(frozen.get(node, prior), **validation):
            raise ValueError("Force edit changed a worker's component identity.")
      else:
        for config in (prior, *plan["configs"].values(), *frozen.values()):
          if config["DEEPLOY_SPECS"].get("service_kind") or stateless_worker_identities(config) != components:
            raise ValueError("The offline replacement changed the stateless worker identity.")
      for config in frozen.values():
        _, secrets = self._extract_and_redact_deeploy_dauth_secrets(config)
        if (str(config["DEEPLOY_SPECS"].get("job_id")) != job_id or config.get("NAME") != operation["app_id"]
            or str(config.get("OWNER", "")).lower() != operation["owner"].lower()
            or config["DEEPLOY_SPECS"].get("revision", 0) != operation["previous_revision"] or secrets is not None):
          raise ValueError("The offline replacement changed a previous worker's saved configuration.")
      # Check paid capacity and exact target licenses before staging the scoped replacement grant.
      check_replacement_placement(self, operation)
      if len({binding[0] for binding in operation["replacement_licenses"].values()}) != len(operation["nodes"]):
        raise ValueError("Offline replacement workers must use distinct licenses.")
    ref = operation.get("repair_parent")
    parent = plan.get("stateless_parent_snapshot")
    if ref is None and parent is None:
      return None  # The handoff scope still checks other recorded lineage before staging or publication.
    fields = {"operation_id", "sequence", "plan_cid", "coordinator"}
    if (not isinstance(ref, dict) or set(ref) != fields or not self._signed_handoff_row(parent)
        or any(parent.get(field) != ref[field] for field in fields)
        or parent["coordinator"] == operation["coordinator"] or parent.get("kind") != "update"
        or parent.get("mutation") != "node_relink" or parent.get("phase") != "retiring_previous"
        or parent.get("recovery") != "blocked" or (parent.get("error") or {}).get("code") != "PREVIOUS_STOP_UNCONFIRMED"
        or type(parent.get("target_revision")) is not int or parent["target_revision"] >= operation["target_revision"]
        or any(parent.get(field) != operation.get(field) for field in (
          "job_id", "app_id", "owner", "network", "previous_pipeline_cid", "previous_revision", "previous_secret_revision"
        ))):
      raise ValueError("The offline replacement has no exact signed blocked retirement.")
    known = self.chainstore_hget(hkey=REVISIONS, key=job_id + "|handoff_scope") or {}
    source, writer = parent["operation_id"], parent["coordinator"]
    prior_pointer = plan.get("stateless_prior_pointer") if published or historical else pointer
    anchored = (isinstance(prior_pointer, dict) and prior_pointer.get("job_id") == job_id
                and prior_pointer.get("EE_SENDER") == writer and prior_pointer.get("coordinator") == writer
                and prior_pointer.get("pipeline_cid") == previous_cid and prior_pointer.get("deleted") is False
                and prior_pointer.get("EE_SIGN") == operation.get("predecessor_pointer_signature")
                and self.bc.verify(prior_pointer, return_full_info=True, log_hash_sign_fails=False).valid)
    if (known.get(source) != writer and not anchored
        and not self._is_protocol_oracle_eth(self.bc.node_address_to_eth_address(writer))):
      raise ValueError("The offline retirement has no proven oracle writer.")
    if not (own_cleanup or published or historical):
      # A competing or newer authentic snapshot invalidates the signed review before publication.
      if any(self._signed_handoff_row(row) and row["operation_id"] == source and row["coordinator"] == writer
             and row["sequence"] >= parent["sequence"] and row != parent for row in records):
        raise ValueError("The offline retirement changed after the signed review.")
    if pending:
      historic = r1fs_documents.read_r1fs_document(self.r1fs, parent["plan_cid"], timeout=10, pin=False)
      if not isinstance(historic, dict):
        raise RuntimeError("The offline retirement plan is unavailable.")
      for node in parent["previous_nodes"]:
        if node not in operation.get("reviewed_previous_nodes", ()):
          raise ValueError("The offline replacement omits a previous retirement worker.")
        check_unconfirmed_stateless_worker(dict(parent, blocked_phase="retiring_previous"), node, historic, **validation)
    return parent

  def _signed_handoff_row(self, row):
    """Authenticate a historical operation's identity and original signer.

    Parameters
    ----------
    row : dict
      Candidate signed snapshot from a replica or immutable plan.

    Returns
    -------
    bool
      Whether its coordinator, operation identifier and signature agree.

    Examples
    --------
    >>> dauth._signed_handoff_row({})  # doctest: +SKIP
    False
    """
    if not isinstance(row, dict):
      return False
    source, writer = row.get("operation_id"), row.get("coordinator")
    return (isinstance(source, str) and isinstance(writer, str) and row.get("EE_SENDER") == writer
            and source.startswith(hashlib.sha256(writer.encode()).hexdigest()[:16] + "-")
            and type(row.get("sequence")) is int and row["sequence"] > 0
            and self.bc.verify(row, return_full_info=True, log_hash_sign_fails=False).valid)

  def _fallback_before_settings(self, operation, pointer, records):
    """Trace successful same-placement settings edits to an earlier fallback.

    Parameters
    ----------
    operation, pointer, records
      Authorized mutation, authenticated current publication and locally signed history.

    Returns
    -------
    dict or None
      Earlier fallback snapshot with its exact signed publication.

    Examples
    --------
    >>> dauth._fallback_before_settings(operation, pointer, records)  # doctest: +SKIP
    """
    source, cid = pointer["operation_id"], pointer["pipeline_cid"]
    revision, writer = pointer["revision"], pointer["coordinator"]
    scoped = {}
    successor_nodes = None  # Each settings link must retain the placement of its predecessor.
    for row in records:
      if (isinstance(row, dict) and isinstance(row.get("operation_id"), str)
          and all(row.get(field) == operation.get(field) for field in ("job_id", "owner", "app_id", "network"))):
        scoped.setdefault(row["operation_id"], []).append(row)
    while isinstance(source, str) and source and type(revision) is int:
      matched = [row for row in scoped.get(source, ()) if self._signed_handoff_row(row)]
      row = max(matched, key=lambda item: item["sequence"], default={})
      if (not row or (writer is not None and row["coordinator"] != writer) or row.get("target_revision") != revision
          or row.get("phase") != "completed" or row.get("outcome") != "succeeded"
          or (source == pointer["operation_id"] and row.get("plan_cid") != pointer.get("plan_cid"))
          or (successor_nodes is not None and row.get("nodes") != successor_nodes)
          or any(other["sequence"] == row["sequence"] and other != row for other in matched)):
        return None  # An ambiguous, unfinished or mismatched settings edit cannot carry previous scope.
      if row.get("stateless_fallback") is True:
        published = row.get("replacement_publication") or {}
        return row if published.get("pipeline_cid") == cid else None
      if (row.get("kind") != "update" or row.get("mutation") is not None
          or not row.get("nodes") or set(row["nodes"]) != set(row.get("previous_nodes", ()))):
        return None  # Only ordinary edits that retained their placement can bridge to the earlier fallback.
      previous, generation = row.get("previous_operation_id"), row.get("previous_revision")
      if (not isinstance(previous, str) or row.get("previous_secret_revision") != previous + ":deploy"
          or type(generation) is not int or not 0 <= generation < revision):
        return None
      successor_nodes = row["previous_nodes"]  # The predecessor must be the exact placement this settings row edited.
      source, cid, revision, writer = previous, row.get("previous_pipeline_cid"), generation, None
    return None

  def _accepted_fallback_lineage(self, job_id, operation, plan, records, latest, known):
    """Follow authenticated fallback publications from the exact predecessor of this action.

    Parameters
    ----------
    job_id, operation, plan, records, latest, known
      Escrow job, authenticated action and plan, verified local snapshots and protected custody markers.

    Returns
    -------
    dict
      Ordered fallback operation IDs with their original signed snapshots and immutable plans.

    Examples
    --------
    >>> dauth._accepted_fallback_lineage("7", operation, plan, records, history, markers)  # doctest: +SKIP
    """
    fallback = operation.get("stateless_fallback") is True
    pointer = plan.get("stateless_prior_pointer" if fallback else "canonical_record")
    child, child_plan = (operation, plan) if fallback else (None, None)
    lineage = {}
    replaced_by_settings = None
    expected_cid = operation["previous_pipeline_cid"]
    while isinstance(pointer, dict):
      source = pointer.get("operation_id")
      writer = pointer.get("coordinator")
      if (not source or not writer or source in lineage or str(pointer.get("job_id")) != job_id
          or pointer.get("deleted") is not False or pointer.get("pipeline_cid") != expected_cid
          or type(pointer.get("revision")) is not int
          or pointer.get("EE_SENDER") != writer or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid
          or (child is not None and (child.get("predecessor_pointer_signature") != pointer.get("EE_SIGN")
                                    or pointer["revision"] >= child["target_revision"]))):
        raise ValueError("The offline predecessor publication is invalid.")
      row = latest.get(source)
      if child is not None and (row is None or row.get("phase") != "completed"):
        row = fallback_prior_publication(self, child, child_plan) or row  # Verify the original publisher's frozen snapshot.
      if not row or row.get("stateless_fallback") is not True:
        prior = self._fallback_before_settings(operation, pointer, records)
        if not prior:
          break  # No exact earlier fallback can be reached through completed settings edits.
        if prior["target_revision"] < pointer["revision"]:
          pointer = prior["replacement_publication"]
          expected_cid = pointer["pipeline_cid"]
          child, child_plan = None, None  # The authenticated settings chain linked this older publication.
          replaced_by_settings = prior["operation_id"]
          latest[prior["operation_id"]] = prior
          continue
        row = prior  # The exact publication can recover a departed writer omitted from current replicas.
      if (not self._signed_handoff_row(row) or row.get("mutation") != STATELESS_REPLACEMENT
          or row.get("phase") != "completed" or row.get("outcome") != "succeeded"
          or row.get("coordinator") != writer or row.get("replacement_publication") != pointer
          or row.get("target_revision") != pointer.get("revision") or row.get("plan_cid") != pointer.get("plan_cid")
          or any(row.get(field) != operation.get(field) for field in ("job_id", "owner", "app_id", "network"))):
        raise RuntimeError("The accepted offline predecessor history is incomplete.")
      saved = r1fs_documents.read_r1fs_document(self.r1fs, row["plan_cid"], timeout=10, pin=False)
      if not isinstance(saved, dict):
        raise RuntimeError("The published offline predecessor plan is unavailable.")
      if known.get(source) != writer:
        if source in known or row.get("replacement_mode") not in (None, FORCE_EDIT_MODE):
          raise RuntimeError("The accepted offline predecessor history is incomplete.")
        reference = _revision_ref(row, "deploy")
        grant_key = job_id + "|" + reference
        revoked = dict(job_id=job_id, revision=reference)
        if source == replaced_by_settings and self.chainstore_hget(hkey=REVISIONS, key=grant_key + "|revoked") == revoked:
          # A verified settings edit consumed this exact grant. Its protected erased record can restore the history marker.
          if self.chainstore_hget(hkey=REVISIONS, key=grant_key) != dict(revoked, revoked=True):
            raise RuntimeError("The accepted offline predecessor erasure is incomplete.")
        else:
          # Either replacement mode can recover its marker from the exact unrevoked grant.
          grant = self._deployment_secret_record(job_id, reference)
          if (not grant or grant.get("stateless_fallback_grant") != _stateless_fallback_grant(row)
              or grant.get("replacement_licenses") != row.get("replacement_licenses")
              or grant.get("replacement_owner") != row["owner"]
              or (grant.get(R1DB_SCOPED_PIPELINES) or grant.get("replacement_pipelines")) != saved.get("configs")):
            raise RuntimeError("The accepted offline predecessor history is incomplete.")
      lineage[source] = (row, saved)
      child, child_plan = row, saved
      expected_cid = row["previous_pipeline_cid"]
      pointer = saved.get("stateless_prior_pointer")  # The accepted plan freezes the next earlier link.
    return lineage

  def _check_handoff_scope(self, job_id, operation, plan, records, action, *, canonical=None):
    """Check a job's unresolved worker history before staging or publishing a mutation.

    Parameters
    ----------
    job_id, operation, plan, records, action
      Authenticated job, signed operation, immutable redacted plan, local snapshots and custody action.
    canonical : dict, optional
      Previous saved configuration authenticated by the preparation path.

    Returns
    -------
    set
      Earlier grant references allowed for a deletion after an offline replacement.

    Examples
    --------
    >>> dauth._check_handoff_scope("7", operation, plan, records, "status")  # doctest: +SKIP
    """
    pointer = self.chainstore_hget(hkey=POINTERS, key=job_id)
    independent = operation.get("mutation") in (None, "scale_up") and operation.get("predecessor_pointer_signature")
    check_competing = independent and action in ("prepare", "status")
    restoring = (uses_placement_publication(operation) and action == "commit"
                 and operation["phase"] == "finalizing_recovery")
    if check_competing and (
        not isinstance(pointer, dict) or pointer.get("job_id") != job_id or pointer.get("deleted") is not False
        or pointer.get("pipeline_cid") != operation["previous_pipeline_cid"]
        or pointer.get("EE_SIGN") != independent or pointer.get("EE_SENDER") != pointer.get("coordinator")
        or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
      raise RuntimeError("The previous signed placement is unavailable or changed.")
    if action == "prepare" and operation.get("mutation") not in REVIEWED_HANDOFF_MUTATIONS and tracks_placement_handoff(operation):
      if isinstance(pointer, dict):
        if (str(pointer.get("job_id")) != job_id or pointer.get("deleted") or pointer.get("EE_SENDER") != pointer.get("coordinator")
            or pointer.get("pipeline_cid") != operation.get("previous_pipeline_cid")
            or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
          raise RuntimeError("The published placement coordinator is unavailable.")
        prior = (r1fs_documents.read_r1fs_document(self.r1fs, pointer["plan_cid"], timeout=10, pin=False)
                 if pointer.get("plan_cid") else {})
        if prior is None:
          raise RuntimeError("The previous signed placement plan is unavailable.")
        writer = prior.get("placement_coordinator") or pointer["coordinator"]
        if writer != operation["coordinator"]:
          if (operation.get("mutation") not in (None, "scale_up")
              or not pointer.get("EE_SIGN") or operation.get("predecessor_pointer_signature") != pointer["EE_SIGN"]
              or plan.get("placement_coordinator") is not None
              or type(pointer.get("revision")) is not int
              or not operation["previous_revision"] <= pointer["revision"] < operation["target_revision"]):
            raise RuntimeError("The edit does not match the previous signed placement.")
          # Independently bind retirement and rollback to the published job's existing worker roster.
          specs = (canonical or {}).get("DEEPLOY_SPECS") or {}
          if (not canonical or canonical.get("NAME") != operation["app_id"]
              or str(canonical.get("OWNER", "")).lower() != operation["owner"].lower()
              or str(specs.get("job_id")) != job_id
              or specs.get("current_target_nodes") != operation["previous_nodes"]):
            raise ValueError("The edit does not match the published worker roster.")
    key = job_id + "|handoff_scope"
    # The per-job marker contains only public operation IDs and their authenticated writers.
    known = self.chainstore_hget(hkey=REVISIONS, key=key) or {}
    fallback = operation.get("stateless_fallback") is True
    fallback_parent = (plan.get("_verified_stateless_parent") or {}) if fallback else {}
    latest = {}
    for row in records:
      if (not isinstance(row, dict) or str(row.get("job_id")) != job_id or row.get("network") != self.evm_network
          or row.get("owner", "").lower() != operation["owner"].lower()
          or (not tracks_placement_handoff(row) and not row.get("handoff_sources")
              and not (row.get("app_id") == operation["app_id"] and (
                check_competing or restoring or operation.get("current_placement_edit") is True or (
                fallback and row.get("previous_pipeline_cid") == operation["previous_pipeline_cid"]))))):
        continue
      source = row.get("operation_id")
      writer = row.get("coordinator")
      if (not isinstance(source, str) or not isinstance(writer, str) or row.get("EE_SENDER") != writer
          or not source.startswith(hashlib.sha256(writer.encode()).hexdigest()[:16] + "-")
          or type(row.get("sequence")) is not int or not self.bc.verify(row, return_full_info=True, log_hash_sign_fails=False).valid):
        continue
      if writer != operation["coordinator"] and known.get(source) != writer:
        # A pre-upgrade history has no marker. Trust only verified historical oracle writers.
        if self.bc.node_address_to_eth_address(writer).lower() not in {eth.lower() for eth in self.bc.get_eth_oracles()}:
          continue
      if source not in latest or row["sequence"] > latest[source]["sequence"]:
        latest[source] = row
    if fallback_parent:
      # Use the original signed snapshot from the plan even while its author cannot serve the replica.
      latest.setdefault(fallback_parent["operation_id"], fallback_parent)
    offline_delete = operation["kind"] == "delete" and operation.get("stateless_fallback_delete") is True
    failed_force_delete = operation["kind"] == "delete" and operation.get("failed_force_delete") is True
    lineage = self._accepted_fallback_lineage(job_id, operation, plan, records, latest, known) if fallback or offline_delete else {}
    for source, (row, _) in lineage.items():
      latest[source] = row  # A signed plan can recover the exact departed publisher after its replica disappears.
    settled_placement = restored_placement_settlements(self, pointer, latest, exclude=operation["operation_id"])
    if fallback and any(
        row["operation_id"] not in (operation["operation_id"], fallback_parent.get("operation_id"))
        and row["operation_id"] not in settled_placement
        and row["phase"] != "completed" and row.get("previous_pipeline_cid") == operation["previous_pipeline_cid"]
        for row in latest.values()
    ):
      raise ValueError("An unrelated deployment is still active on the reviewed placement.")
    settled = {}  # Only an accepted, completed offline replacement can settle its exact parent marker.
    for row in tuple(latest.values()):
      ref = row.get("repair_parent") or {}
      if (row.get("stateless_fallback") is not True or row.get("mutation") != STATELESS_REPLACEMENT
          or row.get("phase") != "completed" or row.get("outcome") != "succeeded"
          or row.get("app_id") != operation["app_id"]
          or not ref.get("operation_id") or known.get(row["operation_id"]) != row["coordinator"]):
        continue
      child_plan = lineage.get(row["operation_id"], (None, None))[1]
      if child_plan is None:
        child_plan = r1fs_documents.read_r1fs_document(self.r1fs, row["plan_cid"], timeout=10, pin=False)
      if not isinstance(child_plan, dict):
        raise RuntimeError("The published offline replacement plan is unavailable.")
      parent = self._require_stateless_fallback(job_id, row, child_plan, records, "history", {})
      settled[parent["operation_id"]] = (parent, row)
    if check_competing and any(source not in settled and source not in settled_placement
                               and conflicts_with_ordinary_placement(operation, row, pointer)
                               for source, row in latest.items()):
      raise ValueError("An incompatible deployment already used or is using this placement.")
    if restoring:
      # Use the same signed competing-attempt evidence as the restoring coordinator before custody writes.
      for source, row in latest.items():
        if source == operation["operation_id"] or source in settled or source in settled_placement:
          continue
        if (ended_before_placement_start(row) or conflicts_with_ordinary_placement(
            operation, row, pointer if isinstance(pointer, dict) else {}, include_preparation=False)):
          if placement_restore_can_pass(self, operation, row):
            settled_placement.add(source)
          elif not ended_before_placement_start(row):
            raise RuntimeError("Another deployment may still own the placement.")
    for source, writer in known.items():
      if source == operation["operation_id"] or (source in latest and latest[source]["coordinator"] == writer and latest[source]["phase"] == "completed"):
        continue
      if fallback_parent.get("operation_id") == source and fallback_parent["coordinator"] == writer:
        continue  # The exact signed blocked retirement was verified against this child.
      if source in settled and settled[source][0]["coordinator"] == writer:
        continue  # The retirement remains in scope through its accepted successful replacement.
      if source in settled_placement and latest[source]["coordinator"] == writer:
        continue  # Only an exact signed competing attempt is covered by this restore.
      if (operation.get("mutation") in REVIEWED_HANDOFF_MUTATIONS and writer == operation["coordinator"]
          and (operation.get("repair_parent") or {}).get("operation_id") == source):
        self._require_held_repair_parent(operation, records)  # Only this exact signed reservation may inherit an active relink.
        continue
      # The current pointer can publish before the final snapshot exposes its previous worker bindings.
      raise RuntimeError("The previous signed handoff history is pending.")
    established = {source: parent for source, (parent, child) in settled.items() if child["operation_id"] in lineage}
    handoff_history = {source: row for source, row in latest.items()
                       if source not in settled and not (restoring and source in settled_placement and ended_before_placement_start(row))}
    if offline_delete or fallback:
      for source, parent in established.items():
        observed = latest.get(source) or {}
        _, child = settled[source]
        # A late original report is usable only for this exact supersession, with its original signer.
        if (observed.get("outcome") == "superseded" and observed.get("foreign_stateless_child") == child["operation_id"]
            and observed.get("plan_cid") == parent["plan_cid"] and observed.get("coordinator") == parent["coordinator"]):
          handoff_history[source] = observed
        else:
          handoff_history[source] = parent
    # Project workers in generation order so later confirmed deployments can settle an older occupant.
    pending = outstanding_handoffs(handoff_history.values())
    if operation["kind"] == "delete" and settled and not offline_delete:
      raise ValueError("Deletion must include the exact offline retirement scope.")
    if operation["kind"] == "delete" and not offline_delete:
      for source, row in latest.items():
        published = row.get("replacement_publication")
        if (row.get("stateless_fallback") is not True or row.get("mutation") != STATELESS_REPLACEMENT
            or row.get("phase") != "completed" or row.get("outcome") != "succeeded"
            or row.get("app_id") != operation["app_id"] or known.get(source) != row["coordinator"]
            or not _matches_history_publication(row, published)
            or published["revision"] >= operation["target_revision"]
            or not isinstance(published.get("pipeline_cid"), str) or not published["pipeline_cid"]
            or not self.bc.verify(published, return_full_info=True, log_hash_sign_fails=False).valid):
          continue  # Unrelated retained snapshots cannot establish a custody obligation.
        if operation.get("check_delete_history") is True:
          # A missing settings link cannot establish whether the current job still needs the offline scope.
          raise RuntimeError("The accepted offline replacement history is pending for deletion.")
        for attempt in ("deploy", "restore"):
          reference = _revision_ref(row, attempt)
          grant_key = f"{job_id}|{reference}"
          marker = self.chainstore_hget(hkey=REVISIONS, key=grant_key + "|revoked")
          if marker == dict(job_id=job_id, revision=reference):
            continue  # Revocation explicitly disposed of a staged grant.
          if (marker is None and attempt == "restore"
              and self.chainstore_hget(hkey=REVISIONS, key=grant_key) is None):
            # The signed plan proves an absent restore grant was never staged. A missing replica alone proves nothing.
            saved = r1fs_documents.read_r1fs_document(self.r1fs, row["plan_cid"], timeout=10, pin=False)
            if isinstance(saved, dict) and saved.get("previous_configs") == {} and row.get("previous_nodes") == []:
              continue
          raise RuntimeError("The accepted offline replacement history is pending for deletion.")
    grants = set()
    historical_plans = {}  # One verified source plan can cover more than one historical worker.
    if offline_delete or failed_force_delete:
      self._require_offline_delete_placement(job_id, operation, plan, pointer, require_placement_writer=not failed_force_delete)
    if offline_delete:
      if not lineage:
        raise RuntimeError("The accepted offline replacement history is unavailable for deletion.")
      for parent in (*established.values(), *(row for row, _ in lineage.values())):
        # A late STOP can remove the remaining worker obligation without erasing the original attempt's grants.
        grants.update(_revision_ref(parent, attempt) for attempt in ("deploy", "restore"))
    if failed_force_delete:
      sources = operation.get("handoff_sources", {})
      retirements = operation.get("handoff_retirements", {})
      if sources != plan.get("handoff_sources") or retirements != plan.get("handoff_retirements"):
        raise ValueError("Deletion changed the failed Force worker scope.")
      inherited = {source: dict(row, blocked_phase="published_previous") for source, (row, _) in lineage.items()}
      inherited.update({source: dict(row, blocked_phase="retiring_previous") for source, row in established.items()})
      bound = {}
      target_retirements, inherited_retirements = {}, {}
      canonical_nodes = set()
      for node, bindings in sources.items():
        for binding in bindings:
          parent = inherited.get(binding["source_operation_id"])
          row = parent or latest.get(binding["source_operation_id"])
          if (row is None or row.get("app_id") != operation["app_id"] or not row.get("blocked_phase")
              or handoff_retirement(row)[1] != binding):
            raise RuntimeError("The exact failed Force deletion history is unavailable.")
          if parent is not None:
            roster = "handoff_previous_nodes" if binding.get("published_previous") else "previous_nodes"
            if node not in row.get(roster, ()):
              raise ValueError("Deletion changed the inherited retirement scope.")
            grants.update(self._offline_delete_grants(job_id, operation, plan, node, row, historical_plans))
            if retirements.get(node) == binding:
              inherited_retirements[node] = binding  # This fresh retirement still needs its own signed receipt.
          elif row["coordinator"] != operation["coordinator"] and not canonical_delete_covers_retirement(
              operation, plan, node, row, binding):
            raise ValueError("Deletion changed the foreign retirement scope.")
          if row.get("blocked_phase") == "stopping_failed_rollout":
            previous = row.get("handoff_previous_nodes", ())
            canonical_nodes.update(previous)
            if node not in previous:
              target_retirements[node] = binding  # A retained worker still needs its separate canonical retirement.
          bound.setdefault(node, []).append(row)
          grants.update(_revision_ref(row, attempt) for attempt in ("deploy", "restore"))
      if failed_force_delete_writer(self, bound, plan["canonical_record"], inherited=inherited) != operation["coordinator"]:
        raise ValueError("The failed Force writer and predecessor do not match the deletion.")
      if (not canonical_nodes <= set(plan["previous_configs"]) or canonical_nodes.intersection(retirements)
          or retirements != {**target_retirements, **inherited_retirements}):
        raise ValueError("Deletion changed the failed Force or canonical retirement bindings.")
    if operation.get("current_placement_edit") is True:
      prior = plan.get("current_placement_pointer")
      restoring = operation["phase"] == "finalizing_recovery"
      published_retry = (action == "commit" and (
        matches_placement_publication(self, operation, pointer, "restore" if restoring else "deploy")
        or (restoring and matches_placement_publication(self, operation, pointer, "deploy"))
        or (not operation.get("deploy_publication") and not operation.get("restore_publication")
            and _matches_history_publication(operation, pointer)
            and self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid)))
      if ((pointer != prior and not published_retry)
          or any(row["operation_id"] not in settled and row["operation_id"] not in settled_placement and conflicts_with_ordinary_placement(
            operation, row, prior, include_preparation=action != "commit") for row in latest.values())
          or not permits_current_placement_edit(self, operation, plan, prior, pending, records)):
        raise ValueError("The edit no longer matches the authenticated current placement and its historical workers.")
      if not published_retry:
        canonical = r1fs_documents.read_r1fs_document(self.r1fs, prior["pipeline_cid"], timeout=10, pin=False)
        if not isinstance(canonical, dict):
          raise RuntimeError("The previous published configuration is unavailable.")
        specs = canonical.get("DEEPLOY_SPECS") or {}
        if (canonical.get("NAME") != operation["app_id"] or str(canonical.get("OWNER", "")).lower() != operation["owner"].lower()
            or str(specs.get("job_id")) != job_id or specs.get("current_target_nodes") != operation["nodes"]
            or specs.get("revision") != operation["previous_revision"]
            or specs.get("secret_revision") != operation["previous_secret_revision"]):
          raise ValueError("The previous published configuration does not match the placement edit.")
    elif pending:
      # Use the frozen predecessor when custody is retried after the exact replacement was published.
      prior = plan.get("stateless_prior_pointer")
      signed_prior = (prior if isinstance(prior, dict) and (prior == pointer or (
        prior.get("EE_SENDER") == prior.get("coordinator")
        and self.bc.verify(prior, return_full_info=True, log_hash_sign_fails=False).valid)) else None)
      independent_force = (fallback and operation.get("replacement_mode") == FORCE_EDIT_MODE
                           and operation.get("mutation") == STATELESS_REPLACEMENT and not operation.get("repair_parent")
                           and isinstance(prior, dict)
                           and only_previous_placement_stops(pending, operation=operation, pointer=signed_prior)
                           and all(row.get("app_id") == operation["app_id"] for rows in pending.values() for row in rows))
      # Fresh Force edit already proves the current publication and grant through _require_stateless_fallback.
      affected = set(operation["nodes"]) | set(operation.get("handoff_previous_nodes", ())) if independent_force else set()
      for node, rows in pending.items():
        if independent_force and node not in affected:
          continue  # Keep off-placement worker obligations in pending so the protected scope still records them.
        foreign = [row for row in rows if row["coordinator"] != operation["coordinator"]]
        if foreign and not independent_force and (not (offline_delete or fallback or failed_force_delete) or any(
            not ((row["operation_id"] in established and row.get("blocked_phase") == "retiring_previous")
                 or (row["operation_id"] in lineage and row.get("blocked_phase") == "published_previous")
                 or (failed_force_delete and canonical_delete_covers_retirement(
                   operation, plan, node, row, handoff_retirement(row)[1])))
            for row in foreign)):
          raise ValueError("This handoff requires its original coordinator.")
        if operation["kind"] == "delete":
          sources = operation.get("handoff_sources", {}).get(node) or []
          if (any(handoff_retirement(row)[1] not in sources for row in rows)
              or sources != plan.get("handoff_sources", {}).get(node)
              or node not in plan["previous_configs"]):
            raise ValueError("The deletion omits an unresolved worker revision.")
          if offline_delete:
            for row in foreign:
              grants.update(self._offline_delete_grants(job_id, operation, plan, node, row, historical_plans))
        elif operation.get("mutation") != STATELESS_REPLACEMENT or node not in operation.get("reviewed_previous_nodes", []):
          raise ValueError("The signed placement review omits an unresolved worker.")
        elif action == "prepare":
          for row in rows:
            if row.get("mutation") not in REVIEWED_HANDOFF_MUTATIONS or (fallback and row in foreign):
              cid = row["plan_cid"]
              if cid not in historical_plans:
                historical_plans[cid] = r1fs_documents.read_r1fs_document(self.r1fs, cid, timeout=10, pin=False)
              check_unconfirmed_stateless_worker(
                row, node, historical_plans[cid],
                **({"force_edit": True} if operation.get("replacement_mode") == FORCE_EDIT_MODE else {}),
              )
            if row["blocked_phase"] != "published_previous" and row["operation_id"] not in established:
              self._require_abandoned_deploy_erasure(job_id, row["operation_id"], revision=_revision_ref(row, "deploy"))
    if action == "prepare" and tracks_placement_handoff(operation):
      # A separate key survives an operation replica lag and adds no dependency to unrelated paid creates.
      entries = {row["operation_id"]: row["coordinator"] for rows in pending.values() for row in rows}
      if fallback_parent:
        entries[fallback_parent["operation_id"]] = fallback_parent["coordinator"]  # Preserve the old writer's actual identity.
      for parent, child in settled.values():
        # A future delete still needs both signatures even if no live pointer names this child.
        entries.update({parent["operation_id"]: parent["coordinator"], child["operation_id"]: child["coordinator"]})
      entries.update({source: row["coordinator"] for source, (row, _) in lineage.items()})
      if (not fallback and (operation.get("mutation") not in REVIEWED_HANDOFF_MUTATIONS
                            or operation.get("mutation") == STATELESS_REPLACEMENT)
          and isinstance(pointer, dict) and pointer.get("operation_id") and pointer.get("plan_cid")):
        # A new handoff, including a reviewed replacement, cannot erase authenticated placement ancestry.
        published = self._accepted_fallback_lineage(job_id, operation, dict(plan, canonical_record=pointer), records, latest, known)
        entries.update({source: row["coordinator"] for source, (row, _) in published.items()})
      entries[operation["operation_id"]] = operation["coordinator"]
      if entries != known and not self.chainstore_hset(hkey=REVISIONS, key=key, value=entries, **dauth_registry_write_kwargs(self)):
        raise RuntimeError("The handoff scope has not been persisted.")
    elif action == "delete" and offline_delete and any(source not in known for source in lineage):
      # Persist proof recovered from the live custody grant before deletion revokes that grant.
      entries = {**known, **{source: row["coordinator"] for source, (row, _) in lineage.items()}}
      if not self.chainstore_hset(hkey=REVISIONS, key=key, value=entries, **dauth_registry_write_kwargs(self)):
        raise RuntimeError("The recovered handoff scope has not been persisted.")
    return grants

  def _offline_delete_grants(self, job_id, operation, plan, node, source, historical_plans):
    """Verify the deletion's exact worker binding and derive its earlier grant references.

    Parameters
    ----------
    job_id, operation, plan, node, source, historical_plans
      Normalized job, signed deletion and plan, worker, verified original snapshot and cached documents.

    Returns
    -------
    set
      Grant references that belong to this original deployment attempt.

    Examples
    --------
    >>> dauth._offline_delete_grants("7", operation, plan, node, source, {})  # doctest: +SKIP
    """
    cid = source["plan_cid"]
    if cid not in historical_plans:
      historical_plans[cid] = r1fs_documents.read_r1fs_document(self.r1fs, cid, timeout=10, pin=False)
    section, binding = handoff_retirement(source)
    config = ((historical_plans[cid] or {}).get(section) or {}).get(node)
    if not isinstance(config, dict):
      raise RuntimeError("The exact offline retirement worker is unavailable.")
    if binding.get("published_previous") and node in source.get("handoff_previous_nodes", ()):
      instances = required_instances(config)  # The accepted fallback retains this binding in its immutable plan.
    else:
      instances = source.get("previous_instances", {}).get(node)
    if not instances:
      raise RuntimeError("The exact offline retirement worker instances are unavailable.")
    redacted, secrets = self._extract_and_redact_deeploy_dauth_secrets(config)
    expected = {key: value for key, value in redacted.items() if key != "DEEPLOY_OPERATION"}
    if (secrets is not None or config.get("NAME") != operation["app_id"]
        or str(config.get("OWNER", "")).lower() != operation["owner"].lower()
        or str(config["DEEPLOY_SPECS"].get("job_id")) != job_id
        or config["DEEPLOY_SPECS"].get("revision", 0) != binding["revision"]
        or required_instances(config) != [tuple(item) for item in instances]
        or (operation.get("handoff_retirements", {}).get(node) == binding and plan["previous_configs"][node] != expected)):
      raise ValueError("The deletion changed the exact offline retirement worker.")
    return {_revision_ref(source, attempt) for attempt in ("deploy", "restore")}

  def _require_offline_delete_placement(self, job_id, operation, plan, pointer, *, require_placement_writer=True):
    """Scope historical grant erasure to the authorized writer of the saved job.

    Parameters
    ----------
    job_id, operation, plan, pointer
      Normalized job, signed deletion and plan, and current CStore pointer.
    require_placement_writer : bool, optional
      Require the canonical placement writer for a published replacement's historical scope.

    Returns
    -------
    None
      Raises if the placement cannot authorize erasure of the historical grants.

    Examples
    --------
    >>> dauth._require_offline_delete_placement("7", operation, plan, pointer)  # doctest: +SKIP
    """
    prior = plan.get("canonical_record")
    if (not isinstance(prior, dict) or prior.get("job_id") != job_id or prior.get("deleted") is not False
        or prior.get("pipeline_cid") != operation["previous_pipeline_cid"]
        or prior.get("EE_SENDER") != prior.get("coordinator") or type(prior.get("revision")) is not int
        or not operation["previous_revision"] <= prior["revision"] < operation["target_revision"]
        or not self.bc.verify(prior, return_full_info=True, log_hash_sign_fails=False).valid):
      raise ValueError("Deletion has no authenticated prior placement.")
    if pointer != prior and (
        not isinstance(pointer, dict) or pointer.get("job_id") != job_id or pointer.get("deleted") is not True
        or pointer.get("operation_id") != operation["operation_id"] or pointer.get("revision") != operation["target_revision"]
        or pointer.get("EE_SENDER") != operation["coordinator"] or pointer.get("coordinator") != operation["coordinator"]
        or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
      raise ValueError("The placement changed before historical deletion.")
    if not require_placement_writer:
      return  # Failed Force deletion separately authenticates the writer of the abandoned target.
    placement = (r1fs_documents.read_r1fs_document(self.r1fs, prior["plan_cid"], timeout=10, pin=False)
                 if prior.get("plan_cid") else {})
    if not isinstance(placement, dict):
      raise RuntimeError("The published placement plan is unavailable.")
    if (placement.get("placement_coordinator") or prior["coordinator"]) != operation["coordinator"]:
      raise ValueError("The published placement writer must authorize historical deletion.")

  def _verify_failed_create_reservation(self, operation, plan, records, action):
    """Bind the recovered custody grant to its exact, revoked first attempt.

    Parameters
    ----------
    operation, plan : dict
      Authenticated successor and its immutable configs.
    records : iterable
      Replicated signed operation snapshots.
    action : str
      Requested custody operation.

    Returns
    -------
    None
      Raises until the reservation and source erasure are verified.

    Examples
    --------
    >>> dauth._verify_failed_create_reservation(child, plan, rows, "prepare")  # doctest: +SKIP
    """
    review = operation.get("failed_create_review") or {}
    ref = review.get("parent") or {}
    coord = operation["coordinator"]
    sources = (row for row in records if isinstance(row, dict) and row.get("operation_id") == ref.get("operation_id")
               and row.get("coordinator") == coord and row.get("EE_SENDER") == coord
               and self.bc.verify(row, return_full_info=True, log_hash_sign_fails=False).valid)
    source = max(sources, key=lambda row: row["sequence"], default=None)
    if not source:
      raise RuntimeError("The failed deployment's authenticated reservation is pending.")
    check_failed_source(source, operation["owner"], operation["job_id"], operation["network"], coord)
    hold = dict(operation_id=operation["operation_id"], request_hash=operation["request_hash"],
                plan_cid=operation["plan_cid"], base_sequence=ref.get("sequence"))
    if (source.get("paid_create_successor") != hold or operation["kind"] != "create"
        or source["plan_cid"] != ref.get("plan_cid") or source["sequence"] <= ref.get("sequence", 0)
        or source["app_id"] != operation["app_id"] or source["target_revision"] >= operation["target_revision"]
        or operation.get("previous_pipeline_cid") is not None
        or any(review.get(key) != operation.get(key) for key in ("network", "job_id", "app_id", "coordinator"))
        or review.get("expected_revision") != source["target_revision"]
        or review.get("unconfirmed_nodes") != sorted(source["unconfirmed_nodes"])
        or review.get("target_nodes") != operation["nodes"] or review.get("replacement_licenses") != operation["replacement_licenses"]
        or review.get("paid_nodes") != len(operation["nodes"])):
      raise ValueError("The signed failed deployment did not reserve this successor.")
    job_id = str(operation["job_id"])
    self._require_abandoned_deploy_erasure(job_id, source["operation_id"])
    if action == "prepare":
      if self.time() >= operation["preparation_deadline"]:
        raise ValueError("The recovered attempt's preparation deadline has passed.")
      if self.chainstore_hget(hkey=POINTERS, key=job_id) is not None:
        raise ValueError("Recovery requires an unpublished first deployment.")
      prior = r1fs_documents.read_r1fs_document(self.r1fs, source["plan_cid"], timeout=10, pin=False)
      if not isinstance(prior, dict):
        raise RuntimeError("The failed create's plan is temporarily unavailable.")
      components = source_components(source, prior)
      old_types = {cfg["DEEPLOY_SPECS"].get("job_app_type") for cfg in prior["configs"].values()}
      new_types = {cfg["DEEPLOY_SPECS"].get("job_app_type") for cfg in plan["configs"].values()}
      if new_types != old_types:
        raise ValueError("Recovery must preserve the purchased workload type.")
      if review.get("components") != components or source_components(operation, plan) != components:
        raise ValueError("The proposed stateless workers differ from the original identities.")
      check_replacement_placement(self, operation)  # Refuse before staging any fresh grant.

  def _require_abandoned_deploy_erasure(self, job_id, source_id, *, revision=None):
    """Check both private rows for the exact abandoned deployment revision.

    Parameters
    ----------
    job_id, source_id : str
      Normalized paid job ID and the original signed create's operation ID.

    Returns
    -------
    None
      Raises until this custodian has both the marker and the erased revision.

    Examples
    --------
    >>> dauth._require_abandoned_deploy_erasure("42", source_id)  # doctest: +SKIP
    """
    revision = revision or source_id + ":deploy"
    key = job_id + "|" + revision
    marker = dict(job_id=job_id, revision=revision)
    if (self.chainstore_hget(hkey=REVISIONS, key=key + "|revoked") != marker
        or self.chainstore_hget(hkey=REVISIONS, key=key) != dict(marker, revoked=True)):
      raise RuntimeError("The abandoned grant has not been verifiably revoked and erased.")

  def _require_held_repair_parent(self, operation, records):
    """Resolve the latest authentic retirement hold for this exact child.

    Parameters
    ----------
    operation : dict
      Authenticated child operation.
    records : iterable
      Locally replicated coordinator snapshots.

    Returns
    -------
    tuple
      The signed parent and its reservation for this child.

    Examples
    --------
    >>> parent, hold = plugin._require_held_repair_parent(child, replicas)  # doctest: +SKIP
    """
    parent_ref = operation.get("repair_parent")
    if not isinstance(parent_ref, dict) or type(parent_ref.get("sequence")) is not int:
      raise ValueError("The repair has no valid parent reference.")
    requester = operation["coordinator"]
    parents = [record for record in records if isinstance(record, dict)
               and record.get("operation_id") == parent_ref.get("operation_id")
               and record.get("EE_SENDER") == requester and record.get("coordinator") == requester
               and type(record.get("sequence")) is int
               and self.bc.verify(record, return_full_info=True, log_hash_sign_fails=False).valid]
    if not parents:  # A dAuth with a lagging replica must wait for the authoritative hold.
      raise RuntimeError("The original coordinator's repair hold is unavailable.")
    parent = max(parents, key=lambda record: record["sequence"])
    hold = parent.get("repair_child") or {}
    terminal_revoke = (operation.get("phase") == "completed" and operation.get("abandoned_deploy_revocation_pending") is True
                       and parent.get("phase") == "completed" and parent.get("outcome") == "superseded")
    if ((parent.get("phase") != "holding_for_repair" and not terminal_revoke) or parent.get("mutation") != "node_relink"
        or parent.get("kind") != "update" or operation["kind"] != "update"
        or parent.get("plan_cid") != parent_ref.get("plan_cid")
        or parent_ref["sequence"] != hold.get("base_sequence") or parent["sequence"] <= parent_ref["sequence"]
        or hold.get("operation_id") != operation["operation_id"] or hold.get("request_hash") != operation["request_hash"]
        or parent["operation_id"] == operation["operation_id"] or parent["target_revision"] >= operation["target_revision"]
        or any(parent.get(key) != operation.get(key) for key in (
          "app_id", "job_id", "network", "owner", "previous_pipeline_cid", "previous_revision",
          "previous_secret_revision"))):
      raise ValueError("The original operation has not authorized this repair.")
    return parent, hold

  def _verify_held_repair_parent(self, operation, body, plan, records):
    """Bind a repair's custody actions to the original coordinator's held operation.

    A signature on the child alone cannot supersede an active parent. Its latest
    signed hold names exactly this child, the approved request and recipient aliases.

    Parameters
    ----------
    operation, body, plan : dict
      Authenticated child, custody request and immutable per-node plans.
    records : iterable
      Locally persisted operation replicas.

    Returns
    -------
    None
      Raises when the signed hold or authorized recipients do not agree.

    Examples
    --------
    >>> plugin._verify_held_repair_parent(child, body, plan, replicas)  # doctest: +SKIP
    """
    parent, hold = self._require_held_repair_parent(operation, records)
    if (parent.get("previous_revision") != 0 or parent.get("previous_operation_id")
        or parent.get("previous_secret_revision") or operation.get("previous_operation_id")):
      raise ValueError("Same-host repair requires the original legacy revision.")
    pairs = hold.get("node_aliases")
    if (not isinstance(pairs, list) or not pairs
        or any(not isinstance(pair, (list, tuple)) or len(pair) != 2 or not all(isinstance(n, str) and n for n in pair)
               for pair in pairs)):
      raise ValueError("The original operation has no authorized relink placement.")
    old, new = zip(*pairs)
    nodes = set(operation["nodes"])
    reviewed = hold.get("licenses")
    if (not isinstance(reviewed, dict) or set(reviewed) != nodes or reviewed != operation.get("repair_licenses")
        or any(not isinstance(pair, list) or len(pair) != 2 or type(pair[0]) is not int
               or not isinstance(pair[1], str) or pair[1] != pair[1].lower() for pair in reviewed.values())
        or len(old) != len(set(old)) or len(new) != len(set(new)) or set(old) & nodes
        or len(nodes) != len(operation["nodes"]) or len(nodes) != len(operation["previous_nodes"])
        or set(operation["previous_nodes"]) != nodes or not set(new) <= nodes
        or type(operation.get("rotate_main_tunnel", False)) is not bool):
      raise ValueError("Invalid repair secret recipients.")
    if body["action"] == "prepare" and (body.get("node_aliases") != pairs or body.get("identity_aliases")):
      raise ValueError("The repair secret recipients changed.")
    if body["action"] in ("prepare", "status"):
      reverse = {current: previous for previous, current in pairs}
      addresses = {node: self.bc.node_address_to_eth_address(node) for node in nodes}
      slots = {eth.lower(): self.bc.node_address_to_eth_address(reverse.get(node, node)) for node, eth in addresses.items()}
      self._check_repair_paid_job(operation["job_id"], operation["owner"], slots)
      # An unversioned writer rejects a legacy placement with an inactive license even on a partitioned replica.
      if any(self.bc.is_node_licensed(node_address=node) is not False for node in old):
        raise ValueError("An earlier repair identity still has an active license.")
      licenses = {eth.lower(): self._current_repair_license(eth) for eth in addresses.values()}  # Keep EIP-55 case for Web3.
      if (any(licenses[eth.lower()] != reviewed[node] for node, eth in addresses.items())
          or len({license_id for license_id, _ in licenses.values()}) != len(nodes)):
        raise ValueError("A repair recipient no longer owns the reviewed license.")
      operation["_repair_grant"] = dict(owner=operation["owner"], slots=slots, licenses=licenses)
    for configs in (plan["configs"], plan["previous_configs"]):
      for config in configs.values():
        placement = config["DEEPLOY_SPECS"].get("current_target_nodes")
        if not isinstance(placement, list) or len(placement) != len(nodes) or set(placement) != nodes:
          raise ValueError("A repair plan contains a different placement.")

  def _check_repair_paid_job(self, job_id, owner, slots):
    """Require each reviewed slot to match exactly one currently paid address.

    During migration a paid slot can still name its old address. Its counterpart
    is restricted to the one recorded at preparation.

    Parameters
    ----------
    job_id, owner : str
      On-chain job and expected escrow owner.
    slots : dict
      Lowercase current ETH address to checksummed original paid address.

    Returns
    -------
    None
      Raises if ownership or any paid slot has changed.

    Examples
    --------
    >>> plugin._check_repair_paid_job("31", owner, current_to_previous)  # doctest: +SKIP
    """
    job = self.bc.get_job_details(job_id=int(job_id))
    active = job.get("activeNodes") if isinstance(job, dict) else None
    if (not isinstance(active, (list, tuple)) or not slots or len(active) != len(slots)
        or str(job.get("escrowOwner", "")).lower() != owner.lower()
        or type(job.get("numberOfNodesRequested")) is not int or job["numberOfNodesRequested"] != len(slots)):
      raise ValueError("The current job owner or paid placement changed.")
    paid = {str(address).lower() for address in active}
    if len(paid) != len(slots) or any(len({node, prior.lower()} & paid) != 1 for node, prior in slots.items()):
      raise ValueError("The current job owner or paid placement changed.")

  def _current_repair_license(self, eth):
    """Read the active license identity of an exact repair worker.

    Parameters
    ----------
    eth : str
      Current worker ETH address, preserving its Web3 checksum.

    Returns
    -------
    list
      License ID and license owner; raises if the address is no longer registered.

    Examples
    --------
    >>> plugin._current_repair_license(worker_eth)  # doctest: +SKIP
    [42, '0xowner']
    """
    info = self.bc.get_node_license_info(node_address_eth=eth, raise_if_error=True)
    if (not isinstance(info, dict) or info.get("isValid") is not True or str(info.get("nodeAddress")).lower() != eth.lower()
        or type(info.get("licenseId")) is not int or not isinstance(info.get("owner"), str) or not info["owner"]):
      raise ValueError("A repair recipient has no active license.")
    return [info["licenseId"], info["owner"].lower()]

  def _deployment_secret_record(self, job_id, revision):
    """Return one exact, unrevoked record; never substitute current secrets."""
    key = job_id + "|" + revision
    if self.chainstore_hget(hkey=REVISIONS, key=key + "|revoked"):
      raise ValueError("Deployment secret revision is revoked.")
    record = self.chainstore_hget(hkey=REVISIONS, key=key)
    if record is not None and (
      not isinstance(record, dict) or record.get("revoked")
      or record.get("job_id") != job_id or record.get("revision") != revision
    ):
      raise ValueError("Invalid deployment secret revision.")
    return record

  def _r1db_tunnel_token_paths(self, configs, node):
    """Select only the managed R1DB environment token of the replaced node.

    Parameters
    ----------
    configs, node
      Validated replacement config map and incoming worker address.

    Returns
    -------
    list
      Exact dAuth fragment paths for this worker's slot credential.

    Examples
    --------
    >>> paths = dauth._r1db_tunnel_token_paths(configs, incoming)  # doctest: +SKIP
    """
    config = configs[node]
    paths = [path for path in self._iter_deeploy_dauth_placeholder_paths(config)
             if len(path) == 9 and path[0] == "PLUGINS" and path[2] == "INSTANCES"
             and path[4:] == [CANONICAL_PER_NODE_CONFIG_KEY, "byNode", node, "ENV", "CF_TUNNEL_TOKEN"]
             and self._is_cockroachdb_plugin_instance(config["PLUGINS"][path[1]]["INSTANCES"][path[3]])]
    if not paths:
      raise ValueError("The incoming R1DB slot has no exact tunnel credential in custody.")
    return paths

  def _failed_r1db_tunnel_fences(self, operation, slots, rotations=None):
    """Recover the last verified cutover for a failed rollout of the same publication.

    Parameters
    ----------
    operation, slots, rotations : dict
      Authenticated operation scope, saved tunnel identities and proposed moves.

    Returns
    -------
    dict
      Prior provider credential digests for moved slots covered by completed cleanup.

    Examples
    --------
    >>> digests = dauth._failed_r1db_tunnel_fences(operation, saved_slots, rotations)  # doctest: +SKIP
    """
    records = (self.chainstore_hgetall(hkey="DEEPLOY_OPERATIONS") or {}).values()
    fences = failed_r1db_tunnel_fences(
      records, operation, slots,
      lambda row: r1fs_documents.read_r1fs_document(self.r1fs, row["plan_cid"], timeout=10, pin=False),
      lambda row: self._signed_handoff_row(row) and (
        row["coordinator"] == operation["coordinator"] or self._is_protocol_oracle_eth(self.bc.node_address_to_eth_address(row["coordinator"]))
      ),
    )
    if rotations is not None:
      require_r1db_fence_coverage(fences, rotations, slots)
    for row, _ in fences.values():
      self._require_abandoned_deploy_erasure(str(operation["job_id"]), row["operation_id"])
    return {provider_id: digest for provider_id, (_, digest) in fences.items()}

  def _stage_r1db_tunnel_grant(self, operation, rotations, record, body, failed_fences):
    """Keep the prepared credential bundle private until the provider fence is recorded.

    Parameters
    ----------
    operation, rotations, record, body, failed_fences : dict
      Signed operation, verified moves, prior credentials, preparation request and authenticated earlier cutovers.

    Returns
    -------
    None
      Updates the grant record for protected staging in place.

    Examples
    --------
    >>> dauth._stage_r1db_tunnel_grant(operation, rotations, record, body, fences)  # doctest: +SKIP
    """
    secrets = body.get("r1db_tunnel_secrets")
    if not isinstance(secrets, dict) or set(secrets) != set(rotations) or self.time() >= operation["preparation_deadline"]:
      raise ValueError("The R1DB tunnel credential staging request is invalid or expired.")
    account = body.get("r1db_tunnel_account")  # The protected saved token independently proves the account on every slot.
    if not isinstance(account, str) or not re.fullmatch(r"[0-9a-f]{32}", account):
      raise ValueError("The staged R1DB account is invalid.")
    check_replacement_placement(self, operation)
    previous = {}
    for provider_id, move in rotations.items():
      fresh = base64.b64decode(secrets[provider_id], validate=True)
      if len(fresh) != 32:
        raise ValueError("The R1DB tunnel credential stage is invalid.")
      for path in self._r1db_tunnel_token_paths(record["replacement_pipelines"], move["node"]):
        _, token = self._get_dauth_secret_fragment_value(record["job_secrets"], path)
        saved = tunnel_token_secret(token, account, provider_id)
        if saved == fresh:
          raise ValueError("The staged R1DB credential must differ from the saved one.")
        fingerprint = hashlib.sha256(saved).hexdigest()
        if previous.setdefault(provider_id, [fingerprint] + ([failed_fences[provider_id]] if provider_id in failed_fences else []))[0] != fingerprint:
          raise ValueError("The saved R1DB slot does not identify a single credential.")
    record[R1DB_STAGED_PIPELINES] = record.pop("replacement_pipelines")  # Even a previous dAuth cannot serve this row.
    record[R1DB_ROTATION_STAGE] = dict(plan_cid=operation["plan_cid"], account=account, secrets=secrets, previous=previous)
    record["revision"] += ":r1db_rotation_stage"  # Delayed stage writes never replace an active grant.

  def _activate_r1db_tunnel_grant(self, job_id, operation, plan, body):
    """Return the admitted coordinator's secret seed or activate its fenced grant.

    Parameters
    ----------
    job_id, operation, plan, body
      Normalized job ID, signed operation, immutable plan and verified status request.

    Returns
    -------
    dict
      Signed-response values with a coordinator-only encrypted stage or activation acknowledgement.

    Examples
    --------
    >>> result = dauth._activate_r1db_tunnel_grant('31', operation, plan, body)  # doctest: +SKIP
    """
    reference = _revision_ref(operation, "deploy")
    active = self._deployment_secret_record(job_id, reference)
    if active is not None:
      if (active.get("r1db_rotation_plan_cid") != operation["plan_cid"]
          or active.get(R1DB_SCOPED_PIPELINES) != plan["configs"]
          or active.get("replacement_licenses") != operation["replacement_licenses"]
          or active.get("replacement_owner") != operation["owner"]):
        raise ValueError("The R1DB tunnel grant was prepared by a different operation.")
      # Reconfirm replication before permitting dispatch, including after an ambiguous activation reply.
      if not self.chainstore_hset(hkey=REVISIONS, key=job_id + "|" + reference, value=active,
                                  **dauth_registry_write_kwargs(self)):
        raise RuntimeError("R1DB tunnel custody replication is pending.")
      return dict(prepared=True, r1db_rotation_active=True)
    pending = self._deployment_secret_record(job_id, reference + ":r1db_rotation_stage")
    stage = (pending or {}).get(R1DB_ROTATION_STAGE)
    if (not isinstance(stage, dict) or stage.get("plan_cid") != operation["plan_cid"]
        or pending.get(R1DB_STAGED_PIPELINES) != plan["configs"]
        or pending.get("replacement_licenses") != operation["replacement_licenses"]
        or pending.get("replacement_owner") != operation["owner"]
        or pending.get("stateless_fallback_grant") != _stateless_fallback_grant(operation)):
      raise RuntimeError("The exact staged R1DB tunnel grant is unavailable on this custodian.")
    if self._load_dauth_pipeline_cid(job_id) != operation["previous_pipeline_cid"]:
      raise ValueError("The published job changed before R1DB tunnel rotation.")
    check_replacement_placement(self, operation)
    tokens = body.get("r1db_tunnel_tokens")
    if tokens is None:
      encrypted = self.bc.encrypt_str(str_data=self.json_dumps(stage), str_recipient=operation["coordinator"])
      if not isinstance(encrypted, str) or not encrypted:
        raise RuntimeError("Could not encrypt the R1DB tunnel stage to its coordinator.")
      return dict(prepared=True, encrypted_r1db_rotation=encrypted)  # No other oracle receives the seed.
    rotations = plan[R1DB_TUNNEL_ROTATIONS]
    if operation.get(R1DB_TUNNELS_DISCONNECTED) is not True or not isinstance(tokens, dict) or set(tokens) != set(rotations):
      raise ValueError("The R1DB tunnel activation has no confirmed disconnection proof.")
    fingerprints = {provider_id: hashlib.sha256(base64.b64decode(value)).hexdigest()
                    for provider_id, value in stage["secrets"].items()}
    if operation.get(R1DB_TUNNEL_FINGERPRINTS) != fingerprints:
      raise ValueError("The R1DB disconnect proof does not match the staged credentials.")
    active = copy.deepcopy(pending)  # Do not mutate the immutable protected stage shared by other custodians.
    active.pop(R1DB_ROTATION_STAGE)
    active[R1DB_SCOPED_PIPELINES] = active.pop(R1DB_STAGED_PIPELINES)  # Older dAuth cannot release an unscoped copy.
    active["r1db_rotation_plan_cid"] = operation["plan_cid"]
    active["revision"] = reference
    for provider_id, move in rotations.items():
      if tunnel_token_secret(tokens[provider_id], stage["account"], provider_id) != base64.b64decode(stage["secrets"][provider_id]):
        raise ValueError("Cloudflare returned a different R1DB tunnel credential from the staged rotation.")
      for path in self._r1db_tunnel_token_paths(plan["configs"], move["node"]):
        self._set_dauth_secret_fragment_value(active["job_secrets"], path, tokens[provider_id])
    if not self.chainstore_hset(hkey=REVISIONS, key=job_id + "|" + reference, value=active,
                                **dauth_registry_write_kwargs(self)):
      raise RuntimeError("R1DB tunnel custody activation is pending.")
    return dict(prepared=True, r1db_rotation_active=True)

  def _prepare_deployment_secret_revisions(self, job_id, operation, plan, body):
    """
    Reconcile target and restoration copies without changing the active CID.

    Checks that the job's active pipeline is still the one the operation was built on and collects the secret
    values the previous revision holds. It then builds one secret-revision record per attempt of the plan: the
    restoration copy (``previous_configs``) and the target copy (``configs``). A record holds the job's secret
    values and one pipeline configuration per target node, so it grows with the number of nodes and with the
    size of the configurations. Both records are built and checked before either is written; each is then
    written to the dAuth registry peers and must be confirmed.

    Parameters
    ----------
    job_id : str
      The normalized Deeploy job ID.
    operation : dict
      The authenticated operation from ``_deployment_secret_context``, in its "preparing" phase.
    plan : dict
      The operation's verified plan: ``configs`` and ``previous_configs``, each keyed by node.
    body : dict
      The verified request body. ``new_secrets`` and ``previous_new_secrets`` carry fresh secret values;
      ``identity_aliases`` and ``node_aliases`` carry the renames of a scale-up and of a relink.

    Returns
    -------
    None
      The records are in the chain store, under ``DAUTH_JOB_SECRET_REVISIONS``.

    Raises
    ------
    ValueError
      When the active pipeline or the previous revision changed, a create would replace an active pipeline,
      a staged revision would get other values, or the secret values cannot be completed. All are final: the
      same request fails again.
    DeploymentSecretRecordTooLarge
      When the chain store refuses either record for its size: a ``ValueError`` too, and the one failure the
      dAuth endpoint names to the caller.
    RuntimeError
      When the previous secret revision is not available, or a record's write failed for another reason,
      such as no confirmation in time (retryable).

    Notes
    -----
    The chain store refuses a record over its size cap and reports the outcome word ``refused_too_large``
    through ``result_info``. That refusal is final, for either copy, so it gets its own error type, which
    carries no text (so no value, key or node). ``reconcile_job_secrets`` answers every failure with one fixed
    text and, for this type only, the reason code ``record_too_large``, from which the caller's client makes
    its own text. The restoration copy is written first; when it is the one refused, nothing is stored. Every
    other refusal of the store (``refused_too_deep`` and ``refused_unencodable`` among them) keeps the
    "pending" error and gets no code.

    Examples
    --------
    >>> self._prepare_deployment_secret_revisions("42", operation, plan, body)   # an update of job 42
    >>> staged = self.chainstore_hgetall(hkey="DAUTH_JOB_SECRET_REVISIONS")
    >>> sorted(key for key in staged if key.startswith("42|" + operation["operation_id"]))
    ['42|<operation_id>:deploy', '42|<operation_id>:restore']
    """
    prior_cid, prior_pipeline = self._load_dauth_job_pipeline_record(job_id)
    if prior_cid != operation.get("previous_pipeline_cid"):
      raise ValueError("The active pipeline changed before preparation.")
    prior_bundle = None
    if operation["kind"] == "update":
      if (not isinstance(prior_pipeline, dict)
          or prior_pipeline.get("DEEPLOY_SPECS", {}).get("revision", 0) != operation["previous_revision"]):
        raise ValueError("The previous deployment revision changed.")
      prior_reference = prior_pipeline.get("DEEPLOY_SPECS", {}).get("secret_revision")
      if prior_reference != operation.get("previous_secret_revision"):
        raise ValueError("The previous secret revision changed.")
      if prior_reference:
        prior_bundle = self._deployment_secret_record(job_id, prior_reference)
        if prior_bundle is None:
          raise RuntimeError("The previous secret revision is unavailable.")
        if ":repair_v1:" in prior_reference:
          prior_bundle = dict(prior_bundle, pipelines=prior_bundle["repair_pipelines"])  # Future ordinary edits reuse these values.
      elif (self._load_dauth_job_secret_bundle(job_id) is not None
            or any(self._iter_deeploy_dauth_placeholder_paths(prior_pipeline))):
        prior_bundle = self._load_current_dauth_secret_bundle(job_id, prior_cid, prior_pipeline, require_unversioned=True)
      else:
        # First updates can recover values from the published plaintext
        # configuration without requiring an already-existing dAuth bundle.
        _, prior_secrets = self._extract_and_redact_deeploy_dauth_secrets(prior_pipeline)
        prior_bundle = dict(job_id=job_id, job_secrets=prior_secrets or {})
        if self._load_dauth_pipeline_cid(job_id) != prior_cid:
          raise ValueError("The active pipeline changed before preparation.")
    elif prior_cid:
      raise ValueError("A create cannot replace an active pipeline.")
    # A relinked node takes over the old node's values, including its per-node secret paths.
    node_aliases = dict(body.get("node_aliases") or [])
    is_repair = operation.get("mutation") == "same_host_repair_v1"
    replacing = operation.get("mutation") in STATELESS_MUTATIONS
    if replacing and set(operation.get("replacement_licenses", ())) != set(plan["configs"]):
      raise ValueError("Replacement custody requires an exact license binding for every target.")
    if prior_bundle and "failed_create_pipelines" in prior_bundle:
      prior_bundle = dict(prior_bundle, pipelines=prior_bundle["failed_create_pipelines"])
    if prior_bundle and "replacement_pipelines" in prior_bundle:
      # Later edits still inherit protected values from the committed replacement.
      prior_bundle = dict(prior_bundle, pipelines=prior_bundle["replacement_pipelines"])
    r1db_scoped = isinstance(prior_bundle, dict) and R1DB_SCOPED_PIPELINES in prior_bundle
    if r1db_scoped:
      if is_repair:
        raise ValueError("An R1DB slot allocation requires Force edit instead of a Git worker repair.")
      prior_bundle = dict(prior_bundle, pipelines=prior_bundle[R1DB_SCOPED_PIPELINES])
    if is_repair:
      # A legacy CID may combine plaintext connector fields and separately custodied environment values.
      canonical, inline = self._extract_and_redact_deeploy_dauth_secrets(prior_pipeline)
      prior_bundle = dict(prior_bundle, job_secrets=self._merge_deeploy_dauth_secret_fragments(
        copy.deepcopy(prior_bundle.get("job_secrets") or {}), inline, reject_conflicts=True,
      ))
      if str(prior_pipeline.get("OWNER", "")).lower() != operation["owner"].lower():
        raise ValueError("The stored job has a different owner.")
      old_nodes = prior_pipeline["DEEPLOY_SPECS"].get("current_target_nodes", [])
      targets = set(operation["nodes"])
      old_eth = {self.bc.node_address_to_eth_address(node).lower() for node in node_aliases}
      new_eth = {self.bc.node_address_to_eth_address(node).lower() for node in targets}
      if (not set(node_aliases) <= set(old_nodes) or len(old_eth) != len(node_aliases) or old_eth & new_eth
          or len(old_nodes) != len(targets) or {node_aliases.get(node, node) for node in old_nodes} != targets
          or len(new_eth) != len(targets) or new_eth & self._dauth_revoked_nodes.keys()):
        raise ValueError("The repair cannot grant secrets to this placement.")
    if node_aliases:
      prior_pipeline = relink_pipeline(prior_pipeline, node_aliases)
      # Work on a new bundle; the original revision still owns its immutable recipient map.
      prior_bundle = dict(prior_bundle, job_secrets=relink_pipeline(prior_bundle["job_secrets"], node_aliases))
      if "pipelines" in prior_bundle:
        prior_bundle["pipelines"] = relink_configs(prior_bundle["pipelines"], node_aliases)
    aliases = {tuple(current): tuple(source) for current, source in body.get("identity_aliases", [])}
    cockroach_slots = {}
    rotations = {}
    saved_slots = {}
    force_edit = operation.get("replacement_mode") == FORCE_EDIT_MODE
    managed_r1db = isinstance(prior_pipeline, dict) and self._plugins_have_cockroachdb_instance(prior_pipeline.get("PLUGINS"))
    if managed_r1db:
      saved_slots = saved_r1db_tunnel_slots(self._saved_r1db_allocation(prior_pipeline))
    if force_edit and managed_r1db:
      if str(prior_pipeline.get("OWNER", "")).lower() != operation["owner"].lower():
        raise ValueError("The stored R1DB job belongs to a different owner.")
      targets = operation["nodes"]
      allocation = self._force_edit_cockroachdb_allocation(prior_pipeline, targets)
      if any(self._get_cockroachdb_allocation_from_specs(config["DEEPLOY_SPECS"]) != allocation
             or config["DEEPLOY_SPECS"].get("current_target_nodes") != targets for config in plan["configs"].values()):
        raise ValueError("Force edit custody requires the authenticated R1DB slot allocation.")
      previous = prior_pipeline["DEEPLOY_SPECS"]["current_target_nodes"]
      cockroach_slots = {node: (previous[index], index) for index, node in enumerate(targets)}
      if targets != previous:
        rotations = moved_r1db_tunnels(allocation, previous)
    if (bool(rotations) != (operation.get(R1DB_TUNNEL_ROTATION) is True)
        or rotations != plan.get(R1DB_TUNNEL_ROTATIONS, {})):
      raise ValueError("The R1DB move is missing the exact tunnel rotation plan.")
    failed_fences = self._failed_r1db_tunnel_fences(operation, saved_slots, rotations) if saved_slots else {}
    records = []
    for attempt, key, fragments in (
      # Only canonical custody can supply the original worker's secrets for a repair.
      ("restore", "previous_configs", None if is_repair else body.get("previous_new_secrets")),
      ("deploy", "configs", body.get("new_secrets")),
    ):
      configs = plan[key]
      if not configs:
        continue
      reference = _revision_ref(operation, attempt)
      bundle = dict(job_id=job_id, job_secrets={})
      prior_configs = (prior_bundle or {}).get("pipelines", {} if is_repair else plan["previous_configs"])
      for node, config in configs.items():
        source = prior_configs.get(node, prior_pipeline)
        if is_repair and required_instances(config) != required_instances(source):
          raise ValueError("The repair would give a different worker instance access to protected values.")
        node_bundle = self._build_complete_dauth_job_secret_bundle(
          job_id, config, fragments,
          prior_bundle=prior_bundle, prior_pipeline=source,
          current_identity_aliases=aliases if attempt == "deploy" else None,
          match_prior_instance=operation.get("mutation") == RESOURCE_REDISTRIBUTION,
          **({"force_edit": True, "cockroach_slots": cockroach_slots} if force_edit and attempt == "deploy" else {}),
        )
        bundle["job_secrets"] = self._merge_deeploy_dauth_secret_fragments(
          bundle["job_secrets"], node_bundle["job_secrets"], reject_conflicts=True,
        )
      record = dict(bundle, revision=reference, pipelines=copy.deepcopy(configs))
      if is_repair:
        record["repair_plan_cid"] = operation["plan_cid"]  # Recovery status can verify the exact prepared plan.
        record["repair_grant"] = operation["_repair_grant"]  # Each direct fetch must still own the reviewed license.
      if replacing:
        # Earlier dAuth versions require the ordinary "pipelines" field and cannot grant this revision.
        placements = "failed_create_pipelines" if operation["mutation"] == FAILED_CREATE_REPLACEMENT else "replacement_pipelines"
        record[placements] = record.pop("pipelines")
        if operation["mutation"] == FAILED_CREATE_REPLACEMENT:
          record["failed_create_source"] = operation["failed_create_review"]["parent"]["operation_id"]
        record["replacement_licenses"] = operation["replacement_licenses"]
        record["replacement_owner"] = operation["owner"]
        if operation.get("stateless_fallback") is True:
          record["stateless_fallback_grant"] = _stateless_fallback_grant(operation)  # Bind the accepted edit on replay.
      if rotations:
        self._stage_r1db_tunnel_grant(operation, rotations, record, body, failed_fences)
      elif r1db_scoped:
        placements = "replacement_pipelines" if replacing else "pipelines"
        record[R1DB_SCOPED_PIPELINES] = record.pop(placements)  # Preserve isolation across later edits and rollback grants.
      records.append((record["revision"], record))
    if is_repair:
      # An unapproved token change must never commit a restore plan that still uses a revoked connector.
      reconcile_restore_tunnel(self, canonical, records[0][1], records[1][1], body.get("new_secrets") or {},
                               operation.get("rotate_main_tunnel", False))
      for _, record in records:
        # An old dAuth requires a "pipelines" grant. It must reject even a fully replicated repair record.
        record["repair_pipelines"] = record.pop("pipelines")
    for reference, record in records:
      existing = self._deployment_secret_record(job_id, reference)
      if existing is not None and existing != record:
        raise ValueError("An immutable secret revision cannot be replaced.")
    if operation["kind"] == "update":
      # Validate all credentials and recipient bindings before the first durable scope or grant write.
      if operation.get("stateless_fallback") is True:
        pointer = self.chainstore_hget(hkey=POINTERS, key=job_id)
        if (isinstance(pointer, dict) and pointer.get("EE_SIGN") != operation.get("predecessor_pointer_signature")) or (
            not isinstance(pointer, dict) and pointer != prior_cid):
          raise ValueError("The offline replacement's previous publication changed.")
      history = (self.chainstore_hgetall(hkey="DEEPLOY_OPERATIONS") or {}).values()
      self._check_handoff_scope(job_id, operation, plan, history, "prepare", canonical=prior_pipeline)
    # Validate both copies before staging either. A partial replication can still
    # need recovery, but invalid target placeholders must not create an orphan.
    if is_repair:
      # Hold the legacy pointer on this custodian even if the old licenses later become active again.
      if not self.chainstore_hset(hkey=REVISIONS, key=job_id + "|repair_hold|" + prior_cid,
                                  value=operation["repair_parent"], **dauth_registry_write_kwargs(self)):
        raise RuntimeError("The repair's custody hold is pending.")
    for reference, record in records:
      # The dict the chain store fills with its word for how the write ended; read when the write failed.
      info = {}
      # The same write as before, now with the caller's dict, so a failure can be told by its cause.
      if not self.chainstore_hset(hkey=REVISIONS, key=job_id + "|" + reference, value=record,
                                  result_info=info, **dauth_registry_write_kwargs(self)):
        if info["outcome"] == "refused_too_large":
          # The record is over the chain store's size cap, here and on every other oracle: no retry can store
          # it, so it is a final error that says what to change. Before, it ended in the retryable "pending"
          # error below, like a write that was only not confirmed yet. A type of its own (before, a plain
          # ValueError), so that the endpoint can give the caller the reason code of this one refusal. No text:
          # the endpoint reads the type only and the client words the refusal, so a text here had no reader.
          raise DeploymentSecretRecordTooLarge()
        raise RuntimeError("Deployment secret preparation is pending.")

  def _deployment_secrets_prepared(self, job_id, operation, plan):
    """Confirm existing preparation after a crash without regenerating values."""
    records = []
    for key in ("previous_configs", "configs"):
      configs = plan[key]
      if not configs:
        continue
      reference = next(iter(configs.values()))["DEEPLOY_SPECS"]["secret_revision"]
      rotation = operation.get(R1DB_TUNNEL_ROTATION) is True
      if rotation:
        reference += ":r1db_rotation_stage"  # Preparation can recover from any replicated custodian.
      try:
        record = self._deployment_secret_record(job_id, reference)
      except ValueError:
        # Interrupted cleanup may have replicated its marker before erasure.
        # Report incomplete so the coordinator can finish that same cleanup.
        return False
      placements = "repair_pipelines" if operation.get("mutation") == "same_host_repair_v1" else "pipelines"
      if operation.get("mutation") in STATELESS_MUTATIONS:
        placements = "failed_create_pipelines" if operation["mutation"] == FAILED_CREATE_REPLACEMENT else "replacement_pipelines"
        if (record is None or record.get("replacement_licenses") != operation.get("replacement_licenses")
            or record.get("replacement_owner") != operation["owner"]
            or record.get("stateless_fallback_grant") != _stateless_fallback_grant(operation)):
          return False  # Recovery must not treat an ordinary grant as a scoped replacement grant.
        if rotation:
          placements = R1DB_STAGED_PIPELINES
          stage = record.get(R1DB_ROTATION_STAGE)
          if not isinstance(stage, dict) or stage.get("plan_cid") != operation["plan_cid"]:
            return False  # A non-staged or mismatched record cannot release a provider rotation.
      if isinstance(record, dict) and R1DB_SCOPED_PIPELINES in record:
        placements = R1DB_SCOPED_PIPELINES  # Later revisions still carry a per-recipient R1DB grant.
      if (record is None or record.get(placements) != configs or
          (operation.get("mutation") == "same_host_repair_v1" and (
            record.get("repair_plan_cid") != operation["plan_cid"] or record.get("repair_grant") != operation["_repair_grant"]))):
        return False
      records.append((reference, record))
    for reference, record in records:
      if not self.chainstore_hset(hkey=REVISIONS, key=job_id + "|" + reference, value=record,
                                  **dauth_registry_write_kwargs(self)):
        raise RuntimeError("Deployment secret replication is pending.")
    return True

  def _publish_deployment_secrets(self, job_id, operation, plan, pointer, deleted=False, resume_only=False):
    """
    Bind custodied secrets to a verified coordinator-signed final pointer.

    Verifies that ``pointer`` is the coordinator's signed publication for exactly this
    operation and that it has not been superseded. For a deployment it reads the
    published configuration from R1FS, checks it against the plan, and turns the
    prepared secret revision of the active attempt into the job's current, signed
    secret bundle; for a delete it revokes the job's previous secret revision and
    publishes an empty bundle. It then writes the bundle, writes the pointer and removes the
    previous pipeline CID from R1FS. The published-configuration read runs on the
    single dAuth request thread with a 10-second fetch timeout and pinning
    disabled.

    Parameters
    ----------
    job_id : str
      The normalized Deeploy job ID.
    operation : dict
      The authenticated operation from ``_deployment_secret_context``; its phase is
      "finalizing", "finalizing_recovery" or (for a delete) "retiring_previous".
    plan : dict
      The operation's verified plan (``configs`` and ``previous_configs``). With
      phase "finalizing_recovery" the restored ``previous_configs`` are published,
      otherwise ``configs``.
    pointer : dict or None
      The coordinator-signed final deployment pointer from the request body
      (``job_id``, ``revision``, ``operation_id``, ``coordinator``, ``deleted``,
      ``pipeline_cid`` and, unless deleted, ``plan_cid``). None is rejected.
    deleted : bool, optional
      True for a delete: the pointer must carry ``pipeline_cid`` None, the job's
      previous secret revision is revoked and an empty bundle is published in place
      of the prepared one. Default False.
    resume_only : bool, optional
      A replacement may finish only if an exact signed custody write or pointer
      proves that publication already started.

    Returns
    -------
    bool
      True after publication. False when a resume-only call finds no proof of
      an earlier write. A missing replica does not prove publication failed.

    Raises
    ------
    ValueError
      When the pointer is missing, unsigned or does not match the operation, the
      publication was superseded, the published configuration differs from the
      plan, or the prepared secret revision is revoked or invalid.
    RuntimeError
      When the published configuration or the prepared secrets are not available, or
      a chain-store write was not confirmed (all retryable).

    Notes
    -----
    A recognized protection marker is part of the signed pointer. It
    requires the exact published CID to authenticate with the oracle key
    and disables passphrase fallback. Unmarked pointers still support
    legacy reads. A missing key for protected verification is retryable.

    Examples
    --------
    >>> self._publish_deployment_secrets("42", operation, plan, body["pointer"])
    >>> self._load_dauth_pipeline_cid("42") == body["pointer"]["pipeline_cid"]
    True
    """
    if not isinstance(pointer, dict):
      raise ValueError("A signed deployment publication pointer is required.")
    replacing = operation.get("mutation") in STATELESS_MUTATIONS
    placement_predecessor = operation.get("predecessor_pointer_signature") if not replacing else None
    guarded = uses_placement_publication(operation)  # Verify the same exact intents for own-oracle updates.
    restoring = operation["phase"] == "finalizing_recovery"
    deploy_pointer = operation.get("deploy_publication")
    generation = operation["target_revision"]
    if (guarded and restoring and pointer.get("revision") == generation + 1
        and matches_placement_publication(self, operation, deploy_pointer, "deploy")
        and matches_placement_publication(self, operation, pointer, "restore")):
      generation += 1  # ChainStore enforces strictly newer generations for different contents.
    expected = dict(job_id=job_id, revision=generation,
                    operation_id=operation["operation_id"], coordinator=operation["coordinator"],
                    deleted=deleted, pipeline_cid=None if deleted else pointer.get("pipeline_cid"))
    if not deleted:
      expected["plan_cid"] = operation["plan_cid"]
      # A protected marker is optional so already-signed publication intents stay valid.
      mode = pointer.get(r1fs_documents.R1FS_ENCRYPTION)
      if mode in r1fs_documents.PROTECTED_R1FS_MODES:
        # The signed CID will be checked with the protected key before this pointer can publish.
        expected[r1fs_documents.R1FS_ENCRYPTION] = mode
    if ({key: value for key, value in pointer.items() if key not in AUTH_FIELDS} != expected
        or pointer.get("EE_SENDER") != operation["coordinator"]
        or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
      raise ValueError("Invalid deployment publication pointer.")
    current = self.chainstore_hget(hkey=POINTERS, key=job_id)
    current_fields = {key: value for key, value in current.items() if key not in AUTH_FIELDS} if isinstance(current, dict) else current
    if replacing and pointer != operation.get("replacement_publication"):
      raise ValueError("The replacement pointer must match the persisted publication intent.")
    already_published = current_fields == expected
    if guarded:
      attempt = "restore" if restoring else "deploy"
      if operation.get(attempt + "_publication") is not None and not matches_placement_publication(self, operation, pointer, attempt):
        raise ValueError("The placement pointer must match the persisted publication intent.")
    if (replacing or guarded) and already_published:
      # An unauthenticated replica cannot waive the exact placement check for a new publication.
      already_published = (current.get("EE_SENDER") == operation["coordinator"]
                           and self.bc.verify(current, return_full_info=True, log_hash_sign_fails=False).valid)
      if guarded and operation.get(attempt + "_publication") is not None:
        already_published = already_published and current == pointer  # The persisted attempt pins the exact publication.
    restoring_deploy = (guarded and restoring and matches_placement_publication(self, operation, current, "deploy"))
    if operation.get("current_placement_edit") is True and not (already_published or restoring_deploy) and (
        current != plan.get("current_placement_pointer")):
      raise ValueError("The previous signed placement changed before publication.")
    if placement_predecessor and not (already_published or restoring_deploy) and (
        not isinstance(current, dict) or current.get("EE_SIGN") != placement_predecessor
        or not self.bc.verify(current, return_full_info=True, log_hash_sign_fails=False).valid):
      raise ValueError("The previous signed placement changed before publication.")
    if not (already_published or restoring_deploy) and (
      (isinstance(current, dict) and current.get("revision", 0) >= operation["target_revision"])
      or self._load_dauth_pipeline_cid(job_id) != operation.get("previous_pipeline_cid")
    ):
      raise ValueError("Deployment publication has been superseded.")
    started = already_published
    previous_write = self._load_dauth_job_secret_bundle(job_id) if replacing or guarded else None
    partial_restore = False
    if isinstance(previous_write, dict) and previous_write.get("operation_id") == operation["operation_id"]:
      # Authenticate the stored custodian and exact operation metadata before trusting either publication attempt.
      prior_cid = previous_write.get("pipeline_cid")
      prior_generation = generation if prior_cid == pointer["pipeline_cid"] else operation["target_revision"]
      bundle_matches = all(
        previous_write.get(key) == value for key, value in (
          ("job_id", job_id), ("operation_id", operation["operation_id"]), ("coordinator", operation["coordinator"]),
          ("deployment_revision", prior_generation), ("deleted", False),
        )
      )
      if bundle_matches:
        signature = self.bc.verify(previous_write, return_full_info=True, log_hash_sign_fails=False)
        bundle_matches = signature.valid and self.bc.is_dauth_oracle(
          node_address_eth=self.bc.node_address_to_eth_address(signature.sender),
        )
      if prior_cid == pointer["pipeline_cid"]:
        started = started or bundle_matches
      elif not already_published:
        # A restore has already stopped every failed target and observed the predecessor ready again.
        partial_restore = (generation > operation["target_revision"] and bundle_matches and not restoring_deploy
                           and prior_cid == deploy_pointer["pipeline_cid"])
        if not (partial_restore or (restoring_deploy and bundle_matches and prior_cid == current["pipeline_cid"])):
          raise RuntimeError("Another custody publication of this operation is pending.")
    elif (guarded and restoring and isinstance(previous_write, dict) and isinstance(current, dict)
          and type(previous_write.get("deployment_revision")) is int
          and previous_write["deployment_revision"] >= operation["target_revision"]):
      # A deployed copy recorded for another operation cannot justify replacing its credentials.
      raise RuntimeError("Another custody publication of this operation is pending.")
    if resume_only and not started:
      return False
    if deleted:
      self._revoke_deployment_secret_revisions(job_id, operation, plan, None,
                                               historical_delete_grants=plan.get("_historical_delete_grants", ()))
      bundle = dict(job_id=job_id, job_secrets={})
    else:
      configs = plan["previous_configs" if operation["phase"] == "finalizing_recovery" else "configs"]
      representative = copy.deepcopy(next(iter(configs.values())))
      representative.pop("DEEPLOY_OPERATION", None)
      canonical = self._recursively_sort_pipeline_data(self.extract_invariable_data_from_pipeline(representative))
      # Read the published configuration within the 10 s timeout and without pinning: this node
      # does not need its own pin of it, because the writer and the relays keep theirs.
      # A protected pointer is accepted only if the copy authenticates under the oracle key.
      published = r1fs_documents.read_r1fs_document(
        self.r1fs, pointer["pipeline_cid"], timeout=10, pin=False,
        protected_only=r1fs_documents.R1FS_ENCRYPTION in expected,
      )
      if published is None:
        exact_intent = replacing or (guarded and matches_placement_publication(self, operation, pointer, attempt))
        prior_cid = current.get("pipeline_cid") if isinstance(current, dict) else current
        # A partial write from any operation means the signed pointer alone cannot prove publication was untouched.
        if isinstance(current, dict):
          authenticated_prior = (current.get("job_id") == job_id and current.get("deleted") is False
                                 and current.get("EE_SENDER") == current.get("coordinator")
                                 and self.bc.verify(current, return_full_info=True, log_hash_sign_fails=False).valid)
          unchanged_bundle = (isinstance(previous_write, dict) and previous_write.get("job_id") == job_id
                              and previous_write.get("pipeline_cid") == prior_cid
                              and previous_write.get("operation_id") == current.get("operation_id")
                              and previous_write.get("coordinator") == current.get("coordinator")
                              and previous_write.get("deployment_revision") == current.get("revision")
                              and previous_write.get("deleted") is False
                              and self.bc.verify(previous_write, return_full_info=True, log_hash_sign_fails=False).valid)
        else:
          authenticated_prior = prior_cid == operation.get("previous_pipeline_cid")  # The legacy format stored only the CID.
          unchanged_bundle = (previous_write is None or (isinstance(previous_write, dict)
                              and previous_write.get("operation_id") is None
                              and previous_write.get("pipeline_cid") in (None, prior_cid)))
        if (not started and exact_intent and authenticated_prior and unchanged_bundle
            and self.chainstore_hget(hkey=POINTERS, key=job_id) == current
            and self._load_dauth_job_secret_bundle(job_id) == previous_write):
          raise PublicationArtifactUnavailable("The unpublished deployment artifact is unavailable.")
        raise RuntimeError("Published deployment configuration is unavailable.")
      if published != canonical:
        raise ValueError("Published configuration does not match the operation plan.")
      reference = representative["DEEPLOY_SPECS"]["secret_revision"]
      record = self._deployment_secret_record(job_id, reference)
      placements = "repair_pipelines" if operation.get("mutation") == "same_host_repair_v1" else "pipelines"
      if replacing:
        placements = "failed_create_pipelines" if operation["mutation"] == FAILED_CREATE_REPLACEMENT else "replacement_pipelines"
        if (record is None or record.get("replacement_licenses") != operation["replacement_licenses"]
            or record.get("replacement_owner") != operation["owner"]
            or record.get("stateless_fallback_grant") != _stateless_fallback_grant(operation)):
          raise ValueError("Replacement publication requires the reviewed credential grant.")
      if isinstance(record, dict) and R1DB_SCOPED_PIPELINES in record:
        placements = R1DB_SCOPED_PIPELINES
      if operation.get(R1DB_TUNNEL_ROTATION) is True and (
          placements != R1DB_SCOPED_PIPELINES or record.get("r1db_rotation_plan_cid") != operation["plan_cid"]):
        raise ValueError("R1DB publication requires the activated tunnel grant.")
      if (record is None or record.get(placements) != configs or
          (operation.get("mutation") == "same_host_repair_v1" and record.get("repair_plan_cid") != operation["plan_cid"])):
        raise RuntimeError("Active deployment secrets are unavailable.")
      bundle = {key: copy.deepcopy(value) for key, value in record.items()
                if key not in (placements, "repair_plan_cid", "repair_grant", "replacement_licenses", "replacement_owner",
                               "failed_create_source", "stateless_fallback_grant", "r1db_rotation_plan_cid")}
    bundle.update(job_id=job_id, deployment_revision=generation,
                  operation_id=operation["operation_id"], coordinator=operation["coordinator"],
                  deleted=deleted, pipeline_cid=pointer["pipeline_cid"])
    self.bc.sign(bundle, add_data=True, use_digest=True)
    if replacing and not started:
      # Recheck after loading R1FS and immediately before the first write to custody.
      check_replacement_placement(self, operation)
    bound_predecessor = operation.get("stateless_fallback") is True or placement_predecessor or guarded
    if bound_predecessor and self.chainstore_hget(hkey=POINTERS, key=job_id) != current:
      raise ValueError("The previous publication changed.")  # Recheck after validating the artifacts and before either custody write.
    if partial_restore and self._load_dauth_job_secret_bundle(job_id) != previous_write:
      raise RuntimeError("The pending deploy bundle changed before restoration.")
    if not self._write_dauth_job_secret_bundle(job_id, bundle):
      raise RuntimeError("Deployment secret publication is pending.")
    if not self._write_job_pipeline_cid(job_id, pointer):
      raise RuntimeError("Deployment metadata publication is pending.")
    previous_cid = operation.get("previous_pipeline_cid")
    if previous_cid and previous_cid != pointer["pipeline_cid"]:
      self._delete_pipeline_cid_from_r1fs(previous_cid)
    return True

  def _revoke_deployment_secret_revisions(self, job_id, operation, plan, active_attempt, *, historical_delete_grants=()):
    """
    Erase only operation-derived unused references after lifecycle barriers.

    First checks that cleanup is allowed in the operation's phase: ``active_attempt``
    must match the phase, preparation cleanup waits for the preparation deadline, and
    a failed rollout that can still restore previous nodes is not cleaned up. When an
    attempt is active, the published pointer must belong to this operation and the
    published configuration, read from R1FS, must match the plan. Then each unused
    secret revision gets a "revoked" marker and its record is overwritten with a
    revoked copy that keeps no secrets. The published-configuration read runs on the
    single dAuth request thread with a 10-second fetch timeout and pinning
    disabled.

    Parameters
    ----------
    job_id : str
      The normalized Deeploy job ID.
    operation : dict
      The authenticated operation from ``_deployment_secret_context``.
    plan : dict
      The operation's verified plan; its ``configs`` and ``previous_configs`` say
      which of the operation's revisions were prepared.
    active_attempt : str or None
      "deploy" when the target configuration is active (phase "finalizing"),
      "restore" when the previous configuration was restored (phase
      "finalizing_recovery"), or None when no attempt of this operation is active
      (preparation cleanup, a failed rollout, or a delete).
    historical_delete_grants : iterable of str, optional
      Earlier operation grants derived by custody for the authenticated tombstone.

    Returns
    -------
    None
      The markers and revoked records are written to the chain store.

    Raises
    ------
    ValueError
      When cleanup does not match the lifecycle phase, the published configuration
      differs from the plan, or the operation's revision is already published and
      would be cleaned up as incomplete.
    RuntimeError
      When the publication is still pending, the published configuration cannot be
      read, or a chain-store write was not confirmed (all retryable).

    Notes
    -----
    For completed abandonment authorized by the custody context, revoke
    only the unused deploy revision. If retirement never dispatched,
    also revoke this operation's unused restore grant. Preserve the
    previous credentials. Active-attempt verification can still read either legacy
    or protected job copies.

    Examples
    --------
    >>> self._revoke_deployment_secret_revisions("42", operation, plan, "deploy")
    >>> self.chainstore_hget(hkey="DAUTH_JOB_SECRET_REVISIONS", key="42|" + operation["operation_id"] + ":restore")
    {'job_id': '42', 'revision': '<operation_id>:restore', 'revoked': True}
    """
    phase = operation["phase"]
    # The custody context grants completed-phase access only to a signed abandonment needing revocation.
    abandoned_deploy = phase == "completed"
    # An empty durable dispatch list proves both staged revisions were unused by this queued update.
    unused_restore = (_ended_update_before_rollout(operation) and operation.get("retirement_dispatched_nodes") == []
                      and operation.get("unconfirmed_nodes") == [])
    unused_restore = unused_restore or (abandoned_deploy and operation.get("restore_dispatched_nodes") == [])
    expected_active = {"finalizing": "deploy", "finalizing_recovery": "restore"}.get(phase)
    if active_attempt != expected_active or (
      phase in ("preparing", "cleaning_up_preparation") and self.time() < operation["preparation_deadline"]
    ) or (phase == "stopping_failed_rollout" and operation["kind"] != "create" and operation.get("previous_nodes")):
    # A failed update with no previous node left to restore is cleaned up like a failed create.
      raise ValueError("Secret cleanup does not match lifecycle recovery.")
    pointer = self.chainstore_hget(hkey=POINTERS, key=job_id)
    if active_attempt:
      configs = plan["configs" if active_attempt == "deploy" else "previous_configs"]
      representative = copy.deepcopy(next(iter(configs.values())))
      representative.pop("DEEPLOY_OPERATION", None)
      canonical = self._recursively_sort_pipeline_data(self.extract_invariable_data_from_pipeline(representative))
      if (not isinstance(pointer, dict) or pointer.get("deleted")
          or pointer.get("operation_id") != operation["operation_id"]
          or (pointer.get("revision") != operation["target_revision"] and not (
            active_attempt == "restore" and matches_placement_publication(self, operation, pointer, "restore")))
          or not pointer.get("pipeline_cid")):
        raise RuntimeError("Active deployment publication is pending.")
      # Read the published configuration within the 10 s timeout and without pinning: this node
      # does not need its own pin of it, because the writer and the relays keep theirs.
      # Revocation checks can still read a job copy written before activation.
      published = r1fs_documents.read_r1fs_document(self.r1fs, pointer["pipeline_cid"], timeout=10, pin=False)
      if published is None:
        raise RuntimeError("Published deployment configuration is unavailable.")
      if published != canonical:
        raise ValueError("Published configuration does not match the operation plan.")
    elif operation["kind"] != "delete" and isinstance(pointer, dict) and pointer.get("operation_id") == operation["operation_id"]:
      # A stale preparing/failed snapshot must not revoke a revision that has
      # since become active, even if operation repair returned an older peer.
      raise ValueError("Published deployment secrets cannot be cleaned up as incomplete.")
    references = []
    if operation.get(R1DB_TUNNEL_ROTATION) is True:
      references.append(_revision_ref(operation, "deploy") + ":r1db_rotation_stage")
    if (active_attempt or operation["kind"] == "delete") and operation.get("previous_secret_revision"):
      references.append(operation["previous_secret_revision"])
    references.extend(historical_delete_grants)  # Only the authenticated tombstone path supplies earlier grants.
    if operation["kind"] != "delete":
      for attempt, key in (("deploy", "configs"), ("restore", "previous_configs")):
        if abandoned_deploy and attempt == "restore" and not unused_restore:
          continue  # A previous runtime that partly restored may already use its restoration credentials.
        if attempt != active_attempt and plan[key]:
          references.append(_revision_ref(operation, attempt))
    repair_parent = (operation.get("repair_parent") if operation.get("mutation")
                     in ("same_host_repair_v1", STATELESS_REPLACEMENT) else None)
    if active_attempt and repair_parent:
      if (pointer.get("coordinator") != operation["coordinator"] or pointer.get("EE_SENDER") != operation["coordinator"]
          or pointer.get("plan_cid") != operation["plan_cid"]
          or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
        raise ValueError("The repair publication is unauthenticated.")
      # The held parent's two grants remain valid until the child really publishes one of its plans.
    # A failed replacement that dispatched workers also supersedes the parent.
    abandoned_parent = (operation.get("mutation") in STATELESS_MUTATIONS and (phase == "stopping_failed_rollout" or
                          (abandoned_deploy and operation.get("blocked_phase") == "stopping_failed_rollout"))
                        and bool(operation["dispatched_nodes"]))
    if repair_parent and (active_attempt or abandoned_parent):
      parent_id = repair_parent["operation_id"]  # The custody context verified the held parent.
      references.extend((parent_id + ":deploy", parent_id + ":restore"))
    for reference in set(references):
      key = job_id + "|" + reference
      marker = dict(job_id=job_id, revision=reference)
      if not self.chainstore_hset(hkey=REVISIONS, key=key + "|revoked", value=marker,
                                  **dauth_registry_write_kwargs(self)):
        raise RuntimeError("Deployment secret revocation is pending.")
      if not self.chainstore_hset(hkey=REVISIONS, key=key, value=dict(marker, revoked=True),
                                  **dauth_registry_write_kwargs(self)):
        raise RuntimeError("Deployment secret erasure is pending.")

  def process_dauth_deployment_secrets_request(self, body, requester, nonce):
    """Apply one authenticated lifecycle custody action and return references."""
    job_id, operation, plan = self._deployment_secret_context(body, requester)
    action = body["action"]
    result = dict(status="success", job_id=job_id, nonce=nonce, action=action,
                  operation_id=operation["operation_id"], plan_cid=operation["plan_cid"])
    if operation.get("mutation") == "same_host_repair_v1":
      result["repair_protocol"] = 1  # The receiver signs this capability alongside the attempt and plan.
    if action == "prepare":
      self._prepare_deployment_secret_revisions(job_id, operation, plan, body)
      result["prepared"] = True
    elif action == "status":
      if operation.get(R1DB_TUNNEL_ROTATION) is True and operation["phase"] == "accepted":
        result.update(self._activate_r1db_tunnel_grant(job_id, operation, plan, body))
      elif body.get("check_delete_scope") is True and operation["kind"] == "delete":
        result.update(prepared=True, delete_scope_confirmed=True)  # Authenticated scope passed the preflight.
        if operation.get("check_delete_history") is True:
          result["delete_history_confirmed"] = True  # This custodian checked for an accepted fallback behind a missing settings row.
        if operation.get("stateless_fallback_delete") is True:
          result["stateless_fallback_delete_confirmed"] = True  # A stock seed cannot attest to the inherited binding.
      elif "erasure_challenge" in body:
        self._require_abandoned_deploy_erasure(job_id, operation["operation_id"])
        # Sign only the challenge and public source identity. The SDK requires a boolean preparation status.
        result.update(prepared=False, erased_grant=dict(challenge=body["erasure_challenge"],
                      source_signature=operation["EE_SIGN"], revision=operation["operation_id"] + ":deploy"))
      elif operation.get("mutation") in STATELESS_MUTATIONS and operation["phase"] == "finalizing":
        # Old custodians refuse status in this phase, so none can start a fresh publication on this request.
        pointer = body.get("pointer")
        result["prepared"] = self._publish_deployment_secrets(job_id, operation, plan, pointer, resume_only=True)
        result["publication_committed"] = result["prepared"]
        result["pipeline_cid"] = pointer["pipeline_cid"]
      else:
        result["prepared"] = self._deployment_secrets_prepared(job_id, operation, plan)
    elif action == "revoke":
      self._revoke_deployment_secret_revisions(job_id, operation, plan, body.get("active_attempt"))
    else:
      try:
        self._publish_deployment_secrets(job_id, operation, plan, body.get("pointer"), deleted=action == "delete")
      except ReplacementPlacementMismatch:
        if (action != "commit" or operation.get("mutation") not in STATELESS_MUTATIONS
            or body.get("report_prewrite_refusal") is not True):
          raise
        # The checked placement failed before dAuth wrote either the bundle or pointer for this call.
        result["publication_refused_before_write"] = True
      except PublicationArtifactUnavailable:
        if action != "commit" or body.get("report_unreadable_publication") is not True:
          raise
        # Only an opted-in caller can consume this signed refusal as permission to re-upload.
        result["publication_unreadable_before_write"] = True
      result["pipeline_cid"] = body["pointer"]["pipeline_cid"]
    if operation.get("require_handoff_scope") and action in ("prepare", "status") and operation["phase"] == "preparing":
      marker = self.chainstore_hget(hkey=REVISIONS, key=job_id + "|handoff_scope") or {}
      result["handoff_scope_confirmed"] = marker.get(operation["operation_id"]) == operation["coordinator"]
      if operation.get("stateless_fallback") is True:
        result["stateless_fallback_confirmed"] = result["prepared"] and result["handoff_scope_confirmed"]
    if operation.get("current_placement_edit") is True and action in ("prepare", "status") and operation["phase"] == "preparing":
      result["current_placement_edit_confirmed"] = True  # Older custody cannot attest to the narrower history exception.
    if operation.get(R1DB_TUNNEL_ROTATION) is True and action in ("prepare", "status"):
      result[R1DB_TUNNEL_ROTATION] = True  # A generic custody response cannot authorize provider mutation.
    return result
