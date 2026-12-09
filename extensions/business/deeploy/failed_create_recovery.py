"""Owner-reviewed recovery of an unpublished, prepaid stateless deployment."""

import re
import uuid

from naeural_core.business.deployment_lifecycle import stateless_worker_identities

from .deployment_operations import (
  BLOCKED_OPERATION_ENDED, RESERVED_FAILED_ROLLOUT, DeploymentConflictError, DeploymentCustodyError,
  replacement_license_binding, replacement_paid_slots,
)


def source_components(operation, plan):
  """Validate the source configuration on every worker and return its identities.

  Parameters
  ----------
  operation, plan : dict
    Authenticated coordinator operation and content-addressed redacted plan.

  Returns
  -------
  list
    Stable signature and instance ID pairs in canonical order.

  Examples
  --------
  >>> ids = source_components(operation, plan)  # doctest: +SKIP
  """
  configs = plan.get("configs", {})
  if not configs or set(configs) != set(operation["nodes"]) or plan.get("previous_configs") != {}:
    raise ValueError("The failed create has no complete immutable deployment plan.")
  common = None
  for node, config in configs.items():
    specs = config.get("DEEPLOY_SPECS", {})
    if (str(config.get("OWNER", "")).lower() != operation["owner"].lower()
        or config.get("NAME") != operation["app_id"] or specs.get("job_id") != operation["job_id"]
        or specs.get("revision") != operation["target_revision"]
        or specs.get("secret_revision") != operation["operation_id"] + ":deploy"
        or specs.get("service_kind") or specs.get("job_app_type") == "service"):
      raise ValueError("The failed plan does not describe the original stateless paid job.")
    identities = stateless_worker_identities(config)  # Applies per-node mount and command checks.
    if identities != {tuple(pair) for pair in operation["instances"][node]} or common not in (None, identities):
      raise ValueError("The failed create has differing component identities.")
    common = identities
  return [list(pair) for pair in sorted(common)]


def check_failed_source(source, owner, job_id, network, coordinator):
  """Require the original coordinator's terminal failed-rollout evidence.

  Parameters
  ----------
  source : dict
    Verified operation snapshot.
  owner, job_id, network, coordinator : str or int
    Expected job scope.

  Returns
  -------
  None
    Raises on an ineligible or unconfirmed source.

  Examples
  --------
  >>> check_failed_source(source, owner, 42, "devnet", coordinator)  # doctest: +SKIP
  """
  if (source.get("kind") != "create" or source.get("mutation") or source.get("phase") != "completed"
      or source.get("outcome") != "failed" or source.get("blocked_phase") not in ("stopping_failed_rollout", RESERVED_FAILED_ROLLOUT)
      or (source.get("error") or {}).get("code") != BLOCKED_OPERATION_ENDED
      or not source.get("unconfirmed_nodes") or source.get("abandoned_deploy_revocation_pending")
      or source.get("network") != network or source.get("job_id") != job_id
      or source.get("coordinator") != coordinator or str(source.get("owner", "")).lower() != owner.lower()):
    raise DeploymentConflictError("This job has no eligible failed first deployment.")


def require_source_erasure(plugin, source):
  """Obtain fresh authenticated dAuth evidence for the exact abandoned deploy grant.

  Parameters
  ----------
  plugin, source : object, dict
    Original coordinator and its verified, signed terminal create snapshot.

  Returns
  -------
  str
    Signature of the exact source whose revoked and erased grant dAuth confirmed.

  Examples
  --------
  >>> require_source_erasure(coordinator, failed_create)  # doctest: +SKIP
  """
  challenge = uuid.uuid4().hex  # Two status calls may share the SDK's millisecond timestamp nonce.
  try:
    result = plugin._deployment_secret_request("status", source, erasure_challenge=challenge)
  except (RuntimeError, ValueError) as exc:
    raise DeploymentCustodyError("The custodian could not confirm erasure of the failed deployment grant.") from exc
  # The SDK already checked the dAuth signature, signer, nonce, action, job, operation and plan CID.
  expected = dict(challenge=challenge, source_signature=source["EE_SIGN"], revision=source["operation_id"] + ":deploy")
  if result.get("erased_grant") != expected or result.get("prepared") is not False:
    raise DeploymentCustodyError("The custodian did not confirm erasure for this source and request.")
  return source["EE_SIGN"]


def failed_create_proposal(plugin, owner, job_id, source_id, targets, confirmed_source_signature=None):
  """Bind the owner review to a successor on the same payment and its exact placement.

  Parameters
  ----------
  plugin : object
    The original Deeploy coordinator.
  owner, job_id, source_id, targets : str, int, str, list
    Verified escrow owner, paid job, failed operation and selected worker addresses.
  confirmed_source_signature : str, optional
    Source signature confirmed by dAuth for this admission immediately before preparing its durable plan.

  Returns
  -------
  dict
    Public fields signed by the wallet on submission.

  Examples
  --------
  >>> proposal = failed_create_proposal(plugin, owner, 42, source_id, [worker])  # doctest: +SKIP
  """
  if (type(job_id) is not int or job_id < 1 or not isinstance(source_id, str)
      or not isinstance(targets, list) or not targets or any(not isinstance(node, str) or not node for node in targets)
      or len(set(targets)) != len(targets)):
    raise ValueError("Select distinct replacement workers and a failed paid create.")
  records = plugin._operation_records(job_id=job_id)
  source = records.get(source_id) or {}
  check_failed_source(source, owner, job_id, plugin.evm_network, plugin.bc.address)
  if (source.get("recovery") != "blocked" or source.get("paid_create_successor")
      or any(op["operation_id"] != source_id for op in records.values() if op["job_id"] == job_id)
      or plugin.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id)) is not None):
    raise DeploymentConflictError("The original job or its cleanup changed. Refresh the deployment.")
  slots = replacement_paid_slots(plugin, job_id, owner, require_started=True)  # Fresh on-chain term and escrow identity.
  if len(targets) != slots:
    raise ValueError("Select exactly the number of workers funded by this job.")
  licenses = {}
  for node in targets:
    heartbeat = plugin.netmon.network_node_last_heartbeat(node) or {}
    # Core 7.7.363 introduced start_stateless_replacement_v1. Only a directly observed worker qualifies.
    version = re.match(r"^[^|]+\|\s*(\d+)\.(\d+)\.(\d+)\s*\|", str(heartbeat.get("VERSION", "")))
    if not version or tuple(map(int, version.groups())) < (7, 7, 363) or not plugin._netmon_node_is_online_for_control(node):
      raise ValueError("Every target must be online and support stateless replacement.")
    licenses[node] = replacement_license_binding(plugin.bc, node)
  if len({binding[0] for binding in licenses.values()}) != slots:
    raise ValueError("Select distinct active target licenses.")
  components = source_components(source, plugin._load_operation_plan(source))
  if confirmed_source_signature is None:
    require_source_erasure(plugin, source)  # Every new preview and signed submission makes a fresh read.
  elif confirmed_source_signature != source["EE_SIGN"]:
    raise DeploymentConflictError("The failed deployment changed since custody confirmed its erasure.")
  return dict(version=1, job_id=job_id, network=plugin.evm_network, app_id=source["app_id"],
              coordinator=source["coordinator"], parent={key: source[key] for key in ("operation_id", "sequence", "plan_cid")},
              expected_revision=source["target_revision"], unconfirmed_nodes=sorted(source["unconfirmed_nodes"]),
              target_nodes=targets, paid_nodes=slots, replacement_licenses=licenses,
              components=components)
