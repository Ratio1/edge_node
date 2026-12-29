"""CSP-approved recovery of a blocked single-worker-app license relink."""

import copy
import hashlib
import json
import re
import threading
import time
import uuid
from urllib.parse import urlsplit

from extensions.utils.per_node_config import PER_NODE_TARGET_NODES_KEY

from .deeploy_const import WORKER_APP_RUNNER_SIGNATURE
from .r1db_tunnel_rotation import R1DB_TUNNEL_ROTATION, R1DB_TUNNEL_ROTATIONS, moved_r1db_tunnels
from .deployment_operations import (
  DeploymentConflictError, FORCE_EDIT_MODE, StaleReplacementReviewError, NODE_OPERATIONS_HKEY, STATELESS_REPLACEMENT, STATELESS_MUTATIONS,
  failed_force_delete_writer, foreign_stateless_child, force_edit_replica_layout,
  REVIEWED_HANDOFF_MUTATIONS, check_unconfirmed_stateless_worker, only_previous_placement_stops, outstanding_handoffs, STOP_GRACE_SECONDS, OPEN_REPAIR_SECONDS, replacement_paid_slots, replacement_license_binding, required_instances, with_observed_legacy_metadata_order,
)

MUTATION = "same_host_repair_v1"
# The original coordinator owns its parent. Serialize reservation against that coordinator's relink dispatch.
HANDOFF_LOCK = threading.RLock()
COMMIT = re.compile(r"[0-9a-f]{40}")


def force_edit_runtime_supported():
  """Check whether the installed runtime implements the dedicated worker action.

  Parameters
  ----------
  None

  Returns
  -------
  bool
    Whether the local Core build supports the Force edit protocol.

  Examples
  --------
  >>> force_edit_runtime_supported()  # doctest: +SKIP
  True
  """
  from naeural_core.business import deployment_lifecycle
  return getattr(deployment_lifecycle, "FORCE_EDIT_START", None) == "start_force_edit_v1"


def worker(config):
  """Extract the sole supported Git worker instance.

  Parameters
  ----------
  config : dict
    Stored or observed worker pipeline.

  Returns
  -------
  dict
    Instance configuration, including its stable ID.

  Examples
  --------
  >>> worker({"PLUGINS": []})
  Traceback (most recent call last):
  ...
  ValueError: Repair requires one Git worker instance.
  """
  identities = required_instances(config)
  if len(config["PLUGINS"]) != 1 or len(identities) != 1 or identities[0][0] != WORKER_APP_RUNNER_SIGNATURE:
    raise ValueError("Repair requires one Git worker instance.")
  instance = config["PLUGINS"][0]["INSTANCES"][0]
  if config.get("PIPELINE_COMMAND") or instance.get("INSTANCE_COMMAND"):
    raise ValueError("A saved one-time runtime command cannot be replayed during recovery.")
  sync = instance.get("SYNC") or {}
  if (not isinstance(sync, dict) or sync.get("ENABLED", False) is not False
      or any(instance.get(key) for key in ("PER_NODE_CONFIG", "perNodeConfig", "per_node_config",
                                         "VOLUMES", "FILE_VOLUMES", "FIXED_SIZE_VOLUMES"))):
    raise ValueError("A job with per-worker overrides or persistent volumes requires a different recovery.")
  return instance


def order_fields(config):
  """Read the three legacy lists in their actual order.

  Parameters
  ----------
  config : dict
    A single Git worker configuration.

  Returns
  -------
  dict
    Lists keyed by the signed correction contract.

  Examples
  --------
  >>> list(order_fields(config))  # doctest: +SKIP
  ['targets', 'commands', 'peers']
  """
  instance = worker(config)
  fields = dict(targets=config["DEEPLOY_SPECS"].get("current_target_nodes"),
                commands=instance.get("BUILD_AND_RUN_COMMANDS"), peers=instance.get("CHAINSTORE_PEERS"))
  for values in fields.values():
    if not isinstance(values, list) or not values or any(not isinstance(value, str) for value in values):
      raise ValueError("The previous worker's commands, targets or peers are unavailable.")
    if len(set(values)) != len(values):
      raise ValueError("The previous worker's order has ambiguous duplicate entries.")
  return fields


class _JobRepairMixin:
  """Recover a partially retired legacy revision on its original coordinator."""

  def _repair_aliases(self, stored, job):
    """Resolve each original paid slot against confirmed events and the current license.

    Parameters
    ----------
    stored : list
      Canonical previous targets in their original stored order.
    job : dict
      Current on-chain job details.

    Returns
    -------
    tuple
      Old-to-current internal addresses and the verified license ID/owner for each current worker.

    Examples
    --------
    >>> plugin._repair_aliases(["old"], job)  # doctest: +SKIP
    ({'old': 'current'}, {'current': [31, 'owner']})
    """
    confirmed = self.plugins_shmem.get("CHAIN_DIST_CONFIRMED_RELINKS") or {}
    active = {addr.lower() for addr in job["activeNodes"]}
    if type(job.get("numberOfNodesRequested")) is not int or job["numberOfNodesRequested"] != len(stored) or len(active) != len(stored):
      raise ValueError("The current paid placement does not account for every previous worker.")
    aliases, licenses, accounted = {}, {}, set()
    for old in stored:
      eth = self.bc.node_address_to_eth_address(old)
      link = confirmed.get(eth)
      if not link:
        raise ValueError("A confirmed same-license link is missing for a previous worker.")
      new_eth, license_id, owner = link
      new = self.bc.eth_addr_to_internal_addr(new_eth)
      info = self.bc.get_node_license_info(node_address_eth=new_eth, raise_if_error=True)
      # An unlinked address can have no license detail record. Query its explicit registration status.
      if (not new or self.bc.is_node_licensed(node_address_eth=eth) is not False or info.get("isValid") is not True
          or info.get("licenseId") != license_id or info["owner"].lower() != owner.lower()
          or info["nodeAddress"].lower() != new_eth.lower() or new in stored or new in aliases.values()):
        raise ValueError("The current node registration does not confirm the reviewed license relink.")
      slots = active & {eth.lower(), new_eth.lower()}
      if len(slots) != 1 or accounted & slots:
        raise ValueError("A paid slot does not match exactly one relinked license.")
      accounted.update(slots)
      aliases[old] = new
      licenses[new] = [license_id, owner.lower()]  # Pin the exact license even if the same address is later reused.
    return aliases, licenses

  def _assess_job_repair(self, job_id, owner, coordinator=None):
    """Build the same read-only recovery proposal for review and signed admission.

    Parameters
    ----------
    job_id : int
      Selected job.
    owner, coordinator : str
      Authenticated escrow owner and optional pinned receiver.

    Returns
    -------
    tuple
      Public proposal, corrected prior config, parent, signed stop receipts, and verified license bindings.

    Examples
    --------
    >>> proposal, previous, parent, stopped, licenses = plugin._assess_job_repair(31, owner)  # doctest: +SKIP
    """
    if type(job_id) is not int or job_id <= 0:
      raise ValueError("A positive job ID is required.")
    job = self.bc.get_job_details(job_id=job_id)
    if not job or str(job.get("escrowOwner", "")).lower() != owner.lower():
      raise ValueError("The selected job does not belong to the signed-in CSP.")
    pending = [op for op in self._operation_records(job_id=job_id).values() if str(op["job_id"]) == str(job_id)
               and op["phase"] != "completed"]
    if len(pending) != 1:
      raise DeploymentConflictError("The job must have one outstanding relink operation.")
    parent = pending[0]
    if (parent["kind"] != "update" or parent.get("mutation") != "node_relink"
        or parent["owner"].lower() != owner.lower() or parent["phase"] != "retiring_previous"
        or parent.get("recovery") != "blocked" or (parent.get("error") or {}).get("code") != "PREVIOUS_STOP_UNCONFIRMED"
        or parent.get("previous_revision") != 0 or parent.get("previous_secret_revision")
        or parent.get("previous_operation_id") or parent.get("outcome") or (coordinator and coordinator != parent["coordinator"])):
      raise DeploymentConflictError("The blocked relink changed. Refresh the job before reviewing recovery.")
    cid = self._get_pipeline_from_cstore(job_id)
    if not cid or cid != parent.get("previous_pipeline_cid"):
      raise DeploymentConflictError("The published job has changed since retirement started.")
    pipeline = self.get_pipeline_from_r1fs(cid, timeout=10, pin=False, raise_on_error=False, show_logs=False)
    if (not pipeline or pipeline.get("NAME") != parent["app_id"] or str(pipeline.get("OWNER", "")).lower() != owner.lower()
        or str(pipeline["DEEPLOY_SPECS"]["job_id"]) != str(job_id) or pipeline["DEEPLOY_SPECS"].get("revision", 0) != 0
        or pipeline["DEEPLOY_SPECS"].get("secret_revision")):
      raise ValueError("The original published worker revision cannot be verified.")
    if worker(pipeline).get("SETUP_REPO", True) is not True:
      raise ValueError("Repair requires the previous worker to clone its Git checkout for rollback.")
    fields = order_fields(pipeline)
    aliases, licenses = self._repair_aliases(fields["targets"], job)
    receipts = self._node_operation_reports(parent, "retire")
    stopped, witnesses = {}, []
    known = self._job_reports(pipeline)
    if any(configs for node, configs in known.items() if node not in aliases.values()):
      raise ValueError("An additional node reports this job. Resolve its workload before recovery.")
    ident = required_instances(pipeline)
    for old, current in aliases.items():
      parent_slots = {old, current} & set(parent["previous_nodes"])
      if len(parent_slots) != 1 or set(parent["previous_nodes"]) != set(parent["nodes"]) or len(parent["nodes"]) != len(aliases):
        raise ValueError("The previous operation's placement cannot be reconciled with the license records.")
      slot = parent_slots.pop()
      if [tuple(pair) for pair in parent["previous_instances"].get(slot, [])] != ident:
        raise ValueError("The prior operation contains a different worker instance.")
      receipt = receipts.get(slot, {})
      if receipt.get("status") == "stopped":
        # A prior stop from the current worker can be reused without issuing another stop to an empty pipeline.
        pin = receipt["instances"][0].get("runtime_artifacts", {}).get("git_commit")
        if slot != current or not isinstance(pin, str) or not COMMIT.fullmatch(pin) or known.get(current):
          raise ValueError("The stopped worker's identity, Git receipt or current disposition is uncertain.")
        stopped[current] = receipt
      else:
        reports = known.get(current) or []
        if len(reports) != 1 or not self._netmon_node_is_online_for_control(current):
          raise ValueError("A current worker must report the previous job before it can be inspected.")
        live = reports[0]
        if required_instances(live) != ident or live.get("OWNER", "").lower() != owner.lower():
          raise ValueError("The responding worker's instance or owner has changed.")
        witnesses.append(live)
    if not stopped or not witnesses:
      raise ValueError("Recovery needs the original stop receipt and a surviving worker for the prior revision.")
    live = order_fields(witnesses[0])
    if any(order_fields(config) != live for config in witnesses):
      raise ValueError("The surviving workers disagree about the previous execution order.")
    if any(set(fields[k]) != set(live[k]) for k in fields):
      raise ValueError("The previous worker configuration contains changed entries, not only an order change.")
    # Take all content from the canonical CID. Legacy metadata may echo the observed order with identical membership.
    corrected = with_observed_legacy_metadata_order(copy.deepcopy(pipeline), witnesses[0])
    corrected["DEEPLOY_SPECS"]["current_target_nodes"] = list(live["targets"])
    corrected_worker = worker(corrected)
    corrected_worker.update(BUILD_AND_RUN_COMMANDS=list(live["commands"]), CHAINSTORE_PEERS=list(live["peers"]))
    if (corrected_worker.get(PER_NODE_TARGET_NODES_KEY) == fields["targets"]
        and all(worker(observed).get(PER_NODE_TARGET_NODES_KEY) == live["targets"] for observed in witnesses)):
      # Apply the already reviewed target permutation to a verified mirror. Overrides were rejected by worker().
      corrected_worker[PER_NODE_TARGET_NODES_KEY] = list(live["targets"])
    # Load the v1 comparison only for this flow so older Core can continue handling ordinary updates.
    from naeural_core.business.deployment_lifecycle import repair_config_fingerprint
    for observed in witnesses:
      if repair_config_fingerprint(corrected) != repair_config_fingerprint(observed):
        raise ValueError("The surviving worker differs outside the reviewed order corrections.")
    orders = {k: [fields[k].index(value) for value in live[k]] for k in fields}
    proposal = dict(version=1, network=self.evm_network, job_id=job_id, coordinator=parent["coordinator"],
                    parent=dict(operation_id=parent["operation_id"], sequence=parent["sequence"], plan_cid=parent["plan_cid"]),
                    pipeline_cid=cid, expected_revision=0, orders=orders, instance_id=ident[0][1],
                    placements=[dict(previous=old, current=aliases[old]) for old in live["targets"]])
    return proposal, corrected, parent, stopped, licenses

  def _inspect_repair_workers(self, parent, config, proposal, fingerprint, licenses, stopped):
    """Check every paid worker's compatibility and prior state before retiring any.

    Parameters
    ----------
    parent : dict
      Coordinator-signed original relink.
    config : dict
      Reviewed previous revision before the address substitutions.
    proposal, licenses, stopped : dict
      Reverified signed proposal, current license bindings and historical receipts.
    fingerprint : str
      Local digest of the exact previous worker configuration.

    Returns
    -------
    tuple
      Fresh running-worker observations and their original encrypted expectations.

    Examples
    --------
    >>> witnesses, seals = plugin._inspect_repair_workers(parent, corrected, proposal, fingerprint, licenses, stopped)  # doctest: +SKIP
    """
    parent_id = parent["operation_id"]
    # Bind reuse to the complete prior state and license authority. Desired edits need no new observation of that state.
    scope = hashlib.sha256(json.dumps([proposal, fingerprint, licenses, stopped], sort_keys=True).encode()).hexdigest()
    with HANDOFF_LOCK:
      now = self.time()
      cache = self._repair_inspections
      for key, (_, challenges) in list(cache.items()):
        if any(meta["expires_at"] <= now for meta in challenges.values()):
          del cache[key]
      entry = cache.get(parent_id)
      if entry is None or entry[0] != scope:
        targets = [row["current"] for row in proposal["placements"]]
        seals = {node: self.bc.encrypt_str(fingerprint, node) for node in targets if node not in stopped}
        if any(not isinstance(seal, str) or not seal for seal in seals.values()):
          raise ValueError("Could not bind the prior configuration to its current worker.")
        # Bound the cache even if many approved jobs request inspection at once.
        if parent_id not in cache and len(cache) >= 64:
          del cache[next(iter(cache))]
        entry = (scope, {node: self._request_worker_inspection(parent, node, config, seals.get(node)) for node in targets})
        cache[parent_id] = entry
        retry = False
      else:
        retry = True
    pending = dict(entry[1])
    seals = {node: meta["config_seal"] for node, meta in pending.items() if node not in stopped}
    fields = order_fields(config)
    ordered = [fields[key] for key in ("targets", "commands", "peers")]
    digest = hashlib.sha256(json.dumps(ordered, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    observations = {}
    deadline = time.monotonic() + 12  # One bounded wait, independent of how many nodes receive the preflight.
    while time.monotonic() < deadline:
      for node, meta in list(pending.items()):
        result = self._read_worker_inspection(parent, meta, digest)
        if not result:
          if retry:
            # Retry the existing challenge once. A late valid response still satisfies this request.
            self._send_worker_inspection(parent, config, meta)
          continue
        if node in stopped:
          original_pin = stopped[node]["instances"][0]["runtime_artifacts"]["git_commit"]
          if result["instances"][0]["runtime_artifacts"]["git_commit"] != original_pin:
            raise ValueError("The stopped worker's local Git receipt changed since its original retirement.")
        else:
          observations[node] = result  # These observations authorize a later conditional retirement.
        del pending[node]
      if not pending:
        return observations, seals
      retry = False
      time.sleep(0.25)
    raise DeploymentConflictError("A paid worker did not confirm repair support and its previous state. Retry the update to check again.")

  def _request_worker_inspection(self, parent, node, config, seal):
    """Issue one bounded read to the selected current worker.

    Parameters
    ----------
    parent, config : dict
      Original relink and worker configuration.
    node : str
      Current authorized signer.
    seal : str or None
      Sealed expectation for a running worker, or None to check the local STOP journal.

    Returns
    -------
    dict
      The challenge and expected response scope.

    Examples
    --------
    >>> challenge = plugin._request_worker_inspection(parent, node, config, seal)  # doctest: +SKIP
    """
    meta = dict(action="inspect_worker_v1", attempt="inspect", operation_id=parent["operation_id"],
                coordinator=self.bc.address, node_addr=node, job_id=parent["job_id"], revision=parent["previous_revision"],
                instance_id=worker(config)["INSTANCE_ID"], challenge=uuid.uuid4().hex,
                expires_at=int(self.time()) + 110, peers=[self.bc.address])
    if seal is None:
      meta["confirm_prior_stop"] = True  # Ask the upgraded worker to reconfirm its old receipt without starting it.
    else:
      meta["config_seal"] = seal
    self._send_worker_inspection(parent, config, meta)
    return meta

  def _send_worker_inspection(self, parent, config, meta):
    """Send an existing scoped worker inspection challenge.

    Parameters
    ----------
    parent, config, meta : dict
      Original operation, prior pipeline and immutable challenge envelope.

    Returns
    -------
    None
      Queues the inspection for its named worker.

    Examples
    --------
    >>> plugin._send_worker_inspection(parent, corrected, challenge)  # doctest: +SKIP
    """
    self.cmdapi_start_pipeline(config={"NAME": parent["app_id"], "TYPE": config["TYPE"], "DEEPLOY_OPERATION": meta},
                               node_address=meta["node_addr"])

  def _read_worker_inspection(self, parent, meta, digest):
    """Read and verify one challenge from the local signed-report replica.

    Parameters
    ----------
    parent, meta : dict
      Original operation and exact issued challenge.
    digest : str
      Order-sensitive hash of the approved lists.

    Returns
    -------
    dict or None
      Verified worker response, or None before its arrival.

    Examples
    --------
    >>> result = plugin._read_worker_inspection(parent, challenge, digest)  # doctest: +SKIP
    """
    if self.time() >= meta["expires_at"]:
      return None  # A retry can request a fresh challenge after expiry.
    key = parent["operation_id"] + "|inspect|" + meta["node_addr"]
    result = self.chainstore_hget(NODE_OPERATIONS_HKEY, key)
    if not result or result.get("challenge") != meta["challenge"] or not self._verify_operation_record(result, "node_addr"):
      return None
    items = result.get("instances") or []
    if (any(result.get(key) != meta[key] for key in ("operation_id", "attempt", "coordinator", "node_addr",
                                                      "job_id", "revision", "expires_at"))
        or type(result.get("revision")) is not int or type(result.get("job_id")) is not int
        or self.time() >= meta["expires_at"] or result.get("app_id") != parent["app_id"] or result.get("status") != "observed"
        or len(items) != 1 or not isinstance(items[0], dict)
        or items[0].get("instance_id") != meta["instance_id"] or items[0].get("status") != "observed"
        or items[0].get("signature") != WORKER_APP_RUNNER_SIGNATURE
        or not COMMIT.fullmatch(str(items[0].get("runtime_artifacts", {}).get("git_commit", "")))):
      raise ValueError("The worker could not verify the exact previous configuration and Git commit.")
    if meta.get("confirm_prior_stop"):
      if result.get("confirm_prior_stop") is not True:
        raise ValueError("The paid worker did not confirm its own original retirement.")
    elif (result.get("confirm_prior_stop") or result.get("config_seal_hash") != hashlib.sha256(meta["config_seal"].encode()).hexdigest()
          or result.get("order_digest") != digest):
      raise ValueError("The surviving worker's configuration changed since review.")
    return result

  def _verify_repair_source(self, config, commits):
    """Check the previous Git objects at the runner's configured GitHub repository.

    Parameters
    ----------
    config : dict
      Canonical prior config. No user token is sent.
    commits : iterable
      Exact signed commits required by the restoration plan.

    Returns
    -------
    None
      Raises when the public source cannot be established.

    Examples
    --------
    >>> plugin._verify_repair_source(previous, {commit})  # doctest: +SKIP
    """
    vcs = worker(config).get("VCS_DATA") or {}
    owner, name = vcs.get("REPO_OWNER"), vcs.get("REPO_NAME")
    if not (owner and name):
      url = urlsplit(vcs.get("REPO_URL", ""))
      parts = url.path.strip("/").removesuffix(".git").split("/")
      if url.scheme != "https" or url.hostname != "github.com" or len(parts) != 2:
        raise ValueError("The previous Git repository cannot be verified for restoration.")
      owner, name = parts
    if not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}", v) for v in (owner, name)):
      raise ValueError("The previous Git repository cannot be verified for restoration.")
    for commit in set(commits):
      if not COMMIT.fullmatch(commit):
        raise ValueError("The previous Git commit is invalid.")
      # This fixed public host never receives wallet or repository credentials; block redirects and ambient .netrc auth.
      import requests
      with requests.Session() as session:
        session.trust_env = False
        with session.get(f"https://api.github.com/repos/{owner}/{name}/commits/{commit}", stream=True,
                         headers={"Accept": "application/vnd.github.sha"}, timeout=(2, 4), allow_redirects=False) as response:
          # GitHub's SHA representation is 40 ASCII characters; cap reads even if a proxy answers with a diff.
          if response.status_code != 200 or response.raw.read(64, decode_content=True).strip() != commit.encode("ascii"):
            raise ValueError("The Git repository did not confirm the commit needed for restoration.")

  def _prepare_job_repair(self, request, owner):
    """Validate the signed correction and acquire the current workers' evidence.

    Parameters
    ----------
    request : dict
      Verified v3 wallet request for the repair endpoint.
    owner : str
      Verified current job owner.

    Returns
    -------
    dict
      Exact previous and proposed state for reservation and secret preparation.

    Examples
    --------
    >>> recovery = plugin._prepare_job_repair(signed_request, owner)  # doctest: +SKIP
    """
    approval = request.get("repair")
    if (not isinstance(approval, dict) or set(approval) != {"proposal", "same_host", "rotate_main_tunnel"}
        or approval["same_host"] is not True or type(approval["rotate_main_tunnel"]) is not bool):
      raise ValueError("Recovery requires explicit approval of the previous order and the same physical hosts.")
    proposal, corrected, parent, stopped, licenses = self._assess_job_repair(request["job_id"], owner, self.bc.address)
    if (json.dumps(approval["proposal"], sort_keys=True) != json.dumps(proposal, sort_keys=True)
        or request.get("expected_revision") != proposal["expected_revision"] or request.get("app_id") != parent["app_id"]):
      raise DeploymentConflictError("The reviewed job, coordinator or repair proposal has changed.")
    aliases = {row["previous"]: row["current"] for row in proposal["placements"]}
    if request.get("target_nodes") != list(aliases.values()):
      raise ValueError("The update must use exactly the reviewed paid targets in order.")
    from naeural_core.business.deployment_lifecycle import repair_config_fingerprint
    # Only the intended worker can open this full-config comparison, which may depend on protected values.
    fingerprint = repair_config_fingerprint(corrected)
    inspections, seals = self._inspect_repair_workers(parent, corrected, proposal, fingerprint, licenses, stopped)
    commits = [r["instances"][0]["runtime_artifacts"]["git_commit"] for r in (*inspections.values(), *stopped.values())]
    self._verify_repair_source(corrected, commits)
    return dict(proposal=proposal, prior=corrected, stopped=stopped, inspections=inspections, seals=seals, aliases=aliases,
                licenses=licenses,
                rotate_main_tunnel=approval["rotate_main_tunnel"])

  def _stateless_replacement_proposal(self, job_id, owner, *, force_edit=False):
    """Read the published job and determine which oracle can serialize a replacement.

    Parameters
    ----------
    job_id : int
      Job identified by the signed wallet request.
    owner : str
      Authorized escrow owner.
    force_edit : bool, optional
      Preview the separate mode that can accept local data loss on submission.

    Returns
    -------
    tuple
      Reviewable placement information and the saved pipeline.

    Examples
    --------
    >>> review, pipeline = plugin._stateless_replacement_proposal(31, owner)  # doctest: +SKIP
    """
    from naeural_core.business.deployment_lifecycle import stateless_worker_identities
    if force_edit and not force_edit_runtime_supported():
      raise ValueError("Force edit requires an updated Deeploy runtime.")
    validation = {"force_edit": True} if force_edit else {}

    if type(job_id) is not int or job_id < 1:
      raise ValueError("A positive job ID is required.")
    count = replacement_paid_slots(self, job_id, owner)
    cid = self._get_pipeline_from_cstore(job_id)
    pipeline = self.get_pipeline_from_r1fs(cid, timeout=10, pin=False, raise_on_error=False, show_logs=False) if cid else None
    specs = (pipeline or {}).get("DEEPLOY_SPECS") or {}
    app_id = (pipeline or {}).get("NAME")
    nodes = specs.get("current_target_nodes")
    if (not isinstance(app_id, str) or not app_id or str(specs.get("job_id")) != str(job_id)
        or str((pipeline or {}).get("OWNER", "")).lower() != owner.lower()
        or not isinstance(nodes, list) or not nodes or any(not isinstance(node, str) or not node for node in nodes)
        or type(specs.get("revision", 0)) is not int):
      raise ValueError("The published job and its previous placement could not be verified.")
    if specs.get("service_kind") and not force_edit:
      raise ValueError("Managed services cannot use stateless replacement.")
    # Use the immutable plan for tracked jobs. Do not compare execution order against live observations.
    identities = stateless_worker_identities(pipeline, **validation)
    for config in self._previous_deployment_configs(pipeline, reports={}).values():
      saved_ids = stateless_worker_identities(config, **validation)
      if saved_ids != identities and (not force_edit or force_edit_replica_layout(config) != force_edit_replica_layout(pipeline)):
        raise ValueError("The saved workers have different component IDs. This replacement cannot match them to new targets.")
    records = self._stateless_replacement_history(job_id, cid, app_id, owner)
    pending = [op for op in records.values() if op["phase"] != "completed"
               and not foreign_stateless_child(op, records.values(), terminal=True)]
    outstanding = outstanding_handoffs(records.values())
    if force_edit and outstanding:
      pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
      if failed_force_delete_writer(self, outstanding, pointer):
        # A new Force preparation would reserve the job before custody rejects the unresolved placement.
        raise DeploymentConflictError("A previous Force edit still has unconfirmed workers. Delete the job or wait for confirmed shutdown.")
    for node, rows in outstanding.items():
      for row in rows:
        if row.get("mutation") not in REVIEWED_HANDOFF_MUTATIONS:
          # A failed ordinary edit may have given the missing worker persistent state absent from the published job.
          check_unconfirmed_stateless_worker(row, node, self._load_operation_plan(row), **validation)
    parent = None
    if pending:
      if len(pending) != 1:
        raise DeploymentConflictError("Several operations are active for this job.")
      previous = pending[0]
      if (previous.get("mutation") != "node_relink" or previous["phase"] != "retiring_previous"
          or previous.get("recovery") != "blocked" or (previous.get("error") or {}).get("code") != "PREVIOUS_STOP_UNCONFIRMED"
          or previous.get("previous_pipeline_cid") != cid or previous.get("app_id") != app_id
          or str(previous.get("owner", "")).lower() != owner.lower()):
        raise DeploymentConflictError("The active operation cannot be replaced.")
      coordinator = previous["coordinator"]
      parent = {key: previous[key] for key in ("operation_id", "sequence", "plan_cid")}
    elif outstanding:
      # Route further handoffs to the writer which can authoritatively recheck the failed attempt.
      latest = max((op for rows in outstanding.values() for op in rows), key=lambda op: (op["target_revision"], op["operation_id"]))
      coordinator = latest["coordinator"]
    elif writer := self._published_placement_writer(job_id, self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))):
      coordinator = writer  # A cold preview routes approval to the coordinator retaining earlier ordinary moves.
    else:
      # Elect before looking up an internal address, using the same registered roster on every ingress.
      registered = {address.lower() for address in self.bc.get_eth_oracles()}
      if not registered:
        raise DeploymentConflictError("No replacement coordinator is currently available.")
      selected = min(registered, key=lambda address: (hashlib.sha256(f"{job_id}|{address}".encode()).digest(), address))
      coordinator = (self.bc.address if self.bc.node_address_to_eth_address(self.bc.address).lower() == selected
                     else self.bc.eth_addr_to_internal_addr(self.bc.eth_addr_to_checksum_address(selected)))
      if not coordinator:
        if self.bc.node_address_to_eth_address(self.bc.address).lower() not in registered:
          raise DeploymentConflictError("The selected replacement coordinator is not reachable from this oracle.")
        coordinator = selected  # Keep the unmapped preferred signer distinct until the trusted ingress offers a fallback.
    # The wallet binds the published configuration and parent, separately from live worker sightings.
    previous_nodes = sorted(set(nodes) | set(outstanding) | (set(previous["previous_nodes"]) if parent else set()))
    proposal = dict(job_id=job_id, app_id=app_id, coordinator=coordinator, pipeline_cid=cid,
                    network=self.evm_network, expected_revision=specs.get("revision", 0), parent=parent,
                    previous_nodes=previous_nodes, paid_nodes=count)
    if force_edit:
      proposal["mode"] = FORCE_EDIT_MODE  # A released stateless preview has no authority over local data.
      if self._plugins_have_cockroachdb_instance(pipeline.get("PLUGINS")):
        proposal[R1DB_TUNNEL_ROTATION] = True  # A wallet review can require this behavior on a moved slot.
    return proposal, pipeline

  def _force_edit_requires_origin(self, proposal, owner, pipeline):
    """Keep the original recovery route if Force edit cannot inherit every unresolved stop.

    Parameters
    ----------
    proposal : dict
      Current verified Force edit review with the source publication and optional active parent.
    owner : str
      Authenticated escrow owner.
    pipeline : dict
      Saved configuration from the fresh review.

    Returns
    -------
    bool
      Whether active or unresolved work requires the existing coordinator recovery route.

    Examples
    --------
    >>> plugin._force_edit_requires_origin({"parent": {"operation_id": "pending"}}, "owner", {})
    True
    """
    if proposal["parent"] is not None:
      return True  # A blocked relink can resume on its own coordinator.
    records = self._operation_records(job_id=proposal["job_id"])
    history, lineage, _ = self._with_stateless_fallback_sources(
      records, job_id=proposal["job_id"], cid=proposal["pipeline_cid"], app_id=proposal["app_id"], owner=owner,
    )
    pending = outstanding_handoffs(history.values())  # Earlier verified fallback plans may retain exact worker obligations.
    pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(proposal["job_id"]))
    signed_prior = pointer if self._history_pointer(pointer, proposal["job_id"], proposal["pipeline_cid"]) else None
    specs = pipeline["DEEPLOY_SPECS"]  # Use the saved roster, separate from reviewed historical workers.
    scope = dict(previous_pipeline_cid=proposal["pipeline_cid"], previous_revision=proposal["expected_revision"],
                 previous_secret_revision=specs.get("secret_revision"), handoff_previous_nodes=specs["current_target_nodes"],
                 predecessor_pointer_signature=(signed_prior or {}).get("EE_SIGN"))
    if only_previous_placement_stops(pending, operation=scope, pointer=signed_prior) and all(
        row.get("app_id") == proposal["app_id"] and row.get("owner", "").lower() == owner.lower()
        for rows in pending.values() for row in rows):
      return False  # The receiving oracle can use the current publication and retain the earlier stops in scope.
    published = {row["operation_id"] for row, _ in lineage}
    retired = {parent["operation_id"] for _, parent in lineage if parent}
    return any(not ((row.get("blocked_phase") == "published_previous" and row["operation_id"] in published)
                    or (row.get("blocked_phase") == "retiring_previous" and row["operation_id"] in retired))
               for rows in pending.values() for row in rows)  # Match the custodian's authenticated inheritance rules.

  def _replacement_fallback_preview(self, response):
    """Offer this trusted receiver after the preferred oracle could not answer.

    Parameters
    ----------
    response : dict
      Authorized preview containing only public job and placement fields.

    Returns
    -------
    dict
      The preview for this executor or a blocked response.

    Examples
    --------
    >>> plugin._replacement_fallback_preview(review)  # doctest: +SKIP
    """
    if not self._is_repair_relay_oracle(self.bc.address):
      blocked = dict(status="blocked", reason="No trusted replacement coordinator answered.")
      if response.get("replacement_mode") == FORCE_EDIT_MODE:
        blocked["replacement_mode"] = FORCE_EDIT_MODE
      return self._get_response(blocked)
    proposal = dict(response["proposal"], coordinator=self.bc.address)  # Submission recomputes the original route.
    return self._get_response(dict(response, proposal=proposal))

  def _matches_stateless_replacement_review(self, current, reviewed):
    """Match the exact wallet review against the current preferred route or local fallback.

    Parameters
    ----------
    current, reviewed : dict
      Current validated proposal and the proposal approved by the wallet.

    Returns
    -------
    bool
      Whether the compared proposal names this authorized executor.

    Examples
    --------
    >>> plugin._matches_stateless_replacement_review(current, approved)  # doctest: +SKIP
    """
    if not isinstance(reviewed, dict) or reviewed.get("coordinator") != self.bc.address:
      return False
    # Compare every wallet-reviewed field with its canonical value, including JSON value types.
    expected = dict(current, coordinator=self.bc.address)  # The only permitted substitution is this executor.
    if R1DB_TUNNEL_ROTATION not in reviewed:
      expected.pop(R1DB_TUNNEL_ROTATION, None)  # Admission below rejects legacy approvals that move an R1DB slot.
    return (self._is_repair_relay_oracle(self.bc.address)
            and json.dumps(expected, sort_keys=True) == json.dumps(reviewed, sort_keys=True))

  def _stateless_replacement_observations(self, pipeline):
    """Collect current sightings and earlier unresolved workers for review and progress.

    Parameters
    ----------
    pipeline : dict
      Published configuration whose job is being replaced.

    Returns
    -------
    list
      Sorted addresses observed or carried forward from a previous replacement.

    Examples
    --------
    >>> plugin._stateless_replacement_observations(pipeline)  # doctest: +SKIP
    """
    observed = {node for node, reports in self._job_reports(pipeline).items() if reports}
    job_id = pipeline["DEEPLOY_SPECS"]["job_id"]
    older = (record for record in self._operation_records(job_id=job_id).values()
             if record.get("mutation") in STATELESS_MUTATIONS and record["phase"] == "completed")
    latest = max(older, key=lambda record: (record["target_revision"], record["operation_id"]), default=None)
    if latest:
      # Keep unresolved workers visible even when the current config and NetMon no longer name them.
      resolved = set(latest["nodes"]) if latest.get("outcome") == "succeeded" else set()
      observed.update(set(latest.get("unconfirmed_previous_nodes", ())) - resolved)
    return sorted(observed)

  def _prepare_stateless_replacement(self, request, configs, proposal, pipeline):
    """Validate the requested worker configs against the revalidated stateless review.

    Parameters
    ----------
    request : dict
      Verified signed update.
    configs : dict
      Complete prepared configs for the explicitly selected paid targets.
    proposal, pipeline : dict
      Canonical review and saved pipeline verified after wallet and escrow authorization.

    Returns
    -------
    dict
      Verified proposal and previous config used only for inherited values.

    Examples
    --------
    >>> recovery = plugin._prepare_stateless_replacement(request, configs, proposal, saved_pipeline)  # doctest: +SKIP
    """
    from naeural_core.business.deployment_lifecycle import stateless_worker_identities

    validation = {"force_edit": True} if proposal.get("mode") == FORCE_EDIT_MODE else {}
    if len(configs) != proposal["paid_nodes"] or not request.get("target_nodes"):
      raise ValueError("Select exactly the number of targets paid for by the job.")
    # The canonical review checks every paid slot against this exact published representative.
    expected_ids = stateless_worker_identities(pipeline, **validation)
    licenses = {}
    license_ids = set()
    for node, config in configs.items():
      # Select any currently licensed worker within the paid capacity. A historical relink is unnecessary.
      license_binding = replacement_license_binding(self.bc, node)
      if license_binding[0] in license_ids:
        raise ValueError("Each replacement target needs a distinct active node license.")
      licenses[node] = license_binding
      license_ids.add(license_binding[0])
      if config.get("NAME") != proposal["app_id"] or stateless_worker_identities(config, **validation) != expected_ids:
        raise ValueError("Replacement must preserve the job and its component instance IDs.")
    if validation:
      prior_configs = self._previous_deployment_configs(pipeline, reports={})
      retained, _ = self._retain_storage_runner_replica_ids(configs, pipeline, prior_configs)
      for node in set(configs) & set(prior_configs):
        # Backing volumes and credentials use the worker's saved instance ID even after an earlier scale-up.
        if stateless_worker_identities(retained[node], **validation) != stateless_worker_identities(prior_configs[node], **validation):
          raise ValueError("Force edit cannot match the retained worker's saved component IDs.")
      configs.update(retained)
    rotations = {}
    if validation and self._plugins_have_cockroachdb_instance(pipeline.get("PLUGINS")):
      previous = pipeline["DEEPLOY_SPECS"]["current_target_nodes"]
      if list(configs) != previous:
        allocation = self._force_edit_cockroachdb_allocation(pipeline, list(configs))
        rotations = moved_r1db_tunnels(allocation, previous)
        if request["repair"]["proposal"].get(R1DB_TUNNEL_ROTATION) is not True:
          raise ValueError("Review this R1DB worker move with a Deeploy coordinator that supports tunnel rotation.")
    observed = self._stateless_replacement_observations(pipeline)
    fallback = proposal["coordinator"] != self.bc.address or (
      bool(validation) and not self._force_edit_requires_origin(proposal, pipeline["OWNER"], pipeline))
    # Preferred and alternate executors use the same guarded custody when Force edit is independent.
    # Keep the canonical source only in this admission's context so the pre-save check can detect a route change.
    return {"proposal": request["repair"]["proposal"], "prior": pipeline, "licenses": licenses,
            R1DB_TUNNEL_ROTATIONS: rotations,
            "preferred_coordinator": proposal["coordinator"],
            "stateless_fallback": fallback,
            "unconfirmed_previous_nodes": sorted(set(proposal["previous_nodes"]).union(observed))}

  def _hold_repair_parent(self, operation, repair):
    """Reserve the existing operation before a child custody grant or retirement.

    Parameters
    ----------
    operation, repair : dict
      Child snapshot and receiver-computed evidence.

    Returns
    -------
    dict or None
      Existing child for an identical retry, otherwise a newly confirmed hold.

    Examples
    --------
    >>> plugin._hold_repair_parent(child, recovery)  # doctest: +SKIP
    """
    with HANDOFF_LOCK:
      # The worker also holds this lock while checking and advancing a relink it read earlier.
      proposal = repair["proposal"]
      records = self._operation_records(job_id=operation["job_id"], own_only=True)
      parent = records.get(proposal["parent"]["operation_id"])
      if parent is None:
        raise RuntimeError("The original retirement is not yet available to its coordinator.")
      for existing in records.values():
        if (existing.get("mutation") in (MUTATION, STATELESS_REPLACEMENT) and existing["coordinator"] == self.bc.address
            and existing["phase"] != "completed" and existing.get("repair_parent", {}).get("operation_id") == parent["operation_id"]):
          if existing["request_hash"] == operation["request_hash"] and existing["request_id"] == operation["request_id"]:
            return existing  # A retry can arrive between saving the first child and saving the parent.
          raise DeploymentConflictError("Another approved update has already reserved this retirement.")
      if (parent["sequence"] != proposal["parent"]["sequence"] or parent["phase"] != "retiring_previous"
          or parent.get("plan_cid") != proposal["parent"]["plan_cid"]
          or self._get_pipeline_from_cstore(parent["job_id"]) != proposal["pipeline_cid"]):
        error = StaleReplacementReviewError if operation["mutation"] == STATELESS_REPLACEMENT else DeploymentConflictError
        raise error("Retirement changed during the review. Refresh recovery.")
      parent["repair_child"] = dict(operation_id=operation["operation_id"], request_hash=operation["request_hash"],
                                    base_sequence=parent["sequence"], node_aliases=operation.get("repair_aliases", []),
                                    licenses=operation.get("repair_licenses", {}))
      # Persist the redacted, signed child identity first so a crash can always recover a reservation.
      self._save_operation(operation, message="Preparing signed job recovery.")
      self._save_operation(parent, "holding_for_repair", "Retirement held for the CSP-approved update.")

  def _reconcile_repair_parent(self, parent):
    """Reconstruct a reservation interrupted between the child and parent writes.

    Parameters
    ----------
    parent : dict
      Latest verified relink owned by this coordinator.

    Returns
    -------
    bool
      Whether a linked child owns retirement and the original operation must wait.

    Examples
    --------
    >>> held = plugin._reconcile_repair_parent(parent)  # doctest: +SKIP
    """
    if parent["phase"] != "holding_for_repair" and (parent["phase"] != "retiring_previous"
        or (parent.get("error") or {}).get("code") != "PREVIOUS_STOP_UNCONFIRMED"):
      return False  # Only the blocked relink can acquire a repair child.
    history = self._operation_records(job_id=parent["job_id"])
    foreign = foreign_stateless_child(parent, history.values())
    if foreign:
      if foreign["phase"] == "completed":
        reports = self._node_operation_reports(parent, "retire")
        stopped = {node for node, report in reports.items() if report.get("status") == "stopped"}
        parent.update(outcome="superseded", recovery="completed", foreign_stateless_child=foreign["operation_id"],
                      blocked_phase="retiring_previous", unconfirmed_nodes=sorted(set(parent["previous_nodes"]) - stopped),
                      late_handoff_stops=sorted(stopped))
        mode = "Force edit" if foreign.get("replacement_mode") == FORCE_EDIT_MODE else "stateless fallback"
        self._save_operation(parent, "completed", f"A signed {mode} superseded this retirement.")
      return True  # A visible fallback holds the original side effects without requiring the original's participation.
    pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(parent["job_id"]))
    if (parent["phase"] == "retiring_previous" and isinstance(pointer, dict)
        and pointer.get("coordinator") != self.bc.address and pointer.get("pipeline_cid") != parent["previous_pipeline_cid"]
        and str(pointer.get("job_id")) == str(parent["job_id"])
        and self._verify_operation_record(pointer, "coordinator")):
      return True  # A newer signed foreign pointer can reach the old owner before its operation history does.
    children = [op for op in self._operation_records(job_id=parent["job_id"], own_only=True).values()
                if op.get("mutation") in (MUTATION, STATELESS_REPLACEMENT)
                and op["coordinator"] == self.bc.address and op["job_id"] == parent["job_id"]
                and op.get("repair_parent", {}).get("operation_id") == parent["operation_id"]]
    for child in children:
      link = child["repair_parent"]
      held = parent.get("repair_child") or {}
      if parent["phase"] == "holding_for_repair" and held.get("operation_id") == child["operation_id"]:
        if child["phase"] == "completed":
          if ((child.get("error") or {}).get("code") == "ADMISSION_PREPARATION_FAILED"
              or (child.get("mutation") == STATELESS_REPLACEMENT and child["outcome"] == "failed"
                  and not child.get("dispatched_nodes"))):
            parent.pop("repair_child", None)  # No replacement command could have reached a worker.
            self._save_operation(parent, "retiring_previous", "Recovery ended before changing workers.")
          else:
            parent.update(outcome="superseded", recovery="blocked" if child.get("recovery") == "blocked" else "completed")
            self._save_operation(parent, "completed", "A signed recovery superseded this retirement.")
        return True
      if (parent["phase"] == "retiring_previous" and child["phase"] != "completed"
          and parent["sequence"] == link["sequence"] and parent["plan_cid"] == link["plan_cid"]):
        parent["repair_child"] = dict(operation_id=child["operation_id"], request_hash=child["request_hash"],
                                      base_sequence=link["sequence"], node_aliases=child.get("repair_aliases", []),
                                      licenses=child.get("repair_licenses", {}))
        self._save_operation(parent, "holding_for_repair", "Recovered the reservation for the CSP-approved update.")
        return True
    return parent["phase"] == "holding_for_repair"

  def _repair_parent_is_held(self, child):
    """Check the original coordinator's signed reservation on restart.

    Parameters
    ----------
    child : dict
      CSP-approved operation.

    Returns
    -------
    bool
      Whether this exact operation owns the parent hold.

    Examples
    --------
    >>> held = plugin._repair_parent_is_held(child)  # doctest: +SKIP
    """
    parent_id = child["repair_parent"]["operation_id"]
    parent = self._operation_records(operation_id=parent_id, own_only=True).get(parent_id) or {}
    reservation = parent.get("repair_child") or {}
    return (parent.get("phase") == "holding_for_repair" and parent.get("coordinator") == self.bc.address
            and parent.get("job_id") == child["job_id"] and parent.get("plan_cid") == child["repair_parent"]["plan_cid"]
            and reservation.get("base_sequence") == child["repair_parent"]["sequence"]
            and reservation.get("licenses") == child.get("repair_licenses", {})
            and reservation.get("operation_id") == child["operation_id"] and reservation.get("request_hash") == child["request_hash"])

  def _retire_repair_workers(self, child, plan):
    """Retire only surviving instances, using the exact signed pre-stop evidence.

    Parameters
    ----------
    child, plan : dict
      Signed recovery and immutable redacted deployment plan.

    Returns
    -------
    None
      Advances only after exact STOP and Git evidence for each paid target.

    Examples
    --------
    >>> plugin._retire_repair_workers(child, plan)  # doctest: +SKIP
    """
    parent_id = child["repair_parent"]["operation_id"]
    parent = self._operation_records(operation_id=parent_id, own_only=True)[parent_id]
    evidence = plan["repair_evidence"]
    reports = self._node_operation_reports(child, "retire")
    runtime = {}
    stop_expired = self.time() >= child["deadline"] + STOP_GRACE_SECONDS
    pointer_changed = self._get_pipeline_from_cstore(child["job_id"]) != child["previous_pipeline_cid"]
    if pointer_changed and not stop_expired:
      self._record_repair_block(child, "REPAIR_PLACEMENT_UNCONFIRMED", "The published job changed during repair.")
      raise DeploymentConflictError("The published job changed before recovery retirement.")
    for node, config in plan["previous_configs"].items():
      # Preserve and re-verify the original signer rather than moving a STOP to a different address or operation ID.
      historical = evidence["stopped"].get(node)
      original = historical or evidence["inspections"][node]
      if original.get("node_addr") != node or not self._verify_operation_record(original, "node_addr"):
        raise ValueError("The previous worker evidence is invalid.")
      source = original["instances"][0]
      identity = source["signature"] + "|" + source["instance_id"]
      if historical:
        runtime[node] = {identity: source["runtime_artifacts"]}
        continue
      # After a slow preparation or coordinator restart, the same worker can renew its observation.
      seal = evidence["seals"][node]
      observation = child.get("repair_observations", {}).get(node, original)
      report = reports.get(node) or {}
      pin = source["runtime_artifacts"]["git_commit"]
      if (report.get("status") == "stopped" and report.get("parent_operation_id") == parent["operation_id"]
          and report.get("challenge") in child.get("retire_challenges", {}).get(node, [])
          and report.get("order_digest") == original["order_digest"]
          and report.get("config_seal_hash") == original["config_seal_hash"]
          and report["instances"][0].get("runtime_artifacts", {}).get("git_commit") == pin):
        runtime[node] = {identity: report["instances"][0]["runtime_artifacts"]}
        continue
      if stop_expired:
        continue  # Collect every outstanding worker before ending the operation; send no further commands.
      if report.get("status") in ("failed", "stopped") or self.time() >= child["deadline"]:
        child["recovery"] = "blocked"
        child["error"] = dict(code="PREVIOUS_STOP_UNCONFIRMED", message="Exact worker retirement has not been confirmed.", retryable=True)
        self._save_operation(child)
        # Never convert a contradictory durable receipt into permission for another stop.
        if report.get("status") in ("failed", "stopped"):
          continue
      interval = OPEN_REPAIR_SECONDS if child.get("recovery") == "blocked" else 10
      key = child["operation_id"] + "|retire|" + node
      if key in self._operations_sent_at and 0 <= self.time() - self._operations_sent_at[key] < interval:
        continue
      if observation["expires_at"] <= self.time() + 3:
        renewal = child.get("pending_inspections", {}).get(node)
        if not renewal or renewal["expires_at"] <= self.time() + 3:
          inspect_key = child["operation_id"] + "|inspect|" + node
          if inspect_key in self._operations_sent_at and 0 <= self.time() - self._operations_sent_at[inspect_key] < interval:
            continue
          self._operations_sent_at[inspect_key] = self.time()
          renewal = self._request_worker_inspection(parent, node, config, seal)
          child.setdefault("pending_inspections", {})[node] = renewal
          self._save_operation(child)  # Lost probes are harmless; after expiry the worker receives a new challenge.
          continue
        observation = self._read_worker_inspection(parent, renewal, original["order_digest"])
        if not observation:
          continue  # No synchronous wait on the shared deployment worker.
        if observation["instances"][0]["runtime_artifacts"]["git_commit"] != pin:
          self._record_repair_block(child, "REPAIR_SOURCE_CHANGED", "A worker's Git commit changed. Review its retirement before proceeding.")
          raise DeploymentConflictError("The worker changed since the CSP approved recovery.")
        child.setdefault("repair_observations", {})[node] = observation
        del child["pending_inspections"][node]
      self._operations_sent_at[key] = self.time()  # A fresh inspection and its conditional stop are distinct commands.
      meta = self._operation_metadata(child, "retire", "retire_worker_v1")
      meta.update(parent_operation_id=parent["operation_id"], node_addr=node, instance_id=source["instance_id"],
                  challenge=observation["challenge"], expires_at=observation["expires_at"],
                  order_digest=original["order_digest"], git_commit=pin, config_seal=seal)
      # A failed placement check saves its reason and must not imply that a STOP was attempted.
      self._recheck_repair_placement(child)
      sent = child.setdefault("retire_challenges", {}).setdefault(node, [])
      if observation["challenge"] not in sent:
        if len(sent) >= 64:
          raise ValueError("The worker has exhausted its retirement challenges. Review its outstanding commands.")
        sent.append(observation["challenge"])  # A delayed genuine STOP remains valid after challenge renewal.
      self._save_operation(child)  # Crash recovery must recognize the challenge before the stop leaves the coordinator.
      self.cmdapi_start_pipeline(config={"NAME": child["app_id"], "TYPE": config["TYPE"], "DEEPLOY_OPERATION": meta},
                                 node_address=node)
    if stop_expired and set(runtime) != set(plan["previous_configs"]):
      return self._end_blocked_operation(child, set(plan["previous_configs"]) - set(runtime))
    if pointer_changed:
      self._record_repair_block(child, "REPAIR_PLACEMENT_UNCONFIRMED", "The published job changed during repair.")
      raise DeploymentConflictError("The published job changed before recovery retirement.")
    if set(runtime) == set(plan["previous_configs"]):
      self._recheck_repair_placement(child)
      child["retired_runtime"] = runtime
      child.update(error=None, recovery=None, deadline=self.time() + self.cfg_deployment_readiness_timeout)
      self._save_operation(child, "waiting_for_readiness", "All previous workers accounted for on the approved hosts.")

  def _record_repair_block(self, child, code, message):
    """Publish a stable reason for a repair that must wait for evidence.

    Parameters
    ----------
    child : dict
      Coordinator-owned repair operation.
    code, message : str
      Static public reason without request or credential data.

    Returns
    -------
    None
      Saves one snapshot when the reason changes.

    Examples
    --------
    >>> plugin._record_repair_block(child, "REPAIR_PLACEMENT_UNCONFIRMED", "Placement changed.")  # doctest: +SKIP
    """
    block = dict(code=code, message=message, retryable=True)
    if child.get("repair_block") != block:
      child["repair_block"] = block
      self._save_operation(child)

  def _recheck_repair_placement(self, child, finalizing=False):
    """Verify chain authority immediately before sending a repair command.

    Parameters
    ----------
    child : dict
      Coordinator-signed saved recovery.
    finalizing : bool, optional
      Permit retry of this child's already published, signed plan pointer.

    Returns
    -------
    None
      Raises on a new owner, underpaid job, changed link or changed active pointer.

    Examples
    --------
    >>> plugin._recheck_repair_placement(child)  # doctest: +SKIP
    """
    aliases = dict(child["repair_aliases"])
    if self._get_pipeline_from_cstore(child["job_id"]) != child["previous_pipeline_cid"]:
      pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(child["job_id"])) if finalizing else None
      if (not isinstance(pointer, dict) or pointer.get("operation_id") != child["operation_id"]
          or pointer.get("coordinator") != self.bc.address or pointer.get("plan_cid") != child["plan_cid"]
          or pointer.get("revision") != child["target_revision"] or pointer.get("deleted") is not False
          or not self._verify_operation_record(pointer, "coordinator")):
        self._record_repair_block(child, "REPAIR_PLACEMENT_UNCONFIRMED", "The published job changed during repair.")
        raise DeploymentConflictError("The published job changed during recovery.")
    try:
      job = self.bc.get_job_details(job_id=child["job_id"])
      valid = (job and str(job.get("escrowOwner", "")).lower() == child["owner"].lower()
               and self._repair_aliases(list(aliases), job) == (aliases, child["repair_licenses"]))
    except Exception as exc:
      # A failed registry read must also hold dispatch and back off the shared reconciler.
      self._record_repair_block(child, "REPAIR_PLACEMENT_UNCONFIRMED", "The current licensed placement could not be verified.")
      raise DeploymentConflictError("The current licensed placement could not be verified.") from exc
    if not valid:
      self._record_repair_block(child, "REPAIR_PLACEMENT_UNCONFIRMED", "The job owner or licensed placement changed during repair.")
      raise DeploymentConflictError("The job, its owner or its licensed placement changed during recovery.")
    if child.pop("repair_block", None):
      self._save_operation(child)  # Dispatch only after fresh placement and worker evidence let recovery proceed.
