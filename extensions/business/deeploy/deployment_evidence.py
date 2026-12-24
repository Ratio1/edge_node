"""Select historical Deeploy evidence and locate archived license relinks."""

import json
import math
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future

from eth_utils import keccak
from ratio1.const.base import BCct, EVM_ABI_DATA, dAuth
from web3 import Web3

from . import r1fs_documents


# Only operation metadata is relayable. Configs, secrets, and arbitrary extensions stay on the oracle.
_OPERATION_FIELDS = frozenset("""
  operation_id request_id request_hash kind mutation job_id app_id owner network coordinator target_revision
  previous_revision previous_operation_id previous_secret_revision previous_pipeline_cid plan_cid nodes previous_nodes
  instances previous_instances phase outcome recovery created_at updated_at preparation_deadline deadline sequence
  events sent_at error pinned_sources pinned_sources_at retired_runtime repair_parent repair_aliases repair_licenses
  rotate_main_tunnel failed_create_review unconfirmed_previous_nodes replacement_licenses dispatched_nodes
  reviewed_previous_nodes handoff_previous_nodes published_previous_nodes require_handoff_scope repair_challenges
  retire_challenges retirement_started_at retirement_dispatched_nodes capacity_after first_capacity_sample
  waiting_for_source abandoned_deploy_revocation_pending blocked_phase unconfirmed_nodes late_handoff_stops
  recovery_started_at recovery_deadline restore_deadline replacement_publication replacement_publication_started
  deploy_publication restore_publication deploy_dispatched_nodes restore_dispatched_nodes publication_upload_after
  credential_rotation_required predecessor_pointer_signature blocked_before_rollout stateless_fallback foreign_stateless_child
""".split())
_SIGNATURE_FIELDS = frozenset({"EE_SIGN", "EE_SENDER", "EE_HASH", "EE_ETH_SENDER", "EE_ETH_SIGN", BCct.SIGN_CANON_V})
_POINTER_FIELDS = frozenset({"job_id", "deleted", "pipeline_cid", "plan_cid", "operation_id", "revision", "coordinator"})
_PRIVATE_FIELDS = frozenset({"configs", "previous_configs", "handoff_previous", "pipeline", "plugins", "env", "secrets",
                             "passphrase", "password", "token", "new_secrets", "secret_values", "execution_plan"})
_EVIDENCE_BYTES = 48 * 1024  # Bound optional proof even for a long history or a large planned roster.
_POINTER_BYTES = 2048  # An ordinary publication pointer carries only CIDs, identity, and a signature.
_RPC_TIMEOUT = 2  # Each archive call has its own cap inside the overall deadline.
_LOOKUP_SECONDS = 75
_LOOKUP_RETRY_SECONDS = 120
_LOOKUP_CACHE_ENTRIES = 32


def relayable_snapshot(record):
  """Check that an unchanged signed snapshot is safe to attach to a command.

  Parameters
  ----------
  record : dict
    Candidate operation snapshot from the replica.

  Returns
  -------
  bool
    Whether the record is bounded operation metadata.

  Examples
  --------
  >>> relayable_snapshot({'configs': {}})
  False
  """
  if not isinstance(record, dict) or record.keys() - (_OPERATION_FIELDS | _SIGNATURE_FIELDS):
    return False  # The writer must sign a known metadata shape, never a protected or arbitrary document.
  try:
    def keys(pairs):
      if any(key.lower() in _PRIVATE_FIELDS for key, _value in pairs):
        raise ValueError("Protected payload field in deployment evidence.")
      return None  # The original signed object is relayed after this validation.

    encoded = json.dumps(record, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    if len(encoded) > _EVIDENCE_BYTES:
      return False
    json.loads(encoded, object_pairs_hook=keys)
  except (TypeError, ValueError, RecursionError):
    return False
  return True


def terminal_abort_history(record, stop_phase):
  """Find the signed start and earliest completion of terminal abort cleanup.

  Parameters
  ----------
  record : dict
    Original coordinator's authenticated terminal operation snapshot.
  stop_phase : str
    Exact historical v1 stopping phase for the signed mutation.

  Returns
  -------
  tuple or None
    Original stopping and completion sequence/time pairs, when both survive.

  Examples
  --------
  >>> terminal_abort_history({'sequence': 1, 'events': []}, 'stateless_v1_stopping_failed_rollout')
  """
  events, sequence = record.get("events"), record.get("sequence")
  if not isinstance(events, list) or type(sequence) is not int:
    return None
  last = 0
  stopping = completed = None
  for event in events:
    if not isinstance(event, dict):
      return None
    event_sequence, timestamp, phase = event.get("sequence"), event.get("time"), event.get("phase")
    if (type(event_sequence) is not int or not last < event_sequence <= sequence
        or type(timestamp) not in (int, float) or not math.isfinite(timestamp) or not isinstance(phase, str)
        or (completed is not None and phase != "completed")
        or (stopping is not None and phase not in (stop_phase, "completed"))):
      return None  # The cumulative history cannot contradict the original terminal transition.
    last = event_sequence
    if phase == stop_phase and stopping is None:
      stopping = event_sequence, timestamp
    elif phase == "completed" and completed is None:
      if stopping is None or timestamp < stopping[1]:
        return None  # An accounting event without the original STOP phase cannot recover a fence.
      completed = event_sequence, timestamp
  return (stopping, completed) if completed else None


def _scoped_components(config, operation, revision):
  """Read exact worker components from one job-scoped plan configuration.

  Parameters
  ----------
  config, operation : dict
    Immutable materialized configuration and signed operation scope.
  revision : int
    Expected content revision.

  Returns
  -------
  set
    Distinct signature and instance pairs.

  Examples
  --------
  >>> _scoped_components(config, operation, 8)  # doctest: +SKIP
  {('APP', 'one')}
  """
  specs = config["DEEPLOY_SPECS"]
  if (config["NAME"] != operation["app_id"] or config["OWNER"].lower() != operation["owner"].lower()
      or str(specs["job_id"]) != str(operation["job_id"]) or type(specs["revision"]) is not int
      or specs["revision"] != revision):
    raise ValueError("Predecessor config is outside the deployment scope.")
  items = [(group["SIGNATURE"], item["INSTANCE_ID"]) for group in config["PLUGINS"] for item in group["INSTANCES"]]
  if not items or len(set(items)) != len(items) or any(not isinstance(value, str) or not value.strip()
                                                      for pair in items for value in pair):
    raise ValueError("Invalid predecessor component identities.")
  return set(items)


def _slots(bc, nodes):
  """Index an exact roster by canonical physical worker identity.

  Parameters
  ----------
  bc : object
    Coordinator blockchain wrapper.
  nodes : list
    Signed worker roster.

  Returns
  -------
  dict
    EVM identity to the original signed worker key.

  Examples
  --------
  >>> slots = _slots(bc, signed_roster)  # doctest: +SKIP
  """
  if not isinstance(nodes, list) or not nodes or any(not isinstance(node, str) or not node for node in nodes):
    raise ValueError("Invalid predecessor worker roster.")
  slots = {Web3.to_checksum_address(bc.node_address_to_eth_address(node)): node for node in nodes}
  if len(slots) != len(nodes):
    raise ValueError("Ambiguous predecessor worker roster.")
  return slots


def canonical_predecessor(plugin, operation, frozen):
  """Authenticate the actual published operation against both immutable plans.

  Parameters
  ----------
  plugin : object
    Coordinator with access to authenticated CStore and R1FS reads.
  operation : dict
    Pending stateless update.
  frozen : dict
    The update's redacted copy of original published configurations by worker.

  Returns
  -------
  dict or None
    Unchanged signed pointer and operation and the verified original roster.

  Examples
  --------
  >>> evidence = canonical_predecessor(coordinator, operation, handoff_previous)  # doctest: +SKIP
  """
  try:
    # Match the canonical pointer writer's exact fields and its legacy string encoding for the job.
    job, revision = operation["job_id"], operation["previous_revision"]
    pointer = plugin.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job))
    if (not isinstance(pointer, dict) or pointer.keys() - (_POINTER_FIELDS | _SIGNATURE_FIELDS | {r1fs_documents.R1FS_ENCRYPTION})
        or (r1fs_documents.R1FS_ENCRYPTION in pointer
            and pointer[r1fs_documents.R1FS_ENCRYPTION] not in r1fs_documents.PROTECTED_R1FS_MODES)
        or type(job) is not int or job <= 0 or pointer.get("job_id") != str(job)
        or type(pointer.get("revision")) is not int or pointer["revision"] != revision
        or pointer.get("deleted") is not False or pointer.get("pipeline_cid") != operation["previous_pipeline_cid"]
        or any(not isinstance(pointer.get(key), str) or not 0 < len(pointer[key]) <= 256
               for key in ("operation_id", "coordinator", "pipeline_cid"))
        or len(json.dumps(pointer).encode()) > _POINTER_BYTES
        or not plugin._verify_operation_record(pointer, "coordinator")):
      return None
    pinned_signature = operation.get("predecessor_pointer_signature")
    if pinned_signature is not None and pinned_signature != pointer["EE_SIGN"]:
      return None  # An accepted update cannot adopt a different signed publication.
    # Inspect the underlying signed records. The highest-sequence projection elides equal-sequence forks.
    snapshots = {}
    for row in (plugin.chainstore_hgetall("DEEPLOY_OPERATIONS") or {}).values():
      if not isinstance(row, dict) or row.get("operation_id") != pointer["operation_id"]:
        continue
      if row.get("coordinator") != pointer["coordinator"] or not plugin._verify_operation_record(row, "coordinator"):
        continue
      sequence = row.get("sequence")
      if type(sequence) is not int or sequence < 1 or (sequence in snapshots and snapshots[sequence] != row):
        return None  # An authenticated writer fork cannot resolve a legacy journal row.
      snapshots[sequence] = row
    if not snapshots:
      return None
    prior = snapshots[max(snapshots)]
    plan_cid = prior.get("plan_cid")
    if (not relayable_snapshot(prior) or type(prior.get("job_id")) is not int or prior["job_id"] != job
        or not isinstance(plan_cid, str) or not 0 < len(plan_cid) <= 256 or pointer.get("plan_cid", plan_cid) != plan_cid
        or type(prior.get("target_revision")) is not int
        or prior["target_revision"] != revision or prior.get("network") != operation["network"]
        or prior.get("owner", "").lower() != operation["owner"].lower() or prior.get("app_id") != operation["app_id"]
        or prior.get("kind") not in ("create", "update") or prior.get("phase") != "completed"
        or prior.get("outcome") != "succeeded"):
      return None  # A restore or failed/superseded review cannot act as the predecessor.
    scope = ("job_id", "network", "app_id", "owner", "target_revision", "plan_cid", "nodes", "instances")
    if any(row.get("phase") == "completed" and row.get("outcome") == "succeeded"
           and any(row.get(field) != prior.get(field) for field in scope) for row in snapshots.values()):
      return None  # A second successful but conflicting signed view makes the original plan ambiguous.
    slots = _slots(plugin.bc, prior["nodes"])
    targets = _slots(plugin.bc, operation["nodes"])  # Refuse aliased or duplicate plan keys on both sides.
    # The November 2 writer stored the execution plan CID only in the signed operation.
    published = plugin._load_operation_plan(prior)["configs"]
    if not set(published) == set(frozen) == set(prior["nodes"]) == set(prior["instances"]):
      return None  # Require agreement over the entire old roster, not just the selected worker.
    canonical_components = None
    if "plan_cid" not in pointer and pinned_signature is None:
      # For an old pointer, cross-check its exact canonical R1FS contents before pinning it at admission.
      canonical = plugin.get_pipeline_from_r1fs(pointer["pipeline_cid"], timeout=10, pin=False,
                                                raise_on_error=False, show_logs=False)
      specs = canonical["DEEPLOY_SPECS"]
      if (_slots(plugin.bc, specs["current_target_nodes"]) != slots
          or specs.get("secret_revision") != prior["operation_id"] + ":deploy"):
        return None  # A restored or differently placed canonical copy cannot establish the legacy link.
      canonical_components = _scoped_components(canonical, operation, revision)
    for node in prior["nodes"]:
      declared = [tuple(pair) for pair in prior["instances"][node]]
      actual = _scoped_components(published[node], operation, revision)
      if (len(declared) != len(actual) or set(declared) != actual or _scoped_components(frozen[node], operation, revision) != actual
          or (canonical_components is not None and canonical_components != actual)):
        return None
    return dict(pointer=pointer, operation=prior, slots=slots, targets=targets)
  except (AttributeError, KeyError, RuntimeError, TypeError, ValueError):
    # Optional evidence never blocks dispatch to a worker that already knows its job.
    return None


class StatelessRelinkLookup:
  """Lease one bounded background lookup without delaying coordinator dispatch."""

  def __init__(self):
    """Create the per-coordinator lookup and memoization state.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Ready to resolve optional worker evidence.

    Examples
    --------
    >>> lookup = StatelessRelinkLookup()
    """
    self._cache = OrderedDict()  # Operation/pointer scope -> next retry and discovered worker locators.
    self._inflight = None  # At most one archive reader per coordinator, with no pending queue.

  def binding(self, plugin, operation, predecessor, node, config):
    """Relay reviewed historical evidence for the exact authorized receiver.

    An older worker can also use its original direct slot or an independently
    verifiable archive locator when available.

    Parameters
    ----------
    plugin : object
      Coordinator providing network configuration and worker address conversion.
    operation, predecessor, config : dict
      New operation, validated predecessor metadata and proposed worker configuration.
    node : str
      Worker addressed by the outgoing start.

    Returns
    -------
    dict or None
      Wire evidence scoped to this worker, when available.

    Examples
    --------
    >>> proof = StatelessRelinkLookup().binding(coordinator, operation, prior, node, config)  # doctest: +SKIP
    """
    try:
      slots = predecessor["slots"]
      current = Web3.to_checksum_address(plugin.bc.node_address_to_eth_address(node))
      if predecessor["targets"].get(current) != node:
        return None  # The exact receiver must appear in the signed new roster.
      wire = {key: predecessor[key] for key in ("pointer", "operation")}
      components = _scoped_components(config, operation, operation["target_revision"])
      historical_components = wire["operation"]["instances"]
      if current in slots:
        original = slots[current]  # A direct worker requires no archive RPCs.
        if components == {tuple(pair) for pair in historical_components[original]}:
          return dict(wire, node_addr=original)
        return None
      # Use only the revalidated current placement. The local journal identifies the historical slot.
      license_id, license_owner = operation["replacement_licenses"][node]
      wire["reviewed_target_v1"] = dict(node_addr=node, license_id=license_id, license_owner=license_owner)
    except (AssertionError, AttributeError, KeyError, RuntimeError, TypeError, ValueError):
      return None  # Leave existing properly bound workers on their normal start path.
    try:
      scope = (operation["operation_id"], wire["pointer"]["EE_SIGN"], wire["operation"]["EE_SIGN"])
      locator = self._locations(plugin, operation, predecessor, scope).get(node)
      if locator and components == {tuple(pair) for pair in historical_components[locator["node_addr"]]}:
        wire.update(node_addr=locator["node_addr"], relink=locator["relink"])  # Compatibility fields for older workers.
    except (AssertionError, AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
      pass  # Archive lookup cannot gate the reviewed evidence even if it fails before starting.
    return wire  # Neither protected plan is part of the command proof.

  def _locations(self, plugin, operation, predecessor, scope):
    """Read completed lookup results and schedule one retry when eligible.

    Parameters
    ----------
    plugin : object
      Coordinator with configured network data.
    operation, predecessor : dict
      Current signed target and historical signed publication.
    scope : tuple
      Operation and both verified historical signatures.

    Returns
    -------
    dict
      Current targets mapped to discovered wire locators.

    Examples
    --------
    >>> locators = lookup._locations(coordinator, operation, prior, scope)  # doctest: +SKIP
    """
    now = time.monotonic()
    if self._inflight and self._inflight[1].done():
      done_scope, future = self._inflight
      self._cache[done_scope] = (now + _LOOKUP_RETRY_SECONDS, future.result())
      self._inflight = None  # The next operation can now lease the sole reader.
    retry_at, locations = self._cache.get(scope, (0, {}))
    remaining = operation["deadline"] - plugin.time()
    if self._inflight or now < retry_at or remaining <= 0:
      return locations
    bindings = {node: tuple(binding) for node, binding in operation["replacement_licenses"].items()}
    if len(set(bindings.values())) != len(bindings):
      return locations  # Do not let two current worker addresses claim the same license identity.
    matches = {address: (node, bindings[node]) for address, node in predecessor["targets"].items()
               if address not in predecessor["slots"] and node not in locations}
    if not matches:
      return locations
    network = plugin.bc.get_network_data(operation["network"])
    deadline = now + min(remaining, _LOOKUP_SECONDS)  # Keep archive work within this rollout's dispatch deadline.
    future = Future()

    def locate():
      # Inputs contain chain configuration and identities only. No plugin or protected plan crosses the thread boundary.
      result = dict(locations)
      try:
        _discover_relinks(network, predecessor["slots"], matches, predecessor["operation"]["updated_at"], result,
                          deadline=deadline)
      except Exception:
        pass  # An unavailable archive or an exhausted budget leaves unanswered targets unbound.
      future.set_result(result)

    self._cache[scope] = (now, locations)
    if len(self._cache) > _LOOKUP_CACHE_ENTRIES:
      self._cache.pop(next(key for key in self._cache if key != scope))
    self._inflight = (scope, future)
    threading.Thread(target=locate, name="deeploy-relink-lookup", daemon=True).start()
    return locations


def _discover_relinks(network, slots, targets, publication_time, result, *, deadline):
  """Locate a same-transaction ND relink within a bounded archive read budget.

  Parameters
  ----------
  network : dict
    SDK configuration for the operation's chain.
  slots, targets : dict
    Verified old worker roster and requested current license bindings.
  publication_time : float
    Signed completion timestamp of the original published operation.
  result : dict
    Receives candidate locators linked to distinct current target nodes.
  deadline : float
    Monotonic end of this lookup's budget.

  Returns
  -------
  None
    Any discovered evidence is added to result. The worker independently verifies each locator.

  Examples
  --------
  >>> _discover_relinks(network, old_slots, targets, timestamp, result, deadline=deadline)  # doctest: +SKIP
  """
  if type(publication_time) not in (int, float) or not math.isfinite(publication_time):
    return
  keys = dAuth.EvmNetData
  provider = Web3.HTTPProvider(network[keys.DAUTH_RPC_KEY], request_kwargs={"timeout": _RPC_TIMEOUT},
                              exception_retry_configuration=None)  # Let the lookup budget govern retries.
  eth = Web3(provider).eth
  nd = eth.contract(address=Web3.to_checksum_address(network[keys.DAUTH_ND_ADDR_KEY]), abi=EVM_ABI_DATA.ND_ABI)
  proxy = eth.contract(address=Web3.to_checksum_address(network[keys.DAUTH_PROXYAPI_ADDR_KEY]), abi=EVM_ABI_DATA.PROXY_ABI)
  controller = eth.contract(address=Web3.to_checksum_address(network[keys.DAUTH_CONTROLLER_ADDR_KEY]),
                            abi=EVM_ABI_DATA.CONTROLLER_ABI)  # The controller owns the active-license check.

  def call(func, *args, **kwargs):
    if time.monotonic() >= deadline:
      raise TimeoutError("Archive lookup budget exhausted.")
    return func(*args, **kwargs)

  finalized = call(eth.get_block, "finalized")
  head = finalized["number"]
  if finalized["timestamp"] <= publication_time:
    return  # The publication and following relink must both precede the finalized head.
  low, high = 0, head
  while high - low > 1:
    middle = (low + high) // 2
    if call(eth.get_block, middle)["timestamp"] <= publication_time:
      low = middle  # Find the last canonical block at or before the signed timestamp.
    else:
      high = middle
  published = low
  if not published:
    return
  by_license = {binding: (address, node) for address, (node, binding) in targets.items()}
  candidates = {}
  for old in slots:
    # Exact current targets cannot supply an old slot to another current target.
    if call(controller.functions.isNodeActive(old).call, block_identifier=head):
      continue
    details = call(proxy.functions.getNodeLicenseDetails(old).call, block_identifier=published)
    license_id, owner = details[1], details[2].lower()
    if ((license_id, owner) in by_license and details[3].lower() == old.lower() and details[9] is False
        and call(controller.functions.isNodeActive(old).call, block_identifier=published)):
      candidates.setdefault((license_id, owner), []).append(old)
  unlink = keccak(text="UnlinkNode(address,uint256,address)")
  link = keccak(text="LinkNode(address,uint256,address)")
  transfer = keccak(text="Transfer(address,address,uint256)")
  events = {unlink: nd.events.UnlinkNode(), link: nd.events.LinkNode()}
  for binding, old_slots in candidates.items():
    if len(old_slots) != 1:
      continue  # A license must resolve to one exact slot in the historical roster.
    old = old_slots[0]
    new, node = by_license[binding]
    license_id, owner = binding
    current = call(proxy.functions.getNodeLicenseDetails(new).call, block_identifier=head)
    if ((current[1], current[2].lower()) != binding or current[3].lower() != new.lower() or current[9] is not False
        or not call(controller.functions.isNodeActive(new).call, block_identifier=head)):
      continue  # The relink must still connect to the target's active license at a finalized block.
    low, high = published, head
    while high - low > 1:
      middle = (low + high) // 2
      if call(controller.functions.isNodeActive(old).call, block_identifier=middle):
        low = middle
      else:
        high = middle  # This is only a locator for a simple transition.
    # Read a single block of indexed events, and verify the whole receipt for competing license events.
    logs = call(eth.get_logs, {"fromBlock": high, "toBlock": high, "address": nd.address,
                              "topics": [Web3.to_hex(unlink), None, Web3.to_hex(license_id.to_bytes(32, "big"))]})
    transactions = {bytes(log["transactionHash"]) for log in logs
                    if events[unlink].process_log(log)["args"]["oldNodeAddress"].lower() == old.lower()}
    if len(transactions) != 1:
      continue
    tx_hash = "0x" + transactions.pop().hex()
    receipt = call(eth.get_transaction_receipt, tx_hash)
    if (receipt["status"] != 1 or receipt["blockNumber"] != high
        or Web3.to_hex(receipt["transactionHash"]) != tx_hash
        or call(eth.get_block, high)["hash"] != receipt["blockHash"]):
      continue
    changes = []
    for log in receipt["logs"]:
      if log["address"].lower() == nd.address.lower() and log["topics"]:
        topic = bytes(log["topics"][0])
        if topic == transfer:
          # The installed ND ABI has the link events. An ERC-721 transfer indexes its token ID in the third topic.
          if len(log["topics"]) != 4 or int.from_bytes(log["topics"][3], "big") == license_id:
            changes.append((log["logIndex"], transfer, {}))
        elif topic in events:
          args = events[topic].process_log(log)["args"]
          if args.get("licenseId", args.get("tokenId")) == license_id:
            changes.append((log["logIndex"], topic, args))
    changes.sort(key=lambda item: item[0])
    if (len(changes) == 2 and changes[0][0] < changes[1][0] and [item[1] for item in changes] == [unlink, link]
        and changes[0][2]["oldNodeAddress"].lower() == old.lower() and changes[0][2]["owner"].lower() == owner
        and changes[1][2]["nodeAddress"].lower() == new.lower() and changes[1][2]["to"].lower() == owner):
      result[node] = dict(node_addr=slots[old], relink=dict(tx_hash=tx_hash, publication_block=published))
