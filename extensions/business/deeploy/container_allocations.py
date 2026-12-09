"""Exact, per-instance CPU, RAM and Volume Storage accounting for Deeploy."""
from extensions.utils.memory_formatter import docker_memory_limits, size_bytes
from extensions.utils.per_node_config import deep_merge_config, lookup_keys, overlay_for_node
import json
import re
from decimal import Decimal, InvalidOperation
from typing import NamedTuple

from .deeploy_const import CONTAINERIZED_APPS_SIGNATURES


class Allocation(NamedTuple):
  cpu: Decimal
  memory: Decimal  # Bytes, preserving fractional GiB without rounding each row.
  storage: Decimal  # Explicit budget or, for legacy Native rows, their fixed volumes.


def allocated_resources(instance, native):
  """Read one container's effective limits and fixed-volume floor.

  Parameters
  ----------
  instance : dict
    A materialized CAR or WAR instance.
  native : bool
    Native supports omitted storage with a baseline of its volume reservations.

  Returns
  -------
  Allocation
    CPU cores, memory bytes and volume budget bytes.

  Examples
  --------
  >>> allocated_resources({"CONTAINER_RESOURCES": {"cpu": 1, "memory": "512m"}}, True).storage
  Decimal('0')
  """
  resources = instance.get("CONTAINER_RESOURCES")
  if not isinstance(resources, dict):
    raise ValueError("Missing container resource limits.")
  try:
    cpu = Decimal(str(resources.get("cpu")))
  except InvalidOperation as exc:
    raise ValueError("Container CPU must be a positive finite number.") from exc
  if not cpu.is_finite() or cpu < Decimal("0.000000001") or cpu >= Decimal(2 ** 63) / 10 ** 9:
    raise ValueError("Container CPU must be a positive finite runtime limit.")
  hard_limit, _ = docker_memory_limits(resources.get("memory"))  # Validate the actual launch settings before retiring.
  memory = Decimal(hard_limit)
  volumes = instance.get("FIXED_SIZE_VOLUMES", {})
  if not isinstance(volumes, dict) or any(not isinstance(vol, dict) for vol in volumes.values()):
    raise ValueError("Invalid FIXED_SIZE_VOLUMES.")
  # The fixed-volume runner passes SIZE to fallocate, where a bare size is a byte count.
  reserved = sum((size_bytes(vol.get("SIZE")) for vol in volumes.values()), Decimal(0))
  if native and "storage" not in resources:
    storage = reserved  # Legacy Native tiers do not have a finite storage amount.
  else:
    storage = size_bytes(resources.get("storage"), "m")
  if reserved > storage:
    raise ValueError(f"FIXED_SIZE_VOLUMES reserve {reserved / 1024 ** 2:f}m and exceed selected Volume Storage.")
  return Allocation(cpu, memory, storage)


# Only the coordinator writes this witness into a canonical plan and its per-worker projections.
LEGACY_STACK_RAM = "legacy_stack_ram_tenths"


def legacy_stack_ram_witness(saved, paid_bytes, desired_bytes):
  """Recover a conserved Stack RAM limit from the historical one-decimal GiB writer.

  Each non-integral GiB row was independently rounded to the closest MiB. A
  published successor retains the original tenths after a redistribution.

  Parameters
  ----------
  saved : dict
    The authoritative saved configuration for this worker.
  paid_bytes, desired_bytes : int
    The immutable chain ceiling and proposed aggregate hard limit.

  Returns
  -------
  list or None
    Original paid tenths of a GiB when the saved and desired hard totals match.

  Examples
  --------
  >>> legacy_stack_ram_witness({}, 2048 * 2**20, 2048 * 2**20) is None
  True
  """
  if desired_bytes <= paid_bytes or saved.get("DEEPLOY_SPECS", {}).get("job_app_type") != "stack":
    return None
  rows = [item.get("CONTAINER_RESOURCES", {}).get("memory") for group in saved.get("PLUGINS", [])
          if group["SIGNATURE"].upper() in CONTAINERIZED_APPS_SIGNATURES for item in group["INSTANCES"]]
  if not rows or sum(docker_memory_limits(row)[0] for row in rows) != desired_bytes:
    return None  # The exception can never increase the actual previously running allocation.
  tenths = saved["DEEPLOY_SPECS"].get(LEGACY_STACK_RAM)
  if tenths is None:
    tenths = []
    for row in rows:
      match = re.fullmatch(r"([1-9][0-9]*)([mg])", str(row))
      if not match:
        return None  # The retired writer emitted only lowercase integer m or g.
      amount = int(match[1])
      if match[2] == "g":
        tenths.append(amount * 10)
      else:
        value = (amount * 10 + 512) // 1024  # Nearest one-decimal input.
        if not value or value % 10 == 0 or (value * 1024 + 5) // 10 != amount:
          return None  # No such non-integral slider input produced this MiB row.
        tenths.append(value)
  if not isinstance(tenths, list) or not tenths or any(type(value) is not int or not 1 <= value <= 1240 for value in tenths):
    return None
  rounded_bytes = sum((value * 1024 + 5) // 10 for value in tenths) * 2**20
  return tenths if sum(tenths) * 2**30 <= paid_bytes * 10 and rounded_bytes == desired_bytes else None


def preserve_legacy_stack_ram(previous, desired, paid, owner, job_id, app_id):
  """Certify each affected replica before writing a paid Stack's next canonical revision.

  Parameters
  ----------
  previous, desired : dict
    Authoritative prior and prepared configs indexed by worker.
  paid : dict
    Chain-confirmed tier.
  owner, job_id, app_id : str
    Authorized escrow and pipeline identities.

  Returns
  -------
  bool
    Whether any replica carries certified writer inputs into this plan.

  Examples
  --------
  >>> preserve_legacy_stack_ram({}, {}, {}, "", "", "")
  False
  """
  if not paid.get("memory"):
    return False
  certified = False
  for node, config in desired.items():
    specs = config["DEEPLOY_SPECS"]
    if specs.get("job_app_type") != "stack":
      continue
    ceiling = size_bytes(paid["memory"])
    allocations = instance_allocations(config, native=False).values()
    total = sum(row.memory for row in allocations)
    if total <= ceiling:
      continue  # Normal paid Stack admission does not need historical evidence.
    if (sum(row.cpu for row in allocations) > Decimal(str(paid["cpu"])) or
        sum(row.storage for row in allocations) > size_bytes(paid["storage"])):
      raise ValueError("The Stack exceeds paid CPU or Volume Storage.")
    old = previous.get(node, {})
    prior = old.get("DEEPLOY_SPECS", {})
    fields = {"current_target_nodes": None, "spare_nodes": [], "nr_target_nodes": len(previous),
              "allow_replication_in_the_wild": False}
    witness = legacy_stack_ram_witness(old, ceiling, total)
    if (not witness or set(previous) != set(desired) or old.get("NAME") != app_id
        or str(old.get("OWNER", "")).lower() != owner.lower() or str(prior.get("job_id")) != str(job_id)
        or any(prior.get(key, default) != specs.get(key, default) for key, default in fields.items())):
      raise ValueError("The Stack exceeds paid RAM without a matching saved allocation on the same workers.")
    specs[LEGACY_STACK_RAM] = witness  # The wallet never supplies the witness for a successor.
    certified = True
  return certified


def validate_native_limits(inputs, paid, is_create):
  """Check the individual caps and fixed-volume floor at Native job admission.

  Parameters
  ----------
  inputs : dict
    Signed normalized request rows and optional worker requirements.
  paid : dict
    Resources of the job type read from chain.
  is_create : bool
    On creation every row must fit the worker; on edits unchanged legacy caps
    can be grandfathered using the canonical previous revision.

  Returns
  -------
  None
    Raises ValueError when validation fails.

  Examples
  --------
  >>> validate_native_limits({"plugins": []}, {"cpu": 3, "memory": "14g"}, True)
  """
  node_request = _native_worker_request(paid, inputs.get("node_res_req"))
  for row in inputs.get("plugins", []):
    if str(row.get("plugin_signature", "")).upper() not in CONTAINERIZED_APPS_SIGNATURES:
      continue  # In-process plugins share the worker and have no Docker controls.
    allocation = allocated_resources(row, native=True)
    if is_create:
      check_worker_limit(allocation, node_request, paid)


def check_worker_limit(allocation, requested_worker, paid):
  """Validate an individual cap against both signed worker and purchased tier.

  Parameters
  ----------
  allocation : Allocation
    One container's desired limits.
  requested_worker, paid : dict
    Node request and chain resource ceilings.

  Returns
  -------
  None
    Raises ValueError for a cap above either ceiling.

  Examples
  --------
  >>> check_worker_limit(Allocation(1, 1024, 0), {}, {"cpu": 3, "memory": "10g"})
  """
  for tier in (paid, requested_worker):
    if "cpu" in tier:
      try:
        cpu = Decimal(str(tier["cpu"]))
      except InvalidOperation as exc:
        raise ValueError("Invalid worker CPU tier.") from exc
      if not cpu.is_finite() or allocation.cpu > cpu:
        raise ValueError("Container CPU exceeds the worker tier.")
    if "memory" in tier and allocation.memory > size_bytes(tier["memory"]):
      raise ValueError("Container memory exceeds the worker tier.")


def instance_allocations(config, native, saved=False):
  """Index the effective per-worker Docker allocations by stable identity.

  Parameters
  ----------
  config : dict
    Materialized pipeline.
  native : bool
    Whether omitted Volume Storage has Native reservation semantics.
  saved : bool
    Read known historical CAR/WAR runtime defaults for absent persisted fields.

  Returns
  -------
  dict
    One allocation per signature and instance ID.

  Examples
  --------
  >>> instance_allocations({"PLUGINS": []}, True)
  {}
  """
  allocations = {}
  ids = set()
  for group in config["PLUGINS"]:
    signature = group["SIGNATURE"].upper()
    for instance in group["INSTANCES"]:
      iid = instance.get("INSTANCE_ID")
      if not isinstance(iid, str) or not iid or iid in ids:
        raise ValueError("Ambiguous instance identity in the saved or desired configuration.")
      ids.add(iid)
      if signature in CONTAINERIZED_APPS_SIGNATURES:
        if saved and native:
          raw = instance.get("CONTAINER_RESOURCES", {})
          if not isinstance(raw, dict):
            raise ValueError("Ambiguous saved Native container resources.")
          # Older missing fields select the actual CAR/WAR runtime defaults.
          # Old dapp full-tier rows already have explicit CPU and memory.
          instance = dict(instance, CONTAINER_RESOURCES={"cpu": 1, "memory": "512m", **raw})
        allocations[(signature, iid)] = allocated_resources(instance, native)
  return allocations


def volume_capacity_rows(config, node):
  """Project a signed plan to worker storage budgets, without payload or credentials.

  Parameters
  ----------
  config : dict
    Materialized desired pipeline for a single target worker.
  node : str
    Worker identity used by CAR to select volume overrides.

  Returns
  -------
  list
    Positive storage budgets and logical backing names needed for the worker probe.

  Examples
  --------
  >>> volume_capacity_rows({"PLUGINS": [], "DEEPLOY_SPECS": {}}, "worker")
  []
  """
  native = config["DEEPLOY_SPECS"].get("job_app_type") == "native"
  allocations = instance_allocations(config, native, saved=native)  # Match the exact admitted worker budget.
  rows = []
  for group in config["PLUGINS"]:
    for item in group["INSTANCES"]:
      iid = item["INSTANCE_ID"]
      row = allocations.get((group["SIGNATURE"].upper(), iid))
      if not row or not row.storage:
        continue
      if item.get("PER_NODE_CONFIG"):
        targets = item.get("PER_NODE_TARGET_NODES") or item.get("CHAINSTORE_PEERS") or []
        index = next((targets.index(addr) for addr in lookup_keys(node) if addr in targets), None)
        overlay = overlay_for_node(item["PER_NODE_CONFIG"], node, index)  # Match the runner's default/index/node overlay.
        item = deep_merge_config(item, overlay)  # FILE_VOLUMES and legacy VOLUMES may be overridden per worker.
      volumes = item.get("VOLUMES") or {}
      file_volumes = item.get("FILE_VOLUMES") or {}
      if (not isinstance(volumes, dict) or not isinstance(file_volumes, dict)
          or any(not isinstance(spec, dict) or not spec.get("mounting_point") for spec in file_volumes.values())):
        raise ValueError("Cannot determine the proposed container volume backing.")
      fixed = {name: str(size_bytes(spec["SIZE"])) for name, spec in (item.get("FIXED_SIZE_VOLUMES") or {}).items()}
      binds = sorted(volumes)  # Container-side mount targets are irrelevant for host bind usage.
      files = {name: str(spec["mounting_point"]).rstrip("/").split("/")[-1]
               for name, spec in file_volumes.items()}
      rows.append([iid, str(row.storage), fixed, binds, files])
  if len(json.dumps(rows)) > 65536:
    raise ValueError("The proposed volume layout exceeds the worker probe limit.")
  return rows


def _normalized_worker_tier(tier):
  """Normalize an existing worker request without losing other tier dimensions.

  Parameters
  ----------
  tier : dict
    Signed worker requirements or the immutable purchased tier.

  Returns
  -------
  dict
    Numeric dimensions in common units, plus unchanged nonnumeric fields.

  Examples
  --------
  >>> _normalized_worker_tier({"memory": "1g"}) == _normalized_worker_tier({"memory": "1024m"})
  True
  """
  normalized = dict(tier)
  if "cpu" in tier:
    try:
      normalized["cpu"] = Decimal(str(tier["cpu"]))
    except InvalidOperation as exc:
      raise ValueError("Invalid worker CPU tier.") from exc
  if "memory" in tier:
    normalized["memory"] = size_bytes(tier["memory"])
  if "storage" in tier:
    normalized["storage"] = size_bytes(tier["storage"], "m")
  return normalized


# Historical Native dashboard requests contain the worker's usable CPU and RAM.
# GPU variants of the same worker share this table. The chain table lists its capacity before headroom.
_NATIVE_WORKER_HEADROOM = {
  (3, "14g"): (3, "10g"), (8, "22g"): (7, "20g"), (12, "30g"): (11, "30g"),
  (16, "60g"): (15, "60g"), (22, "124g"): (22, "120g"),
}


def _native_worker_request(paid, requested=None):
  """Resolve the usable limits of a Native worker.

  Older clients can omit individual limits or the entire worker request.
  Recover their defaults from the verified purchased tier without writing
  synthetic fields into the signed configuration.

  Parameters
  ----------
  paid, requested : dict
    Purchased resources and optional signed worker requirements.

  Returns
  -------
  dict
    Effective resources to use alongside the chain ceiling at admission.

  Examples
  --------
  >>> _native_worker_request({"cpu": 3, "memory": "14g"})
  {'cpu': 3, 'memory': '10g'}
  """
  if requested is not None and not isinstance(requested, dict):
    raise ValueError("Invalid Native worker tier: node_res_req must be a dictionary.")
  defaults = paid
  if "storage" not in paid:  # Native worker SKUs have no finite purchased storage.
    usable = _NATIVE_WORKER_HEADROOM.get((paid.get("cpu"), paid.get("memory")))
    if usable:
      defaults = {"cpu": usable[0], "memory": usable[1]}
  return {**defaults, **(requested or {})}  # A persisted partial request still binds its explicit fields.


def redistribution_requirements(previous, desired, paid):
  """Bind an ordinary container edit to its saved per-worker allocation.

  Parameters
  ----------
  previous, desired : dict
    Node-specific prior and requested pipelines for the signed revision.
  paid : dict
    The chain-confirmed worker ceiling for new or changed Native caps.

  Returns
  -------
  dict
    Exact decimal dimensions as JSON strings per node, or empty for an
    unrelated edit. All changed nodes share one stop and recovery barrier.

  Examples
  --------
  >>> redistribution_requirements({}, {}, {})
  {}
  """
  if not previous or not desired:
    return {}
  example = next(iter(previous.values()))
  job_type = next(iter(desired.values()))["DEEPLOY_SPECS"].get("job_app_type")
  if job_type not in ("stack", "native"):
    return {}
  native = job_type == "native"
  changed = False
  allocations = {}
  for node, config in desired.items():
    # A new worker has no capacity credit. Compare its desired shape against
    # the old canonical worker only to classify a combined membership/placement edit.
    before = previous.get(node, example)
    old = instance_allocations(before, native, saved=True)
    if native:
      # Only a historical omission on this exact worker/identity may survive a new signed edit.
      prior_rows = {(g["SIGNATURE"], i["INSTANCE_ID"]): i.get("CONTAINER_RESOURCES", {})
                    for g in before["PLUGINS"] for i in g["INSTANCES"]}
      for group in config["PLUGINS"]:
        if group["SIGNATURE"] not in CONTAINERIZED_APPS_SIGNATURES:
          continue
        for item in group["INSTANCES"]:
          resources = item.get("CONTAINER_RESOURCES", {})
          prior = prior_rows.get((group["SIGNATURE"], item["INSTANCE_ID"]))
          if any(field not in resources and (prior is None or field in prior) for field in ("cpu", "memory")):
            raise ValueError("Resource limits may only remain absent on the same saved legacy container.")
    new = instance_allocations(config, native, saved=native)
    if set(previous) == set(desired):
      # Keep a same-placement metadata-only save from rewriting the baseline for a later redistribution.
      saved_tier = before["DEEPLOY_SPECS"].get("node_res_req")
      tier = config["DEEPLOY_SPECS"].get("node_res_req") or {}
      if saved_tier is None and tier:
        # Legacy plans omitted the worker request. Reconstruct only the known purchased worker tier.
        saved_tier = _native_worker_request(paid) if native else paid
        if not saved_tier:
          raise ValueError("The saved worker tier cannot be recovered for this resource edit.")
      if saved_tier is not None and _normalized_worker_tier(tier) != _normalized_worker_tier(saved_tier):
        raise ValueError("The saved worker tier must stay fixed during redistribution.")
    allocations[node] = (old, new)
    changed |= old != new
  if not changed:
    return {}
  if set(previous) != set(desired):
    raise ValueError("A container resource or membership edit must preserve the saved worker placement.")
  result = {}
  for node, (old, new) in allocations.items():
    if not native and not new:
      raise ValueError("A running Stack needs at least one container.")
    old_totals = tuple(map(sum, zip(*old.values()))) if old else (0, 0, 0)
    new_totals = tuple(map(sum, zip(*new.values()))) if new else (0, 0, 0)
    if old_totals != new_totals:
      raise ValueError("Total CPU, RAM and Volume Storage must match the saved revision on each worker.")
    # Bind active and failover placement on every replica. Older plans omit optional fields.
    prior_specs, next_specs = previous[node]["DEEPLOY_SPECS"], desired[node]["DEEPLOY_SPECS"]
    placement_defaults = {"current_target_nodes": None, "nr_target_nodes": len(previous),
                          "spare_nodes": [], "allow_replication_in_the_wild": False}
    if any(prior_specs.get(key, default) != next_specs.get(key, default) for key, default in placement_defaults.items()):
      raise ValueError("A container edit must retain the saved placement order, worker count and replication policy.")
    if native:
      tier = _native_worker_request(paid, desired[node]["DEEPLOY_SPECS"].get("node_res_req"))
      for identity, allocation in new.items():
        prior = old.get(identity)
        # Preserve unchanged legacy caps independently in each dimension.
        cap = Allocation(allocation.cpu if not prior or allocation.cpu != prior.cpu else 0,
                         allocation.memory if not prior or allocation.memory != prior.memory else 0, 0)
        check_worker_limit(cap, tier, paid)
    result[node] = list(map(str, new_totals))  # Decimal never enters a signed JSON document directly.
  return result


def prepare_native_omissions(rows):
  """Supply runtime defaults to request validation for identified legacy rows.

  Parameters
  ----------
  rows : list
    Working copy of the signed request's container and in-process rows.

  Returns
  -------
  dict
    Missing fields by stable identity. Durable admission verifies those fields
    were also absent from that identity's saved configuration on every worker.

  Examples
  --------
  >>> prepare_native_omissions([])
  {}
  """
  omissions = {}
  for row in rows:
    if not isinstance(row, dict) or str(row.get("plugin_signature", "")).upper() not in CONTAINERIZED_APPS_SIGNATURES:
      continue
    identity = (row["plugin_signature"].upper(), row.get("instance_id"))
    if not identity[1]:
      continue  # New and unidentified containers must provide both fields.
    raw = row.get("CONTAINER_RESOURCES", {})
    if not isinstance(raw, dict):
      continue  # Explicit malformed values remain subject to regular request validation.
    absent = tuple(key for key in ("cpu", "memory") if key not in raw)
    if absent:
      omissions[identity] = (absent, "CONTAINER_RESOURCES" not in row)
      row["CONTAINER_RESOURCES"] = {"cpu": 1, "memory": "512m", **raw}
  return omissions


def restore_native_omissions(configs, omissions):
  """Preserve the signed raw resource layout in the materialized execution plan.

  Parameters
  ----------
  configs : dict
    Materialized desired pipelines keyed by worker.
  omissions : dict
    Stable identities with known omitted runtime field names.

  Returns
  -------
  None
    Updates only the resource dictionaries of matching instances.

  Examples
  --------
  >>> restore_native_omissions({}, {})
  """
  for config in configs.values():
    for group in config["PLUGINS"]:
      for instance in group["INSTANCES"]:
        missing = omissions.get((group["SIGNATURE"], instance["INSTANCE_ID"]))
        if missing:
          fields, absent_dict = missing
          if absent_dict:
            instance.pop("CONTAINER_RESOURCES")
          else:
            for field in fields:
              instance["CONTAINER_RESOURCES"].pop(field)
