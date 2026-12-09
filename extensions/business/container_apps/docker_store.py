"""One node's retained Docker store, shared by its container runners and maintenance task."""
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from functools import wraps
import json
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
from threading import Condition, local

import docker
from requests.exceptions import RequestException

from .container_utils import configured_image_ref, image_repository
from .fixed_volume import safe_path_component
from .volume_capacity import _docker_bind_parent
from extensions.utils.per_node_config import iter_overlays


STORE = Path("/edge_node/_local_cache/_bin/docker/29")
SWEEP_DELAY = 3600
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
_VOLUME_ID = re.compile(r"[0-9a-f]{64}")
_VOLUME_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
_CAR_SIGNATURES = ("CONTAINER_APP_RUNNER", "WORKER_APP_RUNNER", "ADMIN_CONTAINER_APP_RUNNER")


@dataclass
class _SweepResult:
  """Track acknowledged Docker deletions and their observed sizes.

  Parameters
  ----------
  None

  Returns
  -------
  _SweepResult
    Progress for one node run, including successful work before a retry.

  Examples
  --------
  >>> _SweepResult().images
  0
  """

  containers: int = 0
  volumes: int = 0
  images: int = 0
  sized_bytes: int = 0
  unsized: int = 0

  def count_bytes(self, size):
    """Credit a measured size only after Docker acknowledges deletion.

    Parameters
    ----------
    size : int or None
      Docker's pre-removal size. Negative or missing values are unavailable.

    Returns
    -------
    None

    Examples
    --------
    >>> _SweepResult().count_bytes(None)
    """
    if type(size) is int and size >= 0:
      self.sized_bytes += size  # Shared image layers are never included in this number.
    else:
      self.unsized += 1  # Avoid turning Docker's unknown-size sentinel into a zero observation.


class _StoreUse:
  """Allow concurrent runners and one exclusive maintenance pass."""

  def __init__(self):
    self.condition = Condition()
    self.runners = 0
    self.sweeping = False
    self.done = False
    self.activity = local()
    self.failure = None
    self.progress = _SweepResult()


def _gate(plugin):
  # All instances and reloads in a node share this dictionary; the next node run starts afresh.
  shared = plugin.plugins_shmem
  gate = shared.get("__retained_store_use")
  return gate if gate is not None else shared.setdefault("__retained_store_use", _StoreUse())


def uses_store(method):
  """Reserve the local runner's image while preparing, launching or changing a container.

  Parameters
  ----------
  method : callable
    Container lifecycle entry point.

  Returns
  -------
  callable
    Entry point which can run concurrently with other apps.

  Examples
  --------
  >>> callable(uses_store(lambda plugin: True))
  True
  """
  @wraps(method)
  def wrapped(plugin, *args, **kwargs):
    gate = _gate(plugin)
    with gate.condition:
      gate.condition.wait_for(lambda: not gate.sweeping or getattr(gate.activity, "depth", 0))
      gate.activity.depth = getattr(gate.activity, "depth", 0) + 1
      gate.runners += 1
    try:
      return method(plugin, *args, **kwargs)
    finally:
      with gate.condition:
        gate.activity.depth -= 1
        gate.runners -= 1
        if gate.runners == 0:
          gate.condition.notify_all()
  return wrapped


def _superseded_journal_records(records):
  """Find rollback bindings superseded by a later confirmed retirement.

  A stopped retirement can still supply an exact image for its operation's
  restore. Only retire that rollback reference once its replacement was ready
  and has itself been retired. Use the same job and pipeline throughout.

  Parameters
  ----------
  records : dict
    Local lifecycle journal entries, read with the journal lock held.

  Returns
  -------
  set of str
    Journal keys that no longer supply a current or actionable image binding.

  Examples
  --------
  >>> _superseded_journal_records({})
  set()
  """
  starts, stops = defaultdict(list), {}
  for key, record in records.items():
    app_id, job_id, revision = (record.get(field) for field in ("app_id", "job_id", "revision"))
    operation_id, attempt = record.get("operation_id"), record.get("attempt")
    # Older or incomplete identities cannot establish that two records belong to the same job.
    if (not isinstance(app_id, str) or not app_id or type(job_id) not in (str, int) or job_id == ""
        or type(revision) is not int or not isinstance(operation_id, str) or not operation_id
        or key != f"{operation_id}|{attempt}" or type(record.get("active")) is not bool
        or record.get("aborted") is not True):
      continue
    scope = app_id, str(job_id), revision  # Historical job IDs can be saved as strings.
    instances = record["instances"]
    # Core copies the earlier attempt's bindings into the stop receipt.
    bindings = {(item.get("signature"), item.get("instance_id")): item.get("runtime_artifacts") or {}
                for item in instances}
    if not bindings or len(bindings) != len(instances) or any(not all(identity) for identity in bindings):
      continue  # Empty, duplicate or incomplete identities cannot prove a transition.
    if attempt in ("deploy", "restore") and record.get("active") is False:
      # Reload can reset an inactive ready record to starting. Its retired flag is durable.
      starts[scope].append((key, record, bindings))
    elif attempt == "retire" and record.get("status") == "stopped" and all(
        item.get("status") == "stopped" for item in instances):
      stops[key] = (scope, record, bindings)  # Only a complete stop proves that a later operation took over.

  predecessors = {}
  for key, (scope, stop, bindings) in stops.items():
    # A legacy record can prove its predecessor only through an exact, unique binding in its own scope.
    matches = [(prior_key, start, prior_bindings) for prior_key, start, prior_bindings in starts[scope]
               if bindings == prior_bindings and start["operation_id"] != stop["operation_id"]
               and start["operation_id"] == stop.get("retired_operation_id", start["operation_id"])]
    if len(matches) == 1:
      predecessors[key] = matches[0]  # Leave ambiguous legacy records and their bindings protected.

  superseded = set()
  for _, start, restored_bindings in predecessors.values():
    # A later stop of this ready revision makes the rollback from its own rollout historical.
    operation_id = start["operation_id"]
    rollback_key = f"{operation_id}|retire"
    if start.get("ready_reported") is not True or rollback_key not in stops:
      continue
    scope, rollback, rollback_bindings = stops[rollback_key]
    if (rollback.get("active") is not False or scope[:2] != (start["app_id"], str(start["job_id"]))
        or records.get(f"{operation_id}|restore", {}).get("active")):
      continue
    # A successful restore keeps the same revision and exact binding as that operation's retirement.
    if scope[2] > start["revision"] or (scope[2] == start["revision"]
        and (start["attempt"] != "restore" or restored_bindings != rollback_bindings)):
      continue
    superseded.add(rollback_key)
    if rollback_key in predecessors:
      superseded.add(predecessors[rollback_key][0])  # Release the matching copy in the earlier deployment.
  return superseded


def _references(pipelines, journal, *, retained_names=None, configured_binds=None):
  """Collect current references and positively attributed historical image IDs.

  Parameters
  ----------
  pipelines : list
    Canonical local pipeline configurations.
  journal : object
    Local lifecycle journal and its lock.
  retained_names : set, optional
    Collect deterministic names of rollback workloads whose data remains protected.
  configured_binds : set, optional
    Collect backing paths declared by admin CARs that may have no container yet.

  Returns
  -------
  tuple of set
    Protected container names, protected image references and exact IDs of
    superseded images previously confirmed on this node.

  Examples
  --------
  >>> _references([{"NAME": "admin_pipeline"}], journal)  # doctest: +SKIP
  (set(), set(), set())
  """
  if not isinstance(pipelines, list) or not all(isinstance(p, dict) for p in pipelines) or not any(p.get("NAME", "").lower() == "admin_pipeline" for p in pipelines):
    raise ValueError("The complete local pipeline configuration is unavailable.")
  names, refs = set(), set()
  for pipeline in pipelines:
    for group in pipeline.get("PLUGINS", []):
      signature = group["SIGNATURE"].upper()
      for row in group.get("INSTANCES", []):
        # Also protect custom subclasses with explicit image references.
        if signature not in _CAR_SIGNATURES and "IMAGE" not in row:
          continue
        names.add("car_" + safe_path_component(f'{pipeline["NAME"]}_{row["INSTANCE_ID"]}'))
        for overlay in ({}, *iter_overlays(row.get("PER_NODE_CONFIG") or {})):
          config = {**row, **overlay}
          if configured_binds is not None and signature == "ADMIN_CONTAINER_APP_RUNNER":
            # Admin CAR passes raw VOLUMES sources to Docker. Regular/worker CAR use managed host paths.
            volumes = config.get("VOLUMES") or {}
            if not isinstance(volumes, dict):
              raise ValueError("Invalid admin container volume mappings.")
            for source in volumes:
              source = str(source)  # Match the admin runner's conversion before Docker parses the source.
              if _VOLUME_NAME.fullmatch(source):
                source = STORE / "volumes" / source  # A bare name can explicitly reserve an existing anonymous volume.
              configured_binds.update(_bind_paths(source))  # Refuse ambiguous relative sources instead of guessing.
          image = config.get("IMAGE") or ("node:22" if signature == "WORKER_APP_RUNNER" else None)
          if image:
            ref = configured_image_ref(image, (config.get("CR_DATA") or {}).get("SERVER"))
            refs.add(ref)
            if config.get("IMAGE_DIGEST"):
              # The manifest digest on its own can differ from Docker's local image ID.
              refs.add(f"{image_repository(ref)}@{config['IMAGE_DIGEST']}")
          artifacts = config.get("DEEPLOY_RUNTIME_ARTIFACTS") or {}
          refs.update(value for value in (artifacts.get("image_id"), artifacts.get("image_ref"), config.get("IMAGE_DIGEST")) if value)
  # A retired workload can need its exact local binding before a new configuration is installed.
  retired_ids = set()
  with journal.lock:
    superseded = _superseded_journal_records(journal.records)
    for key, record in journal.records.items():
      for instance in record["instances"]:
        if record.get("active") and not record.get("aborted"):
          names.add("car_" + safe_path_component(f'{record["app_id"]}_{instance["instance_id"]}'))
        artifacts = instance.get("runtime_artifacts") or {}
        if key not in superseded:
          refs.update(value for value in (artifacts.get("image_id"), artifacts.get("image_ref")) if value)
          # A legacy rollback may identify its CAR without a usable image artifact.
          if (retained_names is not None and record.get("app_id") and instance.get("instance_id")
              and instance.get("signature") in _CAR_SIGNATURES):
            retained_names.add("car_" + safe_path_component(f'{record["app_id"]}_{instance["instance_id"]}'))
        elif (record.get("attempt") in ("deploy", "restore") and record.get("ready_reported") is True
              and instance.get("signature") in _CAR_SIGNATURES and instance.get("process_bound") is False):
          # A confirmed CAR start plus its matching stop proves ownership even if CAR already removed the container.
          image_id = artifacts.get("image_id")
          if isinstance(image_id, str) and _IMAGE_ID.fullmatch(image_id):
            retired_ids.add(image_id)
  return names, refs, retired_ids


def _pending_retirements(path):
  """Read image IDs previously attributed to stale CAR containers.

  Parameters
  ----------
  path : Path or None
    Node-owned marker directory inside the verified Docker data root.

  Returns
  -------
  set of str
    Full content-addressed image IDs with empty directory markers.

  Examples
  --------
  >>> _pending_retirements(None)
  set()
  """
  if path is None:
    return set()
  if path.is_symlink():
    raise ValueError("Invalid retirement marker directory.")
  try:
    # The marker name itself is the record, so there is no partially written payload.
    with os.scandir(path) as entries:
      return {entry.name for entry in entries if _IMAGE_ID.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False)}
  except FileNotFoundError:
    # New stores and stores from older releases have no retirement markers.
    return set()


def _docker_observation(client, endpoint, params):
  """Read a size observation from Docker without making it a cleanup prerequisite.

  Parameters
  ----------
  client : docker.DockerClient
    Verified local Docker client.
  endpoint : str
    Versioned Engine read endpoint.
  params : dict
    Engine query parameters for the observation.

  Returns
  -------
  dict
    Docker's response or an empty observation if size cannot be read.

  Examples
  --------
  >>> _docker_observation(client, "/system/df", {"type": "volume"})  # doctest: +SKIP
  """
  api = client.api
  try:
    # docker-py exposes neither sized inspect nor a volume-only system df in its public wrappers.
    return api._result(api._get(api._url(endpoint), params=params), True)
  except (docker.errors.DockerException, RequestException):
    return {}  # Size can be unavailable even when Docker can remove the object.


def _volume_identity(attrs, name):
  """Identify an ordinary anonymous volume generation in the verified store.

  Parameters
  ----------
  attrs : dict
    Engine volume inspection.
  name : str
    Full generated name of the candidate volume.

  Returns
  -------
  list or None
    Engine creation time and backing directory identity, when both are verifiable.

  Examples
  --------
  >>> _volume_identity({}, "operator-data") is None
  True
  """
  mount = STORE / "volumes" / name / "_data"
  if (not _VOLUME_ID.fullmatch(name) or attrs.get("Name") != name or attrs.get("Driver") != "local"
      or attrs.get("Scope") != "local" or attrs.get("Options") or attrs.get("Mountpoint") != str(mount)
      or attrs.get("Labels") != {"com.docker.volume.anonymous": ""} or not attrs.get("CreatedAt")):
    return None  # Explicitly named, labelled and mounted data needs its own retention policy.
  try:
    identity = mount.lstat()  # Creation timestamps have second precision, so also identify the on-disk generation.
  except FileNotFoundError:
    return None
  if stat.S_ISDIR(identity.st_mode):
    return [attrs["CreatedAt"], identity.st_dev, identity.st_ino, identity.st_ctime_ns]
  return None


def _bind_paths(source):
  """Normalize an absolute bind source without losing its original path relationship.

  Parameters
  ----------
  source : str
    Host path reported by Docker.

  Returns
  -------
  set of Path
    Normalized lexical and resolved paths.

  Examples
  --------
  >>> Path("/tmp") in _bind_paths("/tmp")
  True
  """
  path = Path(source)
  if not path.is_absolute():
    raise ValueError("Invalid Docker bind source.")
  return {Path(os.path.normpath(path)), path.resolve()}


def _mount_inventory(containers):
  """Collect references Docker tracks and backing paths of independent bind mounts.

  Parameters
  ----------
  containers : list
    Complete sparse container inventory, including stopped and created containers.

  Returns
  -------
  tuple
    Mapping of volume names to holders, and normalized bind source paths.

  Examples
  --------
  >>> _mount_inventory([])
  (defaultdict(<class 'set'>, {}), set())
  """
  mounted_by, binds = defaultdict(set), set()
  for container in containers:
    # Missing mount metadata cannot establish that no container binds the candidate's backing path.
    mounts = container.attrs["Mounts"]
    if not isinstance(mounts, list):
      raise ValueError("Incomplete Docker mount inventory.")
    for mount in mounts:
      if mount["Type"] == "volume":
        mounted_by[mount["Name"]].add(container.id)
      elif mount["Type"] == "bind":
        binds.update(_bind_paths(mount["Source"]))
  return mounted_by, binds


def _local_volume_binds(client):
  """Collect host backing paths that the Docker local volume driver may still use.

  Parameters
  ----------
  client : docker.DockerClient
    Verified local Docker daemon.

  Returns
  -------
  set of Path
    Device paths used by local mount options, including detached bind aliases.

  Examples
  --------
  >>> _local_volume_binds(client)  # doctest: +SKIP
  set()
  """
  inventory = client.api.volumes(filters={"driver": "local"})  # Inspect metadata only; this does not scan disk usage.
  if inventory.get("Warnings") or not isinstance(inventory["Volumes"], list):
    raise ValueError("Incomplete Docker local volume inventory.")
  backing = set()
  for volume in inventory["Volumes"]:
    options = volume["Options"] or {}
    device = options.get("device", "")
    bind = {"bind", "rbind"}.intersection(options.get("o", "").split(","))
    if bind or device.startswith("/"):
      # Some other mount types also accept local paths. Their data deserves the same protection.
      backing.update(_bind_paths(device))
  return backing


def _backs_bind(name, binds):
  """Check whether removing a volume would affect any bind source.

  Parameters
  ----------
  name : str
    Generated name of a local volume.
  binds : set of Path
    Normalized sources of configured mounts from the daemon.

  Returns
  -------
  bool
    True when a mount source and the volume subtree overlap.

  Examples
  --------
  >>> _backs_bind("disposable", set())
  False
  """
  root = (STORE / "volumes" / name).resolve()  # The local driver removes the whole volume directory.
  return any(source.is_relative_to(root) or root.is_relative_to(source) for source in binds)


def _anonymous_mounts(client, details, image_id, mounted_by, binds):
  """Find image-declared local anonymous volumes unique to this container.

  Parameters
  ----------
  client : docker.DockerClient
    Verified inner Docker daemon.
  details : dict
    Full inspection of the stopped container.
  image_id : str
    Immutable image the container was created from.
  mounted_by : dict
    Volume names and their container attachment IDs from the complete inventory.
  binds : set of Path
    Bind sources from the same complete inventory.

  Returns
  -------
  dict
    Candidate volume names and the verified generation for each.

  Examples
  --------
  >>> _anonymous_mounts(client, {"Mounts": []}, "", {}, set())  # doctest: +SKIP
  {}
  """
  mounts = [mount for mount in details["Mounts"] if mount["Type"] == "volume"]
  if not mounts:
    return {}  # The usual CAR has bind mounts or no mounts.
  host = details["HostConfig"]
  if host.get("VolumesFrom") or host.get("VolumeDriver"):
    return {}  # Inherited volumes and custom driver configurations do not prove ownership.
  # A source argument or any explicit Mount can override an image-declared destination.
  explicit = {bind.split(":")[1] if ":" in bind else bind for bind in host.get("Binds") or []}
  explicit.update(mount["Target"] for mount in host.get("Mounts") or [])
  try:
    declared = client.images.get(image_id).attrs["Config"].get("Volumes") or {}
  except docker.errors.ImageNotFound:
    return {}  # The image must positively declare the implicit mount.
  eligible = {}
  for mount in mounts:
    name, target = mount["Name"], mount["Destination"]
    if (target not in declared or target in explicit or not _VOLUME_ID.fullmatch(name)
        or mounted_by.get(name) != {details["Id"]} or _backs_bind(name, binds)):
      continue  # Preserve shared volumes even when the same pass retires both holders.
    try:
      identity = _volume_identity(client.volumes.get(name).attrs, name)
    except docker.errors.NotFound:
      continue
    if identity is not None:
      eligible[name] = identity
  return eligible


def _record_volume_retirement(path, container_id, names, image_id, volumes):
  """Persist observed volume provenance before removing its stopped owner.

  Parameters
  ----------
  path : Path
    Private marker directory.
  container_id : str
    Full ID of the stopped CAR selected for retirement.
  names : set
    Previous container names, checked against fresh configuration on retry.
  image_id : str
    Immutable image identity for configuration and rollback checks.
  volumes : dict
    Eligible anonymous volumes and generation fingerprints.

  Returns
  -------
  Path
    Checkpoint whose owner must be absent before volume deletion.

  Examples
  --------
  >>> _record_volume_retirement(path, container_id, names, image_id, volumes)  # doctest: +SKIP
  """
  if not _VOLUME_ID.fullmatch(container_id):
    raise ValueError("Invalid retired container ID.")
  if path.is_symlink():
    raise ValueError("Invalid volume retirement directory.")
  path.mkdir(mode=0o700, exist_ok=True)
  # Publish complete provenance at once, before the Docker operation can detach the volume.
  with NamedTemporaryFile(mode="w", dir=path, prefix=".pending-", delete=False) as record:
    try:
      json.dump({"names": sorted(names), "image_id": image_id, "volumes": volumes}, record)
      record.flush()
      os.fsync(record.fileno())
      os.replace(record.name, path / container_id)
    finally:
      Path(record.name).unlink(missing_ok=True)
  # Persist directories as well as file contents before making a container removal request.
  for folder in (path, path.parent, path.parent.parent):
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
      os.fsync(directory)
    finally:
      os.close(directory)
  return path / container_id


def _remove_retired_volumes(client, path, protected_names, protected_images, configured_binds, result):
  """Remove only recorded, unchanged and presently unreferenced anonymous volumes.

  Parameters
  ----------
  client : docker.DockerClient
    Verified local daemon.
  path : Path
    Durable records of stopped CARs and their positively attributable volumes.
  protected_names, protected_images : set
    Fresh config and journal bindings for the current attempt.
  configured_binds : set of Path
    Backing paths explicitly declared by admin CAR configurations.
  result : _SweepResult
    Progress credited only for acknowledged removals.

  Returns
  -------
  None

  Examples
  --------
  >>> _remove_retired_volumes(client, path, set(), set(), set(), _SweepResult())  # doctest: +SKIP
  """
  if path.is_symlink():
    raise ValueError("Invalid volume retirement directory.")
  if not path.exists():
    return
  with os.scandir(path) as entries:
    records = [Path(entry.path) for entry in entries if _VOLUME_ID.fullmatch(entry.name)
               and entry.is_file(follow_symlinks=False)]
  if not records:
    return
  # A raw bind is invisible to Docker's volume reference counter, even when its holder is stopped.
  mounted_by, binds = _mount_inventory(client.containers.list(all=True, sparse=True))
  binds.update(configured_binds)  # The configured admin app may still be waiting for its first start.
  binds.update(_local_volume_binds(client))
  # One volume-only read supplies Docker's own size observations. The API has no per-volume size query.
  disk_usage = _docker_observation(client, "/system/df", {"type": "volume"})
  sizes = {volume["Name"]: (volume.get("UsageData") or {}).get("Size")
           for volume in disk_usage.get("Volumes") or []}
  for path in records:
    retirement = json.loads(path.read_text())
    names = retirement["names"]
    if (not _IMAGE_ID.fullmatch(retirement["image_id"]) or not isinstance(names, list) or not names
        or not all(isinstance(name, str) and name.startswith("car_") for name in names)):
      raise ValueError("Invalid volume retirement record.")
    if (retirement["image_id"] in protected_images
        or not protected_names.isdisjoint(names)):
      path.unlink()  # A newly bound workload invalidates the old cleanup authority.
      continue
    try:
      client.containers.get(path.name)
    except docker.errors.NotFound:
      pass  # The exact former owner no longer exists, including after an interrupted container DELETE.
    else:
      continue  # An intent written before a refused or interrupted removal cannot delete attached data.
    for name, identity in retirement["volumes"].items():
      if (not _VOLUME_ID.fullmatch(name) or not isinstance(identity, list) or len(identity) != 4
          or not isinstance(identity[0], str) or not all(type(value) is int for value in identity[1:])):
        raise ValueError("Invalid volume retirement identity.")
      if name in mounted_by or _backs_bind(name, binds):
        continue  # Any new use permanently invalidates the old attribution.
      try:
        volume = client.volumes.get(name)
        if _volume_identity(volume.attrs, name) != identity:
          continue  # The volume has been replaced since the retirement was observed.
        volume.remove(force=False)  # Docker checks references while removing this exact name.
      except docker.errors.APIError as exc:
        if exc.status_code not in (404, 409):
          raise  # Keep the checkpoint for retry if the daemon could not finish this volume.
      else:
        result.volumes += 1
        result.count_bytes(sizes.get(name))
    path.unlink()  # All remaining references, conflicts and replacements are preserved.


def sweep(client, started, pipelines, journal, *, pending=None, progress=None):
  """Remove obsolete images and old stopped app containers in the node's private daemon.

  Parameters
  ----------
  client : docker.DockerClient
    Docker client for the verified, exclusive inner daemon.
  started : float
    Start time of this node run.
  pipelines : list
    Canonical local configurations including apps without a container.
  journal : object
    Local lifecycle journal with retained image bindings.
  pending : Path, optional
    Private marker directory for positively attributed local images and volumes.
  progress : _SweepResult, optional
    Acknowledged removals accumulated across attempts in this node run.

  Returns
  -------
  _SweepResult
    Object counts and measured pre-removal container and volume sizes.

  Examples
  --------
  >>> sweep(client, started, pipelines, journal)  # doctest: +SKIP
  """
  result = progress if progress is not None else _SweepResult()
  retained_names = set()
  configured_binds = set()
  names, refs, retired_ids = _references(pipelines, journal, retained_names=retained_names,
                                        configured_binds=configured_binds)
  protected_volume_names = names | retained_names
  images = client.images.list(all=True)  # Images pulled after the snapshot belong to a later run.
  protected = set()
  for reference in refs:
    try:
      protected.add(client.images.get(reference).id)  # Resolve names, aliases, digests and abbreviated IDs locally.
    except docker.errors.ImageNotFound:
      pass  # The configured reference does not name an image in this daemon.
  protected_bindings = protected.copy()  # A stale CAR may share an image with an unrelated running container.
  obsolete_local = _pending_retirements(pending)
  volumes_pending = pending / "volumes" if pending is not None else None
  if volumes_pending is not None and volumes_pending.is_symlink():
    raise ValueError("Invalid volume retirement directory.")
  containers = client.containers.list(all=True, sparse=True)  # Include stopped and just-created references.
  mounted_by, binds = _mount_inventory(containers)
  binds.update(configured_binds)
  local_volume_binds = None
  for container in containers:
    attrs = container.attrs
    ids = {name.lstrip("/") for name in attrs["Names"]}
    if (ids and all(name.startswith("car_") for name in ids) and ids.isdisjoint(names)
        and attrs["State"] in ("dead", "exited") and attrs["Created"] < int(started)):
      image_id = attrs["ImageID"]
      try:
        details = client.api.inspect_container(container.id)
      except docker.errors.NotFound:
        protected.add(image_id)  # A disappearance before inspection does not prove a removal by this pass.
        continue
      state = details["State"]["Status"]
      if (state not in ("dead", "exited") or details["Name"].lstrip("/") not in ids
          or details["Image"] != image_id):
        protected.add(image_id)  # A workload changed since the inventory; leave it for the next run.
        continue
      candidate_volumes = {}
      if (volumes_pending is not None and image_id not in protected_bindings
          and ids.isdisjoint(protected_volume_names)):
        candidate_volumes = _anonymous_mounts(client, details, image_id, mounted_by, binds)
        if candidate_volumes:
          if local_volume_binds is None:
            local_volume_binds = _local_volume_binds(client)
          candidate_volumes = {name: identity for name, identity in candidate_volumes.items()
                               if not _backs_bind(name, local_volume_binds)}
      if pending is not None and image_id not in obsolete_local:
        # Record the observed CAR provenance before removing its only source. The
        # image still has to pass fresh config, journal and container checks on retry.
        if not _IMAGE_ID.fullmatch(image_id):
          raise ValueError("Invalid image ID for retired container.")
        pending.mkdir(mode=0o700, exist_ok=True)
        marker = pending / image_id
        if marker.is_symlink():
          raise ValueError("Invalid retirement marker.")
        marker.mkdir(exist_ok=True)
        obsolete_local.add(image_id)
      sizing = _docker_observation(client, f"/containers/{container.id}/json", {"size": True})
      if sizing and (sizing["State"] != details["State"] or sizing["Name"] != details["Name"]):
        protected.add(image_id)  # Restart, rename and other intervening state changes invalidate the observation.
        continue
      checkpoint = None
      if candidate_volumes:
        checkpoint = _record_volume_retirement(volumes_pending, container.id, ids, image_id, candidate_volumes)
      elif volumes_pending is not None and _VOLUME_ID.fullmatch(container.id):
        # A re-attempt can discover a new share, protected name or changed volume before the owner is removed.
        (volumes_pending / container.id).unlink(missing_ok=True)
      try:
        container.remove(v=False)  # Retire first; delete positively attributed volumes with individual requests.
      except docker.errors.APIError as exc:
        if exc.status_code not in (404, 409):
          raise
        if checkpoint is not None:
          checkpoint.unlink(missing_ok=True)  # An explicit refusal supplies no authority from this attempt.
      else:
        obsolete_local.add(attrs["ImageID"])  # Positive evidence of an image left behind by a removed app.
        result.containers += 1
        result.count_bytes(sizing.get("SizeRw"))
        continue
    protected.add(attrs["ImageID"])  # Every running, stopped and just-created container keeps every tag.
  if volumes_pending is not None:
    _remove_retired_volumes(client, volumes_pending, protected_volume_names, protected_bindings,
                            configured_binds, result)
  # Include new stopped and just-created references from right before the image phase.
  protected.update(container.attrs["ImageID"] for container in client.containers.list(all=True, sparse=True))
  conflicted = set()
  for image in images:
    if image.id in protected:
      continue
    if not image.attrs.get("RepoDigests") and image.id not in retired_ids and image.id not in obsolete_local:
      continue  # An unclassified local build can be the only copy of a pending or offline binding.
    try:
      client.images.remove(image.id, force=True, noprune=True)  # Remove all aliases only during exclusive node maintenance.
      result.images += 1
    except docker.errors.APIError as exc:
      if exc.status_code == 409:
        # A conflicting reference can vanish by the next node run. Keep its known provenance.
        conflicted.add(image.id)
      elif exc.status_code != 404:
        raise
  if pending is not None:
    for image_id in obsolete_local - conflicted:
      # Completed, absent and newly protected images require no recovery on a future run.
      (pending / image_id).rmdir()
  return result


def sweep_if_due(plugin):
  """Run shared store maintenance after the first hour of node uptime.

  Parameters
  ----------
  plugin : object
    Node administration plugin, with the canonical configuration and worker journal.

  Returns
  -------
  None

  Examples
  --------
  >>> sweep_if_due(plugin)  # doctest: +SKIP
  """
  if plugin.get_node_running_time() < SWEEP_DELAY or os.environ.get("EE_DD") == "0":
    return
  gate = _gate(plugin)
  with gate.condition:
    if gate.done or gate.sweeping or getattr(gate.activity, "depth", 0):
      return
    gate.sweeping = True
    if not gate.condition.wait_for(lambda: gate.runners == 0, timeout=1):
      gate.sweeping = False  # A long application startup can continue; retry at the next maintenance tick.
      gate.condition.notify_all()
      return
  try:
    # The peer must be local dockerd and see the same on-disk store. Never prune an external or host daemon.
    _docker_bind_parent(STORE / "metadata", local_daemon=True)
    with closing(docker.from_env()) as client:
      if client.info().get("DockerRootDir") != str(STORE):
        return
      result = sweep(client, plugin.time() - plugin.get_node_running_time(), plugin.node_pipelines,
                     plugin.global_shmem["deeploy_lifecycle"], pending=STORE / ".car-retirements",
                     progress=gate.progress)
    gate.done = True
    sized = result.containers + result.volumes - result.unsized
    measured = (f"{result.sized_bytes} bytes measured before removal" if sized or not result.unsized
                else "pre-removal sizes unavailable")
    unavailable = f", {result.unsized} without size" if result.unsized and sized else ""
    plugin.P(f"Docker store swept: {result.containers} retired containers and {result.volumes} anonymous volumes "
             f"removed ({measured}{unavailable}); {result.images} unused images removed.")
  except (OSError, KeyError, AttributeError, TypeError, ValueError, docker.errors.DockerException, RequestException) as error:
    if gate.failure != type(error).__name__:
      gate.failure = type(error).__name__  # Keep a transient outage from restarting the plugin or flooding its log.
      plugin.P(f"Docker store maintenance deferred ({gate.failure}).")
  finally:
    with gate.condition:
      gate.sweeping = False
      gate.condition.notify_all()
