"""One node's retained Docker store, shared by its container runners and maintenance task."""
from collections import defaultdict
from contextlib import closing
from functools import wraps
import os
from pathlib import Path
import re
from threading import Condition, local

import docker

from .container_utils import configured_image_ref, image_repository
from .fixed_volume import safe_path_component
from .volume_capacity import _docker_bind_parent
from extensions.utils.per_node_config import iter_overlays


STORE = Path("/edge_node/_local_cache/_bin/docker/29")
SWEEP_DELAY = 3600
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
_CAR_SIGNATURES = ("CONTAINER_APP_RUNNER", "WORKER_APP_RUNNER", "ADMIN_CONTAINER_APP_RUNNER")


class _StoreUse:
  """Allow concurrent runners and one exclusive maintenance pass."""

  def __init__(self):
    self.condition = Condition()
    self.runners = 0
    self.sweeping = False
    self.done = False
    self.activity = local()
    self.failure = None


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


def _references(pipelines, journal):
  """Collect current references and positively attributed historical image IDs.

  Parameters
  ----------
  pipelines : list
    Canonical local pipeline configurations.
  journal : object
    Local lifecycle journal and its lock.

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


def sweep(client, started, pipelines, journal, *, pending=None):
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
    Private marker directory for positively attributed local images. The node
    monitor supplies this path so evidence survives an interrupted pass or restart.

  Returns
  -------
  tuple
    Counts of removed retired containers and unused images.

  Examples
  --------
  >>> sweep(client, started, pipelines, journal)  # doctest: +SKIP
  (1, 1)
  """
  names, refs, retired_ids = _references(pipelines, journal)
  images = client.images.list(all=True)  # Images pulled after the snapshot belong to a later run.
  protected = set()
  for reference in refs:
    try:
      protected.add(client.images.get(reference).id)  # Resolve names, aliases, digests and abbreviated IDs locally.
    except docker.errors.ImageNotFound:
      pass  # The configured reference does not name an image in this daemon.
  obsolete_local = _pending_retirements(pending)
  retired = 0
  for container in client.containers.list(all=True, sparse=True):
    attrs = container.attrs
    ids = {name.lstrip("/") for name in attrs["Names"]}
    if (ids and all(name.startswith("car_") for name in ids) and ids.isdisjoint(names)
        and attrs["State"] in ("dead", "exited") and attrs["Created"] < int(started)):
      image_id = attrs["ImageID"]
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
      try:
        container.remove(v=False)  # Keep named and anonymous volumes; a restarted container causes a 409.
        obsolete_local.add(attrs["ImageID"])  # Positive evidence of an image left behind by a removed app.
        retired += 1
        continue
      except docker.errors.APIError as exc:
        if exc.status_code not in (404, 409):
          raise
    protected.add(attrs["ImageID"])  # Every running, stopped and just-created container keeps every tag.
  removed, conflicted = 0, set()
  for image in images:
    if image.id in protected:
      continue
    if not image.attrs.get("RepoDigests") and image.id not in retired_ids and image.id not in obsolete_local:
      continue  # An unclassified local build can be the only copy of a pending or offline binding.
    try:
      client.images.remove(image.id, force=True, noprune=True)  # Remove all aliases only during exclusive node maintenance.
      removed += 1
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
  return retired, removed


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
      retired, removed = sweep(client, plugin.time() - plugin.get_node_running_time(), plugin.node_pipelines,
                               plugin.global_shmem["deeploy_lifecycle"], pending=STORE / ".car-retirements")
    gate.done = True
    plugin.P(f"Docker store swept: {retired} retired containers and {removed} unused images removed.")
  except (OSError, KeyError, AttributeError, TypeError, ValueError, docker.errors.DockerException) as error:
    if gate.failure != type(error).__name__:
      gate.failure = type(error).__name__  # Keep a transient outage from restarting the plugin or flooding its log.
      plugin.P(f"Docker store maintenance deferred ({gate.failure}).")
  finally:
    with gate.condition:
      gate.sweeping = False
      gate.condition.notify_all()
