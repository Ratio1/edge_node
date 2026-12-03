"""Measure the filesystem capacity behind a proposed container storage allocation."""
import hashlib
import json
import os
import re
from collections import defaultdict
from decimal import Decimal
from pathlib import Path

from . import container_utils
from .fixed_volume import FixedVolume, safe_path_component


def layout_key(node, operation_id, rows):
  """Identify one immutable target layout.

  Parameters
  ----------
  node, operation_id : str
    Worker and deployment operation identity.
  rows : list
    Canonical storage budgets and logical volume names.

  Returns
  -------
  str
    Opaque content digest suitable for a heartbeat.

  Examples
  --------
  >>> len(layout_key("node", "op", []))
  64
  """
  layout = json.dumps([node, operation_id, rows], sort_keys=True, separators=(",", ":"), allow_nan=False)
  return hashlib.sha256(layout.encode()).hexdigest()  # A different worker or layout cannot satisfy this request.


def check_volume_capacity(data_folder, app_id, rows):
  """Measure the backing filesystems used by the proposed container volumes.

  Parameters
  ----------
  data_folder : str
    Worker logger's configured data directory.
  app_id : str
    Verified retired pipeline name.
  rows : list
    Instance ID, byte budget, fixed reservations, bind names and file-volume names.

  Returns
  -------
  bool
    Whether each backing filesystem covers the demand placed on it. An unreadable
    layout raises and leaves the observation absent.

  Examples
  --------
  >>> check_volume_capacity("/tmp", "sample", [])
  True
  """
  required, available = defaultdict(Decimal), {}
  data = Path(data_folder).resolve(strict=True)  # Never substitute the system root for a missing data mount.

  def backing(root, target, directory=False):
    # The runner creates missing child paths under an existing root. Observe the nearest existing parent.
    base = root.resolve(strict=True)
    path = target.absolute()
    if not path.resolve().is_relative_to(base):
      raise ValueError("Unverifiable container volume backing")
    flags = os.O_PATH | os.O_CLOEXEC | (os.O_DIRECTORY if directory else 0)  # Bind sources must be directories.
    while True:
      try:
        descriptor = os.open(path, flags)  # Pin this specific mount through both observations.
        break
      except FileNotFoundError:
        if path == root.absolute() or path == base or path.is_symlink():
          raise
        path = path.parent
    try:
      device = os.fstat(descriptor).st_dev  # Several names may identify one shared storage pool.
      fs = os.fstatvfs(descriptor)
      free = 0 if fs.f_flag & os.ST_RDONLY else fs.f_bavail * fs.f_frsize  # Exclude reserved blocks and read-only mounts.
      if directory and path != target.absolute() and not os.access(f"/proc/self/fd/{descriptor}", os.W_OK | os.X_OK, effective_ids=True):
        free = 0  # The runner must be able to create the missing directories on this particular parent.
    finally:
      os.close(descriptor)
    available[device] = min(available.get(device, free), free)  # Honor the smallest observed writable allowance.
    return device

  bind_root = Path(container_utils.CONTAINER_VOLUMES_PATH)  # The runner always prefixes legacy names with this path.
  bind_anchor = None  # Resolve the shared root once if a proposed layout includes legacy binds.
  for iid, budget, fixed, binds, files in rows:
    instance = data / "pipelines_data" / safe_path_component(app_id) / safe_path_component(iid)
    images = instance / "fixed_volumes"
    rest = Decimal(budget)
    devices = set()
    for name, size in fixed.items():
      image = FixedVolume(safe_path_component(name), str(size), images).img_path  # Same image path as CAR.
      device = backing(data, image)
      devices.add(device)
      reserved = Decimal(size)
      if not reserved.is_finite() or reserved < 0:
        raise ValueError("Invalid fixed volume reservation")
      required[device] += reserved  # Sum fixed reservations on each backing filesystem.
      rest -= reserved
    for name in binds:
      if Path(iid).name != iid or iid in ("", ".", ".."):
        raise ValueError("Unverifiable legacy container instance path")
      if bind_anchor is None:
        bind_anchor = bind_root  # Existing bind roots and their mounts keep their established handling.
        if not bind_root.exists() and not bind_root.is_symlink():
          endpoint = os.environ.get("DOCKER_HOST") or "unix:///var/run/docker.sock"  # CAR uses docker.from_env().
          if os.environ.get("EE_DD") in ("0", "false") or endpoint not in ("unix:///var/run/docker.sock", "unix:///run/docker.sock"):
            raise ValueError("Cannot establish first-use volume backing for an external Docker daemon.")
          socket = str(Path("/var/run/docker.sock").resolve())  # A mounted host socket may use a different filesystem.
          with open("/proc/self/mountinfo") as mounts:
            if any(line.split()[4] == socket for line in mounts):
              raise ValueError("Cannot establish first-use volume backing through a mounted Docker socket.")
          bind_anchor = bind_root.parent  # Local CAR creates container_volumes on this existing worker data mount.
      bind_name = re.sub(r"[^\w.\-]", "_", name)  # CAR applies sanitize_name before prefixing the instance ID.
      devices.add(backing(bind_anchor, bind_root / (iid + "_" + bind_name), directory=True))
    for name, filename in files.items():
      path = instance / "file_volumes" / safe_path_component(name) / safe_path_component(filename)
      devices.add(backing(data, path))
    if not devices:
      devices.add(backing(data, images / "images"))  # Resource-only storage uses the managed volume backing.
    if not rest.is_finite() or rest < 0:
      raise ValueError("Invalid container storage remainder")
    for device in devices:
      required[device] += rest  # Unassigned space could be used on any configured store, once per filesystem.
  return all(available[device] >= amount for device, amount in required.items())


def measure_layout(data_folder, app_id, node, operation_id, rows):
  """Measure an identified worker layout for a single direct heartbeat.

  Parameters
  ----------
  data_folder, app_id, node, operation_id : str
    Node-local storage root and verified operation identities.
  rows : list
    The coordinator's proposed volume budgets.

  Returns
  -------
  tuple
    Layout digest and current capacity verdict.

  Examples
  --------
  >>> measure_layout("/tmp", "app", "node", "op", [])[1]
  True
  """
  return layout_key(node, operation_id, rows), check_volume_capacity(data_folder, app_id, rows)
