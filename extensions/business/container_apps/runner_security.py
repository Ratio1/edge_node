"""Network permissions shared by container runners and Deeploy admission."""

from extensions.utils.per_node_config import PER_NODE_CONFIG_KEYS, iter_overlays

RUNNER_SECURITY_FLAGS = (
  "R1FS_ENABLED", "CSTORE_ENABLED", "WRITABLE_ROOT", "FULL_CONTAINER_CAPABILITIES",
  "ALLOW_NEW_PRIVILEGES", "EDGE_NODE_NETWORKING",
)
RUNNER_SIGNATURES = ("CONTAINER_APP_RUNNER", "WORKER_APP_RUNNER")
RUNNER_SECURITY_VERSION_KEY = "RUNNER_SECURITY_V"
RUNNER_SECURITY_LEGACY_KEY = "RUNNER_SECURITY_LEGACY"
RUNNER_SECURITY_GRANTS_KEY = "RUNNER_SECURITY_GRANTS"
RUNNER_SECURITY_REQUEST_VERSION_KEY = "runner_security_policy_version"
RUNNER_SECURITY_VERSION = 2
APP_CONTROL_SETTINGS = ("ENV_OVERRIDES", "RESET")
APP_CONTROL_VERSION_KEY = "CONTROL_VERSION"
APP_CONTROL_REQUEST_VERSION_KEY = "runner_app_controls_version"
APP_CONTROL_VERSION = 1
DEEPLOY_GENERATED_SEMAPHORE_WAITS = "DEEPLOY_GENERATED_SEMAPHORE_WAITS"


def authorized_app_control(settings):
  """Return the proven boolean for a standard runner control.

  Parameters
  ----------
  settings : dict
      Stored base-instance control block.

  Returns
  -------
  bool or None
      The approved choice, or None for historical or invalid input.

  Examples
  --------
  >>> authorized_app_control({"ENABLED": True, "CONTROL_VERSION": 1})
  True
  """
  if not isinstance(settings, dict):
    return None
  version = settings.get(APP_CONTROL_VERSION_KEY)  # Only an exact version proves deliberate consent.
  enabled = settings.get("ENABLED")
  if type(version) is int and version == APP_CONTROL_VERSION and type(enabled) is bool:
    return enabled
  return None


def runner_uses_current_security(instance):
  """Recognize the exact current runner permission schema.

  Parameters
  ----------
  instance : dict
      Runner configuration with its saved base-layer marker.

  Returns
  -------
  bool
      Whether the base row uses the current schema.

  Examples
  --------
  >>> runner_uses_current_security({"RUNNER_SECURITY_V": 2})
  True
  """
  version = instance.get(RUNNER_SECURITY_VERSION_KEY)
  return type(version) is int and version == RUNNER_SECURITY_VERSION


def runner_security_grants(settings):
  """Read only typed permission grants from a version-authorized layer.

  Parameters
  ----------
  settings : dict
      Base or selector settings whose base row is already confirmed current.

  Returns
  -------
  dict
      The whitelisted grants. Missing values use the restrictive defaults.

  Examples
  --------
  >>> runner_security_grants({"RUNNER_SECURITY_GRANTS": {"WRITABLE_ROOT": True}})
  {'WRITABLE_ROOT': True}
  """
  grants = settings.get(RUNNER_SECURITY_GRANTS_KEY)
  if not isinstance(grants, dict):
    return {}
  # A null network value is an intentional Automatic override of a lower layer.
  return {
    flag: value for flag, value in grants.items()
    if flag in RUNNER_SECURITY_FLAGS and (type(value) is bool or (flag == "EDGE_NODE_NETWORKING" and value is None))
  }


def runner_identity(signature, instance_id):
  """Build the same instance key for the runtime and saved plugin groups.

  Parameters
  ----------
  signature, instance_id : str
      Plugin signature and its stable instance identifier.

  Returns
  -------
  tuple[str, str]
      Uppercase signature and string identity.

  Examples
  --------
  >>> runner_identity("worker_app_runner", 123)
  ('WORKER_APP_RUNNER', '123')
  """
  return str(signature or "").upper(), "" if instance_id is None else str(instance_id)


def edge_networking_enabled(instance, *, semaphore_required=False):
  """Resolve the requested networking option after materializing one target.

  Parameters
  ----------
  instance : dict
      Target-effective runner settings. Missing networking permits dependency inference.
  semaphore_required : bool
      Whether this runner participates in an effective semaphore relationship.

  Returns
  -------
  bool
      Whether the workload needs the ordinary Edge-connected Docker network.

  Examples
  --------
  >>> edge_networking_enabled({"R1FS_ENABLED": True})
  True
  """
  preference = instance.get("EDGE_NODE_NETWORKING")
  if preference is not None and type(preference) is not bool:
    raise ValueError("EDGE_NODE_NETWORKING must be a boolean or Automatic.")
  required = semaphore_required or any(instance.get(flag) is True for flag in RUNNER_SECURITY_FLAGS[:2])
  if preference is False and required:
    raise ValueError("EDGE_NODE_NETWORKING cannot be false while R1FS, CStore, or a semaphore relationship requires it.")
  return preference is True or required


def _dynamic_semaphore_keys(instance, provider_keys=()):
  keys = []
  dynamic = instance.get("DYNAMIC_ENV") or {}
  if not isinstance(dynamic, dict):
    return keys
  providers = sorted(provider_keys, key=len, reverse=True)  # Flattened paths match their most specific provider.
  for fragments in dynamic.values():
    if not isinstance(fragments, list):
      continue
    for fragment in fragments:
      if not isinstance(fragment, dict) or fragment.get("type") != "shmem":
        continue
      path = fragment.get("path")
      if isinstance(path, list) and len(path) == 2 and isinstance(path[0], str) and path[0]:
        keys.append(path[0])
      elif isinstance(path, str):
        provider = next((name for name in providers if path.startswith(name + "_")), None)
        if provider:
          keys.append(provider)
  return keys


def explicit_semaphore_wait_keys(instance):
  """Read authored or legacy autowire waits before applying node overlays.

  Parameters
  ----------
  instance : dict
      Runner or native plugin instance, possibly from a legacy pipeline.

  Returns
  -------
  list[str]
      Waits to retain independently of dynamic environment resolution.

  Examples
  --------
  >>> explicit_semaphore_wait_keys({"SEMAPHORED_KEYS": ["native"]})
  ['native']
  """
  waits = instance.get("SEMAPHORED_KEYS")
  if not isinstance(waits, list):
    return []
  generated = instance.get(DEEPLOY_GENERATED_SEMAPHORE_WAITS)
  raw = next((instance[key] for key in PER_NODE_CONFIG_KEYS if key in instance), None)
  shmem_keys = [
    key for settings in (instance, *iter_overlays(raw)) for key in _dynamic_semaphore_keys(settings, waits)
  ]
  if generated is None:
    # Older coordinators published one union of all shmem sources for every target.
    generated = shmem_keys
  elif not shmem_keys:
    generated = []  # Generated native autowire waits remain active when no dynamic source exists.
  if not isinstance(generated, list):
    generated = []
  return [key for key in waits if isinstance(key, str) and key and key not in generated]


def semaphore_wait_keys(instance, provider_keys=()):
  """Collect the semaphore keys consumed by one materialized instance.

  Parameters
  ----------
  instance : dict
      Effective config with authored or automatic waits and dynamic environment.
  provider_keys : iterable[str]
      Available provider keys for resolving legacy flattened dynamic references.

  Returns
  -------
  list[str]
      Unique keys in their original traversal order.

  Examples
  --------
  >>> semaphore_wait_keys({"SEMAPHORED_KEYS": ["storage", "storage"]})
  ['storage']
  """
  keys = explicit_semaphore_wait_keys(instance) + _dynamic_semaphore_keys(instance, provider_keys)
  return list(dict.fromkeys(keys))


def semaphore_network_participants(plugins):
  """Identify standard runners participating in resolved semaphore relationships.

  Parameters
  ----------
  plugins : iterable[dict]
      Canonical SIGNATURE and INSTANCES groups materialized for one node.

  Returns
  -------
  set[tuple[str, str]]
      Signature and instance ID of each participating standard runner.

  Examples
  --------
  >>> semaphore_network_participants([])
  set()
  """
  participants = set()
  rows = [
    (runner_identity(group.get("SIGNATURE"), instance.get("INSTANCE_ID")), instance)
    for group in plugins
    for instance in group.get("INSTANCES", ())
  ]
  providers = {}  # Only an actual consumer activates permission for its provider.
  for identity, instance in rows:
    semaphore = instance.get("SEMAPHORE")
    if isinstance(semaphore, str) and semaphore:
      providers[semaphore] = identity
  for identity, instance in rows:
    waits = semaphore_wait_keys(instance, providers)
    linked_providers = {providers[key] for key in waits if key in providers and providers[key] != identity}
    if linked_providers:
      participants.add(identity)
      participants.update(linked_providers)
  return {identity for identity in participants if identity[0] in RUNNER_SIGNATURES and identity[1]}
