"""Prepare current runner permission mirrors without changing stored deployment artifacts."""

from extensions.business.container_apps.runner_security import (
  APP_CONTROL_SETTINGS, APP_CONTROL_VERSION, APP_CONTROL_VERSION_KEY, authorized_app_control,
  RUNNER_SECURITY_FLAGS,
  RUNNER_SECURITY_GRANTS_KEY,
  RUNNER_SECURITY_LEGACY_KEY,
  RUNNER_SECURITY_VERSION,
  RUNNER_SECURITY_VERSION_KEY,
  RUNNER_SIGNATURES,
  runner_security_grants,
  runner_uses_current_security,
)
from extensions.utils.per_node_config import PER_NODE_CONFIG_KEYS, PER_NODE_CONFIG_STRUCTURED_KEYS, normalize_config
from .selected_secrets import iter_instances


def runner_storage_overlays(instance):
  """
  Index a runner's per-node settings by selector.

  The returned values refer to the original dictionaries so credential paths
  preserve their submitted spelling through secret extraction.

  Parameters
  ----------
  instance : dict
      Runner configuration containing an optional canonical PER_NODE_CONFIG.

  Returns
  -------
  dict
      Raw relative paths and overlay dictionaries indexed by selector.

  Examples
  --------
  >>> runner_storage_overlays({})
  {}
  """
  raw = next((instance[key] for key in PER_NODE_CONFIG_KEYS if key in instance), None) or {}
  if not any(key in raw for key in PER_NODE_CONFIG_STRUCTURED_KEYS):
    return {("node", str(node)): ((node,), overlay) for node, overlay in raw.items()}
  overlays = {}
  for section, entries in raw.items():
    kind = section.replace("_", "").lower()  # Treat API section aliases as the same selector.
    if kind == "default":
      if isinstance(entries, dict):  # An empty object retains the existing selector. Null removes it.
        overlays[("default", None)] = ((section,), entries)
    elif entries:
      for key, overlay in entries.items():
        selector = ("index", int(key)) if kind == "byindex" else ("node", str(key))
        overlays[selector] = ((section, key), overlay)
  return overlays


def project_runner_security(row, *, from_flat=False, mirror_defaults=False):
  """Make only current authorized grants visible on each saved settings layer.

  Parameters
  ----------
  row : dict
      Mutable copy of one standard runner.
  from_flat : bool, optional
      Compile fields already validated and inherited by the coordinator.
  mirror_defaults : bool, optional
      Write default flat switches for workers with the previous policy.

  Returns
  -------
  None
      Updates the copy while keeping non-policy settings and custody paths.

  Examples
  --------
  >>> project_runner_security({"WRITABLE_ROOT": True})
  """
  if not from_flat:
    for key in PER_NODE_CONFIG_KEYS:
      if key in row:
        normalize_config(row[key])  # Validate archived selectors before reading or mutating any permission layer.
  current = runner_uses_current_security(row)
  layers = (row, *(layer for _, layer in runner_storage_overlays(row).values()))
  for layer in layers:
    if from_flat:
      grants = {key.upper(): value for key, value in layer.items() if key.upper() in RUNNER_SECURITY_FLAGS}
      grants = runner_security_grants({RUNNER_SECURITY_GRANTS_KEY: grants})
    else:
      # A selector can carry grants, but only its base can authorize the schema.
      grants = runner_security_grants(layer) if current and (
        layer is row or not any(key.upper() == RUNNER_SECURITY_VERSION_KEY for key in layer)
      ) else {}
    for key in list(layer):
      if key.upper() in (*RUNNER_SECURITY_FLAGS, RUNNER_SECURITY_VERSION_KEY,
                         RUNNER_SECURITY_LEGACY_KEY, RUNNER_SECURITY_GRANTS_KEY):
        layer.pop(key)
    if layer is row and mirror_defaults:
      layer.update(dict.fromkeys(RUNNER_SECURITY_FLAGS[:-1], False))
    if layer is row or grants:
      layer[RUNNER_SECURITY_GRANTS_KEY] = grants
    layer.update(grants)  # Previous policy workers use the safe flat mirror.
  row[RUNNER_SECURITY_VERSION_KEY] = RUNNER_SECURITY_VERSION
  for control in APP_CONTROL_SETTINGS:
    # Historical true values do not prove consent. Use a false mirror for older workers on dispatch.
    enabled = authorized_app_control(row.pop(control, None))
    if enabled is True or (enabled is False and not mirror_defaults):
      row[control] = {"ENABLED": enabled, APP_CONTROL_VERSION_KEY: APP_CONTROL_VERSION}
    elif mirror_defaults:
      row[control] = {"ENABLED": False}  # A later dotted ENABLED update cannot revive proof after revocation.

def materialize_saved_runner_security(pipeline):
  """Make the policy of a proven saved revision explicit in its restore copy.

  Parameters
  ----------
  pipeline : dict
      Copy of the exact prior published config for an authorized target.

  Returns
  -------
  dict
      The updated copy, keeping current grants and all auth paths.

  Examples
  --------
  >>> materialize_saved_runner_security({"PLUGINS": []})
  {'PLUGINS': []}
  """
  for (signature, _), row in iter_instances(pipeline):
    if signature not in RUNNER_SIGNATURES:
      continue
    project_runner_security(row, mirror_defaults=True)
  return pipeline
