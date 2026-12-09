"""Node-level maintenance of the private inner Docker daemon."""
from naeural_core.business.base import BasePluginExecutor
from .docker_store import sweep_if_due


# The business loader takes defaults from the module before constructing the plugin.
_CONFIG = {
  **BasePluginExecutor.CONFIG,
  "ALLOW_EMPTY_INPUTS": True,  # Maintenance must also run when the node has no app inputs.
  "PROCESS_DELAY": 60,
  "VALIDATION_RULES": {**BasePluginExecutor.CONFIG["VALIDATION_RULES"]},
}


class DockerStoreMonitorPlugin(BasePluginExecutor):
  CONFIG = _CONFIG

  def process(self):
    """Check the node's retained Docker store during an idle maintenance tick."""
    sweep_if_due(self)
