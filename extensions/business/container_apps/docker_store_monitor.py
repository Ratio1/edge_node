"""Node-level maintenance of the private inner Docker daemon."""
from naeural_core.business.base import BasePluginExecutor
from .docker_store import sweep_if_due


class DockerStoreMonitorPlugin(BasePluginExecutor):
  CONFIG = {**BasePluginExecutor.CONFIG, "ALLOW_EMPTY_INPUTS": True, "PROCESS_DELAY": 60}

  def process(self):
    """Check the node's retained Docker store during an idle maintenance tick."""
    sweep_if_due(self)
