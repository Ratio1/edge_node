"""Discovers the monitor through BusinessManager and starts its real plugin thread."""
from contextlib import contextmanager
import subprocess
import sys
import tempfile
from time import monotonic, sleep
from types import SimpleNamespace
import unittest


SIGNATURE = "DOCKER_STORE_MONITOR"


@contextmanager
def admin_monitor(cache_config_handlers, running_time):
  """Start the monitor as the only plugin in the admin pipeline.

  Parameters
  ----------
  cache_config_handlers : bool
    Core configuration handler mode.
  running_time : callable
    Node uptime observation supplied by the containing runtime.

  Yields
  ------
  tuple
    Loader defaults and the instance created by Core.

  Examples
  --------
  >>> with admin_monitor(False, lambda: 0) as (defaults, monitor):  # doctest: +SKIP
  ...   assert monitor.input_queue_size == 0
  """
  from constants import ADMIN_PIPELINE  # Use the same Edge declaration as the deployed node.
  from naeural_core import Logger, constants as ct  # Create the real runtime logger and configuration.
  from naeural_core.business.business_manager import BusinessManager
  from naeural_core.business.deployment_lifecycle import DeploymentLifecycle, SERVICE_KEY

  pipeline_name = ct.CONST_ADMIN_PIPELINE_NAME
  pipeline = {
    "NAME": pipeline_name,
    "TYPE": "VOID",
    "PLUGINS": [{
      "SIGNATURE": SIGNATURE,
      "INSTANCES": [{"INSTANCE_ID": SIGNATURE, **ADMIN_PIPELINE[SIGNATURE]}],
    }],
  }
  blockchain = SimpleNamespace(address="loader-fixture", sign=lambda payload: None)
  owner = SimpleNamespace(
    is_secured=True, is_supervisor_node=False, evm_network=None, set_loop_stage=lambda stage: None,
    runs_in_docker=True, docker_source="fixture", __version__="0.0.0", blockchain_manager=blockchain,
    get_pipelines_view=lambda: [pipeline],
  )
  with tempfile.TemporaryDirectory() as scratch:
    log = Logger(
      lib_name="LOADER", base_folder=scratch, app_folder="monitor",
      config_data={"BM_CACHE_CONFIG_HANDLERS": cache_config_handlers, "SECURED": True},
    )
    shmem = {
      ct.BLOCKCHAIN_MANAGER: blockchain, ct.R1FS_ENGINE: None, "get_node_running_time": running_time,
      ct.CALLBACKS.MAIN_LOOP_RESOLUTION_CALLBACK: lambda: 10,  # Stand in for the orchestrator's frequency measurement.
      SERVICE_KEY: DeploymentLifecycle(scratch + "/journal.json", blockchain.address),
    }
    manager = BusinessManager(log=log, owner=owner, shmem=shmem)
    try:
      # Bootstrap shares the same safe discovery path as normal stream refresh.
      instance_hash, = manager.bootstrap_admin_pipeline_instances({pipeline_name: pipeline})
      yield manager.get_plugin_default_config(SIGNATURE), manager.get_subaltern(instance_hash)
    finally:
      manager.close()  # Stop and join the manager-owned plugin and reporter threads.


class TestDockerStoreMonitorStartup(unittest.TestCase):
  def test_normal_admin_startup(self):
    # Other CAR tests use in-process import stubs. Run the SDK and executor in clean interpreters.
    for cache in ("0", "1"):
      with self.subTest(cache=cache):
        subprocess.run([
          sys.executable, "-m", "extensions.business.container_apps.tests.test_docker_store_monitor", cache,
        ], check=True, timeout=30)


if __name__ == "__main__":
  # Keep the node below the maintenance uptime gate while testing the first scheduler tick.
  with admin_monitor(bool(int(sys.argv[1])), lambda: 0) as (defaults, monitor):
    assert monitor is not None, f"Core could not start monitor with loader defaults {defaults}"
    assert type(monitor).__module__ == "extensions.business.container_apps.docker_store_monitor"
    assert defaults["VALIDATION_RULES"]
    assert monitor.cfg_disabled is False
    assert monitor.cfg_allow_empty_inputs is True
    assert monitor.cfg_process_delay == 60
    deadline = monotonic() + 5
    while monitor.exec_timestamp is None and monotonic() < deadline:
      sleep(0.02)  # Only the real plugin thread advances the process and executor counters.
    assert monitor.current_process_iteration == 1
    assert monitor.exec_timestamp is not None
    assert not monitor.has_exec_error and not monitor.has_loop_error
    assert monitor.input_queue_size == 0
    print(f"BM_CACHE_CONFIG_HANDLERS={sys.argv[1]}: normal admin startup and one empty-queue tick")
