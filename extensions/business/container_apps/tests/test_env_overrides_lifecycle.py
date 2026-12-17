import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from extensions.business.container_apps.env_overrides import (
  ENV_OVERRIDES_REQUEST_FILE,
  ENV_OVERRIDES_RESPONSE_FILE,
  EnvOverrideManager,
  env_overrides_dir,
)
from extensions.business.container_apps.env_overrides.constants import (
  ENV_OVERRIDES_PROCESSING_FILE,
  ENV_OVERRIDES_STATE_FILE,
)
from extensions.business.container_apps.tests.support import make_container_app_runner
from extensions.business.container_apps.container_app_runner import StopReason


class TestEnvOverrideLifecycleIntegration(unittest.TestCase):

  def setUp(self):
    self._tmp = tempfile.TemporaryDirectory()
    self.tmpdir = Path(self._tmp.name)
    self.plugin = make_container_app_runner()
    self.plugin.get_data_folder = lambda: str(self.tmpdir)
    self.plugin.config_data = {"ENV_OVERRIDES": {"ENABLED": True, "CONTROL_VERSION": 1}}
    self.plugin.cfg_sync = {"ENABLED": False}
    self.plugin._sync_unavailable = False
    self.plugin._env_overrides_unavailable = False
    self.plugin._env_overrides_manager = None
    self.plugin.ee_id = "ee_test"
    self.plugin.ee_addr = "0xTestAddr"
    self.plugin.env = {}
    self.plugin.dynamic_env = {}
    env_overrides_dir(self.plugin).mkdir(parents=True, exist_ok=True)

  def tearDown(self):
    self._tmp.cleanup()

  def _state_path(self):
    return (
      self.tmpdir
      / self.plugin._get_instance_data_subfolder()
      / "plugin_data"
      / ENV_OVERRIDES_STATE_FILE
    )

  def test_setup_env_and_ports_applies_local_overrides_after_cfg_env(self):
    EnvOverrideManager(self.plugin).apply_patch({
      "schema_version": 1,
      "set": {
        "LOG_LEVEL": "trace",
        "EXTRA_FLAG": 7,
      },
    })
    self.plugin.cfg_env = {"LOG_LEVEL": "info", "BASE_ONLY": "yes"}

    self.plugin._setup_env_and_ports()

    self.assertEqual(self.plugin.env["LOG_LEVEL"], "trace")
    self.assertEqual(self.plugin.env["EXTRA_FLAG"], "7")
    self.assertEqual(self.plugin.env["BASE_ONLY"], "yes")

  def test_restart_now_request_maps_to_env_override_stop_reason(self):
    request_path = env_overrides_dir(self.plugin) / ENV_OVERRIDES_REQUEST_FILE
    request_path.write_text(
      json.dumps({
        "schema_version": 1,
        "request_id": "env-restart",
        "apply": "restart_now",
        "set": {"LOG_LEVEL": "trace"},
      }),
      encoding="utf-8",
    )

    reason = self.plugin._perform_additional_checks(current_time=123.0)

    self.assertEqual(reason, StopReason.ENV_OVERRIDE)
    response = json.loads(
      (env_overrides_dir(self.plugin) / ENV_OVERRIDES_RESPONSE_FILE).read_text()
    )
    self.assertEqual(response["status"], "ok")
    self.assertEqual(response["request_id"], "env-restart")
    self.assertEqual(response["restart"]["requested"], True)
    self.assertEqual(json.loads(self._state_path().read_text()), {"LOG_LEVEL": "trace"})


  def test_saved_values_survive_revocation_and_stale_requests_never_replay(self):
    manager = EnvOverrideManager(self.plugin)
    manager.apply_patch({"schema_version": 1, "set": {"APP_SETTING": "saved-fixture"}})
    # Cover the transition on the same saved identity using the real filesystem protocol.
    self.plugin._ensure_no_stale_container = lambda: True
    self.plugin.volumes = {}
    def provision(volume, **_kwargs):
      volume.mount_path.mkdir(parents=True, exist_ok=True)
    with (
      patch("extensions.business.container_apps.fixed_volume._require_tools"),
      patch("extensions.business.container_apps.fixed_volume.provision", side_effect=provision),
    ):
      self.plugin._configure_app_control_plane()
      self.assertEqual({spec["bind"] for spec in self.plugin.volumes.values()}, {"/r1en_system/env-overrides"})
      pending = env_overrides_dir(self.plugin) / ENV_OVERRIDES_REQUEST_FILE
      processing = env_overrides_dir(self.plugin) / ENV_OVERRIDES_PROCESSING_FILE
      expired = json.dumps({"schema_version": 1, "set": {"APP_SETTING": "stale-fixture"}, "apply": "restart_now"})
      pending.write_text(expired)
      processing.write_text(expired)
      self.plugin.config_data["ENV_OVERRIDES"] = {"ENABLED": False}
      self.plugin._configure_app_control_plane()
      self.plugin._assemble_launch_env()
      self.assertEqual(self.plugin.volumes, {})
      self.assertNotIn("R1_SYSTEM_VOLUME", self.plugin.env)
      self.assertNotIn("R1_ENV_OVERRIDES_REQUEST_FILE", self.plugin.env)
      self.assertEqual(self.plugin.env["APP_SETTING"], "saved-fixture")
      self.assertFalse(self.plugin._env_overrides_tick(100.0))
      self.plugin.config_data["ENV_OVERRIDES"] = {"ENABLED": True, "CONTROL_VERSION": 1}
      self.plugin._configure_app_control_plane()
      self.assertFalse(pending.exists())
      self.assertFalse(processing.exists())
      self.assertEqual(manager.load_overrides()["APP_SETTING"], "saved-fixture")
      pending.write_text(json.dumps({"schema_version": 1, "remove": ["APP_SETTING"], "apply": "restart_now"}))
      self.assertTrue(self.plugin._env_overrides_tick(200.0))
      self.assertNotIn("APP_SETTING", manager.load_overrides())


if __name__ == "__main__":
  unittest.main()
