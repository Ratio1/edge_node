import errno
import struct
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from extensions.business.container_apps.tests.support import make_lifecycle_runner
from extensions.business.container_apps import container_app_runner, restricted_network, worker_app_runner
from extensions.business.container_apps.container_utils import CSTORE_AUTH_ENV_KEYS, CSTORE_ENDPOINT_ENV_KEYS, CSTORE_PEER_ENV_KEYS
from extensions.business.container_apps.runner_security import (
  DEEPLOY_GENERATED_SEMAPHORE_WAITS, edge_networking_enabled,
  explicit_semaphore_wait_keys, semaphore_network_participants, semaphore_wait_keys,
)


class RunnerSecurityTests(unittest.TestCase):
  def test_reset_boundary_never_promotes_old_flat_permissions(self):
    """Only willing grants in the exact current wire format change effective permissions."""
    for version in (None, 1, 2, 3, "2", True):
      with self.subTest(version=version):
        stored = {
          "INSTANCE_ID": "runner",
          "WRITABLE_ROOT": True,
          "FULL_CONTAINER_CAPABILITIES": True,
          "ALLOW_NEW_PRIVILEGES": True,
          "EDGE_NODE_NETWORKING": True,
          "R1FS_ENABLED": True,
          "CSTORE_ENABLED": True,
        }
        if version is not None:
          stored["RUNNER_SECURITY_V"] = version  # A marker-only instance delta has no authorization.
        runner, _, _ = make_lifecycle_runner()
        runner._upstream_config = stored
        runner.config_data = dict(stored)
        self.assertEqual(runner._resolve_runner_network(), (False, []))
        for flag in ("WRITABLE_ROOT", "FULL_CONTAINER_CAPABILITIES", "ALLOW_NEW_PRIVILEGES", "R1FS_ENABLED", "CSTORE_ENABLED"):
          self.assertFalse(runner._runner_permission_enabled(flag))

  def test_current_grants_only_override_effective_target_layer(self):
    """A current selector overrides base grants while stale unscoped fields remain inert."""
    runner, _, _ = make_lifecycle_runner()
    runner._upstream_config = {
      "INSTANCE_ID": "runner",
      "RUNNER_SECURITY_V": 2,
      "RUNNER_SECURITY_GRANTS": {"WRITABLE_ROOT": True, "EDGE_NODE_NETWORKING": True},
      "PER_NODE_CONFIG": {"default": {
        "R1FS_ENABLED": True,
        "RUNNER_SECURITY_GRANTS": {"WRITABLE_ROOT": False, "EDGE_NODE_NETWORKING": None},
      }},
    }
    runner.config_data = dict(runner._upstream_config)
    runner._apply_per_node_config()
    self.assertFalse(runner._runner_permission_enabled("WRITABLE_ROOT"))
    self.assertFalse(runner._runner_permission_enabled("R1FS_ENABLED"))
    self.assertEqual(runner._resolve_runner_network(), (False, []))

  def test_default_docker_options_use_private_input_policy_and_respect_tmp_mount(self):
    runner, _, _ = make_lifecycle_runner()
    runner._runtime_edge_networking = False
    runner.volumes = {"tmp": {"bind": "/tmp", "mode": "rw"}}
    arguments = {}
    with patch.object(container_app_runner, "ensure_restricted_network", return_value="restricted") as ensure:
      runner._apply_runner_security_options(arguments)
    ensure.assert_called_once_with(runner.docker_client)
    self.assertEqual(arguments, {
      "network": "restricted", "read_only": True, "cap_drop": ["ALL"],
      "security_opt": ["no-new-privileges"],
    })

  def test_explicit_docker_defaults_are_independent(self):
    runner, _, _ = make_lifecycle_runner()
    runner._runtime_edge_networking = True
    runner.config_data = {"RUNNER_SECURITY_V": 2, "RUNNER_SECURITY_GRANTS": {
      "FULL_CONTAINER_CAPABILITIES": True, "ALLOW_NEW_PRIVILEGES": True,
    }}
    runner.volumes = {}
    arguments = {}
    runner._apply_runner_security_options(arguments)
    self.assertTrue(arguments["read_only"])
    self.assertEqual(set(arguments["tmpfs"]), {"/tmp"})
    self.assertFalse({"privileged", "cap_add", "cap_drop", "security_opt", "network"} & set(arguments))
    runner.config_data["RUNNER_SECURITY_GRANTS"]["WRITABLE_ROOT"] = True
    arguments = {}
    runner._apply_runner_security_options(arguments)
    self.assertEqual(arguments, {})

  def test_unversioned_wire_format_uses_restricted_permissions_before_merging_defaults(self):
    runner, _, _ = make_lifecycle_runner()
    runner.config_data = {"INSTANCE_ID": "runner"}
    runner._upstream_config = {"INSTANCE_ID": "runner", "ENV": {"APP_KEY": "fixture"}}
    self.assertEqual(runner._resolve_runner_network(), (False, []))
    self.assertFalse(runner._runner_permission_enabled("CSTORE_ENABLED"))
    for settings in ({"WRITABLE_ROOT": None}, {"RUNNER_SECURITY_V": 1},
                     {"PER_NODE_CONFIG": {"default": {"CSTORE_ENABLED": False}}}):
      runner._upstream_config = {"INSTANCE_ID": "runner", **settings}
      self.assertEqual(runner._resolve_runner_network(), (False, []))
      self.assertFalse(runner._runner_permission_enabled("CSTORE_ENABLED"))

  def test_disabled_cstore_keeps_retained_credentials_out_of_the_workload_env(self):
    credentials = {key: f"synthetic-binding-{index}" for index, key in enumerate(CSTORE_AUTH_ENV_KEYS)}
    for enabled in (False, True):
      with self.subTest(cstore_enabled=enabled):
        # A saved binding can be present at runtime even when the owner disables its service.
        runner, _, _ = make_lifecycle_runner(cfg_cstore_enabled=enabled, cfg_env={"APP_VALUE": "updated", **credentials})
        runner._upstream_config = {"RUNNER_SECURITY_V": 2, "RUNNER_SECURITY_GRANTS": {"CSTORE_ENABLED": enabled},
                                   "ENV": runner.cfg_env}
        runner.config_data = dict(runner._upstream_config)
        runner._setup_env_and_ports()
        self.assertEqual(runner.env["APP_VALUE"], "updated")
        managed_names = CSTORE_AUTH_ENV_KEYS + CSTORE_ENDPOINT_ENV_KEYS + CSTORE_PEER_ENV_KEYS
        self.assertEqual(set(runner.env).intersection(managed_names), set(managed_names) if enabled else set())
        if enabled:
          self.assertEqual({key: runner.env[key] for key in credentials}, credentials)

  def test_worker_workspace_and_cache_defaults_preserve_explicit_config(self):
    runner, _, _ = make_lifecycle_runner()
    runner.__class__ = worker_app_runner.WorkerAppRunnerPlugin
    runner._runtime_edge_networking = True
    runner.cfg_writable_root = False
    runner.cfg_setup_repo = True
    runner.volumes = {}
    arguments = {"environment": {"NPM_CONFIG_CACHE": "/custom"}}
    runner._apply_runner_security_options(arguments)
    self.assertEqual(set(arguments["tmpfs"]), {"/tmp", "/app"})
    self.assertEqual(arguments["environment"]["NPM_CONFIG_CACHE"], "/custom")
    self.assertEqual(arguments["environment"]["GIT_CONFIG_VALUE_0"], "/app")
    runner.cfg_setup_repo = False
    arguments = {"environment": {}}
    runner._apply_runner_security_options(arguments)
    self.assertEqual(set(arguments["tmpfs"]), {"/tmp"})
    self.assertEqual(arguments["environment"]["npm_config_cache"], "/tmp/r1en-npm-cache")

  def test_real_relationship_grants_both_ends_and_unknown_wait_does_not_grant(self):
    provider = {"INSTANCE_ID": "provider", "SEMAPHORE": "provider-key"}
    unrelated = {"INSTANCE_ID": "other", "SEMAPHORE": "other-key", "SEMAPHORED_KEYS": ["missing", "other-key"]}
    consumer = {
      "INSTANCE_ID": "consumer", "SEMAPHORED_KEYS": ["unused-target-key"],
      DEEPLOY_GENERATED_SEMAPHORE_WAITS: ["unused-target-key"],
      "DYNAMIC_ENV": {"URL": [{"type": "shmem", "path": ["provider-key", "HOST_URL"]}]},
    }
    plugins = [
      {"SIGNATURE": "CONTAINER_APP_RUNNER", "INSTANCES": [provider, unrelated]},
      {"SIGNATURE": "WORKER_APP_RUNNER", "INSTANCES": [consumer]},
    ]
    self.assertEqual(semaphore_wait_keys(consumer), ["provider-key"])
    self.assertEqual(semaphore_network_participants(plugins), {
      ("CONTAINER_APP_RUNNER", "provider"), ("WORKER_APP_RUNNER", "consumer"),
    })
    with self.assertRaisesRegex(ValueError, "EDGE_NODE_NETWORKING"):
      edge_networking_enabled({"EDGE_NODE_NETWORKING": False, "R1FS_ENABLED": True})
    self.assertTrue(edge_networking_enabled({"CSTORE_ENABLED": True}))
    self.assertFalse(edge_networking_enabled({"CSTORE_ENABLED": "true"}))

  def test_native_autowire_waits_remain_active(self):
    provider = {"INSTANCE_ID": "native", "SEMAPHORE": "native"}
    consumer = {
      "INSTANCE_ID": "worker", "SEMAPHORED_KEYS": ["native"],
      DEEPLOY_GENERATED_SEMAPHORE_WAITS: ["native"],
    }
    self.assertEqual(explicit_semaphore_wait_keys(consumer), ["native"])
    self.assertEqual(semaphore_network_participants([
      {"SIGNATURE": "NATIVE", "INSTANCES": [provider]},
      {"SIGNATURE": "WORKER_APP_RUNNER", "INSTANCES": [consumer]},
    ]), {("WORKER_APP_RUNNER", "worker")})

  def test_host_namespaces_cannot_mutate_the_engine_or_firewall(self):
    api = SimpleNamespace(base_url="http+docker://localhost", _custom_adapter=SimpleNamespace(
      socket_path="/var/run/docker.sock",
    ))
    client = SimpleNamespace(api=api, networks=Mock())
    for initial_convention in ("legacy", "modern", "inode"):
      with (
        self.subTest(initial_convention=initial_convention),
        patch.object(restricted_network.Path, "open"),
        patch.object(restricted_network.Path, "stat") as stat,
        patch.object(restricted_network.fcntl, "ioctl") as ioctl,
        patch.object(restricted_network.socket, "socket") as socket_factory,
        patch.object(restricted_network, "_iptables") as firewall,
      ):
        stat.return_value.st_ino = 40
        if initial_convention == "legacy":
          ioctl.side_effect = OSError(errno.ENOTTY, "unsupported namespace ID")
          socket_factory.return_value.__enter__.return_value.getsockopt.return_value = struct.pack("=Q", 1)
        elif initial_convention == "modern":
          ioctl.return_value = struct.pack("=Q", 7)
        else:
          stat.return_value.st_ino = 0xEFFFFFF9
        with self.assertRaisesRegex(ValueError, "host network namespace"):
          restricted_network.ensure_restricted_network(client)
        firewall.assert_not_called()
        client.networks.list.assert_not_called()
        client.networks.create.assert_not_called()

  def test_interrupted_first_input_install_retries_from_an_empty_snapshot(self):
    chain = restricted_network._CHAIN
    jump = ["-A", "INPUT", "-i", restricted_network.BRIDGE_NAME, "-j", chain]
    established = ["-A", chain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]
    reject = ["-A", chain, "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]
    installed = [["-N", chain], jump, established, reject]
    interruption = subprocess.CalledProcessError(1, "iptables-restore")
    tool = "/usr/sbin/iptables"
    with (
      patch.object(restricted_network, "_iptables", side_effect=[[], [], [], installed]) as inspect,
      patch.object(restricted_network, "_install_input_transaction", side_effect=[interruption, None]) as install,
    ):
      with self.assertRaises(subprocess.CalledProcessError):
        restricted_network._install_input_policy(tool)
      restricted_network._install_input_policy(tool)

    self.assertEqual(install.call_count, 2)
    install.assert_called_with(tool, [established, reject, ["-I", "INPUT", "1", *jump[2:]]])
    self.assertEqual([attempt.args for attempt in inspect.call_args_list], [(tool, "-S")] * 4)

  def test_incompatible_edit_does_not_stop_a_healthy_container(self):
    runner, _, container = make_lifecycle_runner(cfg_edge_node_networking=False, cfg_r1fs_enabled=True)
    runner.config_data = {"RUNNER_SECURITY_V": 2, "RUNNER_SECURITY_GRANTS": {
      "EDGE_NODE_NETWORKING": False, "R1FS_ENABLED": True,
    }}
    runner.container = container
    runner.container_state = container_app_runner.ContainerState.RUNNING
    runner._stop_container_and_save_logs_to_disk = Mock()
    runner.on_config()
    runner._stop_container_and_save_logs_to_disk.assert_not_called()
    self.assertIs(runner.container, container)
    self.assertTrue(any("EDGE_NODE_NETWORKING" in line for line in runner.logged_messages))

  def test_local_pipeline_only_enables_the_provider_for_its_effective_target(self):
    runner, _, _ = make_lifecycle_runner()
    runner.config_data = {"INSTANCE_ID": 101, "SEMAPHORE": "provider"}
    runner.node_pipelines = [{
      "NAME": runner._stream_id, "DEEPLOY_SPECS": {"current_target_nodes": ["0xai_a", "0xai_b"]},
      "PLUGINS": [
        {"SIGNATURE": "CONTAINER_APP_RUNNER", "INSTANCES": [{"INSTANCE_ID": "101", "SEMAPHORE": "provider"}]},
        {"SIGNATURE": "WORKER_APP_RUNNER", "INSTANCES": [{
          "INSTANCE_ID": "consumer", "SEMAPHORED_KEYS": ["provider"],
          "PER_NODE_CONFIG": {"byIndex": {"1": {
            "DYNAMIC_ENV": {"URL": [{"type": "shmem", "path": ["provider", "HOST_URL"]}]},
          }}},
        }]},
      ],
    }]
    runner.ee_addr = "0xai_a"
    self.assertEqual(runner._resolve_runner_network(), (False, []))
    runner.ee_addr = "0xai_b"
    self.assertEqual(runner._resolve_runner_network(), (True, []))

  def test_restricted_host_ip_fragments_do_not_export_the_platform_address(self):
    runner, _, _ = make_lifecycle_runner()
    runner._runtime_edge_networking = False
    runner.cfg_dynamic_env = {
      "HOST_ONLY": [{"type": "host_ip"}],
      "APP_TEXT": [{"type": "static", "value": "owner text"}, {"type": "host_ip"}],
    }
    runner._configure_dynamic_env()
    self.assertEqual(runner.dynamic_env, {"APP_TEXT": "owner text"})

  def test_direct_restart_revalidates_the_network_and_removes_cached_host_exports(self):
    runner, client, container = make_lifecycle_runner()
    runner.config_data = {"INSTANCE_ID": runner.cfg_instance_id}
    runner._runtime_edge_networking = True
    runner._runtime_semaphore_waits = []
    runner.env = {"R1EN_HOST_IP": "cached", "EE_HOST_IP": "cached"}
    with patch.object(container_app_runner, "ensure_restricted_network", return_value="restricted"):
      self.assertIs(runner.start_container(), container)
    options = client.containers.run.call_args.kwargs
    self.assertEqual(options["network"], "restricted")
    self.assertFalse({"R1EN_HOST_IP", "EE_HOST_IP"} & options["environment"].keys())
