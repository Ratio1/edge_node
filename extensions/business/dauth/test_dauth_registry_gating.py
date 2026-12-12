from collections import deque
import json
import queue
import secrets
import threading
import unittest
from copy import deepcopy
from pathlib import Path
# Two gate tests give the manager a monotonic clock of their own.
from unittest.mock import patch

from ratio1.const.base import dAuth

from extensions.business.dauth.dauth_mixin import (
  DAUTH_JOB_SECRETS_CSTORE_HKEY,
  DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY,
  DAUTH_SECRET_REVEAL_ACTION,
  DAUTH_VIEW_SECRETS_PERMISSION,
  DEEPLOY_JOBS_CSTORE_HKEY,
  _DauthMixin,
)
from extensions.business.dauth.dauth_registry import load_dauth_registry_snapshot
from extensions.business.dauth.dauth_revoked_nodes import _DauthRevokedNodesMixin


ROOT = Path(__file__).resolve().parents[3]
REQUEST_TIME = 1_700_000_000
REQUEST_NONCE = hex(REQUEST_TIME * 1000)
SOURCE_IP = "203.0.113.7"


class _FakeProcess:

  def __init__(self):
    self.running = True

  def poll(self):
    return None if self.running else 0


class _FakeThread:

  def __init__(self):
    self.running = True

  def join(self, timeout=None):  # pylint: disable=unused-argument
    self.running = False

  def is_alive(self):
    return self.running


class _FakeBasePlugin:
  CONFIG = {"VALIDATION_RULES": {}}

  @staticmethod
  def endpoint(method="get", require_token=False):  # pylint: disable=unused-argument
    def decorator(func):
      return func
    return decorator

  def on_init(self):
    self._base_init_calls += 1
    self._lifecycle_events.append("base_init")
    self._stop_request_monitor = threading.Event()
    self._request_monitor_thread = _FakeThread()
    self._incoming_lock = threading.Lock()
    self._incoming_requests = deque(["incoming"])
    self.postponed_requests = deque(["postponed"])
    self._server_queue = queue.Queue()
    self._server_queue.put("server")
    self.start_commands_started = [True, True]
    self.start_commands_finished = [True, True]
    self.start_commands_processes = [_FakeProcess(), _FakeProcess()]
    self.start_commands_start_time = [10, 20]
    self.tunnel_engine_started = True
    self.failed = False
    return None

  def get_start_commands(self):
    return ["uvicorn", "cloudflared"]

  def get_request_client_ip(self):
    return SOURCE_IP

  def _maybe_close_start_commands(self):
    self._lifecycle_events.append("stop_commands")
    for process in self.start_commands_processes:
      if process is not None:
        process.running = False
    # endfor
    return

  def _maybe_read_and_stop_all_log_readers(self):
    self._lifecycle_events.append("stop_log_readers")
    return

  def maybe_stop_tunnel_engine(self):
    self._lifecycle_events.append("stop_tunnel")
    self.tunnel_engine_started = False
    return

  def reset_tunnel_engine(self):
    self._lifecycle_events.append("reset_tunnel")
    return

  def _start_request_monitor_thread(self):
    self._lifecycle_events.append("start_monitor")
    self._request_monitor_thread = _FakeThread()
    return

  def set_plugin_ready(self, ready=True):
    self._is_plugin_ready = ready
    return

  def on_log_handler(self, text, key=None):  # pylint: disable=unused-argument
    self._lifecycle_events.append("log")
    return


class _FakeDauthMixin:
  pass


class _FakeNodeTagsMixin:
  pass


class _FakeRequestTrackingMixin:
  pass


def _load_dauth_manager_class():
  source_path = ROOT / "extensions" / "business" / "dauth" / "dauth_manager.py"
  source = source_path.read_text(encoding="utf-8")
  source = source.replace(
    "from extensions.business.mixins.node_tags_mixin import _NodeTagsMixin\n",
    "",
  )
  source = source.replace(
    "from naeural_core.business.default.web_app.supervisor_fast_api_web_app import SupervisorFastApiWebApp as BasePlugin\n",
    "",
  )
  source = source.replace(
    "from extensions.business.mixins.request_tracking_mixin import _RequestTrackingMixin\n",
    "",
  )
  source = source.replace(
    "from extensions.business.dauth.dauth_mixin import (\n"
    "  DAUTH_JOB_SECRETS_CSTORE_HKEY,\n"
    "  DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY,\n"
    "  _DauthMixin,\n"
    ")\n",
    "",
  )
  source = source.replace(
    "from extensions.business.dauth.dauth_registry import (\n"
    "  dauth_registry_write_kwargs,\n"
    "  load_dauth_registry_snapshot,\n"
    ")\n",
    "",
  )
  namespace = {
    "BasePlugin": _FakeBasePlugin,
    "DAUTH_JOB_SECRETS_CSTORE_HKEY": DAUTH_JOB_SECRETS_CSTORE_HKEY,
    "DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY": DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY,
    "_DauthMixin": _FakeDauthMixin,
    "_NodeTagsMixin": _FakeNodeTagsMixin,
    "_RequestTrackingMixin": _FakeRequestTrackingMixin,
    "dauth_registry_write_kwargs": (
      lambda plugin: {
        "extra_peers": list(plugin._dauth_registry_internal_peers),
        "include_default_peers": False,
        "include_configured_peers": False,
      }
    ),
    "load_dauth_registry_snapshot": load_dauth_registry_snapshot,
    "__name__": "loaded_dauth_manager",
  }
  exec(compile(source, str(source_path), "exec"), namespace)  # noqa: S102
  return namespace["DauthManagerPlugin"]


DauthManagerPlugin = _load_dauth_manager_class()
# The loaded manager module's globals, where a test puts a monotonic clock of its own.
_MANAGER_GLOBALS = DauthManagerPlugin._refresh_dauth_registry.__globals__


class _FakeDauthConst:
  DAUTH_NONCE = "nonce"
  DAUTH_ENV_KEYS_PREFIX = "EE_"
  DAUTH_WHITELIST = "DAUTH_WHITELIST"


class _FakeBCBaseConst:
  SENDER = "EE_SENDER"
  ETH_SENDER = "EE_ETH_SENDER"


class _FakeBaseConst:
  BCctbase = _FakeBCBaseConst
  dAuth = _FakeDauthConst


class _FakeConst:
  BASE_CT = _FakeBaseConst
  ADMIN_PIPELINE = {
    "DAUTH_MANAGER": {
      "AUTH_ENV_KEYS": [],
      "AUTH_NODE_ENV_KEYS": [],
      "AUTH_PREDEFINED_KEYS": {},
    }
  }


class _FakeBC:

  def __init__(
    self,
    *,
    dauth_oracle=True,
    protocol_oracles=None,
    valid_signature=True,
    wallet_signature_valid=True,
  ):
    self.dauth_oracle = dauth_oracle
    self.protocol_oracles = protocol_oracles or ["node-oracle"]
    self.valid_signature = valid_signature
    self.wallet_signature_valid = wallet_signature_valid
    self.encrypt_calls = []
    self.escrow_owner = "0xOWNER"
    self.escrow_permissions = 0
    self.node_eth = {
      "node-oracle": "0xORACLE",
      "node-runner": "0xRUNNER",
      "node-other": "0xOTHER",
    }

  def get_oracles(self, include_eth_addrs=False):
    names = ["Oracle"] * len(self.protocol_oracles)
    eth_addresses = ["0xDAUTH"] * len(self.protocol_oracles)
    if include_eth_addrs:
      return self.protocol_oracles, names, eth_addresses
    return self.protocol_oracles, names

  def get_whitelist_with_names(self):
    return [], []

  def is_dauth_oracle(self, node_address_eth=None):  # pylint: disable=unused-argument
    if isinstance(self.dauth_oracle, Exception):
      raise self.dauth_oracle
    return self.dauth_oracle

  def get_eth_oracles(self):
    return [self.node_eth.get(node, "0xORACLE") for node in self.protocol_oracles]

  def get_dauth_oracles(self):
    return list(self.protocol_oracles), ["Oracle"] * len(self.protocol_oracles)

  def node_address_to_eth_address(self, node_address):
    return self.node_eth[node_address]

  def verify(self, dct_data, return_full_info=False, log_hash_sign_fails=True, signature=None, sender_address=None):  # pylint: disable=unused-argument
    class _VerifyData:
      pass

    data = _VerifyData()
    data.valid = self.valid_signature
    data.message = "ok" if self.valid_signature else "bad signature"
    return data

  def maybe_add_prefix(self, node_address):
    if node_address.startswith("0xai_"):
      return node_address
    return "0xai_" + node_address

  def maybe_remove_prefix(self, node_address):
    return node_address.removeprefix("0xai_")

  def encrypt_str(self, str_data, str_recipient):
    self.encrypt_calls.append((str_data, str_recipient))
    return "encrypted-secret-bundle"

  @staticmethod
  def is_valid_eth_address(address):
    return isinstance(address, str) and address.startswith("0x")

  def eth_verify_payload_signature(self, payload, **kwargs):  # pylint: disable=unused-argument
    if not self.wallet_signature_valid:
      return None
    return payload.get("EE_ETH_SENDER")

  def get_user_escrow_details(self, address):  # pylint: disable=unused-argument
    return {
      "isActive": True,
      "escrowOwner": self.escrow_owner,
      "permissions": self.escrow_permissions,
    }

  def get_job_details(self, job_id):  # pylint: disable=unused-argument
    return {"escrowOwner": self.escrow_owner}


class _FakeR1FS:

  def __init__(self, data):
    self.data = data

  def get_json(self, cid, show_logs=False, **kwargs):  # pylint: disable=unused-argument
    return self.data[cid]


class _DauthHarness(_DauthMixin, _DauthRevokedNodesMixin):
  pass


def _make_dauth_harness(
  *,
  dauth_oracle=True,
  protocol_oracles=None,
  valid_signature=True,
  wallet_signature_valid=True,
):
  plugin = _DauthHarness()
  plugin.const = _FakeConst
  plugin.bc = _FakeBC(
    dauth_oracle=dauth_oracle,
    protocol_oracles=protocol_oracles,
    valid_signature=valid_signature,
    wallet_signature_valid=wallet_signature_valid,
  )
  plugin.deepcopy = deepcopy
  plugin.json_dumps = json.dumps
  plugin.time = lambda: REQUEST_TIME
  plugin._chainstore = {}
  plugin._dauth_legacy_pipelines = {}
  plugin._r1fs_data = {}
  plugin.r1fs = _FakeR1FS(plugin._r1fs_data)
  plugin.evm_network = "devnet"
  plugin.cfg_auth_env_keys = []
  plugin.cfg_auth_node_env_keys = []
  plugin.cfg_auth_predefined_keys = {}
  plugin.cfg_supervisor_keys = [
    "EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER",
    "EE_NGROK_EDGE_LABEL_DAUTH_MANAGER",
    "EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER",
  ]
  plugin.cfg_dauth_oracle_only_supervisor_keys = [
    "EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER",
  ]
  plugin.cfg_comms_host_key = "EE_MQTT_HOST"
  plugin.cfg_comms_hosts_key = "EE_MQTT_HOSTS"
  plugin.cfg_comms_host_seed_key = "EE_MQTT_HOST_SEED"
  plugin.cfg_dauth_log_response = False
  plugin.cfg_dauth_verbose = False
  plugin.os_environ = {
    "EE_MQTT_HOST_SEED": "mqtt-a",
    "EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER": "cloudflare-secret",
    "EE_NGROK_EDGE_LABEL_DAUTH_MANAGER": "ngrok-label",
    "EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER": "deeploy-secret",
  }
  plugin.fetch_node_tags = lambda node_address_eth=None: {}
  plugin.get_request_client_ip = lambda: SOURCE_IP
  plugin.P = lambda *args, **kwargs: None
  plugin.Pd = lambda *args, **kwargs: None
  plugin._dauth_registry_internal_peers = ["node-oracle"]
  plugin.chainstore_hset = lambda hkey, key, value, **kwargs: plugin._chainstore.__setitem__(
    (hkey, str(key)),
    deepcopy(value),
  ) or True
  plugin.chainstore_hget = lambda hkey, key: plugin._chainstore.get((hkey, str(key)))
  plugin._load_dauth_revoked_nodes()
  return plugin


class DauthBrokerAllocationTests(unittest.TestCase):
  """Keep legacy primary allocation aligned with ordered failover candidates."""

  def test_response_rotates_all_brokers_with_the_legacy_primary(self):
    """Each request advances one place, without losing fallback hosts."""
    plugin = _make_dauth_harness()
    hosts = ["mqtt-a", "mqtt-b", "mqtt-c", "mqtt-d"]
    plugin.os_environ["EE_MQTT_HOST_SEED"] = " ".join(hosts)
    for index in range(5):
      data = plugin.fill_dauth_data({}, "ordinary-node")
      start = index % len(hosts)
      self.assertEqual(data["EE_MQTT_HOSTS"], hosts[start:] + hosts[:start])
      self.assertEqual(data["EE_MQTT_HOST"], hosts[start])
      self.assertNotIn("EE_MQTT_HOST_SEED", data)

  def test_seed_ignores_whitespace_and_duplicate_hosts(self):
    """Blank or duplicate entries must not become connection candidates."""
    plugin = _make_dauth_harness()
    plugin.os_environ["EE_MQTT_HOST_SEED"] = " mqtt-a  mqtt-b\tmqtt-a\nmqtt-c "
    self.assertEqual(plugin.get_comms_hosts(), ["mqtt-a", "mqtt-b", "mqtt-c"])
    self.assertEqual(plugin.get_comms_hosts(), ["mqtt-b", "mqtt-c", "mqtt-a"])

  def test_empty_or_missing_seed_uses_single_host(self):
    """Single-host deployments remain usable without a seed list."""
    for seed in (None, "", " \t\n"):
      with self.subTest(seed=seed):
        plugin = _make_dauth_harness()
        plugin.os_environ["EE_MQTT_HOST"] = "mqtt-fallback"
        plugin.os_environ.pop("EE_MQTT_HOST_SEED")
        if seed is not None:
          plugin.os_environ["EE_MQTT_HOST_SEED"] = seed
        data = plugin.fill_dauth_data({}, "ordinary-node")
        self.assertEqual(data["EE_MQTT_HOST"], "mqtt-fallback")
        self.assertEqual(data["EE_MQTT_HOSTS"], ["mqtt-fallback"])


class DauthRegistrySecretGatingTests(unittest.TestCase):

  def test_git_update_token_uses_the_optional_general_grant(self):
    """Grant an effective private update token to each eligible recipient class.

    Use the Edge defaults and exercise optional seed values and node-specific overrides.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> DauthRegistrySecretGatingTests().test_git_update_token_uses_the_optional_general_grant()
    """
    from constants import ADMIN_PIPELINE  # Exercise the shipped general grant, independently of plugin overrides.
    key = "EE_GITVER"
    seed_token, override_token = secrets.token_hex(16), secrets.token_hex(16)
    plugin = _make_dauth_harness()
    with patch.dict(plugin.const.ADMIN_PIPELINE, DAUTH_MANAGER=ADMIN_PIPELINE["DAUTH_MANAGER"]):
      for is_node, address in ((False, "sdk-client"), (True, "ordinary-node"), (True, "node-oracle")):
        with self.subTest(address=address):
          plugin.os_environ[key] = seed_token
          self.assertTrue(plugin.fill_dauth_data({}, address, is_node=is_node).get(key) == seed_token)
          for absent in (None, "", "   "):  # A signed grant without an effective token preserves local configuration.
            if absent is None:
              plugin.os_environ.pop(key)
            else:
              plugin.os_environ[key] = absent
            self.assertNotIn(key, plugin.fill_dauth_data({}, address, is_node=is_node))
      plugin.cfg_auth_predefined_keys[key] = override_token  # The configured override can itself supply the token.
      self.assertTrue(plugin.fill_dauth_data({}, "sdk-client").get(key) == override_token)
      plugin.fetch_node_tags = lambda **kwargs: {key: ""}  # The last applicable node override wins.
      self.assertNotIn(key, plugin.fill_dauth_data({}, "ordinary-node", is_node=True))

  def test_retired_settings_are_omitted_from_worker_and_supervisor_replies(self):
    """Exercise legacy configuration, predefined keys, and node tags.

    MQTT delivery and locally configured credentials remain available.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> DauthRegistrySecretGatingTests().test_retired_settings_are_omitted_from_worker_and_supervisor_replies()
    """
    # Set up a node that still has these locally provisioned credentials.
    plugin = _make_dauth_harness()
    # Cover MinIO configuration and the retired ngrok credential.
    retired = {"EE_NGROK_AUTH_TOKEN": "synthetic-ngrok",
               "EE_MINIO_SECRET_KEY": "synthetic-minio", "EE_MINIO_ENDPOINT": "example.test"}
    # A legacy configuration can supply any of these paths on an upgraded sender.
    plugin.os_environ.update(retired, EE_MQTT="synthetic-mqtt")
    plugin.cfg_auth_env_keys = ["EE_MQTT", "EE_MINIO_SECRET_KEY"]
    plugin.cfg_auth_node_env_keys = ["EE_MINIO_ENDPOINT"]
    plugin.cfg_auth_predefined_keys = {"EE_MINIO_SECRET_KEY": "synthetic-override"}
    plugin.cfg_supervisor_keys += ["EE_NGROK_AUTH_TOKEN"]
    plugin.fetch_node_tags = lambda **_kwargs: {"EE_NGROK_AUTH_TOKEN": "synthetic-tag"}

    for address in ("ordinary-node", "node-oracle"):
      with self.subTest(address=address):
        # Prepopulated data is filtered too, before the reply leaves the node.
        data = plugin.fill_dauth_data(dict(retired), address, is_node=True, sender_eth_address="0xDAUTH")
        self.assertTrue(retired.keys().isdisjoint(data.keys()))
        self.assertEqual(data["EE_MQTT"], "synthetic-mqtt")
    # Filtering the reply must preserve the credentials for their existing node-local readers.
    self.assertEqual({key: plugin.os_environ[key] for key in retired}, retired)

  def test_supervisor_keys_are_sent_to_protocol_oracles_registered_for_dauth(self):
    plugin = _make_dauth_harness(dauth_oracle=True)

    data = plugin.fill_dauth_data(
      dauth_data={},
      requester_node_address="node-oracle",
      is_node=True,
      sender_eth_address="0xDAUTH",
    )

    self.assertTrue(data["EE_SUPERVISOR"])
    self.assertEqual(data["EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER"], "cloudflare-secret")
    self.assertEqual(data["EE_NGROK_EDGE_LABEL_DAUTH_MANAGER"], "ngrok-label")
    self.assertEqual(data["EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER"], "deeploy-secret")

  def test_only_dauth_token_is_omitted_for_protocol_oracles_not_registered_for_dauth(self):
    plugin = _make_dauth_harness(dauth_oracle=False)

    data = plugin.fill_dauth_data(
      dauth_data={},
      requester_node_address="node-oracle",
      is_node=True,
      sender_eth_address="0xOTHER",
    )

    self.assertTrue(data["EE_SUPERVISOR"])
    self.assertNotIn("EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER", data)
    self.assertEqual(data["EE_NGROK_EDGE_LABEL_DAUTH_MANAGER"], "ngrok-label")
    self.assertEqual(data["EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER"], "deeploy-secret")

  def test_supervisor_keys_still_require_protocol_oracle_membership(self):
    plugin = _make_dauth_harness(dauth_oracle=True, protocol_oracles=["node-other"])

    data = plugin.fill_dauth_data(
      dauth_data={},
      requester_node_address="node-oracle",
      is_node=True,
      sender_eth_address="0xDAUTH",
    )

    self.assertFalse(data["EE_SUPERVISOR"])
    self.assertNotIn("EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER", data)
    self.assertNotIn("EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER", data)

  def test_supervisor_role_comes_from_chain_even_before_first_heartbeat(self):
    # A freshly keyed oracle is on-chain but unknown to the heartbeat-derived
    # eth->node map, so get_oracles() cannot convert it yet.
    plugin = _make_dauth_harness(dauth_oracle=True)
    plugin.bc.get_oracles = lambda include_eth_addrs=False: ([], [], [])

    data = plugin.fill_dauth_data(
      dauth_data={},
      requester_node_address="node-oracle",
      is_node=True,
      sender_eth_address="0xORACLE",
    )

    self.assertTrue(data["EE_SUPERVISOR"])

  def test_supervisor_role_fails_closed_when_chain_oracles_are_unavailable(self):
    plugin = _make_dauth_harness(dauth_oracle=True)
    plugin.bc.get_eth_oracles = lambda: []

    data = plugin.fill_dauth_data(
      dauth_data={},
      requester_node_address="node-oracle",
      is_node=True,
      sender_eth_address="0xORACLE",
    )

    self.assertFalse(data["EE_SUPERVISOR"])
    self.assertNotIn("EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER", data)

  def test_dauth_token_fails_closed_when_dauth_registry_check_fails(self):
    plugin = _make_dauth_harness(dauth_oracle=RuntimeError("registry unavailable"))

    data = plugin.fill_dauth_data(
      dauth_data={},
      requester_node_address="node-oracle",
      is_node=True,
      sender_eth_address="0xDAUTH",
    )

    self.assertTrue(data["EE_SUPERVISOR"])
    self.assertNotIn("EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER", data)
    self.assertEqual(data["EE_NGROK_EDGE_LABEL_DAUTH_MANAGER"], "ngrok-label")
    self.assertEqual(data["EE_CLOUDFLARE_TOKEN_DEEPLOY_MANAGER"], "deeploy-secret")


class DauthJobSecretEndpointTests(unittest.TestCase):

  def _prepare_reveal(self, wallet_sender="0xOWNER"):
    plugin = _make_dauth_harness()
    bundle = {
      "job_id": "7",
      "pipeline_cid": "cid-7",
      "job_secrets": {"PLUGINS": [{"INSTANCES": [{"ENV": {"TOKEN": "secret"}}]}]},
    }
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = bundle
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "cid-7"
    plugin._r1fs_data["cid-7"] = {
      "OWNER": "0xOWNER",
      "DEEPLOY_SPECS": {"current_target_nodes": ["node-runner"]},
    }
    wallet_request = {
      "action": DAUTH_SECRET_REVEAL_ACTION,
      "job_id": "7",
      "nonce": REQUEST_NONCE,
      "EE_ETH_SENDER": wallet_sender,
      "EE_ETH_SIGN": "wallet-signature",
    }
    body = {
      "EE_SENDER": "node-oracle",
      "EE_ETH_SENDER": "0xORACLE",
      "EE_SIGN": "relay-signature",
      "nonce": REQUEST_NONCE,
      "wallet_request": wallet_request,
    }
    return plugin, body, bundle

  def test_existing_secret_endpoints_work_through_core_blockchain_wrapper(self):
    from naeural_core.utils.plugins_base.bc_wrapper import BCWrapper
    from unittest.mock import Mock

    for operation in ("add", "get", "reveal"):
      with self.subTest(operation=operation):
        plugin, body, bundle = self._prepare_reveal()
        engine = plugin.bc
        engine.verify = Mock(wraps=engine.verify)
        engine.web3_get_oracles = engine.get_eth_oracles
        engine.web3_get_user_escrow_details = engine.get_user_escrow_details
        engine.web3_get_job_details = engine.get_job_details
        engine._add_prefix = engine.maybe_add_prefix
        engine.encrypt = lambda plaintext, receiver_address: engine.encrypt_str(plaintext, receiver_address)
        plugin.bc = BCWrapper(engine, owner=plugin)
        body["job_id"] = "7"
        if operation == "add":
          body["job_secrets"] = bundle["job_secrets"]
          result = plugin.process_dauth_add_secrets_request(body)
        elif operation == "get":
          body.update(EE_SENDER="node-runner", EE_ETH_SENDER="0xRUNNER")
          plugin.chainstore_hsync = Mock(side_effect=AssertionError("Secret requests must use local replicas"))
          plugin._r1fs_data["cid-7"]["DEEPLOY_SPECS"]["job_id"] = "7"
          result = plugin.process_dauth_get_secret_request(body)
          plugin.chainstore_hsync.assert_not_called()
        else:
          result = plugin.process_dauth_reveal_secret_request(body)
        self.assertEqual(result["status"], "success")
        self.assertTrue(engine.verify.call_args.kwargs["log_hash_sign_fails"])

  def test_reveal_secrets_allows_escrow_owner_and_encrypts_for_relay_oracle(self):
    plugin, body, bundle = self._prepare_reveal()

    response = plugin.process_dauth_reveal_secret_request(body)

    self.assertEqual(response["status"], "success")
    self.assertEqual(response["job_id"], "7")
    self.assertNotIn("pipeline_cid", response)
    self.assertNotIn("job_secrets", response)
    self.assertEqual(plugin.bc.encrypt_calls, [(json.dumps(bundle), "node-oracle")])

  def test_reveal_secrets_allows_delegate_with_view_secrets_permission(self):
    plugin, body, _ = self._prepare_reveal(wallet_sender="0xDELEGATE")
    plugin.bc.escrow_permissions = DAUTH_VIEW_SECRETS_PERMISSION

    response = plugin.process_dauth_reveal_secret_request(body)

    self.assertEqual(response["status"], "success")

  def test_reveal_secrets_rejects_delegate_without_view_secrets_permission(self):
    plugin, body, _ = self._prepare_reveal(wallet_sender="0xDELEGATE")
    plugin.bc.escrow_permissions = 1 << 0

    with self.assertRaisesRegex(ValueError, "lacks view-secrets permission"):
      plugin.process_dauth_reveal_secret_request(body)

  def test_reveal_secrets_rejects_invalid_wallet_signature(self):
    plugin, body, _ = self._prepare_reveal()
    plugin.bc.wallet_signature_valid = False

    with self.assertRaisesRegex(ValueError, "signature is invalid"):
      plugin.process_dauth_reveal_secret_request(body)

  def test_reveal_secrets_rejects_non_oracle_relay(self):
    plugin, body, _ = self._prepare_reveal()
    body["EE_SENDER"] = "node-other"
    body["EE_ETH_SENDER"] = "0xOTHER"

    with self.assertRaisesRegex(ValueError, "not an oracle"):
      plugin.process_dauth_reveal_secret_request(body)

  def test_secret_request_nonce_accepts_only_last_120_seconds(self):
    plugin = _make_dauth_harness()

    self.assertEqual(
      plugin._validate_dauth_secret_request_nonce({"nonce": REQUEST_NONCE}),
      REQUEST_NONCE,
    )
    boundary_nonce = hex(int((REQUEST_TIME - 120) * 1000))
    self.assertEqual(
      plugin._validate_dauth_secret_request_nonce({"nonce": boundary_nonce}),
      boundary_nonce,
    )

    invalid_nonces = (
      ({}, "required"),
      ({"nonce": "not-hex"}, "invalid"),
      ({"nonce": hex(int((REQUEST_TIME + 1) * 1000))}, "future"),
      ({"nonce": hex(int((REQUEST_TIME - 121) * 1000))}, "expired"),
    )
    for body, message in invalid_nonces:
      with self.subTest(body=body):
        with self.assertRaisesRegex(ValueError, message):
          plugin._validate_dauth_secret_request_nonce(body)

  def test_add_secrets_allows_protocol_oracle_and_overwrites_bundle(self):
    plugin = _make_dauth_harness(protocol_oracles=["node-oracle"])
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = {
      "job_id": "7",
      "old": True,
    }
    body = {
      "EE_SENDER": "node-oracle",
      "EE_ETH_SENDER": "0xORACLE",
      "nonce": REQUEST_NONCE,
      "job_id": 7,
      "job_secrets": {
        "plugins": {
          "CONTAINER_APP_RUNNER": [{
            "instance_conf": {
              "ENV": {
                "API_KEY": "secret",
              },
            },
          }],
        },
      },
    }
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "cid-7"

    response = plugin.process_dauth_add_secrets_request(body)

    self.assertEqual(response["status"], "success")
    self.assertEqual(response["job_id"], "7")
    self.assertEqual(response["nonce"], REQUEST_NONCE)
    self.assertEqual(
      plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")],
      {
        "job_id": "7",
        "job_secrets": body["job_secrets"],
        "pipeline_cid": "cid-7",
      },
    )

  def test_add_secrets_rejects_non_oracle_writer(self):
    plugin = _make_dauth_harness(protocol_oracles=["node-oracle"])
    body = {
      "EE_SENDER": "node-runner",
      "EE_ETH_SENDER": "0xRUNNER",
      "nonce": REQUEST_NONCE,
      "job_id": "7",
      "job_secrets": {"plugins": {}},
    }

    with self.assertRaisesRegex(ValueError, "not an oracle"):
      plugin.process_dauth_add_secrets_request(body)

    self.assertNotIn((DAUTH_JOB_SECRETS_CSTORE_HKEY, "7"), plugin._chainstore)

  def test_add_secrets_rejects_expired_nonce_before_write(self):
    plugin = _make_dauth_harness()
    body = {
      "EE_SENDER": "node-oracle",
      "EE_ETH_SENDER": "0xORACLE",
      "nonce": hex(int((REQUEST_TIME - 121) * 1000)),
      "job_id": "7",
      "job_secrets": {"plugins": {}},
    }

    with self.assertRaisesRegex(ValueError, "nonce is expired"):
      plugin.process_dauth_add_secrets_request(body)

    self.assertNotIn((DAUTH_JOB_SECRETS_CSTORE_HKEY, "7"), plugin._chainstore)

  def test_add_secrets_rejects_invalid_signature(self):
    plugin = _make_dauth_harness(valid_signature=False)
    body = {
      "EE_SENDER": "node-oracle",
      "EE_ETH_SENDER": "0xORACLE",
      "nonce": REQUEST_NONCE,
      "job_id": "7",
      "job_secrets": {"plugins": {}},
    }

    with self.assertRaisesRegex(ValueError, "Invalid request signature"):
      plugin.process_dauth_add_secrets_request(body)

    self.assertNotIn((DAUTH_JOB_SECRETS_CSTORE_HKEY, "7"), plugin._chainstore)

  def test_add_secrets_rejects_legacy_plugin_secrets_shape(self):
    plugin = _make_dauth_harness()
    body = {
      "EE_SENDER": "node-oracle",
      "EE_ETH_SENDER": "0xORACLE",
      "nonce": REQUEST_NONCE,
      "job_id": "7",
      "plugin_secrets": {"plugins": {}},
    }

    with self.assertRaisesRegex(ValueError, "job_secrets must be a dictionary"):
      plugin.process_dauth_add_secrets_request(body)

    self.assertNotIn((DAUTH_JOB_SECRETS_CSTORE_HKEY, "7"), plugin._chainstore)

  def _revision_request(self, **overrides):
    return {
      "EE_SENDER": "node-runner",
      "EE_ETH_SENDER": "0xRUNNER",
      "nonce": REQUEST_NONCE,
      "job_id": "7",
      "revision": "op:deploy",
      **overrides,
    }

  def _revision_plugin(self):
    plugin = _make_dauth_harness()
    plugin._chainstore[(DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, "7|op:deploy")] = {
      "job_id": "7",
      "revision": "op:deploy",
      "job_secrets": {"ENV": {"TOKEN": "secret"}},
      "pipeline_cid": "cid-7",
      "pipelines": {"node-runner": {"NAME": "app"}},
    }
    plugin._dauth_registry_internal_peers = ["node-oracle"]
    from unittest.mock import Mock
    plugin.chainstore_hsync = Mock(side_effect=AssertionError("Secret requests must use local replicas"))
    return plugin

  def test_get_secrets_uses_exact_revision_plan_without_current_metadata(self):
    plugin = self._revision_plugin()
    response = plugin.process_dauth_get_secret_request(self._revision_request())
    self.assertEqual(response["status"], "success")
    self.assertEqual(response["revision"], "op:deploy")
    self.assertEqual(response["nonce"], REQUEST_NONCE)
    encrypted_bundle = json.loads(plugin.bc.encrypt_calls[-1][0])
    self.assertEqual(encrypted_bundle["revision"], "op:deploy")
    self.assertEqual(encrypted_bundle["job_secrets"]["ENV"]["TOKEN"], "secret")
    self.assertNotIn("pipelines", encrypted_bundle)
    self.assertIn("pipelines", plugin._chainstore[(DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, "7|op:deploy")])
    plugin.chainstore_hsync.assert_not_called()

  def test_get_secrets_rejects_missing_revision_without_legacy_fallback(self):
    plugin = self._revision_plugin()
    for revision in (None, "", " ", 1, True):
      with self.subTest(revision=revision):
        with self.assertRaisesRegex(ValueError, "Secret revision is required"):
          plugin.process_dauth_get_secret_request(self._revision_request(revision=revision))
    self.assertEqual(plugin.bc.encrypt_calls, [])

  def test_get_secrets_rejects_wrong_revision_and_stored_identity(self):
    plugin = self._revision_plugin()
    with self.assertRaisesRegex(RuntimeError, "No dAuth secret bundle"):
      plugin.process_dauth_get_secret_request(self._revision_request(revision="op:other"))
    for field, value in (("revision", "op:restore"), ("job_id", "8")):
      plugin = self._revision_plugin()
      plugin._chainstore[(DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, "7|op:deploy")][field] = value
      with self.assertRaisesRegex(ValueError, "identity mismatch"):
        plugin.process_dauth_get_secret_request(self._revision_request())
      self.assertEqual(plugin.bc.encrypt_calls, [])

  def test_get_secrets_rejects_node_outside_revision_even_if_current_runner(self):
    plugin = self._revision_plugin()
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "current-cid"
    plugin._r1fs_data["current-cid"] = {
      "DEEPLOY_SPECS": {"current_target_nodes": ["node-other"]},
    }
    with self.assertRaisesRegex(ValueError, "not authorized"):
      plugin.process_dauth_get_secret_request(self._revision_request(
        EE_SENDER="node-other", EE_ETH_SENDER="0xOTHER",
      ))
    self.assertEqual(plugin.bc.encrypt_calls, [])

  def test_get_secrets_preserves_signature_and_nonce_checks(self):
    plugin = self._revision_plugin()
    plugin.bc.valid_signature = False
    with self.assertRaisesRegex(ValueError, "Invalid request signature"):
      plugin.process_dauth_get_secret_request(self._revision_request())
    plugin.bc.valid_signature = True
    with self.assertRaisesRegex(ValueError, "expired"):
      plugin.process_dauth_get_secret_request(self._revision_request(nonce=hex((REQUEST_TIME - 121) * 1000)))
    self.assertEqual(plugin.bc.encrypt_calls, [])

  def test_get_secrets_missing_local_revision_is_retryable_without_peer_repair(self):
    plugin = self._revision_plugin()
    key = (DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, "7|op:deploy")
    plugin._chainstore.pop(key)
    with self.assertRaisesRegex(RuntimeError, "No dAuth secret bundle"):
      plugin.process_dauth_get_secret_request(self._revision_request())
    plugin.chainstore_hsync.assert_not_called()
    self.assertEqual(plugin.bc.encrypt_calls, [])

  def test_get_secrets_revocation_marker_rejects_stale_original_bundle(self):
    plugin = self._revision_plugin()
    plugin._chainstore[(DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, "7|op:deploy|revoked")] = True
    with self.assertRaisesRegex(ValueError, "revoked"):
      plugin.process_dauth_get_secret_request(self._revision_request())
    self.assertEqual(plugin.bc.encrypt_calls, [])
    plugin.chainstore_hsync.assert_not_called()

  def test_get_secrets_cached_revision_does_not_require_peer_synchronization(self):
    plugin = self._revision_plugin()
    plugin.chainstore_hsync.side_effect = RuntimeError("Peers are unavailable")
    self.assertEqual(plugin.process_dauth_get_secret_request(self._revision_request())["status"], "success")
    plugin.chainstore_hsync.assert_not_called()

  def test_get_secrets_rejects_revoked_primary(self):
    plugin = self._revision_plugin()
    plugin._chainstore[(DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, "7|op:deploy")] = {
      "job_id": "7", "revision": "op:deploy", "revoked": True,
    }
    with self.assertRaisesRegex(ValueError, "revoked"):
      plugin.process_dauth_get_secret_request(self._revision_request())
    self.assertEqual(plugin.bc.encrypt_calls, [])
    plugin.chainstore_hsync.assert_not_called()

  def test_current_reveal_resolves_versioned_pointer_and_rejects_deleted_generation(self):
    plugin = _make_dauth_harness()
    pipeline = {"DEEPLOY_SPECS": {"current_target_nodes": ["node-runner"]}}
    bundle = {"job_id": "7", "pipeline_cid": "cid-active", "job_secrets": {"token": "protected"}, "deployment_revision": 8}
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = bundle
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = {"revision": 8, "pipeline_cid": "cid-active", "deleted": False}
    plugin._r1fs_data["cid-active"] = pipeline
    self.assertEqual(plugin._load_dauth_job_pipeline_record("7"), ("cid-active", pipeline))
    self.assertEqual(plugin._load_current_dauth_secret_bundle("7", "cid-active", pipeline), bundle)
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = {"revision": 9, "pipeline_cid": None, "deleted": True}
    self.assertEqual(plugin._load_dauth_job_pipeline_record("7"), (None, None))
    with self.assertRaisesRegex(ValueError, "generation changed"):
      plugin._load_current_dauth_secret_bundle("7", "cid-active", pipeline)

  def test_current_reveal_bundle_rejects_bundle_bound_to_another_pipeline_generation(self):
    plugin = _make_dauth_harness()
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = {
      "job_id": "7",
      "pipeline_cid": "cid-old",
      "job_secrets": {"plugins": {}},
    }
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "cid-new"
    plugin._r1fs_data["cid-new"] = {
      "DEEPLOY_SPECS": {"current_target_nodes": ["node-runner"]},
    }

    with self.assertRaisesRegex(ValueError, "generation mismatch"):
      plugin._load_current_dauth_secret_bundle("7", "cid-new", plugin._r1fs_data["cid-new"])
  def test_current_reveal_bundle_safely_binds_complete_legacy_bundle(self):
    plugin = _make_dauth_harness()
    legacy_bundle = {
      "job_id": "7",
      "job_secrets": {
        "PLUGINS": [{"INSTANCES": [{"ENV": {
          "TOKEN": "secret",
          "REMOVED_TOKEN": "must-not-return",
        }}]}],
        "REMOVED_SECTION": {"PASSWORD": "must-not-return"},
      },
    }
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = legacy_bundle
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "cid-7"
    plugin._r1fs_data["cid-7"] = {
      "PLUGINS": [{
        "INSTANCES": [{"ENV": {"TOKEN": dAuth.DAUTH_SECRET_PLACEHOLDER}}],
      }],
      "DEEPLOY_SPECS": {"current_target_nodes": ["node-runner"]},
    }

    response = plugin._load_current_dauth_secret_bundle("7", "cid-7", plugin._r1fs_data["cid-7"])

    encrypted_bundle = response
    self.assertEqual(encrypted_bundle["pipeline_cid"], "cid-7")
    migrated_job_secrets = encrypted_bundle["job_secrets"]
    self.assertEqual(
      migrated_job_secrets,
      {"PLUGINS": [{"INSTANCES": [{"ENV": {"TOKEN": "secret"}}]}]},
    )
    self.assertEqual(
      plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")]["pipeline_cid"],
      "cid-7",
    )
  def test_current_reveal_bundle_rejects_incomplete_legacy_bundle(self):
    plugin = _make_dauth_harness()
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = {
      "job_id": "7",
      "job_secrets": {"PLUGINS": [{"INSTANCES": [{"ENV": {}}]}]},
    }
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "cid-7"
    plugin._r1fs_data["cid-7"] = {
      "PLUGINS": [{
        "INSTANCES": [{"ENV": {"TOKEN": dAuth.DAUTH_SECRET_PLACEHOLDER}}],
      }],
      "DEEPLOY_SPECS": {"current_target_nodes": ["node-runner"]},
    }

    with self.assertRaisesRegex(ValueError, "incomplete"):
      plugin._load_current_dauth_secret_bundle("7", "cid-7", plugin._r1fs_data["cid-7"])
  def test_current_reveal_bundle_does_not_bind_legacy_bundle_without_current_placeholders(self):
    plugin = _make_dauth_harness()
    plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")] = {
      "job_id": "7",
      "job_secrets": {"PLUGINS": [{"INSTANCES": [{"ENV": {
        "REMOVED_TOKEN": "must-not-return",
      }}]}]},
    }
    plugin._chainstore[(DEEPLOY_JOBS_CSTORE_HKEY, "7")] = "cid-7"
    plugin._r1fs_data["cid-7"] = {
      "PLUGINS": [{"INSTANCES": [{"ENV": {"PUBLIC": "value"}}]}],
      "DEEPLOY_SPECS": {"current_target_nodes": ["node-runner"]},
    }

    with self.assertRaisesRegex(ValueError, "incomplete"):
      plugin._load_current_dauth_secret_bundle("7", "cid-7", plugin._r1fs_data["cid-7"])

    self.assertNotIn(
      "pipeline_cid",
      plugin._chainstore[(DAUTH_JOB_SECRETS_CSTORE_HKEY, "7")],
    )


class DauthServerRegistryGateTests(unittest.TestCase):

  def _make_manager(self, *, dauth_oracle):
    class _ManagerBC:
      def __init__(self, result):
        self.result = result
        self.calls = 0

      def get_eth_dauth_oracles(self):
        self.calls += 1
        if isinstance(self.result, Exception):
          raise self.result
        if isinstance(self.result, list):
          return self.result
        return ["0xNODE", "0xPEER"] if self.result else ["0xPEER"]

      def eth_addr_to_internal_addr(self, eth_address):
        return {
          "0xnode": "node-address",
          "0xpeer": "peer-address",
          "0xnew": "new-peer-address",
        }.get(eth_address.lower())

    plugin = DauthManagerPlugin.__new__(DauthManagerPlugin)
    plugin.bc = _ManagerBC(dauth_oracle)
    plugin.os_environ = {}
    plugin.evm_network = "devnet"
    plugin._dauth_server_enabled = None
    plugin._dauth_server_enabled_message = None
    plugin._dauth_web_app_initialized = False
    plugin._dauth_pause_teardown_succeeded = True
    plugin._base_init_calls = 0
    plugin._lifecycle_events = []
    plugin._messages = []
    plugin._now = 100.0
    plugin.P = lambda msg, *args, **kwargs: plugin._messages.append(msg)
    plugin.time = lambda: plugin._now
    plugin.sleep = lambda seconds: setattr(plugin, "_now", plugin._now + seconds)
    plugin.cfg_auth_env_keys = []
    plugin.cfg_auth_predefined_keys = {}
    plugin._init_request_tracking = lambda: None
    plugin.bc.address = "node-address"
    plugin.bc.eth_address = "0xNODE"
    plugin._dauth_registry_eth_oracles = None
    plugin._dauth_registry_internal_peers = None
    plugin._last_dauth_registry_refresh = None
    plugin._dauth_registry_refresh_failed = False
    plugin._last_dauth_job_secrets_hsync = None
    plugin.cfg_dauth_job_secrets_hsync_interval = 10 * 60
    plugin.cfg_dauth_registry_refresh_interval = 60 * 60
    plugin.cfg_dauth_registry_refresh_retry_interval = 60
    plugin._is_plugin_ready = None
    plugin._hsync_calls = []
    plugin.chainstore_hsync = lambda **kwargs: plugin._hsync_calls.append(kwargs) or {
      "hkey": kwargs["hkey"],
    }
    plugin._DauthManagerPlugin__get_response = lambda data: data
    return plugin

  def test_reconciliation_endpoint_gates_registry_and_masks_secret_errors(self):
    for enabled in (False, True):
      with self.subTest(enabled=enabled):
        plugin = self._make_manager(dauth_oracle=enabled)
        plugin._refresh_dauth_registry(force=True)
        calls = []
        def reconcile(body):
          calls.append(body)
          raise ValueError("credential-in-dependency-error")
        plugin.process_dauth_reconcile_secrets_request = reconcile
        response = plugin.reconcile_job_secrets({"nonce": REQUEST_NONCE})
        self.assertEqual(len(calls), int(enabled))
        self.assertEqual(response["nonce"], REQUEST_NONCE)
        self.assertIn("error", response)
        self.assertNotIn("credential-in-dependency-error", str(response) + str(plugin._messages))
        if enabled:
          self.assertIn(f"failed for request from {SOURCE_IP}", plugin._messages[-1])
          # The log names the type of the error and the function that raised it, never its text.
          self.assertIn("ValueError in reconcile_job_secrets > reconcile", plugin._messages[-1])

  def test_secret_endpoint_errors_echo_request_nonce(self):
    """A failing secrets endpoint answers with the request's nonce and the error text, and logs one line per failure."""
    plugin = self._make_manager(dauth_oracle=True)
    plugin._dauth_server_enabled = True
    # Each of the three request handlers fails with a text of its own.
    plugin.process_dauth_add_secrets_request = lambda body: (_ for _ in ()).throw(
      ValueError("add failed")
    )
    plugin.process_dauth_get_secret_request = lambda body: (_ for _ in ()).throw(
      ValueError("get failed")
    )
    plugin.process_dauth_reveal_secret_request = lambda body: (_ for _ in ()).throw(
      ValueError("reveal failed")
    )
    # A body with a nonce and nothing else: it names no sender and no job.
    body = {"nonce": REQUEST_NONCE}

    add_response = plugin.add_secrets(body)
    get_response = plugin.get_secrets(body)
    reveal_response = plugin.reveal_job_secrets(body)

    self.assertEqual(add_response["nonce"], REQUEST_NONCE)
    self.assertEqual(add_response["error"], "add failed")
    self.assertEqual(get_response["nonce"], REQUEST_NONCE)
    self.assertEqual(get_response["error"], "get failed")
    self.assertEqual(reveal_response["nonce"], REQUEST_NONCE)
    self.assertEqual(reveal_response["error"], "reveal failed")
    self.assertEqual(plugin._messages[-3:], [
      f"Error processing add_secrets request from {SOURCE_IP}: add failed",
      # The get_secrets line also says which sender and job the request names: none here.
      f"Error processing get_secrets request from {SOURCE_IP} (sender None ETH None job None): get failed",
      f"Error processing reveal_job_secrets request from {SOURCE_IP}: reveal failed",
    ])

  def test_get_secrets_signed_errors_distinguish_retryability(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    for error, retryable in ((ValueError("revoked"), False), (RuntimeError("sync unavailable"), True)):
      def fail(body):
        raise error
      plugin.process_dauth_get_secret_request = fail
      response = plugin.get_secrets({"nonce": REQUEST_NONCE})
      self.assertEqual(response["nonce"], REQUEST_NONCE)
      self.assertIs(response["retryable"], retryable)

  def test_predefined_credential_values_stay_out_of_startup_logs(self):
    """Report the names of configured overrides during dAuth startup.

    Check that a private update credential cannot appear in the plugin's log.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_predefined_credential_values_stay_out_of_startup_logs()  # doctest: +SKIP
    """
    plugin = self._make_manager(dauth_oracle=True)
    marker = secrets.token_hex(16)  # A local predefined update credential is never a startup diagnostic.
    plugin.cfg_auth_predefined_keys["EE_GITVER"] = marker
    plugin.on_init()
    self.assertTrue(any("EE_GITVER" in msg for msg in plugin._messages))
    self.assertFalse(any(marker in msg for msg in plugin._messages))

  def test_registry_lookup_is_cached_between_hourly_lifecycle_refreshes(self):
    plugin = self._make_manager(dauth_oracle=True)

    plugin.on_init()

    self.assertFalse(plugin.should_pause())
    self.assertFalse(plugin.should_pause())
    self.assertTrue(plugin.should_resume())
    self.assertTrue(plugin.should_resume())
    self.assertTrue(plugin._check_dauth_server_enabled_on_start())  # pylint: disable=protected-access
    self.assertEqual(plugin.bc.calls, 1)
    self.assertEqual(plugin._base_init_calls, 1)
    self.assertEqual(plugin._lifecycle_events, ["base_init"])
    self.assertEqual(
      plugin._dauth_registry_internal_peers,
      ["node-address", "peer-address"],
    )

    plugin._now += (60 * 60) - 1
    self.assertFalse(plugin.should_pause())
    self.assertEqual(plugin.bc.calls, 1)

    plugin._now += 1
    self.assertFalse(plugin.should_pause())
    self.assertEqual(plugin.bc.calls, 2)

  def test_secret_hsync_runs_at_startup_and_every_ten_minutes_on_cached_peers(self):
    plugin = self._make_manager(dauth_oracle=True)

    plugin.on_init()
    plugin.process()
    plugin._now += (10 * 60) - 1
    plugin.process()
    plugin._now += 1
    plugin.process()

    self.assertEqual(plugin.bc.calls, 1)
    self.assertEqual(len(plugin._hsync_calls), 4)
    for call in plugin._hsync_calls:
      self.assertIn(call["hkey"], (DAUTH_JOB_SECRETS_CSTORE_HKEY, DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY))
      self.assertEqual(call["extra_peers"], ["node-address", "peer-address"])
      self.assertFalse(call["include_default_peers"])
      self.assertFalse(call["include_configured_peers"])

  def test_secret_hsync_failure_waits_until_next_interval(self):
    plugin = self._make_manager(dauth_oracle=True)
    attempts = []

    def fail_hsync(**kwargs):
      attempts.append(kwargs)
      raise ValueError("sync unavailable")

    plugin.chainstore_hsync = fail_hsync
    plugin.on_init()
    plugin.process()
    plugin._now += 10 * 60
    plugin.process()

    self.assertEqual(len(attempts), 4)
    self.assertTrue(any("sync unavailable" in message for message in plugin._messages))

  def test_false_startup_lookup_fails_closed_and_tears_down_fastapi(self):
    plugin = self._make_manager(dauth_oracle=False)

    plugin.on_init()

    self.assertTrue(plugin.should_pause())
    self.assertFalse(plugin.should_resume())
    self.assertEqual(plugin.bc.calls, 1)
    self.assertEqual(plugin._hsync_calls, [])
    self.assertTrue(plugin._stop_request_monitor.is_set())
    self.assertFalse(plugin._request_monitor_thread.is_alive())
    self.assertEqual(plugin.start_commands_started, [False, False])
    self.assertEqual(plugin.start_commands_finished, [False, False])
    self.assertEqual(plugin.start_commands_processes, [None, None])
    self.assertEqual(plugin.start_commands_start_time, [None, None])
    self.assertEqual(list(plugin._incoming_requests), [])
    self.assertEqual(list(plugin.postponed_requests), [])
    self.assertTrue(plugin._server_queue.empty())
    self.assertEqual(
      plugin._lifecycle_events,
      [
        "base_init",
        "stop_commands",
        "stop_log_readers",
        "stop_tunnel",
        "reset_tunnel",
      ],
    )

  def test_startup_lookup_error_fails_closed_and_retries_after_one_minute(self):
    plugin = self._make_manager(dauth_oracle=RuntimeError("registry unavailable"))

    plugin.on_init()

    self.assertTrue(plugin.should_pause())
    self.assertFalse(plugin.should_resume())
    self.assertTrue(plugin.should_pause())
    self.assertEqual(plugin.bc.calls, 1)
    self.assertEqual(plugin._dauth_server_enabled_message, "registry unavailable")
    self.assertTrue(plugin._dauth_pause_teardown_succeeded)

    plugin._now += 59
    self.assertTrue(plugin.should_pause())
    self.assertEqual(plugin.bc.calls, 1)

    plugin._now += 1
    self.assertTrue(plugin.should_pause())
    self.assertEqual(plugin.bc.calls, 2)

  def test_hourly_refresh_revokes_server_and_secret_replication(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    plugin.bc.result = False

    plugin._now += (60 * 60) - 1
    self.assertFalse(plugin.should_pause())
    self.assertEqual(plugin.bc.calls, 1)

    plugin._now += 1
    self.assertTrue(plugin.should_pause())
    plugin.on_pause()
    self.assertEqual(plugin.bc.calls, 2)
    self.assertIsNone(plugin._dauth_registry_eth_oracles)
    self.assertIsNone(plugin._dauth_registry_internal_peers)
    self.assertTrue(plugin._stop_request_monitor.is_set())
    self.assertEqual(plugin.start_commands_processes, [None, None])

    hsync_calls = len(plugin._hsync_calls)
    plugin._now += 10 * 60
    plugin.process()
    self.assertEqual(len(plugin._hsync_calls), hsync_calls)

  def test_hourly_refresh_replaces_removed_replication_peers(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    plugin.bc.result = ["0xNODE", "0xNEW"]

    plugin._now += 60 * 60
    self.assertFalse(plugin.should_pause())

    self.assertEqual(plugin.bc.calls, 2)
    self.assertEqual(plugin._dauth_registry_eth_oracles, ["0xNODE", "0xNEW"])
    self.assertEqual(
      plugin._dauth_registry_internal_peers,
      ["node-address", "new-peer-address"],
    )
    plugin.process()
    self.assertEqual(
      plugin._hsync_calls[-1]["extra_peers"],
      ["node-address", "new-peer-address"],
    )

  def test_hourly_refresh_allows_newly_registered_server_to_resume(self):
    plugin = self._make_manager(dauth_oracle=False)
    plugin.on_init()
    plugin.bc.result = True

    plugin._now += 60 * 60
    self.assertTrue(plugin.should_resume())

    self.assertEqual(plugin.bc.calls, 2)
    self.assertEqual(
      plugin._dauth_registry_internal_peers,
      ["node-address", "peer-address"],
    )

  def test_hourly_refresh_error_revokes_server_and_clears_peers(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    plugin.bc.result = RuntimeError("registry unavailable")

    plugin._now += 60 * 60
    self.assertTrue(plugin.should_pause())

    self.assertEqual(plugin.bc.calls, 2)
    self.assertEqual(plugin._dauth_server_enabled_message, "registry unavailable")
    self.assertIsNone(plugin._dauth_registry_eth_oracles)
    self.assertIsNone(plugin._dauth_registry_internal_peers)

    plugin.bc.result = True
    plugin._now += 59
    self.assertFalse(plugin.should_resume())
    self.assertEqual(plugin.bc.calls, 2)

    plugin._now += 1
    self.assertTrue(plugin.should_resume())
    self.assertEqual(plugin.bc.calls, 3)

  def test_a_slow_failed_registry_read_is_tried_again_once_the_sdk_reads_the_registry_again(self):
    """A refresh whose read hangs 20.5 s and fails pauses the server and is tried again three times that time after
    the read ended (61.5 s, more than the 60 s retry interval), when the SDK's memory of the failure is over and it
    reads the registry again; that retry resumes the server. Before, the retry came 60 s after the read's start,
    inside that memory, and failed without a read."""
    # A registered dAuth oracle, started.
    plugin = self._make_manager(dauth_oracle=True)
    # The start-up read lists it.
    plugin.on_init()
    # The manager times its reads on the monotonic clock; here that clock follows the plugin's clock.
    self.enterContext(patch.dict(_MANAGER_GLOBALS, monotonic=lambda: plugin._now))

    def hanging():
      """
      Stand in for a registry read that hangs 20.5 s on the plugin's clock and then fails.

      Returns
      -------
      None
        Nothing is returned: the call always raises.

      Raises
      ------
      TimeoutError
        Always, 20.5 s later on the plugin's clock.

      Examples
      --------
      >>> hanging()
      Traceback (most recent call last):
      TimeoutError: read timed out
      """
      # The read's time passes.
      plugin._now += 20.5
      # It ends without an answer.
      raise TimeoutError("read timed out")

    # The registry's read hangs from now on.
    plugin.bc.get_eth_dauth_oracles = hanging
    # The hourly refresh.
    plugin._now += 60 * 60
    # Its read fails: the server pauses.
    self.assertTrue(plugin.should_pause())
    # The endpoint answers again right after: the registry is read as before and lists this node.
    del plugin.bc.get_eth_dauth_oracles
    # The registry reads made so far.
    calls = plugin.bc.calls
    # 61 s after the failed read ended: past the retry interval, still inside three times the read's time.
    plugin._now += 61
    # Still paused, and no read: the SDK would answer the failure from its memory.
    self.assertEqual((plugin.should_resume(), plugin.bc.calls), (False, calls))
    # Three times the read's time after it ended.
    plugin._now += 0.5
    # The registry is read and the server resumes.
    self.assertEqual((plugin.should_resume(), plugin.bc.calls), (True, calls + 1))

  def test_a_wall_clock_step_during_a_failed_registry_read_does_not_lengthen_the_retry(self):
    """A refresh whose read fails after 0.13 s while the wall clock steps 600 s forward (an NTP step) is tried again
    the retry interval (60 s) after the read ended, as without the step, and resumes the server: the read's time is
    taken on the monotonic clock. Before, the read counted 600.13 s and the retry waited three times that, 1800 s."""
    # A registered dAuth oracle, started.
    plugin = self._make_manager(dauth_oracle=True)
    # The start-up read lists it.
    plugin.on_init()
    # The monotonic clock of this test, which no wall clock step moves.
    mono = [0.0]
    # The manager reads it.
    self.enterContext(patch.dict(_MANAGER_GLOBALS, monotonic=lambda: mono[0]))

    def stepping():
      """
      Stand in for a registry read that fails after 0.13 s while the wall clock steps 600 s forward.

      Returns
      -------
      None
        Nothing is returned: the call always raises.

      Raises
      ------
      TimeoutError
        Always, 0.13 s later on the monotonic clock and 600.13 s later on the plugin's wall clock.

      Examples
      --------
      >>> stepping()
      Traceback (most recent call last):
      TimeoutError: read timed out
      """
      # The read's time passes on the monotonic clock.
      mono[0] += 0.13
      # The wall clock passes the same time and steps 600 s forward.
      plugin._now += 0.13 + 600
      # It ends without an answer.
      raise TimeoutError("read timed out")

    # The registry's read fails, with the step, from now on.
    plugin.bc.get_eth_dauth_oracles = stepping
    # The hourly refresh.
    plugin._now += 60 * 60
    # Its read fails: the server pauses.
    self.assertTrue(plugin.should_pause())
    # The endpoint answers again right after: the registry is read as before and lists this node.
    del plugin.bc.get_eth_dauth_oracles
    # The registry reads made so far.
    calls = plugin.bc.calls
    # 59 s after the failed read ended: inside the retry interval.
    plugin._now += 59
    # Still paused, and no read.
    self.assertEqual((plugin.should_resume(), plugin.bc.calls), (False, calls))
    # The retry interval after the read ended.
    plugin._now += 1
    # The registry is read and the server resumes.
    self.assertEqual((plugin.should_resume(), plugin.bc.calls), (True, calls + 1))

  def test_pause_tears_down_and_resume_restarts_only_request_monitor(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    plugin._incoming_requests.append("second-incoming")
    plugin.postponed_requests.append("second-postponed")
    plugin._server_queue.put("second-server")

    plugin.on_pause()

    self.assertTrue(plugin._dauth_pause_teardown_succeeded)
    self.assertFalse(plugin._is_plugin_ready)
    self.assertEqual(plugin.start_commands_processes, [None, None])
    self.assertEqual(list(plugin._incoming_requests), [])
    self.assertEqual(list(plugin.postponed_requests), [])
    self.assertTrue(plugin._server_queue.empty())

    plugin.failed = True
    plugin.on_resume()

    self.assertFalse(plugin.failed)
    self.assertFalse(plugin._stop_request_monitor.is_set())
    self.assertTrue(plugin._request_monitor_thread.is_alive())
    self.assertFalse(plugin._is_plugin_ready)
    self.assertEqual(plugin._lifecycle_events[-1], "start_monitor")
    self.assertEqual(plugin.bc.calls, 1)

    plugin.on_log_handler("Uvicorn running on http://0.0.0.0:1234 (Press CTRL+C to quit)")
    self.assertTrue(plugin._is_plugin_ready)

  def test_ineligible_server_cannot_resume(self):
    plugin = self._make_manager(dauth_oracle=False)
    plugin.on_init()

    with self.assertRaisesRegex(RuntimeError, "ineligible dAuth server"):
      plugin.on_resume()

    self.assertTrue(plugin._stop_request_monitor.is_set())
    self.assertFalse(plugin._request_monitor_thread.is_alive())
    self.assertNotIn("start_monitor", plugin._lifecycle_events)

  def test_failed_teardown_is_verified_and_blocks_resume(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    running_processes = list(plugin.start_commands_processes)
    plugin._maybe_close_start_commands = lambda: None

    with self.assertRaisesRegex(RuntimeError, "Failed to stop start commands"):
      plugin.on_pause()

    self.assertFalse(plugin._dauth_pause_teardown_succeeded)
    self.assertEqual(plugin.start_commands_processes, running_processes)
    with self.assertRaisesRegex(RuntimeError, "incomplete web app teardown"):
      plugin.on_resume()

  def test_failed_tunnel_stop_is_verified_before_state_is_reset(self):
    plugin = self._make_manager(dauth_oracle=True)
    plugin.on_init()
    plugin.maybe_stop_tunnel_engine = lambda: plugin._lifecycle_events.append(
      "stop_tunnel"
    )

    with self.assertRaisesRegex(RuntimeError, "Failed to stop tunnel engine"):
      plugin.on_pause()

    self.assertFalse(plugin._dauth_pause_teardown_succeeded)
    self.assertTrue(plugin.tunnel_engine_started)
    self.assertNotIn("reset_tunnel", plugin._lifecycle_events)

  def test_pause_callback_before_on_init_is_safe(self):
    plugin = self._make_manager(dauth_oracle=True)

    plugin.on_pause()

    self.assertEqual(plugin._lifecycle_events, [])
    self.assertEqual(plugin.bc.calls, 0)

  def test_initially_disabled_then_enabled_ineligible_init_stays_torn_down(self):
    plugin = self._make_manager(dauth_oracle=False)

    plugin.on_pause()
    plugin.on_init()
    remains_stopped = not plugin.should_resume()
    if not remains_stopped:
      plugin.on_resume()
    # endif

    self.assertTrue(remains_stopped)
    self.assertTrue(plugin.should_pause())
    self.assertTrue(plugin._stop_request_monitor.is_set())
    self.assertFalse(plugin._request_monitor_thread.is_alive())
    self.assertEqual(plugin.start_commands_processes, [None, None])
    self.assertEqual(plugin.bc.calls, 1)

  def test_endpoint_authorization_uses_cached_startup_result(self):
    plugin = self._make_manager(dauth_oracle=False)
    plugin.on_init()
    plugin._DauthManagerPlugin__get_response = lambda data: data
    plugin.process_dauth_request = lambda body: self.fail(
      f"process_dauth_request unexpectedly called with {body}"
    )

    response = plugin.get_auth_data({"nonce": "value"})

    self.assertEqual(
      response,
      {"error": "dAuth server is not registered as a dAuth oracle"},
    )
    self.assertEqual(plugin.bc.calls, 1)


class NodeTagsKybTests(unittest.TestCase):

  def test_kyb_lookup_is_bounded_by_a_timeout(self):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from naeural_core import constants as ct
    from extensions.business.mixins.node_tags_mixin import _NodeTagsMixin

    plugin = _NodeTagsMixin()
    plugin.const = ct
    plugin.P = lambda *args, **kwargs: None
    plugin.bc = SimpleNamespace(
      get_network_data=lambda: {ct.BASE_CT.dAuth.EvmNetData.EE_DAPP_API_URL_KEY: "https://dapp-api"},
      get_node_license_info=lambda node_address_eth: {"owner": "0xowner"},
    )
    plugin.requests = SimpleNamespace(get=Mock(return_value=SimpleNamespace(
      status_code=200, json=lambda: {"data": True},
    )))

    self.assertTrue(plugin.get_ee_nt_is_kyb("0xnode"))
    # Runs on the dAuth request thread: an unanswered dApp API must not hold it.
    self.assertEqual(plugin.requests.get.call_args.kwargs.get("timeout"), (3, 15))


class DauthRequestBookkeepingConfigTests(unittest.TestCase):

  def test_dauth_thread_skips_per_request_ipc_and_log_bookkeeping(self):
    from constants import ADMIN_PIPELINE

    self.assertIs(DauthManagerPlugin.CONFIG["LOG_REQUESTS"], False)
    self.assertEqual(DauthManagerPlugin.CONFIG["PROFILE_RATE"], 0.1)
    # The admin pipeline instance config must not put the defaults back.
    for key in ("LOG_REQUESTS", "PROFILE_RATE"):
      self.assertNotIn(key, ADMIN_PIPELINE["DAUTH_MANAGER"])


if __name__ == "__main__":
  unittest.main()
