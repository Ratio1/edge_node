"""Exercise the Edge issuer's private credential handoff and recipient scopes."""

import secrets
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import MethodType, SimpleNamespace
from unittest.mock import Mock, patch

from naeural_core import constants as ct
from ratio1.bc import base as bc_base
from ratio1.const.base import dAuth

from constants import ADMIN_PIPELINE, DAUTH_CLOUDFLARE_KEYS
from extensions.business.dauth import dauth_mixin
from extensions.business.dauth.dauth_grants import MQTT_JWT_SIGNING_KEY, STOCK_CREDENTIAL_KEYS
from extensions.business.dauth.test_dauth_oracle_secret import _engine
from extensions.business.dauth.test_dauth_registry_gating import DauthManagerPlugin
from extensions.business.dauth.test_dauth_revoked_nodes import ALLOWED, REVOKED, _auth_body, _harness


class PrivateDauthIssuerTests(unittest.TestCase):

  def setUp(self):
    # Keep real admission, recipient and response construction with a local registry fixture.
    self.messages = []
    self.issuer = _harness(self.messages)
    self.issuer._load_dauth_revoked_nodes()  # The fixture has now supplied its seed denylist.
    self.issuer.unique_identification = (ct.CONST_ADMIN_PIPELINE_NAME, "DAUTH_MANAGER", "DAUTH_MANAGER_INST")
    self.issuer.global_shmem = {}
    self.issuer.cfg_supervisor_keys = DauthManagerPlugin.CONFIG["SUPERVISOR_KEYS"]
    self.issuer.cfg_dauth_oracle_only_supervisor_keys = DauthManagerPlugin.CONFIG["DAUTH_ORACLE_ONLY_SUPERVISOR_KEYS"]
    stock_config = patch.dict(self.issuer.const.ADMIN_PIPELINE, DAUTH_MANAGER=ADMIN_PIPELINE["DAUTH_MANAGER"])
    self.addCleanup(stock_config.stop)
    stock_config.start()

    # Use distinguishable disposable inputs at the exact Core handoff boundary, even on legacy Core.
    # This fixture represents pre-JWT provisioning. The signing key has its own encrypted grant tests.
    self.values = {key: secrets.token_hex(24) for key in STOCK_CREDENTIAL_KEYS - {MQTT_JWT_SIGNING_KEY}}
    self.holder = Mock(snapshot=lambda keys: {key: self.values[key] for key in keys if key in self.values})
    self.provider = Mock(return_value=self.holder)
    core_api = SimpleNamespace(get_dauth_credentials=self.provider)
    scope = patch.object(dauth_mixin, "runtime_dauth_credentials", core_api)
    self.addCleanup(scope.stop)
    scope.start()

  def test_stock_recipients_receive_only_their_credential_tier(self):
    # A configured tag must neither lower a stock key's eligibility nor replace its authoritative value.
    self.issuer.fetch_node_tags = lambda **kwargs: {
      **dict.fromkeys(self.values, "stale-tag"), "EE_MQTT_HOST": "unrelated-broker", "EE_NT_IS_KYB": 1,
      "EE_HOSTNAME": "unrelated-broker", "EE_PASSWORD": "stale-alias", "EE_MQTT_SUBTOPIC": "unrelated-topic",
      "EE_CUSTOM_SETTING": "retained",
    }
    shared = {"EE_MQTT", "EE_GITVER"}
    node_only = {"EE_SWARM_KEY_CONTENT_BASE64", "EE_IPFS_API_KEY_BASE64"}
    tunnel_keys = set(DAUTH_CLOUDFLARE_KEYS.values())
    dauth_only = {"EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER"}
    shared_settings = {
      "EE_MQTT_HOST", "EE_MQTT_HOSTS", "EE_MQTT_PORT", "EE_MQTT_USER", "EE_MQTT_SUBTOPIC", "EE_MQTT_CERT",
      "EE_SECURED", "EE_SUPERVISOR",
    }
    node_settings = {"EE_IPFS_RELAY", "EE_IPFS_RELAY_API", "EE_IPFS_CERTIFICATE_BASE64", "EE_NT_IS_KYB", "EE_CUSTOM_SETTING"}
    oracle_settings = {
      "EE_NGROK_EDGE_LABEL_EPOCH_MANAGER", "EE_NGROK_EDGE_LABEL_RELEASE_APP", "EE_NGROK_EDGE_LABEL_DAUTH_MANAGER",
      "EE_NGROK_EDGE_LABEL_DEEPLOY_MANAGER", "EE_NGROK_EDGE_LABEL_TUNNELS_MANAGER", "EE_TUNNEL_ENGINE",
      "EE_MQTT_HOST_SEED", "EE_REVOKED_NODE_ADDRESSES",
    }
    cases = (
      ("SDK", {"sender_app_ver": None, "sender_core_ver": None}, False, False, shared),
      ("worker", {}, False, False, shared | node_only),
      ("protocol oracle", {}, True, False, shared | node_only | (tunnel_keys - dauth_only)),
      ("dAuth oracle", {}, True, True, shared | node_only | tunnel_keys),
    )
    for role, versions, supervisor, registered, expected_keys in cases:
      with self.subTest(role=role):
        self.issuer.bc.protocol_oracles = [ALLOWED] if supervisor else []  # Use one node as its role changes.
        self.issuer.bc.dauth_oracle = registered
        auth = self.issuer.process_dauth_request(_auth_body(ALLOWED, **versions))[dAuth.DAUTH_SUBKEY]
        actual_keys = auth.keys() & STOCK_CREDENTIAL_KEYS
        self.assertEqual(actual_keys, expected_keys)
        self.assertTrue(all(auth[key] == self.values[key] for key in actual_keys))
        # All 19 operating settings and the optional KYB tag stay on their original wire tiers.
        expected_settings = shared_settings | (node_settings if role != "SDK" else set())
        if supervisor:
          expected_settings |= oracle_settings
        self.assertEqual({key for key in auth.keys() - actual_keys if key.startswith("EE_")}, expected_settings)
        self.assertIs(auth["EE_SUPERVISOR"], supervisor)
        self.assertEqual(auth["EE_MQTT_HOSTS"], ["mqtt-a"])
        if role != "SDK":
          self.assertEqual(auth["EE_NT_IS_KYB"], 1)
          self.assertEqual(auth["EE_CUSTOM_SETTING"], "retained")
    self.assertFalse(any(value in line for line in self.messages for value in self.values.values()))

  def test_private_grants_require_admin_manager_and_admitted_recipient(self):
    # Revocation exits before private credentials are read.
    rejected = self.issuer.process_dauth_request(_auth_body(REVOKED))[dAuth.DAUTH_SUBKEY]
    self.assertTrue(rejected["error"])
    self.assertTrue(rejected.keys().isdisjoint(STOCK_CREDENTIAL_KEYS))
    self.provider.assert_not_called()

    # A locally configured second admin manager serves the same grant and requester tier.
    self.issuer.unique_identification = (ct.CONST_ADMIN_PIPELINE_NAME, "DAUTH_MANAGER", "CUSTOM")
    auth = self.issuer.process_dauth_request(_auth_body(ALLOWED))[dAuth.DAUTH_SUBKEY]
    self.assertTrue(auth["EE_MQTT"] == self.values["EE_MQTT"])
    self.assertTrue(auth.keys().isdisjoint(DAUTH_CLOUDFLARE_KEYS.values()))
    self.provider.assert_called_once_with(self.issuer.global_shmem)

    # Neither a manager on an ordinary pipeline nor a different admin plugin has private access.
    for pipeline, signature in (("ordinary", "DAUTH_MANAGER"), (ct.CONST_ADMIN_PIPELINE_NAME, "CUSTOM_PLUGIN")):
      with self.subTest(pipeline=pipeline, signature=signature):
        self.issuer.unique_identification = (pipeline, signature, "CUSTOM")
        auth = self.issuer.process_dauth_request(_auth_body(ALLOWED))[dAuth.DAUTH_SUBKEY]
        self.assertIsNone(auth["EE_MQTT"])
    self.provider.assert_called_once_with(self.issuer.global_shmem)

  def test_reduced_source_grant_cannot_reuse_stale_environment_values(self):
    # An authorized requester sees the current private values, even with usable stale local copies.
    self.issuer.bc.protocol_oracles = [ALLOWED]
    self.issuer.os_environ.update(dict.fromkeys(self.values, "stale-local"))
    before = self.issuer.process_dauth_request(_auth_body(ALLOWED))[dAuth.DAUTH_SUBKEY]
    self.assertTrue(all(before[key] == self.values[key] for key in self.values))

    # Exercise a replacement from the Core handoff in the same process, including the optional Git key.
    self.issuer.fetch_node_tags = lambda **kwargs: dict.fromkeys(STOCK_CREDENTIAL_KEYS, "stale-tag")
    self.values = {"EE_MQTT": secrets.token_hex(24)}
    after = self.issuer.process_dauth_request(_auth_body(ALLOWED))[dAuth.DAUTH_SUBKEY]
    self.assertNotIn("EE_GITVER", after)
    self.assertTrue(after["EE_MQTT"] == self.values["EE_MQTT"])
    self.assertTrue(all(after[key] is None for key in DAUTH_CLOUDFLARE_KEYS.values()))

  def test_blank_git_tag_withholds_the_optional_grant(self):
    # Keep the existing per-node suppression even when a verified snapshot has the credential.
    for blank in (None, "", "  "):
      with self.subTest(blank=blank):
        self.issuer.fetch_node_tags = lambda **kwargs: {"EE_GITVER": blank}
        auth = self.issuer.process_dauth_request(_auth_body(ALLOWED))[dAuth.DAUTH_SUBKEY]
        self.assertNotIn("EE_GITVER", auth)
        self.assertTrue(auth["EE_MQTT"] == self.values["EE_MQTT"])

  def test_released_core_keeps_environment_backed_issuer_and_stock_references(self):
    # Pretend Core lacks its private credential module, as in the released carrier.
    self.issuer.os_environ.update(self.values)
    self.issuer.bc.protocol_oracles = [ALLOWED]
    self.issuer.fetch_node_tags = lambda **kwargs: {**dict.fromkeys(self.values, "stale-tag"), "EE_NT_IS_KYB": 1}
    with patch.object(dauth_mixin, "runtime_dauth_credentials", None):
      auth = self.issuer.process_dauth_request(_auth_body(ALLOWED))[dAuth.DAUTH_SUBKEY]
    self.assertTrue(all(auth[key] == self.values[key] for key in self.values))
    self.assertEqual(auth["EE_NT_IS_KYB"], 1)
    self.provider.assert_not_called()
    for signature, key in DAUTH_CLOUDFLARE_KEYS.items():
      self.assertEqual(ADMIN_PIPELINE[signature]["CLOUDFLARE_TOKEN"], "$" + key)

  def test_signed_get_auth_data_at_real_endpoint(self):
    from extensions.business.dauth.dauth_manager import DauthManagerPlugin as IssuerEndpoint
    from extensions.utils.runtime_dauth import runtime_dauth_credentials as core_api

    # Bind the actual endpoint, registry result reader and signer around owned test keys and registry facts.
    with tempfile.TemporaryDirectory() as root:
      server, server_logs = _engine(root, "managed-issuer")
      client, client_logs = _engine(root, "licensed-client")
      issuer = self.issuer
      # Fixed versions keep the nine-build compatibility fixture useful as the project version advances.
      issuer.ee_ver, issuer.ee_core_ver, issuer.ee_sdk_ver = "2.10.901", "7.7.368", "3.5.78"
      issuer.bc.verify, issuer.bc.sign = server.verify, server.sign
      issuer.bc.node_eth[client.address] = client.eth_address
      issuer.node_id, issuer.time_alive = "fixture-issuer", 1
      issuer.datetime, issuer.timezone, issuer.timedelta = datetime, timezone, timedelta
      issuer.netmon = SimpleNamespace(epoch_manager=SimpleNamespace(get_current_epoch=lambda: 1))
      for name in (
        "get_auth_data", "_is_dauth_server_enabled", "_DauthManagerPlugin__get_response",
        "_DauthManagerPlugin__sign", "_DauthManagerPlugin__get_current_epoch",
      ):
        setattr(issuer, name, MethodType(getattr(IssuerEndpoint, name), issuer))  # Keep the production response path.

      def signed_reply(app=issuer.ee_ver, *, old_sdk=False, invalid=False):
        # Old SDK callers declare only an SDK version. Old Edge callers declare all three versions.
        request = {
          "sender_app_ver": None if old_sdk else app,
          "sender_core_ver": None if old_sdk else "7.7.365",
          "sender_sdk_ver": "3.5.74" if old_sdk else "3.5.78",
          "sender_alias": "fixture-client", "nonce": secrets.token_hex(4),
        }
        client.sign(request, use_digest=True)  # Sign exactly the request fields the endpoint receives.
        if invalid:
          request["sender_alias"] = "changed-after-signing"
        reply = issuer.get_auth_data(request)
        self.assertTrue(client.verify(reply, log_hash_sign_fails=False).valid)
        self.assertEqual(reply["EE_SENDER"], server.address)
        return reply

      # The holder expects an authenticated password to arrive with its own broker identity.
      broker = {"EE_MQTT_HOST": issuer.os_environ["EE_MQTT_HOST_SEED"], "EE_MQTT_USER": "fixture-mqtt-user",
                "EE_MQTT_PORT": 8883, "EE_SECURED": True}
      issuer.os_environ.update(broker)
      holder = core_api.RuntimeDauthCredentials()
      initial = holder.accept({**broker, **self.values, "EE_SUPERVISOR": True})
      self.assertIsNotNone(initial)
      self.assertTrue(holder.get("EE_MQTT") == self.values["EE_MQTT"])
      issuer.global_shmem[core_api.DAUTH_CREDENTIALS_KEY] = holder
      with patch.object(dauth_mixin, "runtime_dauth_credentials", core_api):
        issuer._dauth_server_enabled = True  # Supply the result of the registry refresh without network access.
        node_keys = {"EE_MQTT", "EE_GITVER", "EE_SWARM_KEY_CONTENT_BASE64", "EE_IPFS_API_KEY_BASE64"}
        self.assertEqual(signed_reply()[dAuth.DAUTH_SUBKEY].keys() & STOCK_CREDENTIAL_KEYS, node_keys)
        self.assertEqual(signed_reply(app="2.10.900")[dAuth.DAUTH_SUBKEY].keys() & STOCK_CREDENTIAL_KEYS, node_keys)
        self.assertEqual(signed_reply(old_sdk=True)[dAuth.DAUTH_SUBKEY].keys() & STOCK_CREDENTIAL_KEYS, {"EE_MQTT", "EE_GITVER"})
        self.assertIn("too old", signed_reply(app="2.10.880")[dAuth.DAUTH_SUBKEY]["error"])
        invalid_auth = signed_reply(invalid=True)[dAuth.DAUTH_SUBKEY]
        self.assertIn("Invalid request signature", invalid_auth["error"])
        self.assertTrue(invalid_auth.keys().isdisjoint(STOCK_CREDENTIAL_KEYS))

        issuer.unique_identification = (ct.CONST_ADMIN_PIPELINE_NAME, "DAUTH_MANAGER", "LOCAL_ALTERNATE")
        issuer.bc.protocol_oracles = [client.address]  # The same requester can change registration tiers.
        issuer.bc.dauth_oracle = False
        auth = signed_reply()[dAuth.DAUTH_SUBKEY]
        self.assertTrue(auth["EE_MQTT"] == self.values["EE_MQTT"])
        self.assertNotIn("EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER", auth)
        self.assertTrue(auth["EE_CLOUDFLARE_TOKEN_RELEASE_APP"] == self.values["EE_CLOUDFLARE_TOKEN_RELEASE_APP"])
        issuer.bc.dauth_oracle = True
        auth = signed_reply()[dAuth.DAUTH_SUBKEY]
        self.assertTrue(auth["EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER"] == self.values["EE_CLOUDFLARE_TOKEN_DAUTH_MANAGER"])

        # A new grant generation removes the old token even if old local sources still advertise it.
        issuer.os_environ.update(self.values)
        issuer.fetch_node_tags = lambda **kwargs: self.values
        rotated_password = secrets.token_hex(24)
        rotated = holder.accept({**broker, "EE_MQTT": rotated_password, "EE_SUPERVISOR": False})
        self.assertIsNotNone(rotated)  # Exercise a valid credential replacement and role downgrade together.
        self.assertTrue(holder.get("EE_MQTT") == rotated_password)
        auth = signed_reply()[dAuth.DAUTH_SUBKEY]
        self.assertNotIn("EE_GITVER", auth)
        self.assertTrue(auth["EE_MQTT"] == holder.get("EE_MQTT"))
        self.assertTrue(all(auth[key] is None for key in DAUTH_CLOUDFLARE_KEYS.values()))

        with patch.object(core_api, "get_dauth_credentials", wraps=core_api.get_dauth_credentials) as lookup:
          issuer._dauth_server_enabled = False
          refused = signed_reply()
          self.assertIn("not registered", refused["error"])
          self.assertNotIn(dAuth.DAUTH_SUBKEY, refused)
          issuer._dauth_server_enabled = True
          issuer.unique_identification = ("workload", "DAUTH_MANAGER", "LOCAL_ALTERNATE")
          refused = signed_reply()
          self.assertIn("admin_pipeline", refused["error"])
          self.assertEqual(refused[dAuth.DAUTH_SUBKEY], {"error": refused["error"]})

          # The ordinary SDK consumes auth.error from the signed response and prints the placement hint.
          http_reply = Mock(status_code=200)
          http_reply.json.return_value = {"result": refused}
          with patch.object(bc_base.requests, "post", return_value=http_reply):
            self.assertFalse(client.dauth_autocomplete(dauth_endp="https://fixture.invalid/get_auth_data", max_tries=1))
          self.assertTrue(any("admin_pipeline" in line for line in client_logs))
          lookup.assert_not_called()

      diagnostics = server_logs + client_logs + self.messages
      self.assertFalse(any(value in line for value in (*self.values.values(), rotated_password) for line in diagnostics))
