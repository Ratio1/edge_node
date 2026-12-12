"""Exercise the Edge issuer's private credential handoff and recipient scopes."""

import secrets
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from naeural_core import constants as ct
from ratio1.const.base import dAuth

from constants import ADMIN_PIPELINE, DAUTH_CLOUDFLARE_KEYS
from extensions.business.dauth import dauth_mixin
from extensions.business.dauth.dauth_grants import STOCK_CREDENTIAL_KEYS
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
    self.values = {key: secrets.token_hex(24) for key in STOCK_CREDENTIAL_KEYS}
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
