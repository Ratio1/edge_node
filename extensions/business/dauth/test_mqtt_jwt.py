import json
import tempfile
import unittest
from base64 import urlsafe_b64decode
from types import MethodType
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from naeural_core.constants import CONST_ADMIN_PIPELINE_NAME
from naeural_core.utils.plugins_base.bc_wrapper import BCWrapper
from ratio1.const.base import dAuth

from constants import ADMIN_PIPELINE
from extensions.business.dauth import dauth_mixin, test_dauth_registry_gating
from extensions.business.dauth.dauth_manager import DauthManagerPlugin
from extensions.business.dauth.test_dauth_oracle_secret import _engine
from extensions.business.dauth.test_dauth_revoked_nodes import ALLOWED, _auth_body, _harness


KEY = "EE_MQTT_JWT_KEY"
TTL = "EE_MQTT_JWT_TTL_MINUTES"
CAPABILITY = "sender_mqtt_jwt_key"
P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)


class MqttJwtIssuerTests(unittest.TestCase):

  def setUp(self):
    # Keep admission and grant construction, with disposable keys and local registry facts.
    self.messages = []
    self.issuer = _harness(self.messages)
    self.issuer.unique_identification = (CONST_ADMIN_PIPELINE_NAME, "DAUTH_MANAGER", "FIXTURE")
    self.issuer.cfg_supervisor_keys = DauthManagerPlugin.CONFIG["SUPERVISOR_KEYS"][:]
    self.issuer.cfg_dauth_oracle_only_supervisor_keys = DauthManagerPlugin.CONFIG["DAUTH_ORACLE_ONLY_SUPERVISOR_KEYS"][:]
    self.issuer.os_environ.update({"EE_MQTT_USER": "fixture-seed", "EE_MQTT": "fixture-seed-password"})
    self.issuer.global_shmem = {}
    self.issuer._load_dauth_revoked_nodes()
    self.key = ec.generate_private_key(ec.SECP256R1())
    self.key_hex = f"{self.key.private_numbers().private_value:064x}"
    # Exercise the same stock grants used by an eligible production issuer.
    self.enterContext(patch.dict(self.issuer.const.ADMIN_PIPELINE, DAUTH_MANAGER=ADMIN_PIPELINE["DAUTH_MANAGER"]))
    self.enterContext(patch.object(dauth_mixin, "runtime_dauth_credentials", None))

  def _reply(self, **fields):
    # An already authenticated node request follows the existing reply path.
    return self.issuer.process_dauth_request(_auth_body(ALLOWED, **fields))[dAuth.DAUTH_SUBKEY]

  def _verify_token(self, auth, username, minutes):
    token = auth["EE_MQTT"]
    header, payload, signature = token.encode("ascii").split(b".")
    # JWT segments omit Base64 padding and carry a raw JOSE signature.
    self.assertNotIn("=", token)
    self.assertEqual(json.loads(urlsafe_b64decode(header + b"==")), {"alg": "ES256", "typ": "JWT"})
    self.assertEqual(json.loads(urlsafe_b64decode(payload + b"==")), {
      "username": username, "exp": int(self.issuer.time()) + minutes * 60,
    })
    raw_signature = urlsafe_b64decode(signature + b"==")
    self.assertEqual(len(raw_signature), 64)
    # Rebuild DER only for independent verification against the fixture public key.
    r = int.from_bytes(raw_signature[:32], "big")
    s = int.from_bytes(raw_signature[32:], "big")
    self.key.public_key().verify(encode_dss_signature(r, s), header + b"." + payload, ec.ECDSA(hashes.SHA256()))
    self.assertEqual(auth["EE_MQTT_USER"], username)
    self.assertFalse(any(token in line or self.key_hex in line for line in self.messages))

  def test_signed_current_and_legacy_sender_get_case_preserving_identity(self):
    # Exercise actual dAuth signature verification for one address containing mixed case, dash, and underscore.
    with tempfile.TemporaryDirectory() as folder:
      for index in range(128):
        requester, _ = _engine(folder, f"mqtt-requester-{index}")
        address = requester.address
        if "-" in address and "_" in address[5:] and address[5:] != address[5:].lower():
          break
      else:
        self.fail("No test key produced a representative MQTT username")
      self.issuer.bc.node_address_to_eth_address = requester.node_address_to_eth_address
      self.issuer.bc.verify = requester.verify
      self.issuer.bc.maybe_add_prefix = requester.maybe_add_prefix
      self.issuer.os_environ.update({KEY: self.key_hex, TTL: "5"})
      self.issuer._init_dauth_mqtt_jwt()
      self.assertTrue(any("issuing" in line and "5 minutes" in line for line in self.messages))
      # Changed settings only apply when the issuer starts again.
      self.issuer.os_environ[TTL] = "60"
      for sender in (address, "aixp_" + address[5:]):
        with self.subTest(prefix=sender[:5]):
          body = _auth_body(ALLOWED, mqtt_username="fixture-untrusted-user")
          requester.sign(body, use_digest=True)
          # The SDK excludes the sender field from the digest. Either prefix identifies this same key.
          body["EE_SENDER"] = sender
          auth = self.issuer.process_dauth_request(body)[dAuth.DAUTH_SUBKEY]
          self._verify_token(auth, address, 5)
          self.assertNotIn(KEY, auth)
      # Mutation of a signed field cannot produce MQTT credentials.
      body["mqtt_username"] = "fixture-tampered"
      refused = self.issuer.process_dauth_request(body)[dAuth.DAUTH_SUBKEY]
      self.assertIn("Invalid request signature", refused["error"])
      self.assertNotIn("EE_MQTT", refused)

  def test_key_delivery_requires_both_roles_both_lists_and_new_client(self):
    # Both configured lists are required, with a second scope check after defaults, overrides and tags.
    self.issuer.os_environ.update({KEY: self.key_hex, TTL: "5"})
    self.issuer._init_dauth_mqtt_jwt()
    self.issuer.cfg_auth_env_keys = [KEY]
    self.issuer.cfg_auth_predefined_keys = {KEY: "fixture-predefined", TTL: "1"}
    self.issuer.fetch_node_tags = lambda **_: {KEY: "fixture-tag", TTL: "2"}
    for protocol, registry, capability in ((False, True, True), (True, False, True),
                                          (True, True, False), (True, True, "true"), (True, True, True)):
      with self.subTest(protocol=protocol, registry=registry, capability=capability):
        self.issuer.bc.protocol_oracles = [ALLOWED] if protocol else []
        self.issuer.bc.dauth_oracle = registry
        reply = self._reply(**{CAPABILITY: capability})
        if protocol and registry and capability is True:
          self.assertEqual(reply.get(KEY), "encrypted-secret-bundle")
          sent_key, recipient = self.issuer.bc.encrypt_calls[-1]
          self.assertTrue(sent_key == self.key_hex)
          self.assertEqual(recipient, ALLOWED)
          self.assertEqual(reply[TTL], "5")
        else:
          self.assertNotIn(KEY, reply)
    self.assertNotIn(KEY, self._reply(sender_memory_secrets=True))
    self.assertNotIn(KEY, self._reply(sender_app_ver=None, sender_core_ver=None, **{CAPABILITY: True}))
    for list_name in ("cfg_supervisor_keys", "cfg_dauth_oracle_only_supervisor_keys"):
      with self.subTest(missing_entry=list_name):
        configured = getattr(self.issuer, list_name)
        self.assertIn(KEY, configured)
        with patch.object(self.issuer, list_name, [value for value in configured if value != KEY]):
          self.assertNotIn(KEY, self._reply(**{CAPABILITY: True}))

  def test_signing_key_is_encrypted_to_the_verified_dauth_oracle(self):
    # Use real node engines for request signing and for binding the grant to the selected recipient.
    with tempfile.TemporaryDirectory() as folder:
      signer, signer_logs = _engine(folder, "fixture-jwt-issuer")
      oracle, oracle_logs = _engine(folder, "fixture-jwt-oracle")
      other, other_logs = _engine(folder, "fixture-independent-node")
      self.issuer.bc.verify = signer.verify
      self.issuer.bc.node_address_to_eth_address = signer.node_address_to_eth_address
      self.issuer.bc.encrypt_str = BCWrapper(signer, owner=self.issuer).encrypt_str
      self.issuer.bc.protocol_oracles = [oracle.address]
      self.issuer.os_environ[KEY] = self.key_hex
      self.issuer._init_dauth_mqtt_jwt()
      body = _auth_body(ALLOWED, **{CAPABILITY: True})
      oracle.sign(body, use_digest=True)
      auth = self.issuer.process_dauth_request(body)[dAuth.DAUTH_SUBKEY]
      encrypted_grant = auth[KEY]
      self.assertNotIn(self.key_hex, encrypted_grant)
      self.assertTrue(oracle.decrypt(encrypted_data_b64=encrypted_grant, sender_address=signer.address) == self.key_hex)
      self.assertIsNone(other.decrypt(encrypted_data_b64=encrypted_grant, sender_address=signer.address))
      self.assertFalse(any(self.key_hex in line for line in self.messages + signer_logs + oracle_logs + other_logs))
      # A failed encryption cannot accidentally return the input key or a partially assembled auth object.
      self.issuer.bc.encrypt_str = lambda **_: self.key_hex
      with self.assertRaisesRegex(ValueError, "Could not encrypt") as failure:
        self.issuer.process_dauth_request(body)
      self.assertNotIn(self.key_hex, str(failure.exception))

  def test_manager_startup_loads_signer_and_logs_lifetime(self):
    # Run the production startup path with the registry fixture and no HTTP subprocesses.
    manager = test_dauth_registry_gating.DauthServerRegistryGateTests()._make_manager(dauth_oracle=True)
    manager.unique_identification = self.issuer.unique_identification
    manager.os_environ.update({KEY: self.key_hex, TTL: "5"})
    manager._is_admin_dauth_issuer = MethodType(dauth_mixin._DauthMixin._is_admin_dauth_issuer, manager)
    manager._init_dauth_mqtt_jwt = MethodType(dauth_mixin._DauthMixin._init_dauth_mqtt_jwt, manager)
    manager.on_init()
    self.assertIn("dAuth MQTT JWT: issuing, TTL 5 minutes.", manager._messages)
    self.assertFalse(any(self.key_hex in line for line in manager._messages))

  def test_non_seed_key_comes_from_scoped_holder_and_never_uses_stale_env(self):
    # A non-seed uses the same scoped holder for its key as for other protected credentials.
    holder = Mock()
    holder.get.return_value = self.key_hex
    holder.snapshot.return_value = {"EE_MQTT": "fixture-own-token-never-forwarded"}
    provider = Mock(get_dauth_credentials=Mock(return_value=holder))
    self.issuer.os_environ.update({KEY: "fixture-stale-key", TTL: "5", "EE_MQTT_USER": ALLOWED})
    with patch.object(dauth_mixin, "runtime_dauth_credentials", provider):
      self.issuer._init_dauth_mqtt_jwt()
      holder.get.assert_called_once_with(KEY)
      self._verify_token(self._reply(), ALLOWED, 5)
      # A successfully bootstrapped issuer with an omitted grant must refuse with no settings.
      holder.get.return_value = None
      self.issuer._init_dauth_mqtt_jwt()
      with self.assertRaisesRegex(ValueError, "MQTT signing key"):
        self._reply()

  def test_keyless_seed_preserves_its_static_grant(self):
    self.issuer.bc.protocol_oracles = [ALLOWED]
    for absent in (None, "", "null"):
      with self.subTest(key_present=absent is not None):
        self.issuer.os_environ[KEY] = absent
        self.issuer._init_dauth_mqtt_jwt()
        self.assertTrue(any("not issuing" in line and "60 minutes" in line for line in self.messages))
        normal_reply = self._reply()
        self.assertEqual(normal_reply["EE_MQTT"], "fixture-seed-password")
        self.assertEqual(normal_reply["EE_MQTT_USER"], "fixture-seed")
        self.assertNotIn(KEY, normal_reply)
        self.assertEqual(self._reply(**{CAPABILITY: True})[KEY], "null")

  def test_invalid_key_refuses_and_does_not_log_value(self):
    for bad_key in ("fixture-malformed-key", "00" * 32, f"{P256_ORDER:064x}", f"{P256_ORDER + 1:064x}"):
      with self.subTest():
        self.issuer.os_environ[KEY] = bad_key
        self.issuer._init_dauth_mqtt_jwt()
        with self.assertRaisesRegex(ValueError, "MQTT signing key") as error:
          self._reply()
        self.assertNotIn(bad_key, str(error.exception))
        self.assertFalse(any(bad_key in line for line in self.messages))

  def test_ttl_is_bounded_and_invalid_settings_use_default(self):
    self.issuer.os_environ[KEY] = self.key_hex
    for value, expected in ((None, 60), ("", 60), ("null", 60), ("3", 60), ("500", 60),
                            ("bad", 60), ("5.0", 60), ("60", 60), ("5", 5), ("37", 37)):
      with self.subTest(ttl=value):
        self.issuer.os_environ[TTL] = value
        self.messages.clear()
        self.issuer._init_dauth_mqtt_jwt()
        self.assertTrue(any(f"{expected} minutes" in line for line in self.messages))
        self._verify_token(self._reply(), ALLOWED, expected)
