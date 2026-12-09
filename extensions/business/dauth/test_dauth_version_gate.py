"""Node age is relative to the answering seed. SDK clients declare only their SDK version."""
import unittest

from ratio1.const.base import dAuth
from ver import __VER__ as EDGE_VERSION
from extensions.business.dauth.test_dauth_revoked_nodes import ALLOWED, _auth_body, _harness


class DauthVersionGateTests(unittest.TestCase):

  def test_node_distance_at_released_candidate_and_future_seed(self):
    for seed in ("2.10.860", EDGE_VERSION, "2.11.3"):
      # Use the same thousand-build minor boundary as the existing version converter.
      major, minor, build = map(int, seed.split("."))
      for delta in (11, 10, 9, 0, -1):
        with self.subTest(seed=seed, delta=delta):
          carry, sender_build = divmod(build - delta, 1000)
          sender = f"{major}.{minor + carry}.{sender_build}"
          plugin = _harness([], denylist=None)
          plugin.ee_ver = seed
          # Exercise the request handler, including when license and settings are reached.
          result = plugin.process_dauth_request(_auth_body(ALLOWED, sender_app_ver=sender))[dAuth.DAUTH_SUBKEY]
          if delta >= 10:
            self.assertIn(f"is too old (diff: {delta})", result["error"])
            plugin.bc.is_node_licensed.assert_not_called()
            self.assertNotIn("EE_MQTT_HOST", result)
          else:
            plugin.bc.is_node_licensed.assert_called_once()
            self.assertIn("EE_MQTT_HOST", result)

  def test_standalone_sdk_and_core_only_app_shapes(self):
    plugin = _harness([], denylist=None)
    plugin.ee_ver = EDGE_VERSION
    body = _auth_body(ALLOWED)
    # A standalone SDK actually omits both fields from its signed body.
    del body["sender_app_ver"], body["sender_core_ver"]
    result = plugin.version_check(None, None, body["sender_sdk_ver"])
    self.assertTrue(result.result)
    self.assertEqual(result.requester_type, dAuth.DAUTH_SENDER_TYPE_SDK)
    self.assertIn("EE_MQTT_HOST", plugin.process_dauth_request(body)[dAuth.DAUTH_SUBKEY])
    # Supplying Core as well classifies an application using the engine without Edge.
    result = plugin.process_dauth_request(dict(body, sender_core_ver="7.7.1"))[dAuth.DAUTH_SUBKEY]
    self.assertIn("Version check failed", result["error"])
    self.assertNotIn("EE_MQTT_HOST", result)


if __name__ == "__main__":
  unittest.main()
