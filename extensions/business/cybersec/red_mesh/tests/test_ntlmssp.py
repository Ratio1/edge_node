"""RM-166 Phase 4: the one NTLMSSP parser (RDP CredSSP, WinRM Negotiate, SMB session setup)."""
import unittest

from extensions.business.cybersec.red_mesh.worker.service import ntlmssp

from .windows_fixture import DOMAIN_NAME, HOST_NAME, challenge, credssp_reply


class TestParseChallenge(unittest.TestCase):
  def test_version_and_domain_flag_come_out_and_no_name_does(self):
    info = ntlmssp.parse_challenge(challenge((10, 0, 17763)))
    self.assertEqual(info, {"version": "10.0.17763", "domain_joined": True})
    for name in (HOST_NAME, DOMAIN_NAME):
      self.assertNotIn(name, repr(info))

  def test_a_workgroup_host_is_not_domain_joined(self):
    # A standalone Windows server names its own host as the domain.
    self.assertFalse(ntlmssp.parse_challenge(challenge(domain=HOST_NAME))["domain_joined"])

  def test_the_message_is_found_inside_a_wrapper(self):
    self.assertEqual(ntlmssp.parse_challenge(credssp_reply(challenge((6, 1, 7601))))["version"], "6.1.7601")

  def test_no_version_field_gives_no_version(self):
    self.assertIsNone(ntlmssp.parse_challenge(challenge(with_version=False))["version"])

  def test_not_a_challenge_and_truncations_give_none_and_never_raise(self):
    good = challenge()
    self.assertIsNone(ntlmssp.parse_challenge(b"HTTP/1.1 401 Unauthorized\r\n\r\n"))
    self.assertIsNone(ntlmssp.parse_challenge(b""))
    for cut in range(0, len(good), 7):
      ntlmssp.parse_challenge(good[:cut])  # no exception, whatever it returns
    bad_offset = bytearray(good)
    bad_offset[44:48] = (0xFFFFFF).to_bytes(4, "little")  # target info offset past the end
    self.assertIsNone(ntlmssp.parse_challenge(bytes(bad_offset))["domain_joined"])


class TestNegotiate(unittest.TestCase):
  def test_the_only_message_built_is_a_type_1_negotiate_without_credentials(self):
    self.assertTrue(ntlmssp.NEGOTIATE.startswith(b"NTLMSSP\x00\x01\x00\x00\x00"))
    self.assertEqual(len(ntlmssp.NEGOTIATE), 40)  # no domain, no workstation, no payload
    self.assertFalse(hasattr(ntlmssp, "authenticate"))

  def test_credssp_request_wraps_the_negotiate_in_one_der_sequence(self):
    request = ntlmssp.credssp_request()
    self.assertEqual(request[0], 0x30)
    self.assertEqual(request[1], len(request) - 2)
    self.assertTrue(request.endswith(ntlmssp.NEGOTIATE))

  def test_spnego_init_offers_only_ntlmssp_and_carries_the_negotiate(self):
    blob = ntlmssp.spnego_init()
    self.assertEqual(blob[0], 0x60)
    self.assertEqual(blob[1], len(blob) - 2)
    self.assertIn(bytes.fromhex("2b06010401823702020a"), blob)  # the NTLMSSP mechanism OID, the only one offered
    self.assertTrue(blob.endswith(ntlmssp.NEGOTIATE))
