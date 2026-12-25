"""RM-166 Phase 4: the SMB2 session-setup NEGOTIATE that reads the NTLM build (no AUTHENTICATE, no credential)."""
import json
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.worker import transport_guard
from .conftest import DummyOwner, PentestLocalWorker
from .windows_fixture import (DOMAIN_NAME, HOST_NAME, Scripted, challenge, smb2_negotiate_response,
                              smb2_session_challenge)


def _worker(credential_attempts="allowed"):
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-smb", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[445])
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.state["scan_metadata"] = {}
  worker.credential_attempts = credential_attempts
  return worker


def _probe(*scripts, credential_attempts="allowed"):
  server = Scripted(*scripts)
  try:
    with patch.object(PentestLocalWorker, "_smb_try_null_session", return_value=None), \
         patch.object(PentestLocalWorker, "_smb_enum_shares", return_value=[]):  # this file tests the NTLM step alone
      result = _worker(credential_attempts)._service_info_smb("127.0.0.1", server.port)
  finally:
    server.close()
  return result, server


class TestSmbNtlmBuild(unittest.TestCase):
  def test_the_build_comes_from_the_challenge_of_a_session_setup_negotiate(self):
    result, server = _probe([smb2_negotiate_response()],
                            [smb2_negotiate_response(), smb2_session_challenge(challenge((10, 0, 20348)))])
    self.assertEqual(result["ntlm"], {"version": "10.0.20348", "domain_joined": True})

  def test_only_a_negotiate_goes_out_and_no_name_comes_back(self):
    result, server = _probe([smb2_negotiate_response()],
                            [smb2_negotiate_response(), smb2_session_challenge(challenge())])
    sent = b"".join(server.received[1])
    self.assertIn(b"NTLMSSP\x00\x01\x00\x00\x00", sent)
    self.assertNotIn(b"NTLMSSP\x00\x03\x00\x00\x00", sent)
    text = json.dumps(result)
    for name in (HOST_NAME, DOMAIN_NAME, HOST_NAME.lower(), DOMAIN_NAME.lower()):
      self.assertNotIn(name, text)

  def test_a_server_that_answers_no_challenge_leaves_the_probe_unchanged(self):
    for second in ([smb2_negotiate_response(), b"HTTP/1.1 400 Bad Request\r\n\r\n"], [smb2_negotiate_response()], []):
      result, _ = _probe([smb2_negotiate_response()], second)
      self.assertNotIn("ntlm", result)
      self.assertEqual(result["dialect"], "SMB 2.0.2")

  def test_an_smb1_only_answer_opens_no_second_connection(self):
    reply = bytearray(128)
    reply[0:4], reply[4], reply[32] = b"\xffSMB", 0x72, 17
    result, server = _probe([b"\x00\x00\x00\x80" + bytes(reply)])
    self.assertEqual(server.connections, 1)
    self.assertNotIn("ntlm", result)

  def test_auth_only_opens_no_session_setup_connection_and_says_so(self):
    result, server = _probe([smb2_negotiate_response()], [smb2_negotiate_response(), smb2_session_challenge(challenge())],
                            credential_attempts="auth_only")
    self.assertEqual(server.connections, 1)  # the negotiation only: no NTLM exchange is an authentication exchange
    self.assertEqual(result["ntlm"], "skipped: credential_attempts auth_only")

  def test_an_out_of_scope_target_gets_no_packet(self):
    server = Scripted([smb2_negotiate_response()])
    transport_guard.activate(transport_guard.TransportPolicy("192.0.2.10"))
    self.addCleanup(transport_guard.activate, None)
    try:
      _worker()._service_info_smb("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(server.connections, 0)
