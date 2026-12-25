"""RM-166 Phase 4: RDP X.224 negotiation (NLA required or not) and the NTLM build read through CredSSP."""
import json
import time
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.worker import transport_guard
from .conftest import DummyOwner, PentestLocalWorker
from extensions.business.cybersec.red_mesh import constants
from .windows_fixture import (DOMAIN_NAME, HOST_NAME, Drip, Scripted, Split, challenge, credssp_reply, tpkt, x224_confirm)

NLA_TITLE = "RDP does not require Network Level Authentication"
CREDSSP, TLS, STANDARD = 2, 1, 0


def _worker(**kwargs):
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rdp", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[3389])
  for name, value in kwargs.items():
    setattr(worker, name, value)
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.state["scan_metadata"] = {}
  return worker


def _probe(*scripts, protocol=None, **kwargs):
  server = Scripted(*scripts)
  try:
    worker = _worker(**kwargs)
    if protocol:
      worker.state["port_protocols"] = {server.port: protocol}
    result = worker._service_info_rdp("127.0.0.1", server.port)
  finally:
    server.close()
  return result, server


def _titles(result):
  return [f["title"] for f in result["findings"]]


class TestRdpNegotiation(unittest.TestCase):
  def test_nla_selected_then_required_reads_the_ntlm_build_and_reports_no_nla_finding(self):
    result, server = _probe(
      [x224_confirm(2, CREDSSP), "TLS", credssp_reply(challenge((10, 0, 17763)))],  # connection 1: offer all
      [x224_confirm(3, 5)])  # connection 2: TLS only offered -> HYBRID_REQUIRED_BY_SERVER
    raw = result
    self.assertEqual((raw["selected_protocol"], raw["nla_required"]), ("CredSSP", True))
    self.assertEqual(raw["ntlm"], {"version": "10.0.17763", "domain_joined": True})
    self.assertNotIn(NLA_TITLE, _titles(result))
    self.assertIn("RDP service detected", _titles(result))
    # Offered 0x0b (RDP, TLS, CredSSP, CredSSP-EX) first, then TLS only: the RDP_NEG_REQ requestedProtocols field.
    self.assertEqual([chunk[-4:] for chunk in (server.received[0][0], server.received[1][0])],
                     [b"\x0b\x00\x00\x00", b"\x01\x00\x00\x00"])

  def test_only_a_negotiate_message_goes_out_never_an_authenticate(self):
    _, server = _probe([x224_confirm(2, CREDSSP), "TLS", credssp_reply(challenge())], [x224_confirm(3, 5)])
    sent = b"".join(server.received[0])
    self.assertEqual(sent.count(b"NTLMSSP\x00"), 1)
    self.assertIn(b"NTLMSSP\x00\x01\x00\x00\x00", sent)
    self.assertNotIn(b"NTLMSSP\x00\x03\x00\x00\x00", sent)

  def test_no_target_name_reaches_a_finding_or_raw_data(self):
    result, _ = _probe([x224_confirm(2, CREDSSP), "TLS", credssp_reply(challenge())], [x224_confirm(3, 5)])
    text = json.dumps(result)
    for name in (HOST_NAME, DOMAIN_NAME, HOST_NAME.lower(), DOMAIN_NAME.lower()):
      self.assertNotIn(name, text)

  def test_tls_only_server_does_not_require_nla(self):
    result, _ = _probe([x224_confirm(2, TLS)])
    self.assertIn(NLA_TITLE, _titles(result))
    finding = next(f for f in result["findings"] if f["title"] == NLA_TITLE)
    self.assertEqual(finding["severity"], "MEDIUM")
    self.assertEqual(result["nla_required"], False)
    self.assertNotIn("ntlm", result)

  def test_standard_rdp_security_does_not_require_nla(self):
    result, _ = _probe([x224_confirm(2, STANDARD)])
    self.assertIn(NLA_TITLE, _titles(result))

  def test_nla_offered_but_not_required_when_a_tls_only_request_is_accepted(self):
    result, _ = _probe([x224_confirm(2, CREDSSP), "TLS", credssp_reply(challenge())], [x224_confirm(2, TLS)])
    self.assertIn(NLA_TITLE, _titles(result))
    self.assertEqual(result["ntlm"]["version"], "10.0.17763")

  def test_a_non_rdp_answer_is_not_negotiation(self):
    # Another product's banner, and an emulator that answers with an empty or short reply (T-Pot style).
    for reply in (b"HTTP/1.1 400 Bad Request\r\n\r\n", b"", b"\x03\x00\x00\x07\xd0"):
      result, _ = _probe([reply])
      self.assertEqual(_titles(result), ["RDP service detected"], reply)
      self.assertNotIn("nla_required", result)

  def test_a_garbage_credssp_stage_leaves_the_negotiation_result(self):
    result, _ = _probe([x224_confirm(2, CREDSSP), "TLS", b"not ntlm"], [x224_confirm(3, 5)])
    self.assertEqual(result["nla_required"], True)
    self.assertNotIn("ntlm", result)

  def test_a_server_that_never_answers_is_bounded(self):
    server = Scripted([b""])  # reads our request, answers nothing
    worker = _worker()
    worker.timeout_profile = None
    try:
      result = worker._service_info_rdp("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(_titles(result), ["RDP service detected"])

  def test_an_out_of_scope_target_gets_no_packet(self):
    server = Scripted([x224_confirm(2, TLS)])
    transport_guard.activate(transport_guard.TransportPolicy("192.0.2.10"))
    self.addCleanup(transport_guard.activate, None)
    try:
      _worker()._service_info_rdp("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(server.connections, 0)


class TestRdpFixRound(unittest.TestCase):
  def test_auth_only_skips_the_credssp_exchange_but_keeps_the_x224_negotiation(self):
    result, server = _probe([x224_confirm(2, CREDSSP), "TLS", credssp_reply(challenge())], [x224_confirm(3, 5)],
                            credential_attempts="auth_only")
    self.assertEqual(result["ntlm"], "skipped: credential_attempts auth_only")
    self.assertEqual(result["nla_required"], True)  # the negotiation itself carries no authentication
    self.assertNotIn(b"NTLMSSP", b"".join(b"".join(conn) for conn in server.received))

  def test_a_confirm_that_is_not_a_well_formed_x224_confirm_is_not_rdp(self):
    good = x224_confirm(2, TLS)
    bad_tpkt_version = b"\x02" + good[1:]
    bad_tpkt_length = good[:2] + b"\x00\x30" + good[4:]
    bad_li = good[:4] + b"\x09" + good[5:]
    bad_neg_length = good[:13] + b"\x07" + good[14:]
    bad_neg_type = good[:11] + b"\x09" + good[12:]
    short_bare = tpkt(b"\x06\xd0")
    for reply in (bad_tpkt_version, bad_tpkt_length, bad_li, bad_neg_length, bad_neg_type, short_bare):
      result, _ = _probe([reply])
      self.assertEqual(_titles(result), ["RDP service detected"], reply)
      self.assertNotIn("nla_required", result)

  def test_rdp_on_an_unknown_port_is_found_and_another_service_there_is_not_taken_for_rdp(self):
    result, _ = _probe([x224_confirm(2, TLS)], protocol="unknown")
    self.assertIn(NLA_TITLE, _titles(result))
    for reply in (b"\x00\x00\x00\x04\x00\x00\x00\x00\x00", b"HTTP/1.1 400 Bad Request\r\n\r\n", b""):  # h2c, HTTP, silent
      result, _ = _probe([reply], protocol="unknown")
      self.assertIsNone(result)

  def test_the_rdp_check_is_routed_to_unknown_ports_before_the_h2c_probe(self):
    self.assertIn("unknown", constants.PROBE_PROTOCOL_MAP["_service_info_rdp"])
    methods = [m for group in constants.FEATURE_CATALOG for m in group["methods"]]
    self.assertLess(methods.index("_service_info_rdp"), methods.index("_service_info_h2c"))

  def test_a_server_that_drips_the_tls_handshake_returns_within_the_deadline(self):
    server = Scripted([x224_confirm(2, CREDSSP), Drip(b"\x16", 0.2)])
    worker = _worker()
    worker._target_timeout = lambda standard: 1.0
    started = time.monotonic()
    try:
      result = worker._service_info_rdp("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertLess(time.monotonic() - started, 1.0 + 0.5)  # the one deadline, plus 0.5 s
    self.assertNotIn("ntlm", result)


class TestRdpSplitConfirm(unittest.TestCase):
  def test_a_confirm_sent_in_two_writes_is_read_whole_on_3389_and_on_an_unknown_port(self):
    for protocol in (None, "unknown"):
      result, _ = _split_probe(protocol)
      self.assertIn(NLA_TITLE, _titles(result), protocol)


def _split_probe(protocol):
  server = Scripted([Split(x224_confirm(2, TLS), 6)])
  try:
    worker = _worker()
    if protocol:
      worker.state["port_protocols"] = {server.port: protocol}
    return worker._service_info_rdp("127.0.0.1", server.port), server
  finally:
    server.close()


class TestRdpShortFirstRead(unittest.TestCase):
  def test_a_confirm_split_after_byte_1_2_or_3_is_found(self):
    for at in (1, 2, 3):
      server = Scripted([Split(x224_confirm(2, TLS), at)])
      try:
        result = _worker()._service_info_rdp("127.0.0.1", server.port)
      finally:
        server.close()
      self.assertIn(NLA_TITLE, _titles(result), at)
