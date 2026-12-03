"""RM-166 Phase 4: MSRPC endpoint mapper presence (one DCE/RPC bind, no call)."""
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh import constants
from extensions.business.cybersec.red_mesh.worker import transport_guard
from .conftest import DummyOwner, PentestLocalWorker
from .windows_fixture import Scripted

TITLE = "MSRPC endpoint mapper is reachable"
BIND_ACK = b"\x05\x00\x0c\x03\x10\x00\x00\x00\x3c\x00\x00\x00\x01\x00\x00\x00" + bytes(40)
BIND_NAK = b"\x05\x00\x0d\x03\x10\x00\x00\x00\x2c\x00\x00\x00\x01\x00\x00\x00" + bytes(28)


def _worker():
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rpc", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[135])
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.state["scan_metadata"] = {}
  return worker


def _probe(reply):
  server = Scripted([reply])
  try:
    result = _worker()._service_info_msrpc("127.0.0.1", server.port)
  finally:
    server.close()
  return result, server


class TestMsrpc(unittest.TestCase):
  def test_a_bind_ack_or_nak_is_the_endpoint_mapper_and_only_a_bind_is_sent(self):
    for reply in (BIND_ACK, BIND_NAK):
      result, server = _probe(reply)
      finding = next(f for f in result["findings"] if f["title"] == TITLE)
      self.assertEqual(finding["severity"], "LOW")
      sent = b"".join(server.received[0])
      self.assertEqual((len(sent), sent[0], sent[2]), (72, 5, 11))  # one connection-oriented PDU: a bind, no request
      self.assertEqual(server.connections, 1)

  def test_another_service_or_a_silent_one_is_not_msrpc(self):
    for reply in (b"HTTP/1.1 400 Bad Request\r\n\r\n", b"", b"\x05\x00\x02\x03" + bytes(12), b"SSH-2.0-x\r\n"):
      result, _ = _probe(reply)
      self.assertEqual(result["findings"], [], reply)

  def test_the_port_routes_to_the_probe(self):
    self.assertEqual(constants.WELL_KNOWN_PORTS[135], "msrpc")
    self.assertEqual(constants.PROBE_PROTOCOL_MAP["_service_info_msrpc"], frozenset({"msrpc"}))
    self.assertIn("_service_info_msrpc", constants.NETWORK_FEATURE_METHODS)

  def test_an_out_of_scope_target_gets_no_packet(self):
    server = Scripted([BIND_ACK])
    transport_guard.activate(transport_guard.TransportPolicy("192.0.2.10"))
    self.addCleanup(transport_guard.activate, None)
    try:
      _worker()._service_info_msrpc("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(server.connections, 0)
