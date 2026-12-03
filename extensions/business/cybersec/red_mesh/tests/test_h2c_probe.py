"""RM-166 Phase 4: a cleartext HTTP/2 control endpoint (BuildKit's transport), named by no product."""
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh import constants
from extensions.business.cybersec.red_mesh.worker import transport_guard
from .conftest import DummyOwner, PentestLocalWorker
from .windows_fixture import Scripted

TITLE = "Cleartext HTTP/2 (gRPC) endpoint answers without TLS or login"
SETTINGS = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _probe(*script, port=None):
  server = Scripted(list(script))
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-h2c", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[1234])
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.state["scan_metadata"] = {}
  try:
    result = worker._service_info_h2c("127.0.0.1", port or server.port)
  finally:
    server.close()
  return result, server


class TestH2c(unittest.TestCase):
  def test_a_settings_answer_is_a_finding_that_names_no_product_and_only_the_preface_is_sent(self):
    result, server = _probe(SETTINGS)
    finding = next(f for f in result["findings"] if f["title"] == TITLE)
    self.assertEqual(finding["severity"], "LOW")
    self.assertNotIn("buildkit", str(result).lower())
    self.assertFalse(finding.get("product"))
    self.assertEqual(b"".join(server.received[0]), PREFACE + SETTINGS)  # no HEADERS, no gRPC call
    self.assertNotIn("port_convention", result)

  def test_port_1234_is_recorded_as_a_convention_in_raw_data_only(self):
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                local_id_prefix="1", worker_target_ports=[1234])
    worker._ask = lambda *args, **kwargs: SETTINGS  # the answer, with the convention port
    result = worker._service_info_h2c("127.0.0.1", 1234)
    self.assertEqual(result["port_convention"], "buildkit")
    self.assertNotIn("buildkit", " ".join(f["title"] + f["evidence"] + f["description"] for f in result["findings"]).lower())

  def test_http1_tls_silent_and_other_frames_give_nothing(self):
    for reply in (b"HTTP/1.1 400 Bad Request\r\n\r\n", b"\x16\x03\x01\x00\x02\x02\x28", b"",
                  b"\x00\x00\x00\x07\x00\x00\x00\x00\x00", b"\x00\x00\x00\x04\x00\x00\x00\x00\x01"):
      result, _ = _probe(reply)
      self.assertEqual(result["findings"], [], reply)

  def test_routing_only_to_ports_with_no_identified_service(self):
    self.assertEqual(constants.PROBE_PROTOCOL_MAP["_service_info_h2c"], frozenset({"unknown"}))
    self.assertIn("_service_info_h2c", constants.NETWORK_FEATURE_METHODS)

  def test_an_out_of_scope_target_gets_no_packet(self):
    server = Scripted([SETTINGS])
    transport_guard.activate(transport_guard.TransportPolicy("192.0.2.10"))
    self.addCleanup(transport_guard.activate, None)
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                local_id_prefix="1", worker_target_ports=[1234])
    try:
      worker._service_info_h2c("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(server.connections, 0)
