"""RM-165 Phase 2 items 4 and 5: UDP discovery over a rate-capped top-N list, and the SNMPv2c GET it runs on
UDP 161. The packets are checked with an independent strict BER decoder (the old probe's packet fails it)."""
import json
import socket
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.constants import NETWORK_FEATURE_METHODS
from extensions.business.cybersec.red_mesh.tests.test_execution_binding_models import binding_payload
from extensions.business.cybersec.red_mesh.tests.test_probes import DummyOwner
from extensions.business.cybersec.red_mesh.worker import transport_guard, udp_discovery
from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker

TARGET = "192.0.2.10"
OLD_SNMP_PACKET = bytes.fromhex(
  "302e020103300702010304067075626c6963a019020405f5e10002010002010030100406082b060102010101000500")
SYS_DESCR = "1.3.6.1.2.1.1.1.0"


def ber(data):
  """Strict BER: every length exact, nothing left over. A list of (tag, value); constructed values decoded."""
  out, pos = [], 0
  while pos < len(data):
    tag = data[pos]
    if pos + 1 >= len(data):
      raise ValueError("truncated")
    length, pos = data[pos + 1], pos + 2
    if length & 0x80:
      count = length & 0x7F
      if not 1 <= count <= 2 or pos + count > len(data):
        raise ValueError("bad length")
      length, pos = int.from_bytes(data[pos:pos + count], "big"), pos + count
    if pos + length > len(data):
      raise ValueError("length past the end")
    value, pos = data[pos:pos + length], pos + length
    out.append((tag, ber(value) if tag & 0x20 else value))
  return out


def oid(value):
  first, rest, parts, number = value[0], value[1:], [], 0
  for byte in rest:
    number = (number << 7) | (byte & 0x7F)
    if not byte & 0x80:
      parts.append(number)
      number = 0
  return ".".join(str(part) for part in [first // 40, first % 40, *parts])


def integer(value):
  return int.from_bytes(value, "big", signed=True)


def tlv(tag, body):
  return udp_discovery.ber_tlv(tag, body)


def get_response(community=b"public", descr=b"Linux roe-lab 6.8", request_id=1, oid_text=SYS_DESCR):
  oid_body = udp_discovery.ber_oid(oid_text)
  varbind = tlv(0x30, tlv(0x06, oid_body) + tlv(0x04, descr))
  pdu = tlv(0xA2, udp_discovery.ber_int(request_id) + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, varbind))
  return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, community) + pdu)


def sent_id(packet):
  """The id a reply must carry: the DNS or NetBIOS transaction id, the SNMPv3 msgID, the v1/v2c request id."""
  if packet[0] != 0x30:
    return packet[:2]
  [(_, message)] = ber(packet)
  return integer(message[1][1][0][1]) if integer(message[0][1]) == 3 else integer(message[2][1][0][1])


def v3_report(msg_id):
  """An SNMPv3 Report (noAuthNoPriv) carrying `msg_id`; the varbinds are not read."""
  header = tlv(0x30, udp_discovery.ber_int(msg_id) + udp_discovery.ber_int(65507) + tlv(0x04, b"\x00")
               + udp_discovery.ber_int(3))
  pdu = tlv(0xA8, udp_discovery.ber_int(msg_id) + udp_discovery.ber_int(0) + udp_discovery.ber_int(0) + tlv(0x30, b""))
  return tlv(0x30, udp_discovery.ber_int(3) + header + tlv(0x04, b"") + tlv(0x30, tlv(0x04, b"") * 2 + pdu))


def echo(udp, reply):
  """A reply built from the id of the last datagram sent: `reply(id)`."""
  return lambda fake: reply(sent_id(udp.sent[-1][1]))


def worker(ports, safety_profile=None, exceptions=None, enabled=None):
  config = {"execution_binding": binding_payload(), "safety_profile": safety_profile}
  w = PentestLocalWorker(owner=DummyOwner(), target=TARGET, job_id="job-udp", initiator="init@example",
                         local_id_prefix="1", worker_target_ports=list(ports), exceptions=exceptions,
                         enabled_features=list(enabled if enabled is not None else NETWORK_FEATURE_METHODS),
                         execution_config=config)
  w.stop_event = MagicMock()
  w.stop_event.is_set.return_value = False
  w.stop_event.wait.return_value = False
  return w


class FakeUdp:
  """Every datagram sent, on any socket; a reply only for the ports in `replies`."""

  def __init__(self, replies=None, source=TARGET, refuse=()):
    self.replies = dict(replies or {})
    self.source, self.refuse = source, set(refuse)
    self.sent = []
    self.events = []

  def socket(self, *args, **kwargs):
    fake, owner = MagicMock(), self

    def sendto(data, address):
      if address[1] in owner.refuse:
        raise transport_guard.TransportDenied(13, "roe_strict: out_of_scope")
      owner.sent.append((address[1], bytes(data)))
      owner.events.append("send")
      fake.port = address[1]
      return len(data)

    def recvfrom(size):
      if fake.port in owner.replies:
        reply = owner.replies[fake.port]
        return (reply(fake) if callable(reply) else reply), (owner.source, fake.port)
      raise socket.timeout()
    fake.sendto.side_effect, fake.recvfrom.side_effect = sendto, recvfrom
    return fake

  def run(self, w):
    with patch(f"{udp_discovery.__name__}.socket.socket", side_effect=self.socket), \
         patch("extensions.business.cybersec.red_mesh.worker.service.infrastructure.socket.socket",
               side_effect=self.socket):
      w._udp_discovery()
    return dict(self.sent)


class TestSnmpPackets(unittest.TestCase):
  def test_the_old_packet_fails_a_strict_decode_and_the_new_get_is_well_formed_v2c(self):
    with self.assertRaises(ValueError):
      ber(OLD_SNMP_PACKET)
    [(tag, message)] = ber(udp_discovery.snmp_v2c_get("public", SYS_DESCR, request_id=0x1234))
    self.assertEqual(tag, 0x30)
    (version_tag, version), (community_tag, community), (pdu_tag, pdu) = message
    self.assertEqual((version_tag, integer(version), community_tag, community, pdu_tag), (0x02, 1, 0x04, b"public", 0xA0))
    (_, request_id), (_, error_status), (_, error_index), (list_tag, varbinds) = pdu
    self.assertEqual((integer(request_id), integer(error_status), integer(error_index), list_tag),
                     (0x1234, 0, 0, 0x30))
    [(_, [(oid_tag, oid_value), (null_tag, null_value)])] = varbinds
    self.assertEqual((oid_tag, oid(oid_value), null_tag, null_value), (0x06, SYS_DESCR, 0x05, b""))

  def test_getnext_packet_and_large_oid_use_shared_codec(self):
    requested_oid = "1.3.6.1.2.1.4.20.1.128"
    [(_, message)] = ber(udp_discovery.snmp_v2c_get("public", requested_oid, 7, pdu_tag=0xA1, version=0))
    self.assertEqual(integer(message[0][1]), 0)
    self.assertEqual(message[2][0], 0xA1)
    [(_, [(oid_tag, encoded_oid), (null_tag, null_value)])] = message[2][1][-1][1]
    self.assertEqual((oid_tag, oid(encoded_oid), null_tag, null_value),
                     (0x06, requested_oid, 0x05, b""))

  def test_the_v3_discovery_is_well_formed_and_carries_no_community(self):
    packet = udp_discovery.snmp_v3_discovery(request_id=7)
    self.assertNotIn(b"public", packet)
    [(_, [(_, version), (_, header), (_, security), (_, scoped)])] = ber(packet)
    self.assertEqual(integer(version), 3)
    (_, msg_id), (_, max_size), (_, flags), (_, model) = header
    self.assertEqual((integer(msg_id), flags, integer(model)), (7, b"\x04", 3))
    [(_, usm)] = ber(security)
    self.assertEqual([value for _, value in usm], [b"", b"\x00", b"\x00", b"", b"", b""])
    (_, engine), (_, context), (pdu_tag, pdu) = scoped
    self.assertEqual((engine, context, pdu_tag, pdu[-1]), (b"", b"", 0xA0, (0x30, [])))

  def test_a_get_response_decodes_to_its_community_and_sys_descr(self):
    self.assertEqual(udp_discovery.parse_snmp_response(get_response()),
                     {"version": 1, "community": b"public", "pdu": 0xA2, "request_id": 1, "error_status": 0,
                      "values": [(SYS_DESCR, b"Linux roe-lab 6.8")]})
    self.assertIsNone(udp_discovery.parse_snmp_response(OLD_SNMP_PACKET[:20]))


class TestUdpDiscovery(unittest.TestCase):
  def test_only_this_workers_ports_get_a_datagram_and_silence_is_open_filtered(self):
    w = worker([22, 53, 123, 1900, 8080], exceptions=[1900])
    udp = FakeUdp()
    udp.replies[53] = echo(udp, lambda txid: txid + b"\x80\x00" + b"\x00" * 8)
    sent = udp.run(w)
    self.assertEqual(sorted(sent), [53, 123])  # 1900 is excluded, the rest are not this worker's ports
    self.assertEqual(w.state["udp_ports"], {"53": "open", "123": "open|filtered"})
    self.assertIn("_udp_discovery", w.state["service_info"]["53/udp"])
    self.assertNotIn("123/udp", w.state["service_info"])

  def test_every_protocol_has_its_payload_and_ntp_is_mode_3(self):
    w = worker(udp_discovery.UDP_PORTS, safety_profile="roe_strict")
    sent = FakeUdp().run(w)
    self.assertEqual(sorted(sent), sorted(udp_discovery.UDP_PORTS))
    self.assertEqual((len(sent[123]), sent[123][0] & 0x07), (48, 3))
    self.assertTrue(sent[1900].startswith(b"M-SEARCH * HTTP/1.1\r\n"))
    self.assertEqual(set(w.state["udp_ports"].values()), {"open|filtered"})

  def test_the_sends_are_rate_capped(self):
    w = worker(udp_discovery.UDP_PORTS)
    FakeUdp().run(w)
    waits = [call.args[0] for call in w.stop_event.wait.call_args_list]
    self.assertEqual(len(waits), len(udp_discovery.UDP_PORTS))
    self.assertTrue(all(wait >= udp_discovery.UDP_MIN_INTERVAL for wait in waits))

  def test_a_stop_sends_nothing_more(self):
    w = worker(udp_discovery.UDP_PORTS)
    w.stop_event.is_set.return_value = True
    self.assertEqual(FakeUdp().run(w), {})

  def test_roe_strict_sends_the_v3_discovery_on_161_never_a_community(self):
    w = worker([161], safety_profile="roe_strict")
    udp = FakeUdp()
    udp.replies[161] = echo(udp, v3_report)
    sent = udp.run(w)
    self.assertNotIn(b"public", sent[161])
    self.assertEqual(ber(sent[161])[0][1][0], (0x02, b"\x03"))
    self.assertEqual(w.state["udp_ports"], {"161": "open"})
    self.assertNotIn("_service_info_snmp", w.state["service_info"]["161/udp"])

  def test_a_lax_scan_runs_the_snmp_probe_on_udp_161_and_reads_the_reply(self):
    w = worker([161])
    owner = FakeUdp({161: lambda fake: get_response(request_id=integer(ber(owner.sent[-1][1])[0][1][2][1][0][1]))})
    with patch.object(PentestLocalWorker, "_snmp_walk_system_mib", return_value=None):
      sent = owner.run(w)
    self.assertEqual(ber(sent[161])[0][1][1], (0x04, b"public"))
    info = w.state["service_info"]["161/udp"]["_service_info_snmp"]
    self.assertEqual([finding["severity"] for finding in info["findings"]], ["HIGH"])
    self.assertEqual(info["banner"], "Linux roe-lab 6.8")
    self.assertEqual(w.state["udp_ports"], {"161": "open"})
    self.assertIn("_service_info_snmp", w.state["completed_tests"])

  def test_a_reply_from_another_source_or_with_another_request_id_is_not_counted(self):
    w = worker([53, 161])
    with patch.object(PentestLocalWorker, "_snmp_walk_system_mib", return_value=None):
      FakeUdp({53: b"\x00" * 12, 161: get_response()}, source="198.51.100.7").run(w)
    self.assertEqual(w.state["udp_ports"], {"53": "open|filtered", "161": "open|filtered"})
    w = worker([161])
    with patch.object(PentestLocalWorker, "_snmp_walk_system_mib", return_value=None):
      FakeUdp({161: get_response(request_id=0x7FFFFFFF + 5)}).run(w)
    self.assertEqual(w.state["udp_ports"], {"161": "open|filtered"})
    self.assertNotIn("public", json.dumps(w.state["service_info"]))

  def test_a_malformed_datagram_from_the_target_on_161_is_not_an_snmp_reply(self):
    w = worker([161])
    with patch.object(PentestLocalWorker, "_snmp_walk_system_mib", return_value=None):
      FakeUdp({161: b"\x30\x03garbage"}).run(w)
    self.assertEqual(w.state["udp_ports"], {"161": "open|filtered"})
    self.assertNotIn("161/udp", w.state["service_info"])

  def test_an_echoed_request_with_our_id_is_not_an_snmp_reply(self):
    # Only a GetResponse (0xA2) answers the v2c GET and a Report (0xA8) the v3 discovery.
    for profile in (None, "roe_strict"):
      with self.subTest(profile=profile):
        w = worker([161], safety_profile=profile)
        udp = FakeUdp()
        udp.replies[161] = lambda fake: udp.sent[-1][1]
        with patch.object(PentestLocalWorker, "_snmp_walk_system_mib", return_value=None):
          udp.run(w)
        self.assertEqual(w.state["udp_ports"], {"161": "open|filtered"})
        self.assertNotIn("161/udp", w.state["service_info"])

  def test_a_reply_with_another_id_leaves_the_port_open_filtered(self):
    # DNS and NetBIOS transaction ids and the SNMPv3 msgID are random per send; a reply must carry them.
    for port, wrong in ((53, lambda txid: bytes([txid[0] ^ 0xFF, txid[1]]) + b"\x80\x00" + b"\x00" * 8),
                        (137, lambda txid: bytes([txid[0], txid[1] ^ 0xFF]) + b"\x84\x00" + b"\x00" * 8),
                        (161, lambda msg_id: v3_report(msg_id ^ 0x5A5A))):
      with self.subTest(port=port):
        w = worker([port], safety_profile="roe_strict")
        udp = FakeUdp()
        udp.replies[port] = echo(udp, wrong)
        udp.run(w)
        self.assertEqual(w.state["udp_ports"], {str(port): "open|filtered"})
    ids = {bytes(udp_discovery.PAYLOADS[53]()[0][:2]) for _ in range(8)}
    self.assertGreater(len(ids), 1)

  def test_reply_content_is_never_stored(self):
    w = worker([53, 1900])
    udp = FakeUdp({1900: b"HTTP/1.1 200 OK\r\nSERVER: SEEDED-REPLY-7f3a\r\n\r\n"})
    udp.replies[53] = echo(udp, lambda txid: txid + b"SEEDED-REPLY-7f3a" * 2)
    udp.run(w)
    self.assertEqual(w.state["udp_ports"], {"53": "open", "1900": "open"})
    self.assertNotIn("SEEDED-REPLY-7f3a", json.dumps(w.state["service_info"]))

  def test_ics_safe_mode_sends_no_datagram(self):
    w = worker(udp_discovery.UDP_PORTS)
    w._ics_detected = True
    phase = next(entry for entry in w.PHASE_EXECUTION_PLAN if entry["phase"] == "udp_discovery")
    fake = FakeUdp()
    with patch(f"{udp_discovery.__name__}.socket.socket", side_effect=fake.socket), \
         patch("extensions.business.cybersec.red_mesh.worker.service.infrastructure.socket.socket",
               side_effect=fake.socket):
      w._execute_phase(phase)
      w._udp_discovery()
    self.assertEqual(fake.sent, [])

  def test_a_refused_send_on_161_records_no_state(self):
    for profile in (None, "roe_strict"):
      with self.subTest(profile=profile):
        w = worker([53, 161], safety_profile=profile)
        FakeUdp(refuse={161}).run(w)
        self.assertEqual(w.state["udp_ports"], {"53": "open|filtered"})

  def test_the_mib_walk_is_paced_and_a_stop_ends_it(self):
    w = worker([161])
    fake = FakeUdp()
    fake.replies[161] = echo(fake, lambda request_id: get_response(request_id=request_id, oid_text="1.3.6.1.2.1.1.1.0"))
    w.stop_event.wait.side_effect = lambda timeout: fake.events.append(("wait", timeout)) or False
    with patch("extensions.business.cybersec.red_mesh.worker.service.infrastructure.socket.socket",
               side_effect=fake.socket):
      w._snmp_walk_system_mib(TARGET, 161)
    sends = fake.events.count("send")
    self.assertGreater(sends, 1)
    for before, event in zip(fake.events, fake.events[1:]):
      if event == "send":
        self.assertEqual(before, ("wait", udp_discovery.UDP_MIN_INTERVAL))
    stopped = FakeUdp({161: get_response()})
    w.stop_event.wait.side_effect = None
    w.stop_event.wait.return_value = True
    with patch("extensions.business.cybersec.red_mesh.worker.service.infrastructure.socket.socket",
               side_effect=stopped.socket):
      w._snmp_walk_system_mib(TARGET, 161)
    self.assertEqual(stopped.sent, [])

  def test_the_mib_walk_takes_only_the_targets_reply_to_each_getnext(self):
    w = worker([161])
    w._emit_metadata = MagicMock()
    ics = b"Siemens SIMATIC S7-300"

    def walk(*replies):
      sent = []

      def socket_(*args, **kwargs):
        fake, queue = MagicMock(), []
        fake.sendto.side_effect = lambda data, address: sent.append(bytes(data)) or queue.extend(replies)

        def recvfrom(size):
          if not queue:
            raise socket.timeout()
          build, source = queue.pop(0)
          return build(sent_id(sent[-1])), (source, 161)
        fake.recvfrom.side_effect = recvfrom
        return fake
      with patch("extensions.business.cybersec.red_mesh.worker.service.infrastructure.socket.socket",
                 side_effect=socket_):
        return w._snmp_walk_system_mib(TARGET, 161)

    foreign = (lambda request_id: get_response(descr=ics, request_id=request_id), "198.51.100.7")
    stale = (lambda request_id: get_response(descr=ics, request_id=request_id + 1), TARGET)
    self.assertIsNone(walk(foreign, stale))  # no system metadata, no ICS finding
    echoed = (lambda request_id: udp_discovery.snmp_v2c_get("public", SYS_DESCR, request_id,
                                                             pdu_tag=0xA1, version=0), TARGET)  # a GETNEXT, 0xA1
    self.assertIsNone(walk(echoed))
    w._emit_metadata.assert_not_called()
    # Skipped, not ended: the target's reply with this GETNEXT's id after them still counts.
    ours = (lambda request_id: get_response(descr=ics, request_id=request_id), TARGET)
    self.assertEqual(walk(foreign, stale, echoed, ours)["system"]["sysDescr"], ics.decode())

  def test_the_tcp_service_loop_no_longer_runs_the_snmp_probe(self):
    w = worker([161], enabled=["_service_info_snmp"])
    w.state["open_ports"] = [161]
    with patch.object(PentestLocalWorker, "_service_info_snmp") as snmp:
      w._gather_service_info()
    snmp.assert_not_called()


if __name__ == "__main__":
  unittest.main()


class TestUdpMergeAndResume(unittest.TestCase):
  def test_open_wins_over_open_filtered_in_either_order(self):
    from .test_finalization_aggregation import _Host
    for first, second in (("open", "open|filtered"), ("open|filtered", "open")):
      with self.subTest(first=first):
        statuses = {"RM-0": {"udp_ports": {"161": first, "53": "open|filtered"}},
                    "RM-1": {"udp_ports": {"161": second}}}
        report = _Host()._get_aggregated_report(statuses, worker_cls=PentestLocalWorker)
        self.assertEqual(report["udp_ports"], {"161": "open", "53": "open|filtered"})

  def test_a_checkpoint_with_a_udp_service_key_resumes(self):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    state = {"open_ports": [53], "ports_scanned": [53, 161], "service_info": {"53": {}, "53/udp": {}, "161/udp": {}},
             "udp_ports": {"53": "open", "161": "open"}}
    self.assertTrue(PentesterApi01Plugin._resume_ports_in_slice({"state": state, "initial_ports": [53, 161]}))
    outside = {**state, "service_info": {"5353/udp": {}}}
    self.assertFalse(PentesterApi01Plugin._resume_ports_in_slice({"state": outside, "initial_ports": [53, 161]}))
