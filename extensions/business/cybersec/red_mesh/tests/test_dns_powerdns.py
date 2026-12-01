"""RM-166 Phase 4: the DNS probe's version.bind answer names its product on the finding (PowerDNS and the others)."""
import socket
import struct
import threading
import unittest
from unittest.mock import MagicMock

from .conftest import DummyOwner, PentestLocalWorker


def _answer(txt):
  """A UDP responder on 127.0.0.1 that answers every CHAOS TXT query with `txt`; returns (port, close)."""
  server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  server.bind(("127.0.0.1", 0))

  def run():
    try:
      data, peer = server.recvfrom(512)
    except OSError:
      return
    question = data[12:]
    rdata = bytes([len(txt)]) + txt
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 3, 0, len(rdata)) + rdata
    server.sendto(data[:2] + struct.pack(">HHHHH", 0x8400, 1, 1, 0, 0) + question + answer, peer)
  threading.Thread(target=run, daemon=True).start()
  return server.getsockname()[1], server.close


def _probe(txt):
  port, close = _answer(txt)
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-dns", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[53])
  worker.roe_strict = True  # AXFR and recursion are held: only the CHAOS query is sent
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  try:
    result = worker._service_info_dns("127.0.0.1", port)
  finally:
    close()
  return next(f for f in result["findings"] if f["title"].startswith("DNS version disclosure"))


class TestDnsProductOnTheFinding(unittest.TestCase):
  def test_powerdns_authoritative_and_recursor_answers_carry_the_powerdns_key_and_version(self):
    for txt in (b"PowerDNS Authoritative Server 4.8.2", b"PowerDNS Recursor 5.0.1"):
      finding = _probe(txt)
      self.assertEqual((finding["product"], finding["version"]), ("powerdns", txt.split()[-1].decode()))

  def test_other_servers_keep_their_own_key_and_an_unknown_answer_names_no_product(self):
    self.assertEqual(_probe(b"dnsmasq-2.80")["product"], "dnsmasq")
    self.assertEqual(_probe(b"9.18.24-S1")["product"], "bind")
    unknown = _probe(b"Microsoft DNS 6.1.7601")
    self.assertEqual((unknown.get("product", ""), unknown.get("version", "")), ("", ""))
