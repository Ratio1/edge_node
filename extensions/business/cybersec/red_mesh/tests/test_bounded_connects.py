"""RM-273 G: requests/urllib3 connects of scan traffic are bounded like `dial_within_budget`, the graybox client
dials the address its scope check approved, and Host/SNI keep the name. No network: fake resolver answers, the
connect stubbed below `socket.socket`, live peers on 127.0.0.1."""

import socket
import ssl
import threading
import time
import unittest
from unittest.mock import patch

import requests

from extensions.business.cybersec.red_mesh.graybox.http_client import GrayboxHttpClient, GrayboxScopeError
from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest
from extensions.business.cybersec.red_mesh.tenancy.execution import ExecutionBinding
from extensions.business.cybersec.red_mesh.worker import transport_guard
from . import test_response_fingerprint as fingerprint
from .test_response_fingerprint import _Peer, _TlsPeer

TIMEOUT = 0.2


def _session():
  session = requests.Session()
  session.trust_env = False
  return session


class TestScanConnectBound(unittest.TestCase):
  SLOW, FAST = fingerprint.TestDnsMultiplicityBound.SLOW, fingerprint.TestDnsMultiplicityBound.FAST
  setUp = fingerprint.TestDnsMultiplicityBound.setUp  # connect stub: SLOW records eat their timeout, FAST refuse
  _zone = fingerprint.TestDnsMultiplicityBound._zone  # "multi.test": count - 1 bad records, then 127.0.0.1

  @classmethod
  def setUpClass(cls):
    transport_guard._install()  # before setUp stubs the connect, so the stub wraps the guard and not the reverse
    transport_guard._install_connect_bound()  # installed whatever the test order, as on a node that ran a scan

  def _scan_thread(self, policy=None):
    transport_guard.activate(policy, scan=True)
    self.addCleanup(transport_guard.activate, None)

  def test_blackholed_records_ahead_of_the_live_one_cost_one_budget(self):
    peer = _Peer.serving(b"ok")
    self.addCleanup(peer.close)
    self._scan_thread()
    for count in (2, 10, 20):
      with self.subTest(addresses=count):
        self._zone(self.SLOW, count, peer.port)
        started = time.monotonic()
        # Each record gets a fair share of what is left, so the live one behind them still answers (the
        # dual-stack case: a filtered AAAA ahead of a working A record).
        self.assertEqual(_session().get(f"http://multi.test:{peer.port}/", timeout=TIMEOUT).status_code, 200)
        elapsed = time.monotonic() - started
        # Unbounded this is (count - 1) x TIMEOUT before the live record is even tried.
        self.assertLess(elapsed, TIMEOUT * 3, f"{count} A-records held one request for {elapsed:.1f}s")

  def test_fast_failing_records_fall_through_to_the_live_one_under_the_budget(self):
    peer = _Peer.serving(b"ok")
    self.addCleanup(peer.close)
    self._scan_thread()
    self._zone(self.FAST, 10, peer.port)
    response = _session().get(f"http://multi.test:{peer.port}/", timeout=TIMEOUT)
    self.assertEqual(response.status_code, 200)
    self.assertEqual(sum(1 for host in self.dials if host.startswith(self.FAST)), 9)
    self.assertIn(f"Host: multi.test:{peer.port}\r\n".encode(), peer.requests[-1])

  def test_a_transport_guard_pin_still_answers_and_dns_is_never_asked(self):
    peer = _Peer.serving(b"ok")
    self.addCleanup(peer.close)
    asked, real = [], transport_guard._real_getaddrinfo
    self._scan_thread(transport_guard.TransportPolicy("multi.test", pins={"multi.test": "127.0.0.1"}))
    with patch.object(transport_guard, "_real_getaddrinfo",
                      side_effect=lambda host, *args: asked.append(host) or real(host, *args)):
      response = _session().get(f"http://multi.test:{peer.port}/", timeout=TIMEOUT)
    self.assertEqual(response.status_code, 200)
    self.assertNotIn("multi.test", asked)
    self.assertEqual(self.dials, ["127.0.0.1"])
    self.assertEqual(transport_guard.current().refused_count, 0)

  def test_a_scan_connect_without_a_connect_timeout_is_bounded_by_the_scan_default(self):
    peer = _Peer.serving(b"ok")
    self.addCleanup(peer.close)
    self._scan_thread()
    self._zone(self.SLOW, 3, peer.port)
    timeouts, stub = [], socket.socket.connect

    def record(sock, address):
      timeouts.append(sock.gettimeout())
      return stub(sock, address)
    with patch.object(transport_guard, "SCAN_CONNECT_TIMEOUT", TIMEOUT), \
         patch.object(socket.socket, "connect", record):
      response = _session().get(f"http://multi.test:{peer.port}/", timeout=None)
    self.assertEqual(response.status_code, 200)
    self.assertNotIn(None, timeouts)  # unbounded, each blackhole would wait for the OS connect timeout
    self.assertLessEqual(sum(timeouts), TIMEOUT + 0.01)

  def test_the_tls_handshake_gets_the_connect_timeout_not_the_last_attempts_share(self):
    peer = _TlsPeer.serving(b"ok")
    self.addCleanup(peer.close)
    _TlsPeer.server_names.clear()
    self._scan_thread()
    self._zone(self.SLOW, 3, peer.port)
    handshakes, real_wrap = [], ssl.SSLContext.wrap_socket

    def wrap(context, sock, *args, **kwargs):
      if not kwargs.get("server_side"):  # the peer's own accept side wraps too
        handshakes.append(sock.gettimeout())
      return real_wrap(context, sock, *args, **kwargs)
    with patch.object(ssl.SSLContext, "wrap_socket", wrap):
      response = _session().get(f"https://multi.test:{peer.port}/", timeout=TIMEOUT, verify=False)
    self.assertEqual(response.status_code, 200)
    self.assertEqual(handshakes, [TIMEOUT])  # the live record dialed with about a third of it
    self.assertEqual(set(_TlsPeer.server_names), {"multi.test"})

  def test_a_roe_strict_policy_still_refuses_off_target_names_and_ips_through_the_bound(self):
    peer = _Peer.serving(b"ok")
    self.addCleanup(peer.close)
    real = transport_guard._real_getaddrinfo
    self._scan_thread(transport_guard.TransportPolicy("127.0.0.1"))
    off_target = lambda host, *args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", 0))] \
      if host == "off.test" else real(host, *args)
    with patch.object(transport_guard, "_real_getaddrinfo", side_effect=off_target):
      for url in (f"http://off.test:{peer.port}/", f"http://127.0.0.3:{peer.port}/"):
        with self.assertRaises(requests.ConnectionError):
          _session().get(url, timeout=TIMEOUT)
    policy = transport_guard.current()
    self.assertEqual(policy.refused_count, 2)
    self.assertEqual(policy.report_fields()["transport_refused_reasons"], ["out_of_scope"])

  def test_a_thread_without_the_scan_mark_connects_as_before(self):
    peer = _Peer.serving(b"ok")
    self.addCleanup(peer.close)
    transport_guard.activate(None)  # the node's own traffic
    self._zone(self.SLOW, 3, peer.port)
    started = time.monotonic()
    self.assertEqual(_session().get(f"http://multi.test:{peer.port}/", timeout=TIMEOUT).status_code, 200)
    self.assertGreaterEqual(time.monotonic() - started, TIMEOUT * 2)  # each blackhole got its own timeout


class TestScanMark(unittest.TestCase):

  def test_a_job_thread_and_its_helpers_are_scan_traffic_but_exempt_node_traffic_is_not(self):
    seen = {}

    def job():
      seen["job"] = transport_guard.scanning()
      helper = threading.Thread(target=transport_guard.inherit(lambda: seen.update(helper=transport_guard.scanning())))
      helper.start()
      helper.join()
      with transport_guard.exempt():
        seen["exempt"] = transport_guard.scanning()
    worker = fingerprint._make_worker()
    worker.execute_job = job
    worker._execute_guarded()
    self.assertEqual(seen, {"job": True, "helper": True, "exempt": False})
    self.assertFalse(transport_guard.scanning())


class TestGrayboxConnectPin(unittest.TestCase):
  """A name's first answer is approved by the check; every later lookup rebinds it to a private record. Public
  records are served by local peers in the connect stub, so nothing leaves the host."""

  APPROVED, OTHER, REBOUND = "93.184.215.14", "93.184.215.15", "10.0.0.5"
  SLOW = ("93.184.215.20", "93.184.215.21")  # blackholed: eat the socket timeout, then time out

  def setUp(self):
    self.lookups, self.dials, self.serve, self.zone, self.lookup_delay = [], [], {}, {}, 0
    real_lookup, real_connect, test = socket.getaddrinfo, socket.socket.connect, self

    def lookup(host, *args, **kwargs):
      answers = test.zone.get(host)
      if answers is None:
        if host == "localhost" or host[:1].isdigit():
          return real_lookup(host, *args, **kwargs)
        raise socket.gaierror(socket.EAI_NONAME, "not in the test zone")  # never ask a real resolver
      test.lookups.append(host)
      time.sleep(test.lookup_delay)
      count = test.lookups.count(host)
      ips = answers[count - 1] if count <= len(answers) else [test.REBOUND]
      return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

    def connect(sock, address):
      test.dials.append(address[0])
      if address[0] in test.serve:
        return real_connect(sock, ("127.0.0.1", test.serve[address[0]]))
      if address[0] in test.SLOW:
        time.sleep(sock.gettimeout() or 0)
        raise socket.timeout("timed out")
      if address[0] == test.REBOUND:
        raise ConnectionRefusedError("rebound address dialed")
      return real_connect(sock, address)

    for patcher in (patch("socket.getaddrinfo", side_effect=lookup), patch.object(socket.socket, "connect", connect)):
      patcher.start()
      self.addCleanup(patcher.stop)

  def _peer(self, peer, *names, address=None):
    self.addCleanup(peer.close)
    address = address or self.APPROVED
    self.serve[address] = peer.port
    for name in names:
      self.zone[name] = [[address]]
    return peer

  def _bound_client(self, url):
    target = {"kind": "webapp", "url": url, "allowedPathPrefix": "/app"}
    binding = ExecutionBinding({
      "schema_version": 2, "namespace": "deployment",
      "tenant_id": "tn_11111111-1111-4111-8111-111111111111",
      "engagement_id": "en_33333333-3333-4333-8333-333333333333",
      "engagement_asset_id": "ea_1", "engagement_hash": "e" * 64,
      "asset_target": target, "asset_target_digest": canonical_digest(target),
      "actor_id": "actor", "actor_generation": "generation-1",
      "node_failure_policy": "stop", "original_launcher": "node-a", "participant_order": ["node-a"],
    })
    return GrayboxHttpClient(url, execution_binding=binding)  # private targets refused: the check resolves

  def test_the_connect_uses_the_checked_address_with_one_lookup_and_keeps_host_and_sni(self):
    peer = self._peer(_TlsPeer.serving(b"ok"), "pinned.test")
    _TlsPeer.server_names.clear()
    session = self._bound_client(f"https://pinned.test:{peer.port}/app").wrap_session(_session())
    response = session.get("/app/page", verify=False, timeout=2)
    self.assertEqual(response.status_code, 200)
    self.assertEqual(self.dials, [self.APPROVED])
    self.assertEqual(self.lookups, ["pinned.test"], "the adapter re-check and the connect reuse the hop's lookup")
    self.assertEqual(set(_TlsPeer.server_names), {"pinned.test"})
    self.assertIn(f"Host: pinned.test:{peer.port}\r\n".encode(), peer.requests[-1])

  def test_an_idn_host_is_checked_and_pinned_under_the_name_requests_dials(self):
    peer = self._peer(_Peer.serving(b"ok"), "xn--bcher-kva.test")
    session = GrayboxHttpClient(f"http://bücher.test:{peer.port}/").wrap_session(_session())
    self.assertEqual(session.get("/", timeout=2).status_code, 200)
    self.assertEqual(self.dials, [self.APPROVED])
    self.assertEqual(self.lookups, ["xn--bcher-kva.test"])
    self.assertIn(f"Host: xn--bcher-kva.test:{peer.port}\r\n".encode(), peer.requests[-1])

  def test_a_raw_send_is_checked_and_pinned(self):
    peer = self._peer(_Peer.serving(b"ok"), "pinned.test")
    session = GrayboxHttpClient(f"http://pinned.test:{peer.port}/").wrap_session(_session())
    send = lambda host: session.send(requests.Request("GET", f"http://{host}:{peer.port}/").prepare(), timeout=2)
    with self.assertRaises(GrayboxScopeError):
      send("elsewhere.test")  # the adapter is mounted: the raw send is checked at all
    self.assertEqual(send("pinned.test").status_code, 200)
    self.assertEqual(self.dials, [self.APPROVED])
    self.assertEqual(self.lookups, ["pinned.test"])

  def test_a_redirect_hop_gets_its_own_check_and_pin(self):
    # A hop to another host is refused as cross-origin, so the per-hop case is the same name answering anew.
    second = self._peer(_Peer.serving(b"ok"), address=self.OTHER)
    first = self._peer(_Peer(lambda: [(b"", 0)], declared=0, headers=b"Location: /next\r\n"))
    self.zone["a.test"] = [[self.APPROVED], [self.OTHER]]
    session = GrayboxHttpClient(f"http://a.test:{first.port}/").wrap_session(_session())
    with patch.object(requests.adapters.HTTPAdapter, "build_response", _location_as_302):
      response = session.get("/", allow_redirects=True, timeout=2)
    self.assertEqual(response.status_code, 200)
    self.assertEqual(self.dials, [self.APPROVED, self.OTHER])
    self.assertEqual(self.lookups, ["a.test", "a.test"])

  def test_the_lookup_and_every_address_attempt_share_one_connect_budget(self):
    peer = self._peer(_Peer.serving(b"ok"), "slow.test")
    self.zone["slow.test"] = [[*self.SLOW, self.APPROVED]]
    self.lookup_delay = 0.8 * 0.5
    session = GrayboxHttpClient(f"http://slow.test:{peer.port}/").wrap_session(_session())
    started = time.monotonic()
    try:
      session.get("/", timeout=(0.5, 2))
    except requests.ConnectionError:
      pass  # whether the live record is reached in what the lookup left is not the point
    elapsed = time.monotonic() - started
    # Two budgets (lookup, then the connect) take 0.4 + 0.5 s here.
    self.assertLess(elapsed, 0.5 * 1.4, f"one hop took {elapsed:.2f}s")


_real_build_response = requests.adapters.HTTPAdapter.build_response


def _location_as_302(adapter, request, raw):
  """The test peer always says 200; a response carrying a Location becomes a 302."""
  response = _real_build_response(adapter, request, raw)
  if "Location" in response.headers:
    response.status_code = 302
  return response


if __name__ == "__main__":
  unittest.main()
