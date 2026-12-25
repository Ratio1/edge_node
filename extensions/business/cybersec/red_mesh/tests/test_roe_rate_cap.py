"""RM-164 Phase 2: the `roe_strict` per-target rate cap at the transport chokepoint.

Every scan send (here a UDP datagram to a loopback listener) waits for a slot of its target address's bucket; the
node's share is the cap divided by the job's nodes. A fake clock stands in for time: the fake stop event's `wait`
advances it instead of sleeping, so the waited time is exact.
"""
import errno
import socket
import threading
import time
import unittest
import unittest.mock
import weakref
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.constants import ROE_STRICT_TARGET_RATE
from extensions.business.cybersec.red_mesh.tests.test_execution_binding_models import binding_payload
from extensions.business.cybersec.red_mesh.tests.test_probes import DummyOwner
from extensions.business.cybersec.red_mesh.worker import syn_scan, transport_guard
from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker


class _FakeStop:
  """A stop event that is never set; its `wait` moves the fake clock forward instead of sleeping."""

  def __init__(self, case):
    self.case, self.stopped = case, False

  def is_set(self):
    return self.stopped

  def wait(self, seconds):
    self.case.now += seconds
    return False


def _peers(n):
  return [f"0xai_node_{index}" for index in range(n)]


class TestRoeRateCap(unittest.TestCase):
  def setUp(self):
    self.now = 1000.0
    for patcher in (patch.object(transport_guard, "_clock", lambda: self.now),
                    patch.object(transport_guard, "_buckets", weakref.WeakValueDictionary())):
      patcher.start()
      self.addCleanup(patcher.stop)
    self.addCleanup(transport_guard.activate, None)
    self.sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    self.sink.bind(("127.0.0.1", 0))
    self.addCleanup(self.sink.close)
    self.port = self.sink.getsockname()[1]
    self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    self.addCleanup(self.udp.close)

  def _activate(self, config, target="127.0.0.1", roe_strict=True):
    policy = transport_guard.policy_for(config, target, roe_strict=roe_strict)
    policy.stop_event = _FakeStop(self)
    transport_guard.activate(policy, scan=True)
    return policy

  def _send(self, n, host="127.0.0.1"):
    """Send n datagrams to `host`; return the fake seconds they waited."""
    start = self.now
    for _ in range(n):
      self.udp.sendto(b"x", (host, self.port))
    return self.now - start

  def test_n_sends_to_one_target_take_at_least_n_minus_burst_over_the_node_share(self):
    policy = self._activate({"selected_peers": _peers(2)})
    share = ROE_STRICT_TARGET_RATE / 2
    self.assertEqual(policy.rate, {"per_target": ROE_STRICT_TARGET_RATE, "node_share": share})
    n = 25
    self._send(1)
    self.now += 60  # a minute idle: the bucket holds no more than its burst
    self.assertAlmostEqual(self._send(n), (n - share) / share)

  def test_two_targets_have_separate_buckets(self):
    self._activate({"target_hosts": ["127.0.0.1", "127.0.0.2"]}, target="127.0.0.0/30")
    self.assertEqual(self._send(ROE_STRICT_TARGET_RATE), 0)  # the first target's burst, spent
    self.assertEqual(self._send(ROE_STRICT_TARGET_RATE, "127.0.0.2"), 0)  # the second target's own burst
    self.assertGreater(self._send(1), 0)

  def test_two_jobs_on_one_target_share_its_bucket_at_the_lower_share(self):
    first = self._activate({})  # a one-node job: 20/s; its worker holds the policy, so the bucket lives on
    self.assertEqual(self._send(ROE_STRICT_TARGET_RATE), 0)  # its burst, spent
    self._activate({"selected_peers": _peers(4)})  # a four-node job on the same target: 5/s, the same bucket
    self.assertAlmostEqual(self._send(5), 1.0)
    self.assertEqual(first.report_fields()["transport_rate_cap"]["node_share"], 5)  # the share applied, not its own

  def test_a_lax_policy_is_not_capped(self):
    policy = self._activate({"target_pin_ip": "127.0.0.1"}, target="shop.example.test", roe_strict=False)
    self.assertEqual(self._send(3 * ROE_STRICT_TARGET_RATE, "shop.example.test"), 0)
    self.assertNotIn("transport_rate_cap", policy.report_fields())

  def test_exempt_traffic_is_not_capped(self):
    self._activate({})
    self.assertEqual(self._send(ROE_STRICT_TARGET_RATE), 0)  # the burst, spent
    with transport_guard.exempt():
      self.assertEqual(self._send(3 * ROE_STRICT_TARGET_RATE), 0)
    self.assertGreater(self._send(1), 0)


  def test_a_udp_connect_takes_no_slot(self):
    self._activate({})
    self.assertEqual(self._send(ROE_STRICT_TARGET_RATE), 0)  # the burst, spent
    route = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    self.addCleanup(route.close)
    start = self.now
    route.connect(("127.0.0.1", self.port))  # the SYN scan's route pick: no packet leaves
    self.assertEqual(self.now - start, 0)

  def test_a_stop_refuses_a_send_even_with_a_free_slot(self):
    policy = self._activate({})
    policy.stop_event.stopped = True
    with self.assertRaises(transport_guard.TransportDenied) as caught:
      self._send(1)  # the bucket is full, yet nothing may leave after a stop
    self.assertEqual(caught.exception.errno, errno.ECANCELED)

  def test_a_port_cancelled_by_a_stop_is_not_recorded_as_scanned(self):
    config = {"execution_binding": binding_payload(), "safety_profile": "roe_strict"}
    w = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rate", initiator="init@example",
                           local_id_prefix="1", worker_target_ports=[9, 10], execution_config=config)
    w.stop_event = threading.Event()
    sock = unittest.mock.MagicMock()
    sock.connect_ex.return_value = errno.ECANCELED
    with patch("extensions.business.cybersec.red_mesh.worker.pentest_worker.socket.socket", return_value=sock):
      w._scan_ports_step()
    self.assertEqual(w.state["ports_scanned"], [])

  def test_a_syn_probe_cancelled_by_a_stop_is_not_recorded_as_scanned(self):
    config = {"execution_binding": binding_payload(), "safety_profile": "roe_strict"}
    w = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rate", initiator="init@example",
                           local_id_prefix="1", worker_target_ports=[9, 10], execution_config=config)
    w.stop_event, w.scan_mode = threading.Event(), "syn"
    def probe(target, port, timeout):
      if port == 9:
        w.stop_event.set()  # the stop lands after port 9's answer: port 9 is scanned and open
        return syn_scan.OPEN
      raise transport_guard.TransportDenied(errno.ECANCELED, "roe_strict: stopped")
    w.stop_event.clear()
    with patch.object(syn_scan, "syn_probe", side_effect=probe):
      w._scan_ports_step()
    self.assertEqual((w.state["ports_scanned"], w.state["open_ports"]), ([9], [9]))
    w2 = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rate", initiator="init@example",
                            local_id_prefix="1", worker_target_ports=[10], execution_config=config)
    w2.stop_event, w2.scan_mode = threading.Event(), "syn"
    with patch.object(syn_scan, "syn_probe", side_effect=transport_guard.TransportDenied(errno.ECANCELED, "stopped")):
      w2._scan_ports_step()  # cancelled before the SYN left: not scanned, not an error
    self.assertEqual(w2.state["ports_scanned"], [])
    w3 = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rate", initiator="init@example",
                            local_id_prefix="1", worker_target_ports=[10], execution_config=config)
    w3.stop_event, w3.scan_mode = threading.Event(), "syn"
    with patch.object(syn_scan, "syn_probe", side_effect=OSError(errno.ECANCELED, "a kernel error, not the stop")):
      w3._scan_ports_step()  # an ordinary OSError is a scan error: the port is recorded
    self.assertEqual(w3.state["ports_scanned"], [10])


class TestRoeRateCapStop(unittest.TestCase):
  def setUp(self):
    self.addCleanup(transport_guard.activate, None)

  def test_a_stop_during_a_wait_returns_at_once_and_sends_nothing(self):
    # 200 nodes: a 0.1/s share, so the second send is due 10 s later.
    config = {"execution_binding": binding_payload(), "safety_profile": "roe_strict", "selected_peers": _peers(200)}
    w = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-rate", initiator="init@example",
                           local_id_prefix="1", worker_target_ports=[9], execution_config=config)
    w.stop_event = threading.Event()
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", 0))
    sink.settimeout(0.5)
    self.addCleanup(sink.close)
    seen = {}

    def job():
      udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
      tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      try:
        udp.sendto(b"first", sink.getsockname())
        threading.Timer(0.2, w.stop).start()
        start = time.monotonic()
        try:
          udp.sendto(b"second", sink.getsockname())
        except transport_guard.TransportDenied as exc:
          seen["error"] = exc.errno
        seen["waited"] = time.monotonic() - start
        seen["connect_ex"] = tcp.connect_ex(("127.0.0.1", 9))  # stopped: refused at once, no SYN
        try:
          tcp.connect(("127.0.0.1", 9))
        except OSError as exc:
          seen["connect"] = exc.errno
      finally:
        udp.close()
        tcp.close()
    w.execute_job = job
    with patch.object(transport_guard, "_buckets", weakref.WeakValueDictionary()):
      w._execute_guarded()
    self.assertEqual((seen["error"], seen["connect_ex"], seen["connect"]), (errno.ECANCELED,) * 3)
    self.assertLess(seen["waited"], 2)
    self.assertEqual(sink.recv(16), b"first")
    with self.assertRaises(socket.timeout):
      sink.recv(16)  # the second datagram never left


class TestRateCapReported(unittest.TestCase):
  def test_the_worker_status_and_the_archive_carry_the_effective_cap(self):
    from extensions.business.cybersec.red_mesh.models.reports import AggregatedScanData
    from .test_worker import _make_worker
    expected = {"per_target": ROE_STRICT_TARGET_RATE, "node_share": ROE_STRICT_TARGET_RATE / 2}
    config = {"execution_binding": binding_payload(), "safety_profile": "roe_strict", "selected_peers": _peers(2)}
    network = PentestLocalWorker(owner=DummyOwner(), target="192.0.2.10", job_id="job-rate", initiator="init@example",
                                 local_id_prefix="1", worker_target_ports=[80], execution_config=config)
    graybox = _make_worker(safety_profile="roe_strict", engagement_credential_attempts="auth_only",
                           selected_peers=_peers(2))
    for w in (network, graybox):
      self.assertEqual(w.get_status()["transport_rate_cap"], expected)
    archived = AggregatedScanData.from_dict(AggregatedScanData.from_dict({"transport_rate_cap": expected}).to_dict())
    self.assertEqual(archived.to_dict()["transport_rate_cap"], expected)
    self.assertNotIn("transport_rate_cap", AggregatedScanData.from_dict({}).to_dict())


if __name__ == "__main__":
  unittest.main()
