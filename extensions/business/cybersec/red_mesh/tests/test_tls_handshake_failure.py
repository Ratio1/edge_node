"""RM-266: an HTTPS-by-evidence port that completes no TLS handshake is reported once; anything else stays a probe error.

Local servers produce the three failure kinds (reset, alert, timeout) and an SNI-only server shows the hostname retry.
"""
import socket
import ssl
import struct
import threading
import unittest

from extensions.business.cybersec.red_mesh.tests.test_tls_legacy_versions import _probe, _server_context

TITLE = "HTTPS port does not complete a TLS handshake"
ALERT_HANDSHAKE_FAILURE = b"\x15\x03\x03\x00\x02\x02\x28"


class _Peer:
  """One-connection-at-a-time server; `behave(conn)` decides what each connection gets."""

  def __init__(self, behave):
    self.sock = socket.socket()
    self.sock.bind(("127.0.0.1", 0))
    self.sock.listen(8)
    self.port = self.sock.getsockname()[1]
    self.behave = behave
    self.held = []
    threading.Thread(target=self._serve, daemon=True).start()

  def _serve(self):
    while True:
      try:
        conn, _ = self.sock.accept()
      except OSError:
        return
      self.behave(conn, self.held)

  def close(self):
    self.sock.close()
    for conn in self.held:
      conn.close()


def _reset(conn, held):
  conn.recv(1024)
  conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
  conn.close()


def _alert(conn, held):
  conn.recv(1024)
  conn.sendall(ALERT_HANDSHAKE_FAILURE)
  conn.close()


def _silent(conn, held):
  held.append(conn)


def _sni_only(conn, held):
  """A TLS server with no default certificate: a handshake without a server name gets an alert."""
  context = _server_context(ssl.TLSVersion.TLSv1_2)
  context.sni_callback = lambda sock, name, ctx: None if name else ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
  try:
    context.wrap_socket(conn, server_side=True).close()
  except (ssl.SSLError, OSError):
    conn.close()


def _probe_for(port, vhosts=(), web_root=None, protocol=None):
  probe = _probe()
  probe._target_timeout = lambda seconds: 0.5
  probe.target_vhosts = list(vhosts)
  probe.state = {"scan_metadata": {"web_root": web_root or {}}, "port_protocols": {port: protocol} if protocol else {}}
  return probe


class TestHandshakeFailureFinding(unittest.TestCase):

  def _scan(self, behave, **kw):
    peer = _Peer(behave)
    self.addCleanup(peer.close)
    # 443 and 8443 are the well-known evidence ports; a local port counts through the fingerprint instead.
    kw.setdefault("protocol", "https")
    return _probe_for(peer.port, **kw)._service_info_tls("127.0.0.1", peer.port), peer.port

  def test_each_failure_kind_gives_one_info_finding(self):
    for behave, kind, text in ((_reset, "reset", None), (_alert, "alert", "HANDSHAKE_FAILURE"), (_silent, "timeout", None)):
      with self.subTest(kind):
        result, _ = self._scan(behave)
        (finding,) = result["findings"]
        self.assertEqual((finding["title"], finding["severity"]), (TITLE, "INFO"))
        self.assertFalse(finding.get("cvss_vector"))
        self.assertEqual((finding["cwe_id"], finding["cve"]), ("CWE-16", []))
        self.assertIn(f"failure: {kind}", finding["evidence"])
        self.assertIn("SNI hostname: none", finding["evidence"])
        self.assertEqual(result["tls_failure"]["kind"], kind)
        if text:
          self.assertIn(text, finding["evidence"])

  def test_an_ip_target_with_vhosts_leaves_the_finding_to_the_vhost_pass(self):
    failure = {"kind": "reset", "detail": "x"}
    probe = _probe_for(443, vhosts=["crm.example.test"], protocol="https")
    self.assertIsNone(probe._tls_handshake_failure("127.0.0.1", 443, failure))  # IP probe: nothing
    result = probe._tls_handshake_failure("crm.example.test", 443, failure)  # vhost pass: SNI is the name
    self.assertIn("SNI hostname: crm.example.test", result["findings"][0]["evidence"])
    self.assertEqual(len(result["findings"]), 1)

  def test_confidence_is_firm_only_for_a_named_host_reset_or_timeout_on_https_evidence(self):
    cases = (
      ("reset", "crm.test", "https", "firm"),
      ("timeout", "crm.test", "https", "firm"),
      ("alert", "crm.test", "https", "tentative"),  # could be a client-certificate demand
      ("reset", "crm.test", None, "tentative"),  # 443 guess, no protocol or redirect
      ("reset", "127.0.0.1", "https", "tentative"),  # no SNI sent
    )
    for kind, host, protocol, expected in cases:
      with self.subTest(kind=kind, host=host, protocol=protocol):
        result = _probe_for(443, protocol=protocol)._tls_handshake_failure(host, 443, {"kind": kind, "detail": "x"})
        self.assertEqual(result["findings"][0]["confidence"], expected)
        self.assertIn("mTLS", result["findings"][0]["description"])

  def test_a_failure_before_the_handshake_is_never_a_finding(self):
    self.assertIsNone(_probe_for(443, protocol="https")._tls_handshake_failure("crm.test", 443, {"kind": "other", "detail": "x"}))

  def test_the_redirect_is_named_by_origin_only_and_only_for_an_authorized_host(self):
    peer = _Peer(_reset)
    self.addCleanup(peer.close)
    web_root = {80: {"location": f"https://127.0.0.1:{peer.port}"},
                8080: {"location": "https://other.example.test/"}, 81: {"location": None}}
    result = _probe_for(peer.port, web_root=web_root)._service_info_tls("127.0.0.1", peer.port)
    self.assertIn(f"HTTP port 80 redirects to https://127.0.0.1:{peer.port}", result["findings"][0]["evidence"])
    foreign = {80: {"location": f"https://evil.test:{peer.port}"}}
    self.assertIsNone(_probe_for(peer.port, web_root=foreign)._tls_https_redirect_to("127.0.0.1", peer.port))
    vhost = _probe_for(peer.port, vhosts=["evil.test"], web_root=foreign)
    self.assertEqual(vhost._tls_https_redirect_to("127.0.0.1", peer.port)[0], 80)
    default = {80: {"location": "https://127.0.0.1"}}  # https without a port is 443
    self.assertIsNotNone(_probe_for(443, web_root=default)._tls_https_redirect_to("127.0.0.1", 443))

  def test_the_redirect_is_remembered_when_its_https_port_resets(self):
    """The motivating case: HTTP answers 302 to the https port, following it raises, the TLS probe still sees it."""
    from unittest.mock import patch
    from extensions.business.cybersec.red_mesh.worker.service.common import _ServiceCommonMixin
    peer = _Peer(_reset)
    self.addCleanup(peer.close)
    probe = _probe_for(peer.port)
    probe.__class__ = type("P", (_ServiceCommonMixin, type(probe)), {})
    probe.scanner_user_agent = ""
    first = type("R", (), {"status_code": 302, "headers": {"Location": f"https://127.0.0.1:{peer.port}/a?token=SECRET"}})()

    def get(url, hooks=None, **kw):
      for hook in hooks["response"]:
        hook(first)
      raise ConnectionResetError("redirect target reset")
    with patch("extensions.business.cybersec.red_mesh.worker.service.common.requests.get", side_effect=get):
      probe._service_info_http("127.0.0.1", 80)
    fact = probe.state["scan_metadata"]["web_root"][80]
    self.assertEqual(fact["location"], f"https://127.0.0.1:{peer.port}")
    self.assertNotIn("SECRET", str(probe.state))
    result = probe._service_info_tls("127.0.0.1", peer.port)  # no fingerprint: the redirect is the evidence
    self.assertIn("redirects to", result["findings"][0]["evidence"])
    self.assertNotIn("SECRET", str(result))

  def test_recording_the_web_root_keeps_an_earlier_tls_fact(self):
    from extensions.business.cybersec.red_mesh.worker.service.common import _ServiceCommonMixin
    probe = _probe_for(443)
    probe.state["scan_metadata"]["web_root"] = {443: {"tls": True}}
    resp = type("R", (), {"status_code": 200, "headers": {}, "history": [], "url": "http://x/", "content": b"a"})()
    _ServiceCommonMixin._record_web_root(probe, 443, "http://x/", resp)
    self.assertTrue(probe.state["scan_metadata"]["web_root"][443]["tls"])

  def test_without_a_redirect_none_is_mentioned(self):
    result, _ = self._scan(_reset)
    self.assertNotIn("redirects to", result["findings"][0]["evidence"])

  def test_a_port_with_no_https_evidence_stays_a_probe_error(self):
    result, _ = self._scan(_reset, protocol=None)
    self.assertIsNone(result)

  def test_a_closed_port_is_not_a_handshake_failure(self):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    self.assertIsNone(_probe_for(port, protocol="https")._service_info_tls("127.0.0.1", port))


class TestWorkerHandoff(unittest.TestCase):
  """The IP probe and the vhost pass of a real worker, with only the socket and handshake layer mocked."""

  def _run(self, handshake):
    from unittest.mock import MagicMock, patch
    from extensions.business.cybersec.red_mesh.tests.test_probes import DummyOwner
    from extensions.business.cybersec.red_mesh.worker import PentestLocalWorker
    worker = PentestLocalWorker(owner=DummyOwner(), target="10.0.0.1", job_id="j", initiator="i",
                                local_id_prefix="1", worker_target_ports=[9443])
    worker.target_vhosts = ["crm.test"]
    worker.state.update(open_ports=[9443], port_protocols={9443: "unknown"})
    worker.state["scan_metadata"] = {"web_root": {80: {"location": "https://10.0.0.1:9443"}}}
    worker.stop_event = __import__("threading").Event()
    worker._web_pass = MagicMock()
    worker._get_enabled_feature_methods = MagicMock(return_value=["_service_info_tls"])
    worker._interruptible_sleep = MagicMock(return_value=False)
    for name in ("_tls_check_protocol", "_tls_check_certificate", "_tls_check_expiry", "_tls_check_default_cn",
                 "_tls_check_downgrade"):
      setattr(worker, name, MagicMock(return_value=[]))
    worker._tls_check_heartbleed = MagicMock(return_value=None)
    tls = "extensions.business.cybersec.red_mesh.worker.service.tls"
    with patch(f"{tls}.dial_within_budget", return_value=MagicMock()), \
         patch(f"{tls}.ssl.SSLContext.wrap_socket", autospec=True, side_effect=handshake):
      ip_info = worker._service_info_tls("10.0.0.1", 9443)
      worker._run_web_tests()
    found = [f for info in [ip_info, *(v.get("_service_info_tls") for v in worker.state["service_info"].values())]
             for f in (info or {}).get("findings", []) if f["title"] == TITLE]
    return found, worker

  def test_both_handshakes_reset_gives_one_finding_under_the_vhost(self):
    def reset(ctx, sock, server_hostname=None, **kw):
      raise ssl.SSLEOFError("EOF")
    found, worker = self._run(reset)
    self.assertEqual(len(found), 1)
    self.assertIn("SNI hostname: crm.test", found[0]["evidence"])
    self.assertIn("redirects to https://10.0.0.1:9443", found[0]["evidence"])
    self.assertIn("9443/crm.test", worker.state["service_info"])

  def test_a_handshake_that_works_with_the_name_gives_no_failure_finding(self):
    from unittest.mock import MagicMock
    def needs_sni(ctx, sock, server_hostname=None, **kw):
      if server_hostname == "crm.test":
        return MagicMock()
      raise ssl.SSLEOFError("EOF")
    found, _ = self._run(needs_sni)
    self.assertEqual(found, [])


if __name__ == "__main__":
  unittest.main()
