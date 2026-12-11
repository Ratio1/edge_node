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

  def test_a_hostname_that_makes_the_handshake_succeed_gives_no_finding(self):
    result, _ = self._scan(_sni_only, vhosts=["crm.example.test"])
    self.assertIsNone(result)

  def test_a_hostname_that_fails_too_is_named_in_the_finding(self):
    result, _ = self._scan(_reset, vhosts=["crm.example.test"])
    (finding,) = result["findings"]
    self.assertIn("SNI hostname: crm.example.test", finding["evidence"])
    self.assertEqual(finding["confidence"], "firm")

  def test_without_a_hostname_an_sni_only_server_is_reported_as_tentative(self):
    result, _ = self._scan(_sni_only)
    self.assertEqual(result["findings"][0]["confidence"], "tentative")

  def test_the_redirect_that_points_to_the_port_is_named(self):
    peer = _Peer(_reset)
    self.addCleanup(peer.close)
    web_root = {80: {"location": f"https://crm.example.test:{peer.port}/login"},
                8080: {"location": "https://other.example.test/"}, 81: {"location": None}}
    result = _probe_for(peer.port, web_root=web_root)._service_info_tls("127.0.0.1", peer.port)
    self.assertIn(f"HTTP port 80 redirects to https://crm.example.test:{peer.port}/login", result["findings"][0]["evidence"])

  def test_a_redirect_alone_is_evidence_and_its_absence_is_not_mentioned(self):
    peer = _Peer(_reset)
    self.addCleanup(peer.close)
    web_root = {80: {"location": f"https://x.test:{peer.port}/"}}
    result = _probe_for(peer.port, web_root=web_root)._service_info_tls("127.0.0.1", peer.port)  # no fingerprint
    self.assertEqual(len(result["findings"]), 1)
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


if __name__ == "__main__":
  unittest.main()
