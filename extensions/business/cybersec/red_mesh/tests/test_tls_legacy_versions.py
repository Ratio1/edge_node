"""I-288: the legacy-version handshakes (TLS 1.0, TLS 1.1) reach a server that accepts them.

On OpenSSL 3 the default security level forbids TLS 1.0 and 1.1 in the client, so a context pinned to TLS 1.0 raised
NO_PROTOCOLS_AVAILABLE before sending anything and the check read that as "rejected". A local server pinned to one
legacy version proves the ClientHello goes out and the acceptance is reported.
"""
import datetime
import os
import socket
import ssl
import tempfile
import threading
import unittest
import unittest.mock

from extensions.business.cybersec.red_mesh.worker.service.tls import _ServiceTlsMixin


def _server_context(version):
  from cryptography import x509
  from cryptography.hazmat.primitives import hashes, serialization
  from cryptography.hazmat.primitives.asymmetric import rsa
  from cryptography.x509.oid import NameOID
  key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
  now = datetime.datetime.now(datetime.timezone.utc)
  cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
  bundle = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
  try:
    bundle.write(cert.public_bytes(serialization.Encoding.PEM))
    bundle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    bundle.close()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(bundle.name)
  finally:
    os.unlink(bundle.name)
  context.set_ciphers("DEFAULT:@SECLEVEL=0")
  context.minimum_version = context.maximum_version = version
  return context


class _Server:
  """Accepts TLS handshakes at one protocol version until closed."""

  def __init__(self, version):
    self.context = _server_context(version)
    self.sock = socket.socket()
    self.sock.bind(("127.0.0.1", 0))
    self.sock.listen(8)
    self.port = self.sock.getsockname()[1]
    threading.Thread(target=self._serve, daemon=True).start()

  def _serve(self):
    while True:
      try:
        conn, _ = self.sock.accept()
      except OSError:
        return
      try:
        self.context.wrap_socket(conn, server_side=True).close()
      except (ssl.SSLError, OSError):
        conn.close()

  def close(self):
    self.sock.close()


def _probe():
  probe = _ServiceTlsMixin.__new__(_ServiceTlsMixin)
  probe._target_timeout = lambda seconds: seconds
  probe.P = lambda *args, **kwargs: None
  return probe


class TestLegacyVersions(unittest.TestCase):

  def _titles(self, version, negotiated=None):
    server = _Server(version)
    try:
      return [f.title for f in _probe()._tls_check_downgrade("127.0.0.1", server.port, negotiated=negotiated)]
    finally:
      server.close()

  def test_a_tls_1_0_server_is_reported_with_the_beast_row(self):
    titles = self._titles(ssl.TLSVersion.TLSv1)
    self.assertIn("Obsolete TLS protocol: TLSv1", titles)
    self.assertIn("TLS 1.0 with CBC cipher — BEAST risk (CVE-2011-3389)", titles)

  def test_a_tls_1_1_server_is_reported(self):
    self.assertIn("Obsolete TLS protocol: TLSv1.1", self._titles(ssl.TLSVersion.TLSv1_1))

  def test_a_tls_1_2_only_server_gives_no_legacy_row(self):
    self.assertEqual(self._titles(ssl.TLSVersion.TLSv1_2), [])

  def test_the_version_the_default_handshake_already_reported_is_not_repeated(self):
    self.assertNotIn("Obsolete TLS protocol: TLSv1", self._titles(ssl.TLSVersion.TLSv1, negotiated="TLSv1"))

  def test_the_sslv3_leg_is_not_dialled_when_this_client_cannot_offer_it(self):
    probe, versions = _probe(), []
    probe._tls_legacy_handshake = lambda target, port, version: versions.append(version)
    with unittest.mock.patch.object(ssl, "HAS_SSLv3", False):
      probe._tls_check_downgrade("127.0.0.1", 1)
    self.assertEqual(versions, [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1])

  def test_the_first_handshake_reads_a_server_that_accepts_only_a_legacy_version(self):
    for version, label in ((ssl.TLSVersion.TLSv1, "TLSv1"), (ssl.TLSVersion.TLSv1_2, "TLSv1.2")):
      server = _Server(version)
      try:
        self.assertEqual(_probe()._tls_unverified_connect("127.0.0.1", server.port)[0], label)
      finally:
        server.close()


if __name__ == "__main__":
  unittest.main()
