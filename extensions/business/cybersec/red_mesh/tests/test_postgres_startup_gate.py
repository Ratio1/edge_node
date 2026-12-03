"""I-283: under `auth_only` the PostgreSQL probe sends no StartupMessage (it names a user and starts authentication)."""
import socket
import struct
import threading
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.tests.test_probes import DummyOwner
from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
from extensions.business.cybersec.red_mesh.worker.service.database import PG_AUTH_TYPE_SKIPPED


class _PgStub:
  """Answers a StartupMessage with AuthenticationMD5Password and records the bytes received."""

  def __enter__(self):
    self.received = []
    self.sock = socket.socket()
    self.sock.bind(("127.0.0.1", 0))
    self.sock.listen(4)
    self.sock.settimeout(0.2)
    self.port = self.sock.getsockname()[1]
    self.done = False
    self.thread = threading.Thread(target=self._loop, daemon=True)
    self.thread.start()
    return self

  def _loop(self):
    while not self.done:
      try:
        conn, _ = self.sock.accept()
      except OSError:
        continue
      conn.settimeout(0.5)
      try:
        data = conn.recv(256)
        if data:
          self.received.append(data)
          conn.sendall(b"R" + struct.pack("!II", 12, 5) + b"salt")
      except OSError:
        pass
      conn.close()

  def __exit__(self, *exc):
    self.done = True
    self.sock.close()


def _worker(port, credential_attempts):
  w = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-pg", initiator="init@example",
                         local_id_prefix="1", worker_target_ports=[port])
  w.stop_event = MagicMock()
  w.stop_event.is_set.return_value = False
  w.credential_attempts = credential_attempts
  return w


class TestPostgresStartupGate(unittest.TestCase):
  def test_auth_only_sends_no_startup_message(self):
    with _PgStub() as stub:
      result = _worker(stub.port, "auth_only")._service_info_postgresql("127.0.0.1", stub.port)
    self.assertEqual(stub.received, [])
    self.assertEqual(result["auth_type"], PG_AUTH_TYPE_SKIPPED)
    self.assertEqual(result["findings"], [])

  def test_allowed_still_reads_the_auth_type(self):
    with _PgStub() as stub:
      result = _worker(stub.port, "allowed")._service_info_postgresql("127.0.0.1", stub.port)
    self.assertIn(b"user\x00postgres", stub.received[0])
    self.assertEqual(result["auth_type"], 5)
    self.assertTrue(any("MD5" in f["title"] for f in result["findings"]))
