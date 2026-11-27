"""I-283: under `auth_only` the SSH probe sends no USERAUTH request (paramiko `auth_none` is one, and sshd logs it).

A scripted paramiko server on 127.0.0.1 records every auth callback the probe triggers.
"""
import socket
import threading
import unittest
from unittest.mock import MagicMock

import paramiko

from extensions.business.cybersec.red_mesh.tests.test_probes import DummyOwner
from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
from extensions.business.cybersec.red_mesh.worker.service.common import SSH_AUTH_METHODS_SKIPPED


class _Server(paramiko.ServerInterface):
  def __init__(self, calls):
    self.calls = calls

  def get_allowed_auths(self, username):
    return "password,publickey"

  def check_auth_none(self, username):
    self.calls.append("none")
    return paramiko.AUTH_FAILED

  def check_auth_password(self, username, password):
    self.calls.append("password")
    return paramiko.AUTH_FAILED


class _SshStub:
  def __enter__(self):
    self.calls = []
    self.key = paramiko.RSAKey.generate(2048)
    self.sock = socket.socket()
    self.sock.bind(("127.0.0.1", 0))
    self.sock.listen(8)
    self.port = self.sock.getsockname()[1]
    self.sock.settimeout(0.2)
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
      t = paramiko.Transport(conn)
      t.add_server_key(self.key)
      try:
        t.start_server(server=_Server(self.calls))
      except Exception:
        conn.close()

  def __exit__(self, *exc):
    self.done = True
    self.sock.close()


def _worker(port, credential_attempts):
  w = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-ssh", initiator="init@example",
                         local_id_prefix="1", worker_target_ports=[port])
  w.stop_event = MagicMock()
  w.stop_event.is_set.return_value = False
  w.credential_attempts = credential_attempts
  return w


class TestSshAuthNoneGate(unittest.TestCase):
  def test_auth_only_sends_no_userauth_request_and_keeps_the_handshake_facts(self):
    with _SshStub() as stub:
      result = _worker(stub.port, "auth_only")._service_info_ssh("127.0.0.1", stub.port)
    self.assertEqual(stub.calls, [])
    self.assertTrue(result["banner"].startswith("SSH-2.0-"))
    self.assertTrue(result["weak_algorithms"] is not None)
    self.assertEqual(result["auth_methods"], [])
    self.assertEqual(result["auth_methods_skipped"], SSH_AUTH_METHODS_SKIPPED)
    self.assertFalse(any("password authentication" in f["title"] for f in result["findings"]))

  def test_allowed_still_lists_the_auth_methods(self):
    with _SshStub() as stub:
      result = _worker(stub.port, "allowed")._service_info_ssh("127.0.0.1", stub.port)
    self.assertIn("none", stub.calls)
    self.assertEqual(result["auth_methods"], ["password", "publickey"])
    self.assertNotIn("auth_methods_skipped", result)
    self.assertTrue(any("password authentication" in f["title"] for f in result["findings"]))
