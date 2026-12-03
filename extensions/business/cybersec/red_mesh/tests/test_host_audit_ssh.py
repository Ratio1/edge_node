"""RM-167 Phase 3: the SSH session rules of the credentialed host audit, against an in-process paramiko server."""

import inspect
import io
import socket
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import paramiko

from extensions.business.cybersec.red_mesh.worker import transport_guard
from extensions.business.cybersec.red_mesh.worker.host_audit import ssh as audit_ssh
from extensions.business.cybersec.red_mesh.worker.host_audit.ssh import (
  OUTCOME_OK, OUTCOME_STOPPED, OUTCOME_TIMEOUT, OUTCOME_TRUNCATED, AuditSession, AuditSessionError, host_key_sha256)

_HOST_KEY = paramiko.RSAKey.generate(1024)
_CLIENT_KEY = paramiko.RSAKey.generate(1024)


def _pem(key):
  buffer = io.StringIO()
  key.write_private_key(buffer)
  return buffer.getvalue()


class _Server(paramiko.ServerInterface):
  """Answers a few literal commands after it read stdin's EOF; records auth attempts, PTY requests and EOFs."""

  def __init__(self):
    self.auths, self.ptys, self.stdin_eof = [], [], []
    self.release = threading.Event()  # `block`: the exec request is answered only when this is set

  def get_allowed_auths(self, username):
    return "password,publickey"

  def check_auth_password(self, username, password):
    self.auths.append(("password", username))
    return paramiko.AUTH_SUCCESSFUL if password == "pw" else paramiko.AUTH_FAILED

  def check_auth_publickey(self, username, key):
    self.auths.append(("publickey", username))
    return paramiko.AUTH_SUCCESSFUL if key.asbytes() == _CLIENT_KEY.asbytes() else paramiko.AUTH_FAILED

  def check_channel_request(self, kind, chanid):
    return paramiko.OPEN_SUCCEEDED

  def check_channel_pty_request(self, *args):
    self.ptys.append(args)
    return True

  def check_channel_exec_request(self, channel, command):
    if command == b"block":
      self.release.wait(10)
      return False
    threading.Thread(target=self._respond, args=(channel, command.decode()), daemon=True).start()
    return True

  def _respond(self, channel, command):
    channel.settimeout(5)
    try:
      self.stdin_eof.append(channel.recv(1) == b"")
    except socket.timeout:
      self.stdin_eof.append(False)
    if command == "hang":
      while not channel.closed:
        time.sleep(0.05)
      return
    if command == "flood":
      chunk = b"x" * 65536
      try:
        for _ in range(6):  # 384 KB, above the 256 KB cap
          channel.sendall(chunk)
      except Exception:
        return
    elif command == "echo":
      channel.sendall(b"hello\n")
      channel.sendall_stderr(b"noise\n")
    channel.send_exit_status(127 if command == "missing" else 0)
    channel.close()


class _SshServer:
  def __init__(self):
    self.server, self.accepts, self.transports = _Server(), 0, []
    self.listener = socket.socket()
    self.listener.bind(("127.0.0.1", 0))
    self.listener.listen(4)
    self.port = self.listener.getsockname()[1]
    threading.Thread(target=self._serve, daemon=True).start()

  def _serve(self):
    while True:
      try:
        conn, _ = self.listener.accept()
      except OSError:
        return
      self.accepts += 1
      transport = paramiko.Transport(conn)
      transport.add_server_key(_HOST_KEY)
      self.transports.append(transport)
      try:
        transport.start_server(server=self.server)
      except Exception:
        pass

  def close(self):
    self.server.release.set()
    self.listener.close()
    for transport in self.transports:
      transport.close()


class TestAuditSession(unittest.TestCase):

  def setUp(self):
    self.ssh = _SshServer()
    self.addCleanup(self.ssh.close)
    self.trusted = host_key_sha256(_HOST_KEY)

  def _session(self, **kwargs):
    session = AuditSession("127.0.0.1", self.ssh.port, kwargs.pop("expected", self.trusted), **kwargs)
    self.addCleanup(session.close)
    return session

  def test_trusted_key_one_session_no_pty_stdin_closed(self):
    session = self._session()
    session.open("ops$adm", {"password": "pw"})
    echo, missing = session.run("echo"), session.run("missing")
    self.assertEqual((echo.outcome, echo.exit_code, echo.stdout), (OUTCOME_OK, 0, b"hello\n"))
    self.assertEqual(echo.nbytes, len(b"hello\n") + len(b"noise\n"))  # stderr counted, never kept
    self.assertEqual((missing.outcome, missing.exit_code), (OUTCOME_OK, 127))
    self.assertEqual(self.ssh.accepts, 1)  # two commands, one connection
    self.assertEqual(self.ssh.server.ptys, [])
    self.assertEqual(self.ssh.server.stdin_eof, [True, True])
    self.assertEqual(self.ssh.server.auths, [("password", "ops$adm")])
    self.assertEqual(session.seen_key, self.trusted)

  def test_key_mismatch_aborts_before_any_credential(self):
    for expected in ("SHA256:" + "A" * 43, None):
      with self.subTest(expected=expected):
        session = self._session(expected=expected)
        with self.assertRaises(AuditSessionError) as caught:
          session.open("root", {"password": "pw"})
        self.assertEqual(caught.exception.args, ("host_key_mismatch",))
        self.assertEqual(session.seen_key, self.trusted)
    self.assertEqual(self.ssh.server.auths, [])

  def test_private_key_login(self):
    session = self._session()
    session.open("deploy", {"private_key": _pem(_CLIENT_KEY)})
    self.assertEqual(session.run("echo").exit_code, 0)
    self.assertEqual(self.ssh.server.auths, [("publickey", "deploy")])

  def test_wrong_password_is_auth_failed_without_the_secret(self):
    session = self._session()
    with self.assertRaises(AuditSessionError) as caught:
      session.open("ops", {"password": "wrong-secret"})
    self.assertEqual(caught.exception.args, ("auth_failed",))

  def test_command_deadline(self):
    self.assertEqual(AuditSession.__init__.__kwdefaults__["command_timeout"], 30.0)
    session = self._session(command_timeout=0.3)
    session.open("ops", {"password": "pw"})
    result = session.run("hang")
    self.assertEqual((result.outcome, result.exit_code), (OUTCOME_TIMEOUT, None))
    self.assertLess(result.elapsed, 3)

  def test_an_unanswered_exec_request_ends_the_session(self):
    for outcome in (OUTCOME_TIMEOUT, OUTCOME_STOPPED):
      with self.subTest(outcome=outcome):
        stop = threading.Event()
        session = self._session(stop_event=stop, command_timeout=0.3 if outcome == OUTCOME_TIMEOUT else 30)
        session.open("ops", {"password": "pw"})
        if outcome == OUTCOME_STOPPED:
          threading.Timer(0.3, stop.set).start()
        result = session.run("block")
        self.assertEqual((result.outcome, result.exit_code), (outcome, None))
        self.assertLess(result.elapsed, 3)
        self.assertFalse(session.alive)

  def test_output_cap(self):
    self.assertEqual(AuditSession.__init__.__kwdefaults__["output_cap"], 256 * 1024)
    session = self._session()
    session.open("ops", {"password": "pw"})
    result = session.run("flood")
    self.assertEqual(result.outcome, OUTCOME_TRUNCATED)
    self.assertEqual(result.nbytes, 256 * 1024)
    self.assertLessEqual(len(result.stdout), 256 * 1024)

  def test_stop_event_ends_a_running_command(self):
    stop = threading.Event()
    session = self._session(stop_event=stop)
    session.open("ops", {"password": "pw"})
    threading.Timer(0.3, stop.set).start()
    result = session.run("hang")
    self.assertEqual(result.outcome, OUTCOME_STOPPED)
    self.assertLess(result.elapsed, 3)

  def test_connect_goes_through_the_transport_guard(self):
    refused = transport_guard.TransportPolicy("127.0.0.2")
    transport_guard.activate(refused)
    try:
      with self.assertRaises(AuditSessionError) as caught:
        self._session().open("ops", {"password": "pw"})
    finally:
      transport_guard.activate(None)
    self.assertEqual(caught.exception.args, ("connect_failed",))
    self.assertEqual((refused.refused_count, self.ssh.accepts), (1, 0))
    transport_guard.activate(transport_guard.TransportPolicy("127.0.0.1"))
    try:
      self._session().open("ops", {"password": "pw"})
    finally:
      transport_guard.activate(None)
    self.assertEqual(self.ssh.accepts, 1)

  def test_never_a_known_hosts_policy(self):
    source = inspect.getsource(audit_ssh)
    self.assertNotIn("AutoAddPolicy", source)
    self.assertNotIn("SSHClient", source)


class TestProbeRecordsHostKey(unittest.TestCase):

  def test_the_ssh_probe_hands_the_seen_key_to_the_audit(self):
    from extensions.business.cybersec.red_mesh.tests.conftest import DummyOwner
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-1", initiator="init",
                                local_id_prefix="1", worker_target_ports=[22])
    transport = MagicMock()
    transport.get_remote_server_key.return_value = _HOST_KEY
    seen = {}
    with patch("extensions.business.cybersec.red_mesh.worker.service.common.paramiko.Transport",
               return_value=transport):
      worker._ssh_check_ciphers("127.0.0.1", 22, None, seen=seen)
    self.assertEqual(seen, {"host_key_sha256": host_key_sha256(_HOST_KEY)})


if __name__ == "__main__":
  unittest.main()
