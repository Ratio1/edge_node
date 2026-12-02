"""RM-167 Phase 3: the SSH session of the credentialed host audit (design/scanning/credentialed-host-audit.md).

One TCP connection and one SSH transport per host. The host key is compared with the trusted SHA-256 fingerprint
before any credential is sent; there is no known-hosts file and a new key is never accepted. Each command runs on
its own exec channel with no PTY and stdin closed, under a deadline and an output cap. The socket is opened on the
calling (worker) thread, so the transport guard checks and paces the connect like any other probe.
"""

import base64
import hashlib
import hmac
import io
import socket
import threading
import time

import paramiko

CONNECT_TIMEOUT = 10.0
COMMAND_TIMEOUT = 30.0
OUTPUT_CAP = 256 * 1024
_CHUNK = 32768
_POLL = 0.05

OUTCOME_OK = "ok"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_TRUNCATED = "truncated"
OUTCOME_STOPPED = "stopped"
OUTCOME_ERROR = "error"


class AuditSessionError(Exception):
  """A session that could not be opened; `args[0]` is the reason code, never a server or credential text."""


def host_key_sha256(key):
  """OpenSSH's `SHA256:` fingerprint of a paramiko host key (unpadded base64 of the SHA-256 of the key blob)."""
  return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")


def _private_key(text):
  for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
    try:
      return cls.from_private_key(io.StringIO(text))
    except Exception:
      continue
  raise AuditSessionError("private_key_unreadable")


class CommandResult:
  __slots__ = ("outcome", "exit_code", "stdout", "nbytes", "elapsed")

  def __init__(self, outcome, exit_code, stdout, nbytes, elapsed):
    self.outcome, self.exit_code, self.stdout, self.nbytes, self.elapsed = outcome, exit_code, stdout, nbytes, elapsed


class AuditSession:
  """One authenticated SSH transport to `host:port` whose key must equal `expected_key`."""

  def __init__(self, host, port, expected_key, *, stop_event=None, connect_timeout=CONNECT_TIMEOUT,
               command_timeout=COMMAND_TIMEOUT, output_cap=OUTPUT_CAP):
    self.host, self.port, self.expected_key = host, int(port), expected_key
    self.stop_event = stop_event
    self.connect_timeout, self.command_timeout, self.output_cap = connect_timeout, command_timeout, output_cap
    self.transport = None
    self.seen_key = None

  def open(self, username, secret):
    """Connect, check the host key, then authenticate with `secret` (`{password}` or `{private_key}`).
    Raises AuditSessionError: `connect_failed`, `ssh_negotiation_failed`, `host_key_mismatch`, `auth_failed`,
    `private_key_unreadable`, `credential_invalid`."""
    try:
      sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
    except OSError:
      raise AuditSessionError("connect_failed") from None
    try:
      self.transport = paramiko.Transport(sock)
      self.transport.start_client(timeout=self.connect_timeout)
      self.seen_key = host_key_sha256(self.transport.get_remote_server_key())
    except Exception:
      self.close()
      sock.close()
      raise AuditSessionError("ssh_negotiation_failed") from None
    if not (isinstance(self.expected_key, str)
            and hmac.compare_digest(self.seen_key.encode(), self.expected_key.encode())):
      self.close()
      raise AuditSessionError("host_key_mismatch")
    try:
      if isinstance(secret.get("private_key"), str):
        self.transport.auth_publickey(username, _private_key(secret["private_key"]))
      elif isinstance(secret.get("password"), str):
        self.transport.auth_password(username, secret["password"], fallback=False)
      else:
        raise AuditSessionError("credential_invalid")
    except AuditSessionError:
      self.close()
      raise
    except Exception:
      self.close()
      raise AuditSessionError("auth_failed") from None
    if not self.transport.is_authenticated():
      self.close()
      raise AuditSessionError("auth_failed")

  def _stopped(self):
    return self.stop_event is not None and self.stop_event.is_set()

  def run(self, command):
    """Run one literal command; never raises. stdout is kept up to the cap, stderr is read and dropped; both count
    towards the cap and the byte count."""
    started = time.monotonic()
    deadline = started + self.command_timeout
    out, nbytes, outcome, exit_code = bytearray(), 0, None, None
    chan = None
    # paramiko waits for the exec reply with no timeout: a watchdog closes the transport at the deadline or on a
    # stop, which ends that wait. The session is then over.
    started_exec, aborted = threading.Event(), []
    transport = self.transport
    watchdog = threading.Thread(target=self._watchdog, args=(transport, deadline, started_exec, aborted), daemon=True)
    watchdog.start()
    try:
      chan = transport.open_session(timeout=self.connect_timeout)
      chan.exec_command(command)  # no get_pty(): the command runs without a terminal
      chan.shutdown_write()  # stdin closed: the command reads EOF
      started_exec.set()
      while outcome is None:
        if self._stopped():
          outcome = OUTCOME_STOPPED
        elif chan.recv_ready() or chan.recv_stderr_ready():
          stdout = chan.recv_ready()
          data = chan.recv(_CHUNK) if stdout else chan.recv_stderr(_CHUNK)
          nbytes += len(data)
          if stdout:
            out += data
          if nbytes > self.output_cap:
            outcome = OUTCOME_TRUNCATED
        elif chan.exit_status_ready() or chan.closed:  # a server may close without an exit status
          if chan.recv_ready() or chan.recv_stderr_ready():
            continue  # output that arrived after the check above, before the exit status
          exit_code = chan.recv_exit_status() if chan.exit_status_ready() else None
          outcome = OUTCOME_OK
        elif time.monotonic() >= deadline:
          outcome = OUTCOME_TIMEOUT
        elif self.stop_event is not None:
          self.stop_event.wait(_POLL)
        else:
          time.sleep(_POLL)
    except Exception:
      outcome = OUTCOME_ERROR
    finally:
      started_exec.set()
      watchdog.join()
      if aborted:
        outcome = aborted[0]
        self.close()
      if chan is not None:
        try:
          chan.close()
        except Exception:
          pass
    nbytes = min(nbytes, self.output_cap) if outcome == OUTCOME_TRUNCATED else nbytes
    return CommandResult(outcome, exit_code, bytes(out[:self.output_cap]), nbytes, time.monotonic() - started)

  def _watchdog(self, transport, deadline, started_exec, aborted):
    """Until the exec request is answered: on the deadline or a stop, close the transport."""
    while not started_exec.wait(_POLL):
      if self._stopped() or time.monotonic() >= deadline:
        aborted.append(OUTCOME_STOPPED if self._stopped() else OUTCOME_TIMEOUT)
        try:
          transport.close()
        except Exception:
          pass
        return

  @property
  def alive(self):
    return self.transport is not None and self.transport.is_active()

  def close(self):
    if self.transport is not None:
      try:
        self.transport.close()
      except Exception:
        pass
      self.transport = None
