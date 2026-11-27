"""RM-164 `roe_strict` transport guard: deny-list, scope-bound connects and the identifying User-Agent.

Under `roe_strict` a worker thread installs a policy. Every socket the thread opens or sends a datagram
from is checked at the transport layer: `socket.socket.connect`, `connect_ex` and `sendto`, which is
where `requests` (redirect hops included), `http.client`, `ssl`, `ftplib`, `paramiko` and the raw
probes all end. A destination is refused when it lies in the deny-list (link-local metadata, the
Azure wire server) or is not one of the job target's addresses, so a redirect off target fails at its
connect (closes I-121 under the profile). Threads without a policy (every other job, the node itself)
are not touched. The patch is installed on the first policy, process-wide and once.
"""

import errno
import ipaddress
import socket
import threading
from contextlib import contextmanager

import requests.sessions

# Deny-list defaults (pending owner confirmation; RM-165 adds the engagement exclusions).
DENY_NETWORKS = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("168.63.129.16/32"))
_MAX_REFUSALS = 200

_local = threading.local()
_install_lock = threading.Lock()
_installed = False


class TransportDenied(ConnectionRefusedError):
  """A destination refused by the policy; an OSError, so callers handle it as a failed connect."""


def _canonical(ip):
  """`ip` as a string, an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) written as its IPv4 form."""
  ip = ipaddress.ip_address(str(ip).split("%", 1)[0])
  return str(getattr(ip, "ipv4_mapped", None) or ip)


def denied_address(ip):
  ip = ipaddress.ip_address(_canonical(ip))
  return any(ip in net for net in DENY_NETWORKS)


class TransportPolicy:
  """The destinations one worker thread may reach: the target's addresses minus the deny-list."""

  def __init__(self, target, user_agent=""):
    self.allowed = frozenset(_canonical(ip) for ip in _resolve(target) if not denied_address(ip))
    self.user_agent = user_agent
    self.refused = []  # {"address", "reason"}, bounded; the address is an IP, never a hostname
    self.refused_count = 0

  def check(self, address, family=0):
    """Raise TransportDenied unless every address `address` names is allowed; else return the address to
    connect to. A hostname is resolved here once and replaced by its checked IP, so the connect cannot
    see a different answer than the check did."""
    if family == getattr(socket, "AF_UNIX", None):  # a local path: unscoped
      return address
    host = address[0] if isinstance(address, tuple) else address
    if isinstance(host, (bytes, bytearray)):  # the socket module accepts a bytes host too
      host = bytes(host).decode("ascii", "replace")
      address = (host,) + address[1:] if isinstance(address, tuple) else host
    if not isinstance(host, str):
      self._refuse("", "unsupported_address")
    resolved = _resolve(host, family)
    if not resolved:
      self._refuse("", "unresolved")
    for ip in resolved:
      reason = "deny_list" if denied_address(ip) else None if _canonical(ip) in self.allowed else "out_of_scope"
      if reason:
        self._refuse(ip, reason)
    return (resolved[0],) + address[1:] if isinstance(address, tuple) else address

  def report_fields(self):
    """The refusals for the worker status: a count and the distinct reasons, no target text."""
    if not self.refused_count:
      return {}
    return {"transport_refused": self.refused_count,
            "transport_refused_reasons": sorted({entry["reason"] for entry in self.refused})}

  def _refuse(self, address, reason):
    self.refused_count += 1
    if len(self.refused) < _MAX_REFUSALS:
      self.refused.append({"address": address, "reason": reason})
    raise TransportDenied(errno.EACCES, f"roe_strict: {reason}")


def _resolve(host, family=0):
  """The addresses `host` names, in resolver order, without duplicates; empty when it does not resolve."""
  try:
    ipaddress.ip_address(host.split("%", 1)[0])
    return [host]
  except ValueError:
    pass
  try:
    return list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(host, None, family)))
  except OSError:
    return []


def current():
  return getattr(_local, "policy", None)


def activate(policy):
  """Bind `policy` to the calling thread (None clears it)."""
  if policy is not None:
    _install()
  _local.policy = policy


@contextmanager
def exempt():
  """Lift the calling thread's policy for a request that is not scan traffic (a CVE reference lookup)."""
  policy = current()
  _local.policy = None
  try:
    yield
  finally:
    _local.policy = policy


def inherit(fn):
  """Wrap a thread target so it runs under the policy of the thread that created it."""
  policy = current()
  if policy is None:
    return fn

  def run(*args, **kwargs):
    activate(policy)
    try:
      return fn(*args, **kwargs)
    finally:
      activate(None)
  return run


def _install():
  global _installed
  with _install_lock:
    if _installed:
      return
    cls = socket.socket
    real_connect, real_connect_ex, real_sendto = cls.connect, cls.connect_ex, cls.sendto

    def connect(self, address):
      policy = current()
      if policy is not None:
        address = policy.check(address, self.family)
      return real_connect(self, address)

    def connect_ex(self, address):
      policy = current()
      if policy is not None:
        try:
          address = policy.check(address, self.family)
        except TransportDenied:
          return errno.EACCES
      return real_connect_ex(self, address)

    def sendto(self, data, *args):
      policy = current()
      if policy is not None and args:
        args = args[:-1] + (policy.check(args[-1], self.family),)
      return real_sendto(self, data, *args)

    cls.connect, cls.connect_ex, cls.sendto = connect, connect_ex, sendto
    real_default_headers = requests.sessions.default_headers

    def default_headers():
      headers = real_default_headers()
      policy = current()
      if policy is not None and policy.user_agent:
        headers["User-Agent"] = policy.user_agent
      return headers

    requests.sessions.default_headers = default_headers
    _installed = True
