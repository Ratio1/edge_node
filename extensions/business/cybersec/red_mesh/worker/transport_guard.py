"""RM-164 `roe_strict` transport guard: deny-list, scope-bound connects and the identifying User-Agent.

Under `roe_strict` a worker thread installs a policy. Every socket the thread opens or sends a datagram
from is checked at the transport layer: `socket.socket.connect`, `connect_ex` and `sendto`, which is
where `requests` (redirect hops included), `http.client`, `ssl`, `ftplib`, `paramiko` and the raw
probes all end. A destination is refused when it lies in the deny-list (link-local metadata, the
Azure wire server) or is not one of the job target's addresses, so a redirect off target fails at its
connect (closes I-121 under the profile). Threads without a policy (every other job, the node itself)
are not touched. The patch is installed on the first policy, process-wide and once.

RM-165: a policy may also pin names (curl `--resolve`: `socket.getaddrinfo` and the connect check answer the
pinned IP and never ask DNS for that name), bound the scope to a host list (a CIDR asset's expansion) and carry
the engagement exclusions, refused on the name before resolution and on every resolved IP. A job with a pin,
vhosts, hosts or exclusions runs under a policy even outside `roe_strict`; `scoped=False` (an unpinned hostname
outside `roe_strict`) checks the deny-list and the exclusions only.

RM-164 rate cap: under `roe_strict` every checked connect or datagram also waits for a slot of its target
address's token bucket, one per address per node, shared by every job thread on the node. The node's share is the
cap divided by the job's nodes, so the cap holds across nodes without coordination. A stop ends the wait at once.
"""

import errno
import ipaddress
import socket
import threading
import time
import weakref
from contextlib import contextmanager

import requests.sessions

from ..constants import ROE_STRICT_TARGET_RATE, SCAN_CONNECT_TIMEOUT
from ..tenancy.engagements import host_excluded

# Deny-list defaults (pending owner confirmation; RM-165 adds the engagement exclusions).
DENY_NETWORKS = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("168.63.129.16/32"))
_MAX_REFUSALS = 200

_real_getaddrinfo = socket.getaddrinfo
_local = threading.local()
_install_lock = threading.Lock()
_installed = False
_connect_installed = False
_clock = time.monotonic
_buckets = weakref.WeakValueDictionary()  # target IP -> its _TokenBucket; alive while a policy holds it
_buckets_lock = threading.Lock()


class TransportDenied(ConnectionRefusedError):
  """A destination refused by the policy; an OSError, so callers handle it as a failed connect."""


class _TokenBucket:
  """RM-164: one target address's connect slots on this node: `rate` per second, a burst of one second's worth."""

  def __init__(self, rate):
    self.rate, self.burst, self.lock = rate, max(1.0, rate), threading.Lock()
    self.tokens, self.stamp = self.burst, _clock()

  def reserve(self):
    """Take the next slot; return the seconds until it is due (0 when one is free now)."""
    with self.lock:
      now = _clock()
      self.tokens = min(self.burst, self.tokens + (now - self.stamp) * self.rate) - 1
      self.stamp = now
      return max(0.0, -self.tokens / self.rate)


def _bucket(ip, rate):
  """The node's bucket for `ip`; two jobs on one target share it at the lower of their shares."""
  with _buckets_lock:
    bucket = _buckets.get(ip)
    if bucket is None:
      bucket = _buckets[ip] = _TokenBucket(rate)
    elif rate < bucket.rate:
      with bucket.lock:
        bucket.rate, bucket.burst = rate, max(1.0, rate)
    return bucket


def _canonical(ip):
  """`ip` as a string, an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) written as its IPv4 form."""
  ip = ipaddress.ip_address(str(ip).split("%", 1)[0])
  return str(getattr(ip, "ipv4_mapped", None) or ip)


def denied_address(ip):
  ip = ipaddress.ip_address(_canonical(ip))
  return any(ip in net for net in DENY_NETWORKS)


class TransportPolicy:
  """The destinations one worker thread may reach: the target's addresses minus the deny-list."""

  def __init__(self, target, user_agent="", *, pins=None, hosts=(), exclusions=None, scoped=True, rate=None):
    # RM-164: {"per_target", "node_share"} connects per second under roe_strict; None: no cap.
    self.rate = rate
    self.stop_event = threading.Event()  # the worker binds its own (`BaseLocalWorker._execute_guarded`)
    self._held = {}  # IP -> bucket: keeps this policy's buckets in the weak registry
    self.pins = {_name(name): ip for name, ip in (pins or {}).items()}
    self.exclusions = exclusions
    self.scoped = scoped
    sources = ([target] if target else []) + list(hosts)
    self.allowed = frozenset(
      _canonical(ip) for host in sources for ip in ([self.pins[_name(host)]] if _name(host) in self.pins
                                                   else _resolve(host))
      if not denied_address(ip) and not host_excluded(_canonical(ip), exclusions))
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
    self._check_name(host)
    resolved = [self.pins[_name(host)]] if _name(host) in self.pins else _resolve(host, family)
    if not resolved:
      self._refuse("", "unresolved")
    for ip in resolved:
      reason = ("deny_list" if denied_address(ip) else "exclusion" if host_excluded(_canonical(ip), self.exclusions)
                else None if not self.scoped or _canonical(ip) in self.allowed else "out_of_scope")
      if reason:
        self._refuse(ip, reason)
    return (resolved[0],) + address[1:] if isinstance(address, tuple) else address

  def pace(self, address, family=0):
    """RM-164: wait for the checked `address`'s slot under the rate cap; a stop ends the wait and refuses the send."""
    if self.rate is None or family == getattr(socket, "AF_UNIX", None):
      return
    if self.stop_event.is_set():  # a free slot must not let a send through after a stop
      raise TransportDenied(errno.ECANCELED, "roe_strict: stopped")
    ip = _canonical(address[0] if isinstance(address, tuple) else address)
    bucket = self._held.get(ip) or self._held.setdefault(ip, _bucket(ip, self.rate["node_share"]))
    delay = bucket.reserve()
    if delay > 0 and self.stop_event.wait(delay):
      raise TransportDenied(errno.ECANCELED, "roe_strict: stopped")

  def _check_name(self, host):
    """Refuse an excluded name before any DNS question or packet (an IP is checked after resolution)."""
    if not _is_ip(host) and host_excluded(_name(host), self.exclusions):
      self._refuse("", "exclusion")

  def answer(self, host, port, family, type_, proto):
    """The `getaddrinfo` answer for a pinned name, None for any other host (asked as usual); an excluded name is
    refused here, so it never reaches DNS."""
    if isinstance(host, (bytes, bytearray)):
      host = bytes(host).decode("ascii", "replace")
    if not isinstance(host, str):
      return None
    self._check_name(host)
    ip = self.pins.get(_name(host))
    if ip is None:
      return None
    if family not in (0, socket.AF_INET):
      raise socket.gaierror(socket.EAI_FAMILY, "roe: a pinned name is IPv4 only")
    if port is None:
      port = 0
    elif isinstance(port, (str, bytes)):
      port = port.decode("ascii") if isinstance(port, bytes) else port
      port = int(port) if port.isdigit() else socket.getservbyname(port)
    return [(socket.AF_INET, type_ or socket.SOCK_STREAM, proto, "", (ip, port))]

  def report_fields(self):
    """The refusals for the worker status: a count and the distinct reasons, no target text; the rate cap if any."""
    fields = {}
    if self.rate:  # the share applied: a job on the same target with a lower share lowers the shared bucket
      applied = min([self.rate["node_share"]] + [bucket.rate for bucket in list(self._held.values())])
      fields["transport_rate_cap"] = {**self.rate, "node_share": applied}
    if self.refused_count:
      fields.update(transport_refused=self.refused_count,
                    transport_refused_reasons=sorted({entry["reason"] for entry in self.refused}))
    return fields

  def _refuse(self, address, reason):
    self.refused_count += 1
    if len(self.refused) < _MAX_REFUSALS:
      self.refused.append({"address": address, "reason": reason})
    raise TransportDenied(errno.EACCES, f"roe_strict: {reason}")


def _name(host):
  return host.lower().rstrip(".") if isinstance(host, str) else host


def _is_ip(host):
  try:
    ipaddress.ip_address(host.split("%", 1)[0])
  except ValueError:
    return False
  return True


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


def policy_for(config, target, *, roe_strict, user_agent=""):
  """RM-165: the policy of one job, from its snapshot (`config`: a dict or a `JobConfig`), or None for a lax job
  with no pin, vhost, host list or exclusion, which runs exactly as before.

  The connect IP is the pin, or the IPv4 address; the address name and every vhost are pinned to it, so each is
  sent as Host and SNI while DNS is never asked. Vhosts on an unpinned hostname follow the name's one resolution.
  A CIDR job is scoped to its expanded hosts. The identifying User-Agent stays a `roe_strict` rule."""
  read = config.get if isinstance(config, dict) else (lambda key: getattr(config, key, None))

  def field(key, kind):
    # The snapshot was checked against the binding before any worker starts (`validate_effective_config`);
    # a value of another type is a stand-in config (a test double), never a pin.
    value = read(key)
    return value if isinstance(value, kind) else None
  pin, vhosts, hosts = field("target_pin_ip", str), list(field("target_vhosts", list) or ()), list(field("target_hosts", list) or ())
  exclusions = field("engagement_exclusions", dict) or None
  if not (roe_strict or pin or vhosts or hosts or exclusions):
    return None
  # RM-164: the per-target cap, split evenly over the job's nodes (`selected_peers`, every node it may run on).
  nodes = max(1, len(field("selected_peers", list) or ()))
  rate = {"per_target": ROE_STRICT_TARGET_RATE, "node_share": ROE_STRICT_TARGET_RATE / nodes} if roe_strict else None
  if hosts:
    return TransportPolicy(None, user_agent if roe_strict else "", hosts=hosts, exclusions=exclusions, rate=rate)
  connect_ip = pin or (target if _is_ip(target) else None)
  if connect_ip is None and vhosts:
    resolved = _resolve(target)
    connect_ip = resolved[0] if resolved else None
  names = ([] if _is_ip(target) else [target]) + vhosts
  pins = {name: connect_ip for name in names} if connect_ip else {}
  return TransportPolicy(target, user_agent if roe_strict else "", pins=pins, exclusions=exclusions,
                         scoped=bool(roe_strict or pin or vhosts), rate=rate)


def may_ask_dns(host):
  """RM-165: whether a probe may hand `host` to the resolver itself (outside `socket.getaddrinfo`): an IP
  always, a hostname only on a thread without a policy."""
  return current() is None or _is_ip(str(host))


def current():
  return getattr(_local, "policy", None)


def scanning():
  """RM-273 G: whether the calling thread sends scan traffic (a worker's job thread), so its urllib3 connects are
  bounded like `dial_within_budget`."""
  return getattr(_local, "scan", False)


def activate(policy, scan=False):
  """Bind `policy` to the calling thread (None clears it); `scan` marks the thread's traffic as scan traffic."""
  if policy is not None:
    _install()
  if scan:
    _install_connect_bound()
  _local.policy, _local.scan = policy, scan


@contextmanager
def exempt():
  """Lift the calling thread's policy for a request that is not scan traffic (a CVE reference lookup)."""
  policy, scan = current(), scanning()
  _local.policy, _local.scan = None, False
  try:
    yield
  finally:
    _local.policy, _local.scan = policy, scan


def inherit(fn):
  """Wrap a thread target so it runs under the policy and scan mark of the thread that created it."""
  policy, scan = current(), scanning()
  if policy is None and not scan:
    return fn

  def run(*args, **kwargs):
    activate(policy, scan)
    try:
      return fn(*args, **kwargs)
    finally:
      activate(None)
  return run


def connect_pin(host):
  """RM-273 G: `(addresses, budget)` the calling thread's check approved for `host` (`budget`: seconds of the hop's
  connect timeout its lookup left), or None when it has no pin."""
  return getattr(_local, "connect_pins", {}).get(_name(host)) if isinstance(host, str) else None


@contextmanager
def pin_connects(pin):
  """RM-273 G: `pin` is `(host, addresses, budget)` or None (no-op). Within this block a urllib3 connect to `host`
  (the name as urllib3 dials it, IDNA for a non-ASCII name) dials only `addresses`, the ones a scope check
  approved, within `budget` seconds, never a second lookup's answer. Host and SNI keep the name."""
  previous = getattr(_local, "connect_pins", {})
  if pin:
    host, addresses, budget = pin
    _install_connect_bound()
    _local.connect_pins = {**previous, _name(host): (list(addresses), budget)}
  try:
    yield
  finally:
    _local.connect_pins = previous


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
        if self.type != socket.SOCK_DGRAM:  # a UDP connect sends no packet (the SYN scan's route pick)
          policy.pace(address, self.family)
      return real_connect(self, address)

    def connect_ex(self, address):
      policy = current()
      if policy is not None:
        try:
          address = policy.check(address, self.family)
          if self.type != socket.SOCK_DGRAM:
            policy.pace(address, self.family)
        except TransportDenied as exc:
          return exc.errno
      return real_connect_ex(self, address)

    def sendto(self, data, *args):
      policy = current()
      if policy is not None and args:
        address = policy.check(args[-1], self.family)
        policy.pace(address, self.family)
        args = args[:-1] + (address,)
      return real_sendto(self, data, *args)

    cls.connect, cls.connect_ex, cls.sendto = connect, connect_ex, sendto

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
      policy = current()
      answer = policy.answer(host, port, family, type, proto) if policy is not None else None
      return answer if answer is not None else _real_getaddrinfo(host, port, family, type, proto, flags)

    socket.getaddrinfo = getaddrinfo
    real_default_headers = requests.sessions.default_headers

    def default_headers():
      headers = real_default_headers()
      policy = current()
      if policy is not None and policy.user_agent:
        headers["User-Agent"] = policy.user_agent
      return headers

    requests.sessions.default_headers = default_headers
    _installed = True


def _install_connect_bound():
  """RM-273 G: route urllib3's connection creation (every `requests` connect, redirect hops included) through
  `dial_within_budget` on a scan thread or for a pinned name: one deadline covers the lookup and all address
  attempts, and a pinned name dials only its approved addresses. Only the socket is replaced, so urllib3 still
  sends the name as Host and SNI and verifies the certificate against it. Other threads (the node's own traffic)
  connect as before. Installed once, process-wide."""
  global _connect_installed
  with _install_lock:
    if _connect_installed:
      return
    import urllib3.util.connection as urllib3_connection
    real_create = urllib3_connection.create_connection

    def create_connection(address, *args, **kwargs):
      timeout = args[0] if args else kwargs.get("timeout")
      host, port = address[0].strip("[]"), address[1]
      pin = connect_pin(host)
      if pin is None and not scanning():
        return real_create(address, *args, **kwargs)
      kwargs.pop("timeout", None)
      bounded = isinstance(timeout, (int, float))
      # A scan connect with no connect timeout would wait for the OS (minutes) on every blackholed record.
      budget = timeout if bounded else SCAN_CONNECT_TIMEOUT
      addresses = None
      if pin is not None:
        addresses, budget = pin[0], min(budget, pin[1])

      def dial(target, timeout):
        return real_create(target, timeout, *args[1:], **kwargs)
      from .response_fingerprint import dial_within_budget
      sock = dial_within_budget(host, port, budget, addresses=addresses, connect=dial)
      # The attempt's share of the budget must not become the TLS handshake's timeout: restore the one asked for.
      sock.settimeout(timeout if bounded or timeout is None else socket.getdefaulttimeout())
      return sock

    urllib3_connection.create_connection = create_connection
    _connect_installed = True
