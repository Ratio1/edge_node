"""Install the runner input policy on the node's private inner Docker bridge."""

import errno
import fcntl
import json
import shlex
import shutil
import socket
import struct
import subprocess
from pathlib import Path
from threading import Lock


NETWORK_NAME = "r1-car-restricted"
BRIDGE_NAME = "r1car0"
_NETWORK_LABEL = {"ratio1.runner.network-policy": "restricted-v1"}
_BRIDGE_OPTIONS = {
  "com.docker.network.bridge.name": BRIDGE_NAME,
  "com.docker.network.bridge.enable_ip_masquerade": "true",
  "com.docker.network.bridge.gateway_mode_ipv4": "nat",
}
_CHAIN = "R1_CAR_INPUT"
_LOCK = Lock()
_SO_NETNS_COOKIE = getattr(socket, "SO_NETNS_COOKIE", 71)  # Linux UAPI on x86-64 and ARM64.
_NS_GET_ID = 0x8008B70D  # Linux _IOR(0xb7, 13, __u64) on the supported architectures.
_INITIAL_NETNS_ID = 7  # NET_NS_INIT_ID from linux/nsfs.h.
_INITIAL_NETNS_INODE = 0xEFFFFFF9  # NET_NS_INIT_INO on kernels with stable initial namespace inodes.
_INITIAL_PIDNS_INODE = 0xEFFFFFFC  # PID_NS_INIT_INO from linux/nsfs.h.


def _require_private_network_namespace():
  # Recent kernels publish an explicit namespace ID. Older kernels allocate the initial socket cookie first.
  with Path("/proc/self/ns/net").open("rb") as namespace:
    if Path("/proc/self/ns/net").stat().st_ino == _INITIAL_NETNS_INODE:
      raise ValueError("the node is in the host network namespace")
    try:
      identity, = struct.unpack("=Q", fcntl.ioctl(namespace, _NS_GET_ID, b"\0" * 8))
    except OSError as exc:
      if exc.errno not in (errno.ENOTTY, errno.EINVAL, errno.ENOSYS):
        raise  # A blocked identity query is not proof of a private namespace.
    else:
      if identity in (0, _INITIAL_NETNS_ID):
        raise ValueError("the node is in the host network namespace")
      return
  try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
      cookie, = struct.unpack("=Q", probe.getsockopt(socket.SOL_SOCKET, _SO_NETNS_COOKIE, 8))
  except OSError as exc:
    raise ValueError("the kernel does not expose a verifiable network namespace identity") from exc
  if cookie in (0, 1, _INITIAL_NETNS_ID):
    raise ValueError("the node is in the host network namespace or its identity is ambiguous")


def _local_daemon(api):
  # Authenticate the Unix socket actually used by docker-py, including explicit DOCKER_HOST.
  endpoint = getattr(getattr(api, "_custom_adapter", None), "socket_path", None)
  if api.base_url != "http+docker://localhost" or not endpoint or not Path(endpoint).is_absolute():
    raise ValueError("the Docker client is not using a local Unix socket")
  if Path("/proc/self/ns/pid").stat().st_ino == _INITIAL_PIDNS_INODE:
    raise ValueError("the node is not in a private PID namespace")
  _require_private_network_namespace()
  with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
    peer.settimeout(2)
    peer.connect(endpoint)
    pid, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    process = Path("/proc") / str(pid)
    if pid <= 0 or uid != 0 or (process / "exe").readlink().name != "dockerd":
      raise ValueError("the Docker socket peer is not the local root-owned dockerd")
    if any(not (process / "ns" / name).samefile(Path("/proc/self/ns") / name) for name in ("pid", "mnt", "net")):
      raise ValueError("dockerd does not share the node's private namespaces")
  return process


def _daemon_firewall_paths(process):
  # Respect the legacy iptables PATH selected by the base image for its dockerd child.
  variables = (process / "environ").read_bytes().split(b"\0")
  path = next((value[5:].decode() for value in variables if value.startswith(b"PATH=")), "")
  arguments = (process / "cmdline").read_bytes().decode().split("\0")

  def option(name, default=None):
    for index, value in enumerate(arguments[:-1]):
      if value.startswith(name + "="):
        return value.split("=", 1)[1]
      if value == name:
        return arguments[index + 1]
    return default

  configured_file = option("--config-file")
  config_file = Path(configured_file or "/etc/docker/daemon.json")
  if not config_file.is_absolute():
    config_file = process / "cwd" / config_file  # Relative paths are resolved by the daemon.
  config = json.loads(config_file.read_text()) if configured_file or config_file.exists() else {}
  if option("--firewall-backend", config.get("firewall-backend", "iptables")) != "iptables":
    raise ValueError("the inner Docker daemon must use its iptables firewall backend")
  if option("--iptables", str(config.get("iptables", True)).lower()) == "false":
    raise ValueError("the inner Docker daemon must install its iptables bridge rules")
  iptables = shutil.which("iptables", path=path) if path else None
  if not iptables or not Path(iptables).is_absolute():
    raise ValueError("cannot find the inner Docker daemon's iptables executable")
  ip6tables = shutil.which("ip6tables", path=path)
  return iptables, ip6tables if ip6tables and Path(ip6tables).is_absolute() else None


def _iptables(binary, *arguments):
  result = subprocess.run(
    [binary, "-w", "2", "-t", "filter", *arguments],
    timeout=5, capture_output=True, text=True, check=True,
  )
  return [shlex.split(line) for line in result.stdout.splitlines()]


def _install_input_transaction(binary, rules):
  """Install the chain, its rules and its INPUT jump in one batch.

  Parameters
  ----------
  binary : str
      Absolute iptables or ip6tables path selected by the local daemon.
  rules : list[list[str]]
      Rules to add to the filter table before committing the new chain.

  Returns
  -------
  None

  Examples
  --------
  >>> _install_input_transaction(binary, rules)  # doctest: +SKIP
  """
  def backend(executable):
    version = subprocess.run([executable, "--version"], timeout=5, capture_output=True, text=True, check=True)
    return version.stdout.rstrip().rsplit(" ", 1)[-1]

  command = Path(binary)
  family = "ip6tables" if command.name.startswith("ip6tables") else "iptables"
  current_backend = backend(binary)
  variant = {"(legacy)": "legacy", "(nf_tables)": "nft"}.get(current_backend)
  if variant is None:
    raise ValueError("the node cannot identify the Docker iptables-restore backend")
  # dockerd may use an alternatives directory containing only the iptables symlink.
  restore_name = f"{family}-{variant}-restore"
  restores = (
    command.with_name(f"{command.name}-restore"),
    command.resolve().with_name(restore_name),
    Path("/usr/sbin") / restore_name,
  )
  restore = next((str(tool) for tool in restores if tool.is_file() and backend(str(tool)) == current_backend), None)
  if restore is None:
    raise ValueError("the node needs an iptables-restore tool matching Docker's firewall backend")
  # -N preserves a concurrently created chain by failing the whole transaction if its name already exists.
  # A colon-style chain declaration can flush an existing chain even with --noflush.
  payload = "\n".join(("*filter", f"-N {_CHAIN}", *(" ".join(rule) for rule in rules), "COMMIT", ""))
  subprocess.run([restore, "--noflush", "--wait", "2"], input=payload, timeout=5,
                 capture_output=True, text=True, check=True)


def _restricted_bridge(client):
  matches = [network for network in client.networks.list(names=[NETWORK_NAME]) if network.name == NETWORK_NAME]
  if not matches:
    if (Path("/sys/class/net") / BRIDGE_NAME).exists():
      raise ValueError("the restricted bridge interface exists outside the expected Docker network")
    network = client.networks.create(
      NETWORK_NAME, driver="bridge", internal=False, enable_ipv6=False, labels=_NETWORK_LABEL,
      options=_BRIDGE_OPTIONS,
    )
  elif len(matches) == 1:
    network = matches[0]
  else:
    raise ValueError("multiple Docker networks use the reserved restricted name")
  network.reload()
  attrs = network.attrs
  if (
    attrs.get("Driver") != "bridge" or attrs.get("Scope") != "local" or attrs.get("Internal") is not False
    or attrs.get("EnableIPv6") is not False or attrs.get("Labels") != _NETWORK_LABEL
    or any((attrs.get("Options") or {}).get(key) != value for key, value in _BRIDGE_OPTIONS.items())
    or not (Path("/sys/class/net") / BRIDGE_NAME / "bridge").is_dir()
  ):
    raise ValueError("the existing restricted Docker network or bridge does not match the node policy")
  return network.id


def _install_input_policy(binary):
  reject = "icmp6-port-unreachable" if Path(binary).name.startswith("ip6tables") else "icmp-port-unreachable"
  jump = ["-A", "INPUT", "-i", BRIDGE_NAME, "-j", _CHAIN]
  expected = [
    ["-A", _CHAIN, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
    ["-A", _CHAIN, "-j", "REJECT", "--reject-with", reject],
  ]

  def require_verified_policy(snapshot):
    # Inspect one snapshot for the exact rules, their precedence and any foreign references.
    rules = [rule for rule in snapshot if rule[:2] == ["-A", _CHAIN]]
    references = [rule for rule in snapshot if rule[-2:] in (["-j", _CHAIN], ["-g", _CHAIN])]
    if rules != expected or references != [jump]:
      raise ValueError(f"{_CHAIN} conflicts with the expected restricted bridge rules")
    input_rules = [rule for rule in snapshot if rule[:2] == ["-A", "INPUT"]]
    if input_rules[:1] != [jump]:
      raise ValueError(f"{_CHAIN} is not the first effective INPUT guard for the restricted bridge")

  policy = _iptables(binary, "-S")
  if ["-N", _CHAIN] in policy:
    require_verified_policy(policy)  # An existing chain can be reused only with its original validated jump.
    return
  insert = ["-I", "INPUT", "1", *jump[2:]]
  try:
    _install_input_transaction(binary, [*expected, insert])
  except subprocess.SubprocessError:
    policy = _iptables(binary, "-S")
    if ["-N", _CHAIN] not in policy:
      raise  # The transaction left no state to reset before retrying.
    require_verified_policy(policy)  # Another installer may have committed the complete batch.
    return
  require_verified_policy(_iptables(binary, "-S"))


def _bridge_has_ipv6():
  try:
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM):
      pass
  except OSError as exc:
    if exc.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
      return False
    raise
  return (Path("/proc/sys/net/ipv6/conf") / BRIDGE_NAME / "disable_ipv6").read_text().strip() != "1"


def ensure_restricted_network(client):
  """Verify the private bridge and install its INPUT policy before launch.

  Parameters
  ----------
  client : docker.DockerClient
      Client used to start the workload on the node's own dockerd.

  Returns
  -------
  str
      Authenticated restricted Docker network ID.

  Examples
  --------
  >>> ensure_restricted_network(client)  # doctest: +SKIP
  'restricted-network-id'
  """
  try:
    with _LOCK:
      process = _local_daemon(client.api)
      iptables, ip6tables = _daemon_firewall_paths(process)
      _iptables(iptables, "-S", "DOCKER-USER")  # Confirm the daemon's expected IPv4 bridge firewall is active.
      network_id = _restricted_bridge(client)
      _install_input_policy(iptables)
      if _bridge_has_ipv6():
        if not ip6tables:
          raise ValueError("the restricted bridge has IPv6 without a verified ip6tables policy")
        _install_input_policy(ip6tables)
      return network_id
  except (OSError, ValueError, subprocess.SubprocessError) as exc:
    reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
    raise ValueError(
      f"Cannot enforce restricted Edge Node networking: {reason}. "
      "Use the node-managed Docker daemon in a private Linux network namespace with a verified INPUT policy."
    ) from exc
