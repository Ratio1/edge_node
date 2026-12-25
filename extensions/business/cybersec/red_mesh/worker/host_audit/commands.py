"""RM-167 Phase 3: the fixed command allow-list of the credentialed host audit and its parsers.

Each entry is `(id, command, sudo, parser)`. The command is a literal: nothing is formatted into it and no operator
input reaches it (design/scanning/credentialed-host-audit.md, Inventory and report). A parser turns the command's
stdout into facts and keeps only approved fields; a raw body, a config file or a line it does not know is dropped.
"""

import re
from typing import Callable, NamedTuple

# A command whose tool or file is missing exits 127 (the shell's "command not found"; the file reads below map a
# missing file to 127 too): the fact is `not_present`, not an error.
NOT_PRESENT_EXIT = 127

_MAX_PACKAGES = 20000
_MAX_ADVISORIES = 500
_MAX_CONTAINERS = 500
_MAX_VALUE = 256


class AuditCommand(NamedTuple):
  id: str
  command: str
  sudo: bool
  parser: Callable[[str], dict]


def _lines(text):
  return [line.strip() for line in text.splitlines() if line.strip()]


def _value(text):
  return text.strip()[:_MAX_VALUE]


def _packages(manager):
  def parse(text):
    items = []
    for line in _lines(text)[:_MAX_PACKAGES]:
      parts = line.split("\t")
      if len(parts) == 3 and parts[0] and parts[1]:
        items.append({"name": _value(parts[0]), "version": _value(parts[1]), "arch": _value(parts[2])})
    return {"manager": manager, "count": len(items), "items": items}
  return parse


# `cpanel -V`: `110.0 (build 23)`; written as `110.0.23`, the lookup form of `cve_db.norm_cpanel`.
_CPANEL_V = re.compile(r"(\d+)\.(\d+) \(build (\d+)\)")


def parse_cpanel(text):
  m = _CPANEL_V.search(text[:512])
  return {"version": f"{m.group(1)}.{m.group(2)}.{m.group(3)}"} if m else {}


def parse_security_updates(text):
  """`dnf updateinfo list --security`: `<advisory> <severity>/Sec. <package NEVRA>` per line."""
  advisories, severities = {}, {}
  updates = 0
  for line in _lines(text):
    parts = line.split()
    if len(parts) != 3 or "/" not in parts[1]:
      continue
    updates += 1
    severity = _value(parts[1].split("/", 1)[0]) or "Unknown"
    if len(advisories) < _MAX_ADVISORIES:
      advisories.setdefault(_value(parts[0]), severity)
    severities[severity] = severities.get(severity, 0) + 1
  return {"count": updates, "severities": severities,
          "advisories": [{"id": key, "severity": value} for key, value in sorted(advisories.items())]}


# The effective sshd settings the report keeps; every other line of `sshd -T` is dropped.
SSHD_KEYS = frozenset({
  "permitrootlogin", "passwordauthentication", "permitemptypasswords", "pubkeyauthentication",
  "kbdinteractiveauthentication", "challengeresponseauthentication", "hostbasedauthentication", "ignorerhosts",
  "usepam", "maxauthtries", "logingracetime", "x11forwarding", "allowtcpforwarding", "allowagentforwarding",
  "permittunnel", "permituserenvironment", "clientaliveinterval", "clientalivecountmax", "loglevel",
  "ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
})


def parse_sshd(text):
  settings = {}
  for line in _lines(text):
    key, _, value = line.partition(" ")
    if key.lower() in SSHD_KEYS:
      settings[key.lower()] = _value(value)
  return {"settings": settings}


def _key_values(keys, separator=None):
  """A config file parser that keeps the values of `keys` only, never the body. `separator` None: whitespace."""
  def parse(text):
    values = {}
    for line in _lines(text):
      if line.startswith("#"):
        continue
      key, value = (line.split(separator, 1) + [""])[:2]
      if key.strip() in keys:
        values[key.strip()] = _value(value).strip("\"'")
    return {"settings": values}
  return parse


OS_RELEASE_KEYS = frozenset({"ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME"})
LOGIN_DEFS_KEYS = frozenset({"PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_MIN_LEN", "PASS_WARN_AGE", "ENCRYPT_METHOD",
                             "UMASK"})


def parse_docker_version(text):
  parts = text.split()
  return {"client_version": _value(parts[0]), "server_version": _value(parts[1])} if len(parts) == 2 else {}


def parse_containers(text):
  items = []
  for line in _lines(text)[:_MAX_CONTAINERS]:
    parts = line.split("|")
    if len(parts) == 5:
      items.append(dict(zip(("id", "image", "names", "status", "ports"), map(_value, parts))))
  return {"count": len(items), "items": items}


# simplicity: Linux over SSH only; the WinRM set is RM-167 Phase 5. dnf reads its system cache only (`-C`), so the
# audit writes no user cache on the target; a stale cache gives stale advisories, an empty one an error.
ALLOWED_COMMANDS = (
  AuditCommand("packages_rpm", "rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n'", False,
               _packages("rpm")),
  AuditCommand("packages_dpkg", "dpkg-query -W -f '${Package}\\t${Version}\\t${Architecture}\\n'", False,
               _packages("dpkg")),
  AuditCommand("cpanel_version", "/usr/local/cpanel/cpanel -V", False, parse_cpanel),
  AuditCommand("security_updates", "dnf -q -C updateinfo list --security", False, parse_security_updates),
  AuditCommand("sshd_effective", "sudo -n sshd -T", True, parse_sshd),
  AuditCommand("os_release", "test -e /etc/os-release || exit 127; cat /etc/os-release", False,
               _key_values(OS_RELEASE_KEYS, "=")),
  AuditCommand("login_defs", "test -e /etc/login.defs || exit 127; cat /etc/login.defs", False,
               _key_values(LOGIN_DEFS_KEYS)),
  AuditCommand("docker_version", "docker version --format '{{.Client.Version}} {{.Server.Version}}'", False,
               parse_docker_version),
  AuditCommand("docker_containers", "docker ps --format '{{.ID}}|{{.Image}}|{{.Names}}|{{.Status}}|{{.Ports}}'",
               False, parse_containers),
)
