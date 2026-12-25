"""Strict target, port-scope and digest values shared by engagements and execution; no runtime target requests."""
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, IPv6Address
import json
import re
from uuid import UUID
from urllib.parse import unquote

from ..graybox.http_client import path_in_scope


def canonical_digest(value):
  return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


def valid_digest(value):
  return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def canonical_uuid(value):
  if not isinstance(value, str) or str(UUID(value)) != value:
    raise ValueError("Invalid UUID")
  return value


def normalize_name(value, maximum=120):
  if not isinstance(value, str):
    raise ValueError("Invalid name")
  value.encode("utf-8", errors="strict")
  if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch == "\ufeff" for ch in value):
    raise ValueError("Invalid name")
  value = value.strip()
  if not 1 <= len(value) <= maximum:
    raise ValueError("Invalid name")
  return value


def _url_text(value):
  if not isinstance(value, str) or not 1 <= len(value) <= 2048:
    raise ValueError("Invalid URL text")
  value.encode("utf-8", errors="strict")
  if any(ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch in "\ufeff\\?#" for ch in value):
    raise ValueError("Invalid URL text")
  return value


def _validated_path(path, *, encoded):
  """Reject ambiguous forms before the existing graybox helper can normalize them."""
  current = path
  for round_index in range(4):
    _url_text(current)
    if (not current.startswith("/") or "//" in current
        or any(part in (".", "..") for part in current.split("/"))):
      raise ValueError("Invalid path")
    if "%" not in current:
      return current
    if not encoded or round_index == 3 or re.search(r"%(?![0-9a-fA-F]{2})", current):
      raise ValueError("Invalid path encoding")
    current = unquote(current, encoding="utf-8", errors="strict")


def _normalize_host(value):
  """Lowercase DNS hostname or canonical dotted IPv4; no DNS lookup."""
  value.encode("ascii", errors="strict")
  host = value.lower()
  if len(host) > 253 or any(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) is None
                            for label in host.split(".")):
    raise ValueError("Invalid hostname")
  try:
    canonical_ip = str(IPv4Address(host))
  except ValueError:
    if re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", host.split(".")[-1], re.IGNORECASE):
      raise ValueError("Ambiguous numeric hostname") from None
  else:
    if canonical_ip != host:
      raise ValueError("Noncanonical IPv4")
  return host


def _normalize_url(value, *, https_only=False):
  raw = _url_text(value)
  match = re.fullmatch(r"(https?)://([^/]+)(/.*)?", raw, flags=re.IGNORECASE | re.ASCII)
  if match is None:
    raise ValueError("Invalid URL")
  scheme, authority, path = match.groups()
  scheme, path = scheme.lower(), path or "/"
  if (https_only and scheme != "https") or "@" in authority:
    raise ValueError("Invalid URL")
  if authority.startswith("["):
    match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]+))?", authority)
    if match is None or "%" in match[1]:
      raise ValueError("Invalid IPv6 authority")
    host, port = "[" + IPv6Address(match[1]).compressed + "]", match[2]
  else:
    match = re.fullmatch(r"([^:]+)(?::([0-9]+))?", authority)
    if match is None:
      raise ValueError("Invalid authority")
    host, port = _normalize_host(match[1]), match[2]
  if port is not None:
    if len(port) > 5 or not 1 <= int(port) <= 65535 or str(int(port)) != port:
      raise ValueError("Invalid port")
    if int(port) == (443 if scheme == "https" else 80):
      port = None
  decoded_path = _validated_path(path, encoded=True)
  return f"{scheme}://{host}{':' + port if port else ''}{path}", decoded_path


MAX_VHOSTS = 32
CIDR_PREFIXES = (24, 30)  # RM-165: one CIDR asset is at most a /24 (254 hosts), at least a /30


def is_ipv4(host):
  try:
    IPv4Address(host)
  except ValueError:
    return False
  return True


def normalize_ipv4(value):
  """Canonical dotted-decimal IPv4 or ValueError (no IPv6: the scanner is IPv4)."""
  if not isinstance(value, str) or not is_ipv4(value) or str(IPv4Address(value)) != value:
    raise ValueError("Invalid IPv4")
  return value


def normalize_cidr(value, prefixes=CIDR_PREFIXES):
  """Canonical IPv4 network `a.b.c.d/p` with `prefixes[0] <= p <= prefixes[1]` and zero host bits."""
  if not isinstance(value, str) or "/" not in value:
    raise ValueError("Invalid CIDR")
  normalize_ipv4(value.split("/", 1)[0])
  network = IPv4Network(value, strict=True)  # host bits set: ValueError
  if str(network) != value or not prefixes[0] <= network.prefixlen <= prefixes[1]:
    raise ValueError("Invalid CIDR")
  return value


def cidr_hosts(cidr):
  """The usable hosts of a canonical CIDR (network and broadcast removed), in address order."""
  return [str(host) for host in IPv4Network(cidr).hosts()]


def _normalize_vhosts(value, address):
  if not isinstance(value, list) or not 1 <= len(value) <= MAX_VHOSTS:
    raise ValueError("Invalid vhosts")
  vhosts = [_normalize_host(vhost) if isinstance(vhost, str) else None for vhost in value]
  if (None in vhosts or any(is_ipv4(vhost) for vhost in vhosts) or address in vhosts
      or len(set(vhosts)) != len(vhosts)):
    raise ValueError("Invalid vhosts")
  return sorted(vhosts)


def target_hosts(target):
  """RM-165: every host name or IPv4 a target names (address, pin, vhosts, URL host); a CIDR names none here."""
  if target["kind"] == "network":
    hosts = [target["address"]] if "address" in target else []
  elif target["kind"] == "webapp":
    hosts = [re.fullmatch(r"https?://(\[[^\]]+\]|[^/:]+).*", target["url"])[1]]
  else:
    return []
  return hosts + ([target["pinIp"]] if "pinIp" in target else []) + list(target.get("vhosts", ()))


def normalize_target(value):
  """The stored target. RM-165: a network target may pin a hostname (`pinIp`), add name-based `vhosts` on the
  same IP, or be one IPv4 `cidr`; a webapp may pin its DNS host. An absent key is "not set", so every target
  written before keeps its shape and `target_digest`."""
  if not isinstance(value, dict):
    raise ValueError("Invalid target")
  if value.get("kind") == "network" and set(value) == {"kind", "cidr"}:
    return {"kind": "network", "cidr": normalize_cidr(value["cidr"])}
  if value.get("kind") == "network" and {"kind", "address"} <= set(value) <= {"kind", "address", "pinIp", "vhosts"}:
    address = value["address"]
    # Canonical IPv4 or a lowercase hostname; a hostname is resolved at scan time unless pinned.
    if not isinstance(address, str) or _normalize_host(address) != address:
      raise ValueError("Invalid target")
    target = {"kind": "network", "address": address}
    if "pinIp" in value:
      if is_ipv4(address):
        raise ValueError("Invalid target")
      target["pinIp"] = normalize_ipv4(value["pinIp"])
    if "vhosts" in value:
      target["vhosts"] = _normalize_vhosts(value["vhosts"], address)
    return target
  if value.get("kind") == "webapp" and {"kind", "url", "allowedPathPrefix"} <= set(value) <= {
      "kind", "url", "allowedPathPrefix", "pinIp"}:
    url, path = _normalize_url(value["url"])
    prefix = _validated_path(value["allowedPathPrefix"], encoded=False).rstrip("/") or "/"
    if not path_in_scope(path, prefix):
      raise ValueError("Target outside allowed prefix")
    target = {"kind": "webapp", "url": url, "allowedPathPrefix": prefix}
    if "pinIp" in value:
      host = target_hosts(target)[0]
      if host.startswith("[") or is_ipv4(host):
        raise ValueError("Invalid target")
      target["pinIp"] = normalize_ipv4(value["pinIp"])
    return target
  if value.get("kind") == "model" and set(value) == {"kind", "adapter", "endpointUrl", "model"}:
    endpoint, _ = _normalize_url(value["endpointUrl"], https_only=True)
    if value["adapter"] != "openai_compatible" or not endpoint.endswith("/chat/completions"):
      raise ValueError("Invalid model endpoint")
    return {"kind": "model", "adapter": "openai_compatible", "endpointUrl": endpoint,
            "model": normalize_name(value["model"], maximum=200)}
  raise ValueError("Invalid target")
