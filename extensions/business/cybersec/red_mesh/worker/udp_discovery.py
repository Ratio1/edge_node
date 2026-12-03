"""RM-165 Phase 2: UDP discovery over a rate-capped top-N port list with protocol payloads.

One datagram per port, from an unprivileged UDP socket, through the RM-164 transport guard (its `sendto` patch).
A reply makes the port `open`; no reply is `open|filtered`, never `closed`: an unconnected socket gets no ICMP
error, and a silent port says nothing either way (VT-PFA CA-004). Payloads ask for no credential except the lax
SNMPv2c GET, which the SNMP probe sends only when community attempts are allowed; under `roe_strict` UDP 161
gets an SNMPv3 discovery (no community, no user). NTP is a mode 3 client request; the DNS query has RD off.
"""

import os
import socket
import struct

# The top-N list, in send order. simplicity: a fixed list of seven; revisit when a pilot needs more UDP ports.
UDP_PORTS = (53, 123, 137, 161, 500, 1900, 5353)
UDP_PROTOCOLS = {53: "dns", 123: "ntp", 137: "netbios-ns", 161: "snmp", 500: "ike", 1900: "ssdp", 5353: "mdns"}
# The rate cap: at least this long between two datagrams of one worker (at most 2 per second).
UDP_MIN_INTERVAL = 0.5
UDP_TIMEOUT = 2.0
STATE_OPEN, STATE_OPEN_FILTERED = "open", "open|filtered"
SNMP_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
# Service probes that run on their UDP port in this phase, never on a TCP port.
UDP_SERVICE_PROBES = frozenset({"_service_info_snmp"})
# How many datagrams one probe reads before it gives up on a reply from the target itself.
MAX_FOREIGN_REPLIES = 8


def merge_udp_ports(values):
  """The report merge of `udp_ports` (MIRROR sends one port from every node): a confirmed `open` always wins."""
  merged = {}
  for value in values:
    for port, state in (value or {}).items():
      merged[port] = STATE_OPEN if STATE_OPEN in (merged.get(port), state) else state
  return merged


merge_udp_ports.merges_containers = True  # `_get_aggregated_report` calls it instead of the deep merge


def reply_from_target(target, address):
  """True when a datagram's source is the target (its literal IP, or an address its name resolves to)."""
  source = address[0] if isinstance(address, tuple) and address else None
  if source == target:
    return True
  try:
    return source in {info[4][0] for info in socket.getaddrinfo(target, None, socket.AF_INET)}
  except (OSError, TypeError):
    return False


def receive_reply(sock, target, accepts=None):
  """The first datagram from the target that `accepts(data)` takes (when given), within `MAX_FOREIGN_REPLIES`
  reads; None on a timeout or when none of them is ours. A foreign or stale datagram is skipped."""
  for _ in range(MAX_FOREIGN_REPLIES):
    try:
      data, address = sock.recvfrom(4096)
    except socket.timeout:
      return None
    if reply_from_target(target, address) and (accepts is None or accepts(data)):
      return data
  return None


def ber_tlv(tag, body):
  length = len(body)
  if length < 0x80:
    header = bytes([length])
  else:
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    header = bytes([0x80 | len(raw)]) + raw
  return bytes([tag]) + header + body


def ber_int(value):
  return ber_tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def ber_oid(value):
  parts = [int(part) for part in value.split(".")]
  body = bytearray([40 * parts[0] + parts[1]])
  for part in parts[2:]:
    chunk = [part & 0x7F]
    part >>= 7
    while part:
      chunk.append(0x80 | (part & 0x7F))
      part >>= 7
    body.extend(reversed(chunk))
  return bytes(body)


def snmp_v2c_get(community, oid=SNMP_SYS_DESCR, request_id=1, pdu_tag=0xA0, version=1):
  """A well-formed SNMP request for one OID; the MIB walk keeps its v1 GetNextRequest."""
  varbind = ber_tlv(0x30, ber_tlv(0x06, ber_oid(oid)) + b"\x05\x00")
  pdu = ber_tlv(pdu_tag, ber_int(request_id) + ber_int(0) + ber_int(0) + ber_tlv(0x30, varbind))
  return ber_tlv(0x30, ber_int(version) + ber_tlv(0x04, community.encode()) + pdu)


def snmp_v3_discovery(request_id=1):
  """An SNMPv3 engine discovery (noAuthNoPriv, empty user): the agent answers a Report; no credential is sent."""
  header = ber_tlv(0x30, ber_int(request_id) + ber_int(65507) + ber_tlv(0x04, b"\x04") + ber_int(3))
  usm = ber_tlv(0x30, ber_tlv(0x04, b"") + ber_int(0) + ber_int(0) + ber_tlv(0x04, b"") * 3)
  pdu = ber_tlv(0xA0, ber_int(request_id) + ber_int(0) + ber_int(0) + ber_tlv(0x30, b""))
  scoped = ber_tlv(0x30, ber_tlv(0x04, b"") + ber_tlv(0x04, b"") + pdu)
  return ber_tlv(0x30, ber_int(3) + header + ber_tlv(0x04, usm) + scoped)


def _ber_items(data):
  items, pos = [], 0
  while pos < len(data):
    tag, length, pos = data[pos], data[pos + 1], pos + 2
    if length & 0x80:
      count = length & 0x7F
      length, pos = int.from_bytes(data[pos:pos + count], "big"), pos + count
    if pos + length > len(data):
      raise ValueError("BER length past the end")
    items.append((tag, data[pos:pos + length]))
    pos += length
  return items


def _oid_text(value):
  parts, number = [value[0] // 40, value[0] % 40], 0
  for byte in value[1:]:
    number = (number << 7) | (byte & 0x7F)
    if not byte & 0x80:
      parts.append(number)
      number = 0
  return ".".join(str(part) for part in parts)


def parse_snmp_response(data, include_value_tags=False):
  """A v1/v2c message with raw values (or tagged values when requested), or None."""
  try:
    [(tag, body)] = _ber_items(data)
    (version_tag, version), (community_tag, community), (pdu, pdu_body) = _ber_items(body)
    if tag != 0x30 or version_tag != 0x02 or community_tag != 0x04:
      return None
    (_, request_id), (_, error_status), _, (list_tag, varbinds) = _ber_items(pdu_body)
    values = []
    for _, varbind in _ber_items(varbinds):
      (oid_tag, oid), (value_tag, value) = _ber_items(varbind)
      values.append((_oid_text(oid), value_tag, value) if include_value_tags else (_oid_text(oid), value))
    return {"version": int.from_bytes(version, "big"), "community": community, "pdu": pdu,
            "request_id": int.from_bytes(request_id, "big", signed=True), "error_status": int.from_bytes(error_status, "big"), "values": values}
  except (ValueError, IndexError, TypeError):
    return None


def snmp_response_to(data, request_id):
  """The parsed GetResponse (PDU 0xA2) to our request id, or None: an echoed request is no reply."""
  reply = parse_snmp_response(data)
  return reply if reply is not None and reply["pdu"] == 0xA2 and reply["request_id"] == request_id else None


def snmp_v3_report_id(data):
  """The msgID of an SNMPv3 Report (plaintext scoped PDU 0xA8), or None: an echoed request is no reply."""
  try:
    [(tag, body)] = _ber_items(data)
    (version_tag, version), (header_tag, header), _, (scoped_tag, scoped) = _ber_items(body)
    if tag != 0x30 or version_tag != 0x02 or int.from_bytes(version, "big") != 3 or header_tag != 0x30:
      return None
    (id_tag, msg_id), *_ = _ber_items(header)
    if id_tag != 0x02 or scoped_tag != 0x30 or _ber_items(scoped)[2][0] != 0xA8:
      return None
    return int.from_bytes(msg_id, "big", signed=True)
  except (ValueError, IndexError, TypeError):
    return None


# Each payload builder answers `(datagram, accepts)`: a probe with an id draws it at random per send, and its
# `accepts(reply)` takes only a reply that carries it. Probes with no id (NTP, IKE, SSDP, mDNS) answer None.

def _snmp_v3():
  msg_id = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
  return snmp_v3_discovery(msg_id), lambda reply: snmp_v3_report_id(reply) == msg_id


def _transaction_id():
  txid = os.urandom(2)
  return txid, lambda reply: reply[:2] == txid


def _dns_query():
  # version.bind CH TXT, recursion not desired: the target answers for itself and resolves nothing external.
  question = b"\x07version\x04bind\x00" + struct.pack(">HH", 16, 3)
  txid, accepts = _transaction_id()
  return txid + struct.pack(">HHHHH", 0x0000, 1, 0, 0, 0) + question, accepts


def _ntp_client():
  return b"\x1b" + b"\x00" * 47, None  # LI 0, version 3, mode 3 (client): never monlist or mode 6


def _netbios_status():
  name = b"\x20" + b"CK" + b"A" * 30 + b"\x00"  # the wildcard name "*", first-level encoded
  txid, accepts = _transaction_id()
  return txid + struct.pack(">HHHHH", 0x0000, 1, 0, 0, 0) + name + b"\x00\x21\x00\x01", accepts


def _ike_main_mode():
  # One transform: 3DES, SHA1, pre-shared key, group 2, lifetime 28800 s (an offer; nothing is authenticated).
  attributes = bytes.fromhex("80010005" "80020002" "80030001" "80040002" "800b0001" "800c7080")
  transform = b"\x00\x00" + struct.pack(">H", 8 + len(attributes)) + b"\x01\x01\x00\x00" + attributes
  proposal = b"\x00\x00" + struct.pack(">H", 8 + len(transform)) + b"\x01\x01\x00\x01" + transform
  sa = b"\x00\x00" + struct.pack(">H", 12 + len(proposal)) + b"\x00\x00\x00\x01\x00\x00\x00\x01" + proposal
  header = os.urandom(8) + b"\x00" * 8 + b"\x01\x10\x02\x00" + b"\x00" * 4
  return header + struct.pack(">I", 28 + len(sa)) + sa, None


def _ssdp_search():
  return (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
          b"MX: 1\r\nST: ssdp:all\r\n\r\n"), None


def _mdns_services():
  question = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00" + struct.pack(">HH", 12, 1)
  return struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + question, None


PAYLOADS = {53: _dns_query, 123: _ntp_client, 137: _netbios_status, 161: _snmp_v3, 500: _ike_main_mode,
            1900: _ssdp_search, 5353: _mdns_services}


def probe_udp(target, port, payload, accepts=None, timeout=UDP_TIMEOUT):
  """Send one datagram; `(state, reply)`. The reply bytes are for the caller to parse, never to store."""
  sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  try:
    sock.settimeout(timeout)
    sock.sendto(payload, (target, port))
    data = receive_reply(sock, target, accepts)
    return (STATE_OPEN, data) if data is not None else (STATE_OPEN_FILTERED, b"")
  finally:
    sock.close()
