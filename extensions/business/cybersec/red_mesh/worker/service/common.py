import random
import re as _re
import socket
import struct
import time
import ftplib
import requests
import ssl
from datetime import datetime
from urllib.parse import urlparse

import paramiko

from ...constants import AUTH_SKIPPED
from ...findings import Finding, Severity, probe_result, probe_error
from ...data_minimisation import title_value  # RM-164: target values in titles, minimised under roe_strict
from ... import cvss_vectors as V
from ...cve_db import (
  BANNER_NOT_ASSESSABLE, NOT_APPLICABLE_BEHAVIOUR_CLEARED, check_cves, clear_cve, confirm_cve, parse_distro_package, probe_cve_fields, product_cves,
  withdraw_not_applicable,
)
from ...models.finding_schema import (
  AUTHENTICATED_ACTION_ATTEMPTED, AUTHENTICATED_ACTION_PERFORMED,
)
from ..probe_registry import register_probe, CATEGORY_SERVICE_INFO
from ._base import AUTH_ONLY_SKIPPED, _ServiceProbeBase
from ..web.discovery import web_base_url, web_scheme  # RM-165: https wherever the fingerprint saw TLS

SSH_AUTH_METHODS_SKIPPED = AUTH_ONLY_SKIPPED  # raw `auth_methods_skipped` value when no USERAUTH request is sent


CONTROL_REJECTED = "rejected"
CONTROL_ACCEPTED = "accepted"
CONTROL_NOT_RUN = "not_run"


def _default_credential_findings(protocol, accepted, *, control, proofs=None):
  """
  Build the default-credential findings for one service, gated on the
  negative control (RM-069).

  A default pair the service accepted proves a default credential in use only
  when a random pair was *rejected*. A service that accepts anything — a
  honeypot, a broken PAM stack, a "deceptive service" — says yes to the
  defaults too, and the client review (2026-08-26, point 2a) rightly asked why
  that produced CRITICAL default-credential findings beside a CRITICAL
  "accepts arbitrary credentials" finding on the same port. Each probe already
  ran the random-pair test; this is where its outcome reaches the verdict.

  `control` is the random-pair outcome: `rejected` (the control passed),
  `accepted` (the service takes anything) or `not_run` (the attempt itself
  failed — connection dropped, rate limit, timeout). The third state exists
  because a control that never ran is not a control that passed: a finding
  built over it is capped at `firm` and says so.

  `proofs` maps an accepted pair to the output of one harmless authenticated
  action (`id` over SSH, `PWD` over FTP, `id`/`uname` over Telnet). A pair
  with a proof is `certain`; a handshake alone is `firm` — the server said
  yes, but nothing was done with the session.

  RM-128: the authenticated action always runs, so a pair with no proof means
  the handshake alone was observed (the action completed nothing), never that
  consent was withheld.

  The evidence keeps the `Accepted credential: <pair>` lead the redaction rule
  is anchored on; the proof follows a `;` so the pair still terminates there.
  """
  findings = []
  proofs = proofs or {}
  for cred in accepted:
    proof = proofs.get(cred)
    action = AUTHENTICATED_ACTION_PERFORMED if proof else AUTHENTICATED_ACTION_ATTEMPTED
    evidence = f"Accepted credential: {cred}"
    if proof:
      evidence += f"; authenticated action: {proof}"
    if control == CONTROL_ACCEPTED:
      findings.append(Finding(
        severity=Severity.INFO,
        title=(
          f"{protocol} default credential accepted: {cred} "
          "(inconclusive: service accepts arbitrary credentials)"
        ),
        description=(
          f"The {protocol} server accepted a well-known default credential, but it "
          "also accepted a randomly generated one, so this does not demonstrate a "
          "default credential in use. See the \"accepts arbitrary credentials\" "
          "finding on this port."
        ),
        evidence=evidence,
        remediation="Investigate why the service accepts arbitrary credentials first.",
        owasp_id="A07:2021",
        cwe_id="CWE-798",
        confidence="tentative",
        authenticated_action=action,
      ))
      continue
    if control == CONTROL_NOT_RUN:
      control_note = (
        " The random-credential control could not be run (the attempt failed before "
        "the server answered), so acceptance of arbitrary credentials is not excluded."
      )
      confidence = "firm"
    else:
      control_note = " A randomly generated credential was rejected, so the acceptance is specific to this pair."
      confidence = "certain" if proof else "firm"
    findings.append(Finding(
      severity=Severity.CRITICAL,
      cvss_vector=V.UNAUTHENTICATED_FULL_CONTROL,
      title=f"{protocol} default credential accepted: {cred}",
      description=(
        f"The {protocol} server accepted a well-known default credential.{control_note}"
        + ("" if proof else
           " No authenticated action was completed; the handshake alone was observed.")
      ),
      evidence=evidence,
      remediation="Change default passwords immediately and enforce strong credential policies.",
      owasp_id="A07:2021",
      cwe_id="CWE-798",
      confidence=confidence,
      authenticated_action=action,
    ))
  return findings


def _ssh_authenticated_action(client, timeout):
  """One harmless command over an authenticated SSH session; None if it failed.

  `timeout` comes from the caller's `_target_timeout(...)` so the wait is
  profiled like every other network wait in `worker/`.

  The session is opened here rather than with `client.exec_command`: some
  servers (cowrie) run the command and close the channel before they answer
  the exec request. `exec_command` then raises "Channel closed" although the
  output already arrived; the channel still holds it, so it is read anyway.
  """
  try:
    chan = client.get_transport().open_session(timeout=timeout)
    chan.settimeout(timeout)
  except Exception:
    return None
  output = b""
  try:
    try:
      chan.exec_command("id")
    except paramiko.SSHException:
      if not chan.closed:
        return None  # the server refused the command
    while len(output) < 256:
      chunk = chan.recv(256 - len(output))
      if not chunk:
        break
      output += chunk
  except Exception:
    pass  # a timeout keeps what arrived
  finally:
    try:
      chan.close()
    except Exception:
      pass
  text = output.decode("utf-8", errors="replace").strip()
  return f"exec id -> {text}" if text else None


def _ftp_authenticated_action(ftp):
  """One harmless command over an authenticated FTP session; None if it failed."""
  try:
    cwd = ftp.pwd()
  except Exception:
    return None
  return f"PWD -> {cwd}" if cwd else None

# Default credentials commonly found on exposed SSH services.
# Kept intentionally small — this is a quick check, not a brute-force.
_SSH_DEFAULT_CREDS = [
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("admin", "admin"),
    ("admin", "password"),
    ("user", "user"),
    ("test", "test"),
]

# Default credentials for FTP services.
_FTP_DEFAULT_CREDS = [
    ("root", "root"),
    ("admin", "admin"),
    ("admin", "password"),
    ("ftp", "ftp"),
    ("user", "user"),
    ("test", "test"),
]

# Default credentials for Telnet services.
_TELNET_DEFAULT_CREDS = [
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("admin", "admin"),
    ("admin", "password"),
    ("user", "user"),
    ("test", "test"),
]

_HTTP_SERVER_RE = _re.compile(
    r'(Apache|nginx)[/ ]+(\d+(?:\.\d+)+)', _re.IGNORECASE,
)
_HTTP_PRODUCT_MAP = {'apache': 'apache', 'nginx': 'nginx'}


_EHLO_LABEL = _re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


_DEFAULT_EHLO_DOMAIN = "probe.redmesh.local"


def _ehlo_domain(identity):
  """Return identity when it is a valid hostname (RFC 1123), else the default EHLO domain."""
  if (isinstance(identity, str) and 0 < len(identity) <= 253
      and all(_EHLO_LABEL.match(label) for label in identity.split("."))):
    return identity
  return _DEFAULT_EHLO_DOMAIN


def _server_package(server, version):
  """The distro package of a Server header, only when it names the version `check_cves` matches (RM-240)."""
  package = parse_distro_package(server)
  return package if package is not None and package.upstream == version else None


# RM-204: the one positive upstream-build marker: a header that starts `Apache/x (Unix)`, followed only by `Name/version` module tokens.
# A vendor word, a distro marker or no parenthesised token is not the marker; absence of a distro marker never is.
_APACHE_UPSTREAM_RE = _re.compile(r'\s*Apache/\d+(?:\.\d+)+ \(Unix\)(?:\s+[\w.-]+/[\w.+~-]+)*\s*$')


# --- SSH KEXINIT: the server's own algorithm offer (RM-200) ---------------------------------------
# paramiko's `get_security_options()` is the client's preference list, so it says nothing about the server.
# The server's SSH_MSG_KEXINIT (RFC 4253 section 7.1) is sent before any authentication and needs no keys.
_KEXINIT_FIELDS = ("kex", "host_key", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
                   "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c")
_KEXINIT_MAX_PACKET = 35000  # RFC 4253 section 6.1: a receiver must accept 35000 bytes
_KEXINIT_MAX_NAME = 64
_KEXINIT_MAX_NAMES = 64
_KEXINIT_DEADLINE_FACTOR = 5   # overall read budget = this many per-recv timeouts ...
_KEXINIT_DEADLINE_CAP = 15.0   # ... capped, so a server dripping one byte per timeout cannot hold the probe
_SSH_STRICT_KEX = "kex-strict-s-v00@openssh.com"
_SSH_CHACHA = "chacha20-poly1305@openssh.com"
# Real Dropbear always offers the first (since 2013.57) and has never implemented the second.
_DROPBEAR_KEXGUESS = "kexguess2@matt.ucc.asn.au"
_DROPBEAR_NO_PREFIX = "diffie-hellman-group-exchange-"


def _parse_ssh_kexinit(body):
  """The 10 name-lists of an unencrypted SSH_MSG_KEXINIT packet body, or None.

  `body` is the binary packet after its length field: padding length, payload, padding.
  """
  try:
    pad = body[0]
    payload = body[1:len(body) - pad]
    if not payload or payload[0] != 20:
      return None
    pos = 17  # message type + 16-byte cookie
    lists = {}
    for field in _KEXINIT_FIELDS:
      (size,) = struct.unpack(">I", payload[pos:pos + 4])
      pos += 4
      if size > len(payload) - pos:
        return None
      text = payload[pos:pos + size].decode("latin-1")
      # RFC 4251 section 6: a name is printable ASCII 0x21-0x7e, 64 characters at most. Others are dropped, not cut.
      names = [n for n in text.split(",") if 0 < len(n) <= _KEXINIT_MAX_NAME and all("!" <= c <= "~" for c in n)]
      lists[field] = names[:_KEXINIT_MAX_NAMES]
      pos += size
    return lists
  except (IndexError, struct.error):
    return None


def _ssh_read_kexinit(target, port, timeout):
  """The server's KEXINIT name-lists as a dict, or None on any error. No authentication, bounded reads."""
  sock = None
  deadline = time.monotonic() + min(timeout * _KEXINIT_DEADLINE_FACTOR, _KEXINIT_DEADLINE_CAP)
  try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((target, port))
    sock.sendall(b"SSH-2.0-RedMesh_Probe\r\n")
    buf = b""

    def take(n):
      nonlocal buf
      while len(buf) < n:
        if time.monotonic() > deadline:
          raise TimeoutError("KEXINIT read deadline")
        chunk = sock.recv(4096)
        if not chunk:
          raise EOFError
        buf += chunk
      out, buf = buf[:n], buf[n:]
      return out

    for _ in range(20):  # a server may send text lines before its identification line
      line = b""
      while not line.endswith(b"\n"):
        line += take(1)
        if len(line) > 255:
          return None
      if line.startswith(b"SSH-"):
        break
    else:
      return None
    (length,) = struct.unpack(">I", take(4))
    if length < 2 or length > _KEXINIT_MAX_PACKET:
      return None
    return _parse_ssh_kexinit(take(length))
  except Exception:
    return None
  finally:
    if sock is not None:
      try:
        sock.close()
      except Exception:
        pass


def _ssh_banner_verdict(product, kexinit):
  """`(verified, why)`: does the KEXINIT fit the implementation the banner names?

  True: it does, or no rule exists (OpenSSH has no invariant its config cannot change, so it is verified by default).
  False: it contradicts the banner, so the service is an emulator or a proxy. None: no KEXINIT to judge by.
  BANNER_NOT_ASSESSABLE: no KEXINIT and the product has no check (only dropbear has one), so its rows keep their confidence.
  """
  if kexinit is None:
    return (None if product == "dropbear" else BANNER_NOT_ASSESSABLE), ""
  if product == "dropbear":
    kex = kexinit["kex"]
    if _DROPBEAR_KEXGUESS not in kex:
      return False, f"banner names dropbear but the KEXINIT lacks {_DROPBEAR_KEXGUESS}, which every Dropbear offers"
    group_exchange = sorted(k for k in kex if k.startswith(_DROPBEAR_NO_PREFIX))
    if group_exchange:
      return False, f"banner names dropbear but the KEXINIT offers {', '.join(group_exchange)}, which Dropbear never implements"
  return True, ""


def _ssh_terrapin(kexinit):
  """`(vulnerable, evidence)` for CVE-2023-48795 from the server's KEXINIT; `(None, "")` without one.

  Vulnerable: chacha20-poly1305, or a CBC cipher with an -etm MAC, is offered and strict KEX is not.
  """
  if kexinit is None:
    return None, ""
  ciphers = set(kexinit["enc_c2s"]) | set(kexinit["enc_s2c"])
  macs = set(kexinit["mac_c2s"]) | set(kexinit["mac_s2c"])
  modes = []
  if _SSH_CHACHA in ciphers:
    modes.append(_SSH_CHACHA)
  cbc = sorted(c for c in ciphers if c.endswith("-cbc"))
  etm = sorted(m for m in macs if m.endswith("-etm@openssh.com"))
  if cbc and etm:
    modes.append(f"{cbc[0]} with {etm[0]}")
  strict = _SSH_STRICT_KEX in kexinit["kex"]
  if modes and not strict:
    return True, f"KEXINIT offers {' and '.join(modes)} and no {_SSH_STRICT_KEX}"
  if strict:
    return False, f"KEXINIT offers {_SSH_STRICT_KEX}"
  return False, "KEXINIT offers neither chacha20-poly1305 nor a CBC cipher with an -etm MAC"


def _auth_before_tls_finding(title, protocol, command, evidence):
  """The finding for a mail service that lists a cleartext login in its plain-text capability reply while it offers TLS."""
  return Finding(
    severity=Severity.MEDIUM, cvss_vector=V.WEAK_TRANSPORT, title=title,
    description=f"A {protocol} client can log in before the connection is encrypted: the server offers {command} but "
                "does not require it before authentication, so credentials can cross the network in cleartext.",
    evidence=evidence, remediation=f"Hide the authentication mechanisms until {command} has completed (disable plaintext auth).",
    owasp_id="A02:2021", cwe_id="CWE-319", confidence="certain")


def _smtp_banner_verdict(mta, ehlo_features):
  """`(verified, why)` for an SMTP banner from the EHLO reply lines. Only judged when an EHLO 250 reply was read.

  Exim always ends its EHLO reply with HELP; mailoney's reply has none. Other MTAs have no check: not assessable,
  even when EHLO was refused.
  """
  if mta != "exim":
    return BANNER_NOT_ASSESSABLE, ""
  if not ehlo_features:
    return None, ""
  if not any(f.strip().upper() == "HELP" for f in ehlo_features):
    return False, "banner names Exim but the EHLO reply has no HELP line, which Exim always sends"
  return True, ""


def _location_origin(location):
  """RM-266: `scheme://host:port` of a Location header, or None; userinfo, path, query and fragment are dropped."""
  try:
    parsed = urlparse(location)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
      return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    return f"{parsed.scheme}://{host}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
  except ValueError:
    return None


class _ServiceCommonMixin(_ServiceProbeBase):
  """HTTP, FTP, SSH, SMTP, Telnet and Rsync service probes."""

  def _record_web_root(self, port, url, resp, first=None):
    """RM-265: facts for the host-level "HTTP without redirect to HTTPS" rule, from a GET already sent.

    `location_scheme` is read only from a 3xx first answer (a Location on a 200 redirects nothing);
    `same_host` is False when the redirect chain ended on another host. `first` is the first hop captured by a
    response hook, for a GET that raised after the redirect (`resp` None). RM-266: `location` keeps only
    `scheme://host:port` of the Location. Never raises: a bad response leaves the probe as it was.
    """
    try:
      meta = (getattr(self, "state", None) or {}).get("scan_metadata")
      if meta is None:
        return
      history = resp.history if resp is not None and isinstance(resp.history, (list, tuple)) else ()
      first = first or (history[0] if history else resp)
      location = str(first.headers.get("Location") or "") if 300 <= first.status_code < 400 else ""
      final_url = urlparse(str(resp.url)) if resp is not None else None
      meta.setdefault("web_root", {}).setdefault(port, {}).update({
        "url": url,
        "status": first.status_code,
        "location_scheme": (urlparse(location).scheme.lower() or None) if location else None,
        "location": _location_origin(location),  # RM-266: names the https port a redirect points to
        "final_status": resp.status_code if resp is not None else None,
        "final_scheme": (final_url.scheme.lower() or None) if final_url else None,
        "same_host": final_url.hostname == urlparse(url).hostname if final_url else None,
        "empty": not bytes(resp.content or b"").strip() if resp is not None else None,
        "catch_all": None,
      })
    except Exception as exc:
      self.P(f"web_root facts not recorded for port {port}: {type(exc).__name__}", color='y')

  @register_probe(
    display_name="HTTP service detection",
    description=(
      "Banner-grab + GET / probe on HTTP. Captures Server header, "
      "title, X-Powered-By, and runs CVE checks for known web servers."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200,),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_http(self, target, port):  # default port: 80
    """
    Assess HTTP service: server fingerprint, technology detection,
    dangerous HTTP methods, and page title extraction.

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
    import re as _re

    findings = []
    scheme = web_scheme(self, port)
    url = web_base_url(target, port, scheme)

    result = {
      "banner": None,
      "server": None,
      "title": None,
      "technologies": [],
      "dangerous_methods": [],
    }

    # --- 1. GET request — banner, server, title, tech fingerprint ---
    resp, first_hop = None, []
    try:
      self.P(f"Fetching {url} for banner...")
      ua = getattr(self, 'scanner_user_agent', '')
      headers = {'User-Agent': ua} if ua else {}
      resp = requests.get(url, timeout=self._target_timeout(5), verify=False, allow_redirects=True, headers=headers,
                          hooks={"response": [lambda r, *a, **kw: first_hop.append(r) if not first_hop else None]})  # RM-266: first answer survives a failing redirect target

      if scheme == "http":
        self._record_web_root(port, url, resp)

      result["banner"] = f"HTTP {resp.status_code} {resp.reason}"
      result["server"] = resp.headers.get("Server")
      if result["server"]:
        self._emit_metadata("server_versions", port, result["server"])
      if result["server"]:
        _m = _HTTP_SERVER_RE.search(result["server"])
        if _m:
          _cve_product = _HTTP_PRODUCT_MAP.get(_m.group(1).lower())
          if _cve_product:
            findings += check_cves(_cve_product, _m.group(2),
                                   package=_server_package(result["server"], _m.group(2)),
                                   upstream_build=bool(_APACHE_UPSTREAM_RE.match(result["server"])))
        # Apache `ServerTokens Full` and some nginx builds disclose the
        # bundled OpenSSL package version in the Server header (e.g.
        # `Apache/2.4.50 (Unix) OpenSSL/1.0.2k`). Extract it as a separate
        # product so OpenSSL CVEs fire even on a non-OpenSSL primary product.
        _ssl_m = _re.search(r"OpenSSL/(\S+)", result["server"], _re.IGNORECASE)
        if _ssl_m:
          findings += check_cves("openssl", _ssl_m.group(1))
      powered_by = resp.headers.get("X-Powered-By")

      # Page title
      title_match = _re.search(
        r"<title>(.*?)</title>", resp.text[:5000], _re.IGNORECASE | _re.DOTALL
      )
      if title_match:
        result["title"] = title_match.group(1).strip()[:100]

      # Technology fingerprinting
      body_lower = resp.text[:8000].lower()
      tech_signatures = {
        "WordPress": ["wp-content", "wp-includes"],
        "Joomla": ["com_content", "/media/jui/"],
        "Drupal": ["drupal.js", "sites/default/files"],
        "Django": ["csrfmiddlewaretoken"],
        "PHP": [".php", "phpsessid"],
        "ASP.NET": ["__viewstate", ".aspx"],
        "React": ["_next/", "__next_data__", "react"],
      }
      techs = []
      if result["server"]:
        techs.append(result["server"])
      if powered_by:
        techs.append(powered_by)
      for tech, markers in tech_signatures.items():
        if any(m in body_lower for m in markers):
          techs.append(tech)
      result["technologies"] = techs

    except Exception as e:
      if scheme == "http" and first_hop and resp is None:
        self._record_web_root(port, url, None, first=first_hop[0])
      # HTTP library failed (e.g. empty reply, connection reset).
      # Fall back to raw socket probe — try HTTP/1.0 without Host header
      # (some servers like nginx drop requests with unrecognized Host values).
      try:
        _s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _s.settimeout(self._target_timeout(3))
        _s.connect((target, port))
        # Use HTTP/1.0 without Host — matches nmap's GetRequest probe
        _s.send(b"GET / HTTP/1.0\r\n\r\n")
        _raw = b""
        while True:
          chunk = _s.recv(4096)
          if not chunk:
            break
          _raw += chunk
          if len(_raw) > 16384:
            break
        _s.close()
        _raw_str = _raw.decode("utf-8", errors="ignore")
        if _raw_str:
          lines = _raw_str.split("\r\n")
          result["banner"] = lines[0].strip() if lines else "unknown"
          for line in lines[1:]:
            low = line.lower()
            if low.startswith("server:"):
              result["server"] = line.split(":", 1)[1].strip()
              break
          # Report that the server drops Host-header requests
          findings.append(Finding(
            severity=Severity.INFO,
            title="HTTP service drops requests with Host header",
            description=f"TCP port {port} returns empty replies for standard HTTP/1.1 "
                        "requests but responds to HTTP/1.0 without a Host header. "
                        "This indicates a server_name mismatch or intentional filtering.",
            evidence=f"HTTP/1.1 with Host:{target} → empty reply; "
                     f"HTTP/1.0 without Host → {result['banner']}",
            remediation="Configure a proper default server block or virtual host.",
            cwe_id="CWE-200",
            confidence="certain",
          ))
          # Check for directory listing in response body
          body_start = _raw_str.find("\r\n\r\n")
          if body_start > -1:
            body = _raw_str[body_start + 4:]
            if "directory listing" in body.lower() or "<li><a href=" in body.lower():
              findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Directory listing enabled",
                description=f"Web server on port {port} has directory listing enabled, "
                            "exposing file and folder names to any visitor.",
                evidence=f"GET / returned HTML with directory listing content.",
                remediation="Disable directory listing (autoindex off in nginx).",
                owasp_id="A01:2021",
                cwe_id="CWE-548",
                confidence="certain",
              ))
            # Extract page title
            title_m = _re.search(r"<title>(.*?)</title>", body[:5000], _re.IGNORECASE | _re.DOTALL)
            if title_m:
              result["title"] = title_m.group(1).strip()[:100]
        else:
          result["banner"] = "(empty reply)"
          findings.append(Finding(
            severity=Severity.INFO,
            title="HTTP service returns empty reply",
            description=f"TCP port {port} accepts connections but the server "
                        "closes without sending any HTTP response data.",
            evidence=f"Raw socket to {target}:{port} — connected OK, received 0 bytes.",
            remediation="Investigate why the server sends empty replies; "
                        "verify proxy/upstream configuration.",
            cwe_id="CWE-200",
            confidence="certain",
          ))
      except Exception:
        return probe_error(target, port, "HTTP", e)
      return probe_result(raw_data=result, findings=findings)

    # --- 2. Dangerous HTTP methods ---
    # Status-only: a verb answered below 400 with no body sent and nothing read
    # back (stateful probes stay off), so these are `tentative`, and on a host
    # that 200s a random path they prove nothing and are withheld like the web
    # phase's bare-200 checks. The canary is memoised, so the web phase reuses
    # this verdict (job 6d342bab had PUT/DELETE HIGH and "certain" on port 80).
    # RM-164: PUT and DELETE are off under roe_strict (intrusive); TRACE stays.
    methods = ("TRACE",) if getattr(self, "roe_strict", False) else ("TRACE", "PUT", "DELETE")
    dangerous = []
    statuses = {}
    attempted = {}
    host_is_catch_all = getattr(self, "_host_is_catch_all", None)
    catch_all = host_is_catch_all(url) if host_is_catch_all is not None else None
    _root = (((getattr(self, "state", None) or {}).get("scan_metadata") or {}).get("web_root") or {}).get(port)
    if _root is not None:
      _root["catch_all"] = None if catch_all is None else bool(catch_all)
    if catch_all:
      for method in methods:
        self._withhold_on_catch_all(url, "_service_info_http", f"{method} /")
      result["dangerous_methods_withheld"] = "catch_all"
    else:
      for method in methods:
        try:
          r = requests.request(method, url, timeout=self._target_timeout(3), verify=False)
          attempted[method] = r.status_code
          if r.status_code < 400:
            dangerous.append(method)
            statuses[method] = r.status_code
        except Exception:
          pass

    def _status_only(method):
      return (
        f"{method} {url} returned HTTP {statuses[method]} (status-only: no body sent, "
        "no write verified; stateful probes disabled)."
      )

    result["dangerous_methods"] = dangerous
    if "TRACE" in dangerous:
      findings.append(Finding(
        severity=Severity.MEDIUM,
        title="HTTP TRACE method enabled (cross-site tracing / XST attack vector).",
        description="TRACE echoes request bodies back, enabling cross-site tracing attacks.",
        evidence=_status_only("TRACE"),
        remediation="Disable the TRACE method in the web server configuration.",
        owasp_id="A05:2021",
        cwe_id="CWE-693",
        confidence="tentative",
      ))
    # RM-269: no probe sends a body, so a write is never verified and PUT/DELETE
    # are never HIGH. A verb is raised only when OPTIONS `Allow` lists it and a
    # bogus-verb canary is refused; a bare status proves nothing and is withheld.
    if any(m in attempted for m in ("PUT", "DELETE")):
      allow = self._http_allow_probe(url)
      withheld = {}
      for method in ("PUT", "DELETE"):
        if method not in attempted:
          continue
        if method not in allow["allow"] or not allow["canary_refused"]:
          if attempted[method] < 400:
            withheld[method] = "allow_not_listed" if method not in allow["allow"] else "canary_accepted"
          continue
        accepted = attempted[method] < 400
        what = "file upload" if method == "PUT" else "file deletion"
        findings.append(Finding(
          severity=Severity.MEDIUM,
          title=f"HTTP {method} method advertised" + (" and accepted" if accepted else ""),
          description=(
            f"Server advertises and accepts {method}; no write was verified. "
            if accepted else f"Server advertises {method} in OPTIONS Allow but the {method} request was refused. "
          ) + f"Corroborate manually before treating it as {what}.",
          evidence=(
            f"OPTIONS Allow lists {method}; {method} {url} returned HTTP {attempted[method]}; "
            "a bogus-verb canary was refused; no body sent, no write verified."
          ),
          remediation=f"Disable the {method} method or restrict it to authenticated users.",
          owasp_id="A05:2021",
          cwe_id="CWE-749",
          confidence="firm",
        ))
      if withheld:
        result["dangerous_methods_withheld"] = withheld

    return probe_result(raw_data=result, findings=findings)


  @register_probe(
    display_name="HTTP service detection (alt port)",
    description="HTTP probe targeting common alternate ports (8080, 8000, 8888, etc.).",
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200,),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_http_alt(self, target, port):  # default port: 8080
    """
    Probe alternate HTTP port 8080 for verbose banners.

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
    # Skip standard HTTP ports — they are covered by _service_info_http.
    if port in (80, 443):
      return None

    findings = []
    raw = {"banner": None, "server": None}
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(2))
      sock.connect((target, port))
      ua = getattr(self, 'scanner_user_agent', '')
      ua_header = f"\r\nUser-Agent: {ua}" if ua else ""
      msg = "HEAD / HTTP/1.1\r\nHost: {}{}\r\n\r\n".format(target, ua_header).encode('utf-8')
      sock.send(bytes(msg))
      data = sock.recv(1024).decode('utf-8', errors='ignore')
      sock.close()

      if data:
        # Extract status line and Server header instead of dumping raw bytes
        lines = data.split("\r\n")
        status_line = lines[0].strip() if lines else "unknown"
        raw["banner"] = status_line
        for line in lines[1:]:
          if line.lower().startswith("server:"):
            raw["server"] = line.split(":", 1)[1].strip()
            break

        # NOTE: CVE matching intentionally omitted here — _service_info_http
        # already handles CVE lookups for all HTTP ports.  Emitting them here
        # caused duplicate findings on non-standard ports (batch 3 dedup fix).
    except Exception as e:
      return probe_error(target, port, "HTTP-ALT", e)
    return probe_result(raw_data=raw, findings=findings)


  @register_probe(
    display_name="HTTPS service detection",
    description="HTTPS probe with TLS handshake, GET / over TLS, banner extraction.",
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200,),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_https(self, target, port):  # default port: 443
    """
    Collect HTTPS response banner data for TLS services.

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
    raw = {"banner": None, "server": None}
    try:
      url = f"https://{target}"
      if port != 443:
        url = f"https://{target}:{port}"
      self.P(f"Fetching {url} for banner...")
      ua = getattr(self, 'scanner_user_agent', '')
      headers = {'User-Agent': ua} if ua else {}
      resp = requests.get(url, timeout=self._target_timeout(3), verify=False, headers=headers)
      raw["banner"] = f"HTTPS {resp.status_code} {resp.reason}"
      raw["server"] = resp.headers.get("Server")
      if raw["server"]:
        _m = _HTTP_SERVER_RE.search(raw["server"])
        if _m:
          _cve_product = _HTTP_PRODUCT_MAP.get(_m.group(1).lower())
          if _cve_product:
            findings += check_cves(_cve_product, _m.group(2),
                                   package=_server_package(raw["server"], _m.group(2)),
                                   upstream_build=bool(_APACHE_UPSTREAM_RE.match(raw["server"])))
        # Co-disclosed OpenSSL package version in the HTTPS Server header
        # (e.g. ``Apache/2.4.50 (Unix) OpenSSL/1.0.2k``) — common with
        # ``ServerTokens Full`` and some nginx builds.
        _ssl_m = _re.search(r"OpenSSL/(\S+)", raw["server"], _re.IGNORECASE)
        if _ssl_m:
          findings += check_cves("openssl", _ssl_m.group(1))
      findings.append(Finding(
        severity=Severity.INFO,
        title=f"HTTPS service detected ({resp.status_code} {title_value(self, resp.reason)})",
        description=f"HTTPS service on {target}:{port}.",
        evidence=f"Server: {raw['server'] or 'not disclosed'}",
        confidence="certain",
      ))
    except Exception as e:
      return probe_error(target, port, "HTTPS", e)
    return probe_result(raw_data=raw, findings=findings)


  # Default credentials for HTTP Basic Auth testing
  _HTTP_BASIC_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
    ("root", "root"), ("root", "password"), ("root", "toor"),
    ("user", "user"), ("test", "test"), ("guest", "guest"),
    ("admin", ""), ("tomcat", "tomcat"), ("manager", "manager"),
  ]

  @register_probe(
    display_name="HTTP Basic Auth credential check",
    description=(
      "Tests known weak credentials against HTTP Basic Auth-protected "
      "URLs (admin panels, embedded device interfaces, etc.)."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(521, 798),
    default_owasp=("A07:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  )
  def _service_info_http_basic_auth(self, target, port):
    """
    Test HTTP Basic Auth endpoints for default/weak credentials.

    Only runs when the target responds with 401 + WWW-Authenticate: Basic.
    Tests a small set of default credential pairs.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict or None
      Structured findings, or None if no Basic Auth detected.
    """
    if getattr(self, "credential_attempts", "allowed") == "auth_only":  # RM-164: also when called directly
      return probe_result(raw_data={"auth_control": dict(AUTH_SKIPPED)}, findings=[])
    findings = []
    raw = {"basic_auth_detected": False, "tested": 0, "accepted": []}
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    # Probe / and /admin for 401 + Basic auth
    auth_url = None
    realm = None
    for path in ("/", "/admin", "/manager"):
      try:
        resp = requests.get(base_url + path, timeout=self._target_timeout(3), verify=False)
        if resp.status_code == 401:
          www_auth = resp.headers.get("WWW-Authenticate", "")
          if "Basic" in www_auth:
            auth_url = base_url + path
            realm_match = _re.search(r'realm="?([^"]*)"?', www_auth, _re.IGNORECASE)
            realm = realm_match.group(1) if realm_match else "unknown"
            break
      except Exception:
        continue

    if not auth_url:
      return None  # No Basic auth detected — skip entirely

    raw["basic_auth_detected"] = True
    raw["realm"] = realm

    # Test credentials
    consecutive_401 = 0
    for username, password in self._HTTP_BASIC_CREDS:
      try:
        resp = requests.get(auth_url, timeout=self._target_timeout(3), verify=False, auth=(username, password))
        raw["tested"] += 1

        if resp.status_code == 429:
          break  # rate limited — stop

        if resp.status_code == 200 or resp.status_code == 301 or resp.status_code == 302:
          cred_str = f"{username}:{password}" if password else f"{username}:(empty)"
          raw["accepted"].append(cred_str)
          findings.append(Finding(
            severity=Severity.CRITICAL,
            title=f"HTTP Basic Auth default credential: {cred_str}",
            description=f"The web server at {auth_url} (realm: {realm}) accepted a default credential.",
            evidence=f"GET {auth_url} with {cred_str} → HTTP {resp.status_code}",
            remediation="Change default credentials immediately.",
            owasp_id="A07:2021",
            cwe_id="CWE-798",
            confidence="certain",
            # The credentialed GET is the login (read-only). It is `performed` only when that
            # request itself returned content; a followed redirect (requests drops the credential
            # on a cross-host hop), a redirect status or an empty body is `attempted`.
            authenticated_action=(AUTHENTICATED_ACTION_PERFORMED
                                  if resp.status_code == 200 and resp.content and not resp.history
                                  else AUTHENTICATED_ACTION_ATTEMPTED),
          ))
        elif resp.status_code == 401:
          consecutive_401 += 1
      except Exception:
        break

    # No rate limiting after all attempts
    if consecutive_401 >= len(self._HTTP_BASIC_CREDS) - 1:
      findings.append(Finding(
        severity=Severity.MEDIUM,
        cvss_vector=V.BRUTE_FORCE_UNTHROTTLED,
        title="HTTP Basic Auth has no rate limiting",
        # Both counts vary when the probe loop breaks early, and `description`
        # and `evidence` are both in the report layer's dedup key. The attempt
        # count is in raw_data.
        description="The server accepted repeated authentication attempts without "
                    "rate-limiting failed logins.",
        evidence="Consecutive 401 responses were returned with no rate limiting.",
        remediation="Implement account lockout or rate limiting for failed auth attempts.",
        owasp_id="A07:2021",
        cwe_id="CWE-307",
        confidence="firm",
      ))

    return probe_result(raw_data=raw, findings=findings)


  @register_probe(
    display_name="FTP service detection",
    description=(
      "FTP banner / features / anonymous-login probes. "
      "Detects exposed FTP, anonymous login, missing FTPS."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 319),
    default_owasp=("A02:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_ftp(self, target, port):  # default port: 21
    """
    Assess FTP service security: banner, anonymous access, default creds,
    server fingerprint, TLS support, and credential validation.

    Checks performed (in order):

    1. Banner grab and SYST/FEAT fingerprint.
    2. Anonymous login attempt.
    3. Directory listing and traversal.
    4. TLS support check (AUTH TLS).
    5. Default credential check.
    6. Arbitrary credential acceptance test.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings with banner, vulnerabilities, server_info, etc.
    """
    findings = []
    result = {
      "banner": None,
      "server_type": None,
      "features": [],
      "anonymous_access": False,
      "tls_supported": False,
      "accepted_credentials": [],
      "directory_listing": None,
    }

    def _ftp_connect(user=None, passwd=None):
      """Open a fresh FTP connection and optionally login."""
      ftp = ftplib.FTP(timeout=self._target_timeout(5))
      ftp.connect(target, port, timeout=self._target_timeout(5))
      if user is not None:
        ftp.login(user, passwd or "")
      return ftp

    # --- 1. Banner grab ---
    try:
      ftp = _ftp_connect()
      result["banner"] = ftp.getwelcome()
    except Exception as e:
      return probe_error(target, port, "FTP", e)

    # FTP server version CVE check
    _ftp_m = _re.search(
      r'(ProFTPD|vsftpd)[/ ]+(\d+(?:\.\d+)+(?:[a-z](?![a-z]))?)',
      result["banner"], _re.IGNORECASE,
    )
    if _ftp_m:
      _cve_product = {'proftpd': 'proftpd', 'vsftpd': 'vsftpd'}.get(_ftp_m.group(1).lower())
      if _cve_product:
        findings += check_cves(_cve_product, _ftp_m.group(2))

    # --- 2. Anonymous login ---
    try:
      if not getattr(self, "_guest_sessions_allowed", lambda: True)():
        raise PermissionError("RM-164: no anonymous login under credential_attempts auth_only")
      resp = ftp.login()
      result["anonymous_access"] = True
      findings.append(Finding(
        severity=Severity.HIGH,
        cvss_vector=V.SENSITIVE_DATA_EXPOSED,
        title="FTP allows anonymous login.",
        description="The FTP server permits unauthenticated access via anonymous login.",
        evidence="Anonymous login succeeded.",
        remediation="Disable anonymous FTP access unless explicitly required.",
        owasp_id="A07:2021",
        cwe_id="CWE-287",
        confidence="certain",
        # Anonymous login only; write access is never tested (RM-256).
        authenticated_action=AUTHENTICATED_ACTION_ATTEMPTED,
      ))
    except Exception:
      # Anonymous failed — close and move on to credential tests
      try:
        ftp.quit()
      except Exception:
        pass
      ftp = None

    # --- 2b. SYST / FEAT (after login — some servers require auth first) ---
    if ftp:
      try:
        syst = ftp.sendcmd("SYST")
        result["server_type"] = syst
      except Exception:
        pass

      try:
        feat_resp = ftp.sendcmd("FEAT")
        feats = [
          line.strip() for line in feat_resp.split("\n")
          if line.strip() and not line.startswith("211")
        ]
        result["features"] = feats
      except Exception:
        pass

    # --- 2c. PASV IP leak check ---
    if ftp and result["anonymous_access"]:
      try:
        pasv_resp = ftp.sendcmd("PASV")
        _pasv_match = _re.search(r'\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)', pasv_resp)
        if _pasv_match:
          pasv_ip = f"{_pasv_match.group(1)}.{_pasv_match.group(2)}.{_pasv_match.group(3)}.{_pasv_match.group(4)}"
          if pasv_ip != target:
            import ipaddress as _ipaddress
            try:
              if _ipaddress.ip_address(pasv_ip).is_private:
                result["pasv_ip"] = pasv_ip
                self._emit_metadata("internal_ips", {"ip": pasv_ip, "source": f"ftp_pasv:{port}"})
                findings.append(Finding(
                  severity=Severity.MEDIUM,
                  title=f"FTP PASV leaks internal IP: {title_value(self, pasv_ip)}",
                  description=f"PASV response reveals RFC1918 address {pasv_ip}, different from target {target}.",
                  evidence=f"PASV response: {pasv_resp}",
                  remediation="Configure FTP passive address masquerading to use the public IP.",
                  owasp_id="A05:2021",
                  cwe_id="CWE-200",
                  confidence="certain",
                ))
            except (ValueError, TypeError):
              pass
      except Exception:
        pass

    # --- 3. Directory listing and traversal ---
    if ftp:
      try:
        pwd = ftp.pwd()
        files = []
        try:
          ftp.retrlines("LIST", files.append)
        except Exception:
          pass
        if files:
          result["directory_listing"] = files[:20]
      except Exception:
        pass

      # Check if CWD allows directory traversal
      for test_dir in ["/etc", "/var", ".."]:
        try:
          resp = ftp.cwd(test_dir)
          if resp and (resp.startswith("250") or resp.startswith("200")):
            findings.append(Finding(
              severity=Severity.HIGH,
              cvss_vector=V.SENSITIVE_DATA_EXPOSED,
              title=f"FTP directory traversal: CWD to '{test_dir}' succeeded.",
              description="The FTP server allows changing to directories outside the intended root.",
              evidence=f"CWD '{test_dir}' returned: {resp}",
              remediation="Restrict FTP users to their home directory (chroot).",
              owasp_id="A01:2021",
              cwe_id="CWE-22",
              confidence="certain",
            ))
            break
        except Exception:
          pass
      try:
        ftp.cwd("/")
      except Exception:
        pass

    if ftp:
      try:
        ftp.quit()
      except Exception:
        pass

    # --- 4. TLS support check ---
    try:
      ftp_tls = _ftp_connect()
      resp = ftp_tls.sendcmd("AUTH TLS")
      if resp.startswith("234"):
        result["tls_supported"] = True
      try:
        ftp_tls.quit()
      except Exception:
        pass
    except Exception:
      if not result["tls_supported"]:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          title="FTP does not support TLS encryption (cleartext credentials).",
          description="Credentials and data are transmitted in cleartext over the network.",
          evidence="AUTH TLS command rejected or not supported.",
          remediation="Enable FTPS (AUTH TLS) or migrate to SFTP.",
          owasp_id="A02:2021",
          cwe_id="CWE-319",
          confidence="certain",
        ))

    # --- 5. Default credential check ---
    if not self._login_attempts_allowed():
      result["auth_control"] = dict(AUTH_SKIPPED)
      return probe_result(raw_data=result, findings=findings)
    accepted_creds = []
    proofs = {}
    for user, passwd in _FTP_DEFAULT_CREDS:
      try:
        ftp_cred = _ftp_connect(user, passwd)
        cred = f"{user}:{passwd}"
        accepted_creds.append(cred)
        result["accepted_credentials"].append(cred)
        proofs[cred] = _ftp_authenticated_action(ftp_cred)
        try:
          ftp_cred.quit()
        except Exception:
          pass
      except (ftplib.error_perm, ftplib.error_reply):
        pass
      except Exception:
        pass

    # --- 6. Arbitrary credential acceptance test ---
    # Doubles as the negative control for step 5 (RM-069); the default-credential
    # findings are built after it so they can be gated on its outcome.
    control = CONTROL_NOT_RUN
    import string as _string
    ruser = "".join(random.choices(_string.ascii_lowercase, k=8))
    rpass = "".join(random.choices(_string.ascii_letters + _string.digits, k=12))
    try:
      ftp_rand = _ftp_connect(ruser, rpass)
      # See the SSH case: the generated pair is per-run, and `evidence` feeds the
      # content hash, so it belongs in raw_data rather than in the finding.
      result["arbitrary_credentials_accepted"] = f"{ruser}:{rpass}"
      control = CONTROL_ACCEPTED
      findings.append(Finding(
        severity=Severity.MEDIUM,
        title="FTP accepts arbitrary credentials (possible deceptive responder)",
        description="Random credentials were accepted. This is consistent with a deceptive responder (honeypot) as well as a broken authentication check; no read, write or control was verified.",
        evidence="Randomly generated credentials were accepted by the FTP service.",
        remediation="Investigate why the service accepts any credentials; confirm whether it is a honeypot or a misconfiguration.",
        owasp_id="A07:2021",
        cwe_id="CWE-287",
        confidence="tentative",
      ))
      try:
        ftp_rand.quit()
      except Exception:
        pass
    except (ftplib.error_perm, ftplib.error_reply):
      control = CONTROL_REJECTED
    except Exception:
      pass  # the control did not run; stays CONTROL_NOT_RUN
    result["auth_control"] = {"random_credentials": control}
    findings += _default_credential_findings(
      "FTP", accepted_creds, control=control, proofs=proofs,
    )

    return probe_result(raw_data=result, findings=findings)

  @register_probe(
    display_name="SSH service detection",
    description=(
      "Banner-grab + KEX inspection: SSH version, library "
      "(OpenSSH/libssh/Dropbear/Erlang/Paramiko), weak algorithms, "
      "auth methods. Runs CVE checks (incl. libssh CVE-2018-10933, "
      "Erlang SSH CVE-2025-32433)."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(326, 327),
    default_owasp=("A02:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_ssh(self, target, port):  # default port: 22
    """
    Assess SSH service security: banner, auth methods, and default credentials.

    Checks performed (in order):

    1. Banner grab — fingerprint server version.
    2. Auth method enumeration — identify if password auth is enabled.
    3. Default credential check — try a small list of common creds.
    4. Arbitrary credential acceptance test.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Port being probed.

    Returns
    -------
    dict
      Structured findings with banner, auth_methods, and vulnerabilities.
    """
    findings = []
    result = {
      "banner": None,
      "auth_methods": [],
    }

    # --- 1. Banner grab (raw socket) ---
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))
      banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
      sock.close()
      result["banner"] = banner
      # Emit OS claim from SSH banner (e.g. "SSH-2.0-OpenSSH_8.9p1 Ubuntu")
      _os_match = _re.search(r'(Ubuntu|Debian|Fedora|CentOS|Alpine|FreeBSD)', banner, _re.IGNORECASE)
      if _os_match:
        self._emit_metadata("os_claims", f"ssh:{port}", _os_match.group(1))
    except Exception as e:
      return probe_error(target, port, "SSH", e)

    # --- 2. Auth method enumeration via paramiko Transport ---
    # `auth_none` is a USERAUTH request that sshd logs as a failed login: none under `auth_only` (I-283).
    if not self._auth_exchange_allowed():
      result["auth_methods_skipped"] = SSH_AUTH_METHODS_SKIPPED  # list stays empty: no method finding without a list
    else:
      try:
        transport = paramiko.Transport((target, port))
        transport.connect()
        try:
          transport.auth_none("")
        except paramiko.BadAuthenticationType as e:
          result["auth_methods"] = list(e.allowed_types)
        except paramiko.AuthenticationException:
          result["auth_methods"] = ["unknown"]
        finally:
          transport.close()
      except Exception as e:
        self.P(f"SSH auth enumeration failed on {target}:{port}: {e}", color='y')

    if "password" in result["auth_methods"]:
      findings.append(Finding(
        severity=Severity.MEDIUM,
        title="SSH password authentication is enabled (prefer key-based auth).",
        description="The SSH server allows password-based login, which is susceptible to brute-force attacks.",
        evidence=f"Auth methods: {', '.join(result['auth_methods'])}",
        remediation="Disable PasswordAuthentication in sshd_config and use key-based auth.",
        owasp_id="A07:2021",
        cwe_id="CWE-287",
        confidence="certain",
      ))

    # --- 3. Default credential check ---
    accepted_creds = []
    proofs = {}
    login_attempts = self._login_attempts_allowed()
    control = CONTROL_NOT_RUN

    if not login_attempts:
      result["auth_control"] = dict(AUTH_SKIPPED)
    else:
      for username, password in _SSH_DEFAULT_CREDS:
        try:
          client = paramiko.SSHClient()
          client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
          client.connect(
            target, port=port,
            username=username, password=password,
            timeout=self._target_timeout(3), auth_timeout=self._target_timeout(3),
            look_for_keys=False, allow_agent=False,
          )
          cred = f"{username}:{password}"
          accepted_creds.append(cred)
          proofs[cred] = _ssh_authenticated_action(client, self._target_timeout(3))
          client.close()
        except paramiko.AuthenticationException:
          continue
        except Exception:
          break  # connection issue, stop trying

      # --- 4. Arbitrary credential acceptance test ---
      # Doubles as the negative control for step 3: a service that accepts a
      # random pair has not demonstrated a default credential in use, whatever
      # it said to the defaults (RM-069).
      random_user = f"probe_{random.randint(10000, 99999)}"
      random_pass = f"rnd_{random.randint(10000, 99999)}"
      try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
          target, port=port,
          username=random_user, password=random_pass,
          timeout=self._target_timeout(3), auth_timeout=self._target_timeout(3),
          look_for_keys=False, allow_agent=False,
        )
        # The generated pair goes to raw_data, not into the finding. `evidence` is
        # a content-hash field (models/finding_identity._CONTENT_FIELDS), so a
        # value that differs every run gave this finding a new finding_signature
        # on every scan and on every worker: change detection reported a change
        # each pass and the aggregate carried one copy per worker.
        result["arbitrary_credentials_accepted"] = f"{random_user}:{random_pass}"
        control = CONTROL_ACCEPTED
        findings.append(Finding(
          severity=Severity.MEDIUM,
          title="SSH accepts arbitrary credentials (possible deceptive responder)",
          description="Random credentials were accepted. This is consistent with a deceptive responder (honeypot) as well as a broken authentication check; no read, write or control was verified.",
          evidence="Randomly generated credentials were accepted by the SSH service.",
          remediation="Investigate why the service accepts any credentials; confirm whether it is a honeypot or a misconfiguration.",
          owasp_id="A07:2021",
          cwe_id="CWE-287",
          confidence="tentative",
        ))
        client.close()
      except paramiko.AuthenticationException:
        control = CONTROL_REJECTED
      except Exception:
        pass  # the control did not run; stays CONTROL_NOT_RUN
      result["auth_control"] = {"random_credentials": control}

    if accepted_creds:
      result["accepted_credentials"] = accepted_creds
      findings += _default_credential_findings(
        "SSH", accepted_creds, control=control, proofs=proofs,
      )

    # --- 5. Cipher/KEX audit, from the server's own KEXINIT ---
    kexinit = _ssh_read_kexinit(target, port, self._target_timeout(3))
    cipher_findings, weak_labels = self._ssh_check_ciphers(target, port, kexinit, seen=result)
    findings += cipher_findings
    result["weak_algorithms"] = weak_labels

    # --- 6. CVE check on banner version ---
    ssh_lib = ssh_version = package = verified = None
    if result["banner"]:
      ssh_lib, ssh_version = self._ssh_identify_library(result["banner"])
      if ssh_lib and ssh_version:
        result["ssh_library"] = ssh_lib
        result["ssh_version"] = ssh_version
        # The distribution package, when the banner announces one
        # (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`). `_ssh_identify_library` keeps
        # returning the bare upstream version the matcher compares; the
        # package is what decides whether a matched CVE was backported (RM-070).
        package = parse_distro_package(result["banner"])
        if package is not None and not package.revision:
          # `OpenSSH_8.9p1 (Ubuntu)` names no revision: behave as if no package was parsed.
          package = None
        if package is not None:
          result["ssh_package"] = f"{package.upstream} {package.distro}-{package.revision}"
        # Does the KEXINIT fit the implementation the banner names? An emulator announces a real
        # version and offers its own algorithms (RM-200).
        verified, why = _ssh_banner_verdict(ssh_lib, kexinit)
        self._record_banner_verdict(result, f"ssh:{port}", verified, why)
        findings += check_cves(ssh_lib, ssh_version, package=package, banner_verified=verified)

        # --- 7. libssh auth bypass (CVE-2018-10933) ---
        if ssh_lib == "libssh" and login_attempts:
          bypass = self._ssh_check_libssh_bypass(target, port)
          if bypass:
            findings.append(bypass)

    # --- 8. Terrapin (CVE-2023-48795), from the KEXINIT and not the banner ---
    findings = self._ssh_apply_terrapin(findings, kexinit, ssh_lib or "", ssh_version or "", package, verified)

    return probe_result(raw_data=result, findings=findings)

  def _record_banner_verdict(self, result, source, verified, why):
    """Put a banner verdict in the probe result and hand an unverified one to the honeypot correlation."""
    if verified is None or verified == BANNER_NOT_ASSESSABLE:
      return
    result["banner_verified"] = verified
    if verified is False:
      result["banner_unverified_reason"] = why
      meta = self.state.get("scan_metadata")
      if meta is not None:
        # `pentest_worker.py` declares the other buckets; this one is added here, outside that file's reach.
        meta.setdefault("banner_unverified", {})
      self._emit_metadata("banner_unverified", source, why)

  def _ssh_apply_terrapin(self, findings, kexinit, product, version, package, banner_verified=None):
    """Confirm or clear CVE-2023-48795 from the KEXINIT, whatever the banner row says.

    Not vulnerable: the banner row, if any, leaves the list and is recorded as not applicable.
    Vulnerable: the banner row becomes certain with the KEXINIT evidence; with no row, a certain finding is added.
    On a banner proven false (`banner_verified is False`) the finding keeps the evidence but stays tentative
    `banner_unverified`: the service is an emulator, so its KEXINIT says nothing about a real server.
    If the row had been dropped as `backport_fixed`, the behaviour wins and that record is withdrawn.
    """
    vulnerable, evidence = _ssh_terrapin(kexinit)
    if vulnerable is None:
      return findings
    cve_id = "CVE-2023-48795"
    if not vulnerable:
      return clear_cve(findings, cve_id, product, version, package, NOT_APPLICABLE_BEHAVIOUR_CLEARED)
    withdraw_not_applicable(cve_id)
    unverified = banner_verified is False
    if any(cve_id in (f.cve or ()) for f in findings):
      return [confirm_cve(f, product, version, evidence, unverified=unverified) if cve_id in (f.cve or ()) else f
              for f in findings]
    return findings + [Finding(
      severity=Severity.MEDIUM,
      cvss_vector=V.WEAK_TRANSPORT,
      title=f"{cve_id}: SSH Terrapin prefix truncation attack",
      description="The SSH server offers an encryption mode affected by the Terrapin attack and does not offer strict key exchange.",
      evidence=evidence,
      remediation="Upgrade the SSH server to a release with strict key exchange, or disable chacha20-poly1305 and CBC-with-ETM modes.",
      owasp_id="A02:2021",
      cwe_id="CWE-354",
      confidence="tentative" if unverified else "certain",
      confidence_reason="banner_unverified" if unverified else "behaviour_confirmed",
      cve=(cve_id,),
      **probe_cve_fields(cve_id),
    )]

  # Patterns: (regex, product_name_for_cve_db)
  _SSH_LIBRARY_PATTERNS = [
    (_re.compile(r'OpenSSH[_\s](\d+\.\d+(?:\.\d+)?)', _re.IGNORECASE), "openssh"),
    (_re.compile(r'libssh[_\s-](\d+\.\d+(?:\.\d+)?)', _re.IGNORECASE), "libssh"),
    (_re.compile(r'dropbear[_\s](\d+(?:\.\d+)*)', _re.IGNORECASE), "dropbear"),
    (_re.compile(r'paramiko[_\s](\d+\.\d+(?:\.\d+)?)', _re.IGNORECASE), "paramiko"),
    (_re.compile(r'Erlang[/\s](?:OTP[_/\s]*)?(\d+\.\d+(?:\.\d+)*)', _re.IGNORECASE), "erlang_ssh"),
  ]

  def _ssh_identify_library(self, banner):
    """Identify SSH library and version from banner string.

    Returns
    -------
    tuple[str | None, str | None]
      (product_name, version) — product_name matches cve_db product keys.
    """
    for pattern, product in self._SSH_LIBRARY_PATTERNS:
      m = pattern.search(banner)
      if m:
        return product, m.group(1)
    return None, None

  def _ssh_check_ciphers(self, target, port, kexinit=None, seen=None):
    """Audit SSH ciphers, KEX and host-key types from the server's KEXINIT; the RSA key size via paramiko.

    ``kexinit`` is `_ssh_read_kexinit`'s result. None: no cipher, KEX or DSA finding (paramiko's own preference
    list is never a fallback: it describes the client). RM-167: ``seen`` (a dict) receives the host key's
    ``host_key_sha256``, the key the credentialed host audit of the same job trusts.

    Returns
    -------
    tuple[list[Finding], list[str]]
      (findings, weak_algorithm_labels) — findings for probe_result,
      labels for the raw-data ``weak_algorithms`` field.
    """
    findings = []
    weak_labels = []
    _WEAK_CIPHERS = {"3des-cbc", "blowfish-cbc", "arcfour", "arcfour128", "arcfour256",
                     "aes128-cbc", "aes192-cbc", "aes256-cbc", "cast128-cbc"}
    _WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                 "diffie-hellman-group-exchange-sha1"}

    ciphers = set(kexinit["enc_s2c"]) if kexinit else set()
    kex = set(kexinit["kex"]) if kexinit else set()
    key_types = set(kexinit["host_key"]) if kexinit else set()

    try:
      # The paramiko session only supplies the RSA host key; the algorithm lists above do not need it.
      transport = None
      try:
        transport = paramiko.Transport((target, port))
        transport.connect()
      except Exception as e:
        self.P(f"SSH host key read failed on {target}:{port}: {e}", color='y')
        transport = None

      # RSA key size check — must be done before transport.close()
      try:
        remote_key = transport.get_remote_server_key() if transport is not None else None
        if remote_key is not None and remote_key.get_name() == "ssh-rsa":
          key_bits = remote_key.get_bits()
          if key_bits < 2048:
            findings.append(Finding(
              severity=Severity.HIGH,
              cvss_vector=V.WEAK_CRYPTO_BREAKABLE,
              title=f"SSH RSA key is critically weak ({key_bits}-bit)",
              description=f"The server's RSA host key is only {key_bits}-bit, which is trivially factorable.",
              evidence=f"RSA key size: {key_bits} bits",
              remediation="Generate a new RSA key of at least 3072 bits, or switch to Ed25519.",
              owasp_id="A02:2021",
              cwe_id="CWE-326",
              confidence="certain",
            ))
            weak_labels.append(f"rsa_key: {key_bits}-bit")
          elif key_bits < 3072:
            findings.append(Finding(
              severity=Severity.LOW,
              cvss_vector=V.WEAK_CRYPTO_MARGINAL,
              title=f"SSH RSA key below NIST recommendation ({key_bits}-bit)",
              description=f"The server's RSA host key is {key_bits}-bit. NIST recommends >=3072-bit after 2023.",
              evidence=f"RSA key size: {key_bits} bits",
              remediation="Generate a new RSA key of at least 3072 bits, or switch to Ed25519.",
              owasp_id="A02:2021",
              cwe_id="CWE-326",
              confidence="certain",
            ))
            weak_labels.append(f"rsa_key: {key_bits}-bit")
      except Exception:
        pass
      if seen is not None and transport is not None:
        try:
          from ..host_audit.ssh import host_key_sha256
          seen["host_key_sha256"] = host_key_sha256(transport.get_remote_server_key())
        except Exception:
          pass

      if transport is not None:
        transport.close()

      # DSA key detection
      if "ssh-dss" in key_types:
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.WEAK_TRANSPORT,
          title="SSH DSA host key offered (ssh-dss)",
          description="The SSH server offers DSA host keys, which are limited to 1024-bit and considered weak.",
          evidence=f"Key types: {', '.join(sorted(key_types))}",
          remediation="Remove DSA host keys and use Ed25519 or RSA (>=3072-bit) instead.",
          owasp_id="A02:2021",
          cwe_id="CWE-326",
          confidence="certain",
        ))
        weak_labels.append("key_types: ssh-dss")

      weak_ciphers = ciphers & _WEAK_CIPHERS
      weak_kex = kex & _WEAK_KEX

      if weak_ciphers:
        cipher_list = ", ".join(sorted(weak_ciphers))
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.WEAK_TRANSPORT,
          title=f"SSH weak ciphers: {cipher_list}",
          description="The SSH server offers ciphers considered cryptographically weak.",
          evidence=f"Weak ciphers offered: {cipher_list}",
          remediation="Disable CBC-mode and RC4 ciphers in sshd_config.",
          owasp_id="A02:2021",
          cwe_id="CWE-326",
          confidence="certain",
        ))
        weak_labels.append(f"ciphers: {cipher_list}")

      if weak_kex:
        kex_list = ", ".join(sorted(weak_kex))
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.WEAK_TRANSPORT,
          title=f"SSH weak key exchange: {kex_list}",
          description="The SSH server offers key-exchange algorithms with known weaknesses.",
          evidence=f"Weak KEX offered: {kex_list}",
          remediation="Disable SHA-1 based key exchange algorithms in sshd_config.",
          owasp_id="A02:2021",
          cwe_id="CWE-326",
          confidence="certain",
        ))
        weak_labels.append(f"kex: {kex_list}")

    except Exception as e:
      self.P(f"SSH cipher audit failed on {target}:{port}: {e}", color='y')

    return findings, weak_labels

  def _ssh_check_libssh_bypass(self, target, port):
    """Test CVE-2018-10933: libssh auth bypass via premature USERAUTH_SUCCESS.

    Affected versions: libssh 0.6.0–0.8.3 (fixed in 0.7.6 / 0.8.4).
    The vulnerability allows a client to send SSH2_MSG_USERAUTH_SUCCESS (52)
    instead of a proper auth request, and the server accepts it.

    Returns
    -------
    Finding or None
    """
    try:
      transport = paramiko.Transport((target, port))
      transport.connect()
      # SSH2_MSG_USERAUTH_SUCCESS = 52 (0x34)
      msg = paramiko.Message()
      msg.add_byte(b'\x34')
      transport._send_message(msg)
      try:
        chan = transport.open_session(timeout=self._target_timeout(3))
        if chan is not None:
          chan.close()
          transport.close()
          return Finding(
            severity=Severity.CRITICAL,
            cvss_vector=V.UNAUTHENTICATED_READ_WRITE,
            title="libssh auth bypass (CVE-2018-10933)",
            cve=("CVE-2018-10933",),
            **probe_cve_fields("CVE-2018-10933"),
            description="Server accepted SSH2_MSG_USERAUTH_SUCCESS from client, "
                        "bypassing authentication entirely. Full shell access possible.",
            evidence="Session channel opened after sending USERAUTH_SUCCESS.",
            remediation="Upgrade libssh to >= 0.8.4 or >= 0.7.6.",
            owasp_id="A07:2021",
            cwe_id="CWE-287",
            confidence="certain",
          )
      except Exception:
        pass
      transport.close()
    except Exception as e:
      self.P(f"libssh bypass check failed on {target}:{port}: {e}", color='y')
    return None

  @register_probe(
    display_name="SMTP service detection",
    description=(
      "EHLO / HELP / VRFY / EXPN probes against SMTP. Detects "
      "open relay, user enumeration, missing STARTTLS."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 319),
    default_owasp=("A02:2021", "A05:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
  )
  def _service_info_smtp(self, target, port):  # default port: 25
    """
    Assess SMTP service security: banner, EHLO features, STARTTLS,
    authentication methods, open relay, and user enumeration.

    Checks performed (in order):

    1. Banner grab — fingerprint MTA software and version.
    2. EHLO — enumerate server capabilities (SIZE, AUTH, STARTTLS, etc.).
    3. STARTTLS support — check for encryption.
    4. AUTH methods — detect available authentication mechanisms.
    5. Open relay test — attempt MAIL FROM / RCPT TO without auth.
    6. VRFY / EXPN — test user enumeration commands.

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
    import smtplib

    findings = []
    result = {
      "banner": None,
      "server_hostname": None,
      "max_message_size": None,
      "auth_methods": [],
    }

    # --- 1. Connect and grab banner ---
    try:
      smtp = smtplib.SMTP(timeout=self._target_timeout(5))
      code, msg = smtp.connect(target, port)
      result["banner"] = f"{code} {msg.decode(errors='replace')}"
    except Exception as e:
      return probe_error(target, port, "SMTP", e)

    # --- 2. EHLO — server capabilities ---
    identity = _ehlo_domain(getattr(self, 'scanner_identity', _DEFAULT_EHLO_DOMAIN))
    ehlo_features = []
    try:
      code, msg = smtp.ehlo(identity)
      if code == 250:
        for line in msg.decode(errors="replace").split("\n"):
          feat = line.strip()
          if feat:
            ehlo_features.append(feat)
    except Exception:
      # Fallback to HELO
      try:
        smtp.helo(identity)
      except Exception:
        pass

    # Parse meaningful fields from EHLO response
    for idx, feat in enumerate(ehlo_features):
      upper = feat.upper()
      if idx == 0 and " Hello " in feat:
        # First line is the server greeting: "hostname Hello client [ip]"
        result["server_hostname"] = feat.split()[0]
      if upper.startswith("SIZE "):
        try:
          size_bytes = int(feat.split()[1])
          result["max_message_size"] = f"{size_bytes // (1024*1024)}MB"
        except (ValueError, IndexError):
          pass
      if upper.startswith("AUTH "):
        result["auth_methods"] = feat.split()[1:]

    # --- 2b. Banner timezone extraction ---
    banner_text = result["banner"] or ""
    _tz_match = _re.search(r'([+-]\d{4})\s*$', banner_text)
    if _tz_match:
      self._emit_metadata("timezone_hints", {"offset": _tz_match.group(1), "source": f"smtp:{port}"})

    # --- 2c. Banner / hostname information disclosure ---
    # Extract MTA version from banner (e.g. "Exim 4.97", "Postfix", "Sendmail 8.x")
    version_match = _re.search(
      r"(Exim|Postfix|Sendmail|Microsoft ESMTP|hMailServer|Haraka|OpenSMTPD)"
      r"[\s/]*([0-9][0-9.]*)?",
      banner_text, _re.IGNORECASE,
    )
    if version_match:
      mta = version_match.group(0).strip()
      findings.append(Finding(
        severity=Severity.LOW,
        cvss_vector=V.INFO_DISCLOSURE_LOW,
        title=f"SMTP banner discloses MTA software: {mta} (aids CVE lookup).",
        description="The SMTP banner reveals the mail transfer agent software and version.",
        evidence="The SMTP banner names the MTA software and version.",
        remediation="Remove or genericize the SMTP banner to hide MTA version details.",
        owasp_id="A05:2021",
        cwe_id="CWE-200",
        confidence="certain",
      ))

    # CVE check on extracted MTA version
    _smtp_product_map = {'exim': 'exim', 'postfix': 'postfix', 'opensmtpd': 'opensmtpd'}
    _mta_version = version_match.group(2) if version_match and version_match.group(2) else None
    _mta_name = version_match.group(1).lower() if version_match else None

    # If banner lacks version (common with OpenSMTPD), try HELP command
    if version_match and not _mta_version:
      try:
        code, msg = smtp.docmd("HELP")
        help_text = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
        _help_ver = _re.search(r'(\d+\.\d+(?:\.\d+)*(?:p\d+)?)', help_text)
        if _help_ver:
          _mta_version = _help_ver.group(1)
      except Exception:
        pass

    if _mta_name and _mta_version:
      _cve_product = _smtp_product_map.get(_mta_name)
      if _cve_product:
        # Mailoney announces Exim and answers EHLO like nothing Exim sends (RM-200).
        verified, why = _smtp_banner_verdict(_mta_name, ehlo_features)
        self._record_banner_verdict(result, f"smtp:{port}", verified, why)
        findings += check_cves(_cve_product, _mta_version, banner_verified=verified)

    if result["server_hostname"]:
      # Check if hostname reveals container/internal info
      hostname = result["server_hostname"]
      if _re.search(r"[0-9a-f]{12}", hostname):
        self._emit_metadata("container_ids", {"id": hostname, "source": f"smtp:{port}"})
        findings.append(Finding(
          severity=Severity.LOW,
          cvss_vector=V.INFO_DISCLOSURE_LOW,
          title=f"SMTP hostname leaks container ID: {title_value(self, hostname)} (infrastructure disclosure).",
          description="The EHLO response reveals a container ID or internal hostname.",
          evidence=f"Hostname: {hostname}",
          remediation="Configure the SMTP server to use a proper FQDN instead of the container ID.",
          owasp_id="A05:2021",
          cwe_id="CWE-200",
          confidence="firm",
        ))
      if _re.match(r'^[a-z0-9-]+-[a-z0-9]{8,10}$', hostname):
        self._emit_metadata("container_ids", {"id": hostname, "source": f"smtp_k8s:{port}"})
        findings.append(Finding(
          severity=Severity.LOW,
          cvss_vector=V.INFO_DISCLOSURE_LOW,
          title=f"SMTP hostname matches Kubernetes pod name pattern: {title_value(self, hostname)}",
          description="The EHLO hostname resembles a Kubernetes pod name (deployment-replicaset-podid).",
          evidence=f"Hostname: {hostname}",
          remediation="Configure the SMTP server to use a proper FQDN instead of the pod name.",
          owasp_id="A05:2021",
          cwe_id="CWE-200",
          confidence="firm",
        ))
      if hostname.endswith('.internal'):
        self._emit_metadata("container_ids", {"id": hostname, "source": f"smtp_internal:{port}"})
        findings.append(Finding(
          severity=Severity.LOW,
          cvss_vector=V.INFO_DISCLOSURE_LOW,
          title=f"SMTP hostname uses cloud-internal DNS suffix: {title_value(self, hostname)}",
          description="The EHLO hostname ends with '.internal', indicating AWS/GCP internal DNS.",
          evidence=f"Hostname: {hostname}",
          remediation="Configure the SMTP server to use a public FQDN instead of internal DNS.",
          owasp_id="A05:2021",
          cwe_id="CWE-200",
          confidence="firm",
        ))

    # --- 3. STARTTLS ---
    starttls_supported = any("STARTTLS" in f.upper() for f in ehlo_features)
    if not starttls_supported:
      try:
        code, msg = smtp.docmd("STARTTLS")
        if code == 220:
          starttls_supported = True
      except Exception:
        pass

    if not starttls_supported:
      findings.append(Finding(
        severity=Severity.MEDIUM,
        title="SMTP does not support STARTTLS (credentials sent in cleartext).",
        description="The SMTP server does not offer STARTTLS, leaving credentials and mail unencrypted.",
        evidence="STARTTLS not listed in EHLO features and STARTTLS command rejected.",
        remediation="Enable STARTTLS support on the SMTP server.",
        owasp_id="A02:2021",
        cwe_id="CWE-319",
        confidence="certain",
      ))

    if starttls_supported and {m.upper() for m in result["auth_methods"]} & {"PLAIN", "LOGIN"}:  # plain EHLO reply only: no AUTH sent
      findings.append(_auth_before_tls_finding("SMTP offers authentication before STARTTLS", "SMTP", "STARTTLS",
                                               "The EHLO reply sent before STARTTLS lists a cleartext AUTH mechanism (PLAIN or LOGIN)."))

    # --- 4. AUTH without credentials (RM-164: an auth exchange, never sent under `auth_only`) ---
    if result["auth_methods"] and getattr(self, "credential_attempts", "allowed") != "auth_only":
      try:
        code, msg = smtp.docmd("AUTH LOGIN")
        if code == 235:
          findings.append(Finding(
            severity=Severity.HIGH,
            cvss_vector=V.UNAUTHENTICATED_WRITE,
            title="SMTP AUTH LOGIN accepted without credentials.",
            description="The SMTP server accepted AUTH LOGIN without providing actual credentials.",
            evidence=f"AUTH LOGIN returned code {code}.",
            remediation="Fix AUTH configuration to require valid credentials.",
            owasp_id="A07:2021",
            cwe_id="CWE-287",
            confidence="certain",
          ))
      except Exception:
        pass

    # --- 5. Open relay test (RM-164: off under roe_strict, with step 6) ---
    if getattr(self, "roe_strict", False):
      try:
        smtp.quit()
      except Exception:
        pass
      return probe_result(raw_data=result, findings=findings)
    try:
      smtp.rset()
    except Exception:
      try:
        smtp.quit()
      except Exception:
        pass
      try:
        smtp = smtplib.SMTP(target, port, timeout=self._target_timeout(5))
        smtp.ehlo(identity)
      except Exception:
        smtp = None

    # Mailpit is a mail catcher: it accepts every recipient and keeps the mail, so an accepted RCPT TO is no relay.
    sink = "mailpit" if _re.match(r"220\s+\S+\s+Mailpit\b[^\r\n]*\bESMTP\b", banner_text) else None  # "220 <host> Mailpit ESMTP Service ready"
    if sink:
      result["smtp_sink"] = sink
    if smtp and not sink:
      try:
        code_from, _ = smtp.docmd(f"MAIL FROM:<probe@{identity}>")
        if code_from == 250:
          code_rcpt, _ = smtp.docmd("RCPT TO:<probe@external-domain.test>")
          if code_rcpt == 250:
            findings.append(Finding(
              severity=Severity.HIGH,
              cvss_vector=V.UNAUTHENTICATED_WRITE,
              title="SMTP open relay detected (accepts mail to external domains without auth).",
              description="The SMTP server relays mail to external domains without authentication.",
              evidence="RCPT TO:<probe@external-domain.test> accepted (code 250).",
              remediation="Configure SMTP relay restrictions to require authentication.",
              owasp_id="A01:2021",
              cwe_id="CWE-284",
              confidence="certain",
            ))
          smtp.docmd("RSET")
      except Exception:
        pass

    # --- 6. VRFY / EXPN ---
    if smtp:
      for cmd_name in ("VRFY", "EXPN"):
        try:
          code, msg = smtp.docmd(cmd_name, "root")
          if code in (250, 251, 252):
            findings.append(Finding(
              severity=Severity.MEDIUM,
              title=f"SMTP {cmd_name} command enabled (user enumeration possible).",
              description=f"The {cmd_name} command can be used to enumerate valid users on the system.",
              evidence=f"{cmd_name} root returned code {code}.",
              remediation=f"Disable the {cmd_name} command in the SMTP server configuration.",
              owasp_id="A01:2021",
              cwe_id="CWE-203",
              confidence="certain",
            ))
        except Exception:
          pass

    if smtp:
      try:
        smtp.quit()
      except Exception:
        pass

    return probe_result(raw_data=result, findings=findings)

  _MAIL_READ_CAP = 4096
  # The only capability names kept in raw data; any other token (a vendor extension, a host name) is dropped.
  _MAIL_KNOWN_CAPS = ("AUTH=LOGIN", "AUTH=PLAIN", "AUTH-RESP-CODE", "ENABLE", "ID", "IDLE", "IMAP4rev1", "IMAP4rev2",
                      "LITERAL+", "LOGINDISABLED", "PIPELINING", "RESP-CODES", "SASL", "SASL-IR", "STARTTLS", "STLS",
                      "TOP", "UIDL", "USER")
  _DOVECOT_VERSION = _re.compile(r"Dovecot[^0-9\]\r\n]{0,24}?(\d+\.\d+(?:\.\d+)*)")
  _IMAP_TAG_LINE = _re.compile(rb"(?:^|\r\n)a1 (?:OK|NO|BAD)")

  def _mail_read(self, sock, deadline, finished):
    """Bytes read until `finished(data)`, `_MAIL_READ_CAP` bytes or the deadline; a timeout or reset ends the read."""
    data = b""
    try:
      while len(data) < self._MAIL_READ_CAP and not finished(data):
        chunk = self._recv_by(sock, self._MAIL_READ_CAP - len(data), deadline)
        if not chunk:
          break
        data += chunk
    except OSError:
      pass
    return data

  @register_probe(
    display_name="IMAP / POP3 service detection",
    description=(
      "Reads the IMAP or POP3 greeting and sends one CAPABILITY (IMAP) or CAPA (POP3) command, never a login. "
      "Names Dovecot only when the greeting and the capability reply agree; flags a cleartext login offered "
      "before STARTTLS."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(200, 319),
    default_owasp=("A02:2021", "A05:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_mail(self, target, port):  # default ports: 143 (IMAP), 110 (POP3)
    """
    Detect Dovecot and a cleartext login before STARTTLS on an IMAP or POP3 port.

    Sends only `a1 CAPABILITY` and `a2 LOGOUT` (IMAP) or `CAPA` and `QUIT` (POP3): no LOGIN, USER, PASS, AUTHENTICATE
    or STARTTLS. Each read is capped at 4096 bytes and bounded by one deadline.
    """
    raw, findings = {"banner": None}, []
    deadline = self._deadline_in(self._target_timeout(8))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))
      greeting = self._mail_read(sock, deadline, lambda data: b"\n" in data).decode("utf-8", errors="replace")
      imap, pop3 = greeting.startswith("* OK"), greeting.startswith("+OK")
      if not (imap or pop3):
        return probe_result(raw_data=raw, findings=[])
      raw["banner"] = "IMAP service" if imap else "POP3 service"  # constant: the greeting text is never kept
      if imap:
        sock.sendall(b"a1 CAPABILITY\r\n")
        reply = self._mail_read(sock, deadline, lambda data: bool(self._IMAP_TAG_LINE.search(data)))
        lines = reply.decode("utf-8", errors="replace").splitlines()
        caps = next((line.split()[2:] for line in lines if line.upper().startswith("* CAPABILITY ")), [])
        well_formed = any(line.startswith("a1 OK") for line in lines) and bool(caps)
        sock.sendall(b"a2 LOGOUT\r\n")
      else:
        sock.sendall(b"CAPA\r\n")
        reply = self._mail_read(sock, deadline, lambda data: data.endswith(b"\r\n.\r\n") or data.startswith(b"-ERR"))
        lines = reply.decode("utf-8", errors="replace").splitlines()
        well_formed = bool(lines) and lines[0].startswith("+OK") and lines[-1] == "."
        caps = [line for line in lines[1:-1] if line] if well_formed else []
        sock.sendall(b"QUIT\r\n")
    except Exception as e:
      return probe_error(target, port, "IMAP/POP3", e)
    finally:
      sock.close()
    name, starttls = ("IMAP", "STARTTLS") if imap else ("POP3", "STLS")
    upper = [cap.upper() for cap in caps]
    seen = {token.upper() for cap in caps for token in cap.split()[:1 if pop3 else None]}
    raw["capabilities"] = [name for name in self._MAIL_KNOWN_CAPS if name.upper() in seen]
    if well_formed and "dovecot" in greeting.lower() and (
        {"IMAP4REV1"} & set(upper) or {"RESP-CODES", "PIPELINING"} <= set(upper)):
      match = self._DOVECOT_VERSION.search(greeting)
      version = match.group(1) if match else ""
      cve_data, cve_findings = product_cves("dovecot", version)
      findings.append(Finding(
        severity=Severity.LOW, cvss_vector=V.INFO_DISCLOSURE_LOW,
        title=f"Dovecot {name} {title_value(self, version, 'version')} detected" if version else f"Dovecot {name} detected",
        description=f"Dovecot answers as an {name} server on {target}:{port}.",
        evidence=f"The {name} greeting names Dovecot and the capability reply is well formed.",
        remediation="Keep Dovecot updated and do not expose it to untrusted networks.",
        cwe_id="CWE-200", confidence="certain", product="dovecot", version=version, cve_data=cve_data))
      findings += cve_findings
    if imap:  # LOGIN works unless LOGINDISABLED is listed; AUTH=PLAIN and AUTH=LOGIN are cleartext too
      cleartext = bool({"AUTH=PLAIN", "AUTH=LOGIN"} & set(upper)) or "LOGINDISABLED" not in upper
    else:
      cleartext = "USER" in upper or any(cap.startswith("SASL") and {"PLAIN", "LOGIN"} & set(cap.split()[1:]) for cap in upper)
    if well_formed and starttls in upper and cleartext:
      findings.append(_auth_before_tls_finding(
        f"{name} offers authentication before {starttls}", name, starttls,
        f"The {name} capability reply sent before {starttls} lists a cleartext login."))
    return probe_result(raw_data=raw, findings=findings)

  @register_probe(
    display_name="Telnet service detection",
    description=(
      "Telnet negotiation + login banner probe. Detects unencrypted "
      "remote-shell exposure (always a finding) and anonymous login."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(319, 287),
    default_owasp=("A02:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  )
  def _service_info_telnet(self, target, port):  # default port: 23
    """
    Assess Telnet service security: banner, negotiation options, default
    credentials, privilege level, system fingerprint, and credential validation.

    Checks performed (in order):

    1. Banner grab and IAC option parsing.
    2. Default credential check — try common user:pass combos.
    3. Privilege escalation check — report if root shell is obtained.
    4. System fingerprint — run ``id`` and ``uname -a`` on successful login.
    5. Arbitrary credential acceptance test.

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
    import time as _time

    findings = []
    result = {
      "banner": None,
      "negotiation_options": [],
      "accepted_credentials": [],
      "system_info": None,
    }

    # --- 1. Banner grab + IAC negotiation parsing ---
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(5))
      sock.connect((target, port))
      raw = sock.recv(2048)
      sock.close()
    except Exception as e:
      return probe_error(target, port, "Telnet", e)

    # Parse IAC sequences
    iac_options = []
    cmd_names = {251: "WILL", 252: "WONT", 253: "DO", 254: "DONT"}
    opt_names = {
      0: "BINARY", 1: "ECHO", 3: "SGA", 5: "STATUS",
      24: "TERMINAL_TYPE", 31: "WINDOW_SIZE", 32: "TERMINAL_SPEED",
      33: "REMOTE_FLOW", 34: "LINEMODE", 36: "ENVIRON", 39: "NEW_ENVIRON",
    }
    i = 0
    text_parts = []
    while i < len(raw):
      if raw[i] == 0xFF and i + 2 < len(raw) and 250 <= raw[i + 1] <= 254:  # IAC SB/WILL/WONT/DO/DONT <option>
        cmd = cmd_names.get(raw[i + 1], f"CMD_{raw[i+1]}")
        opt = opt_names.get(raw[i + 2], f"OPT_{raw[i+2]}")
        iac_options.append(f"{cmd} {opt}")
        i += 3
      else:
        if 32 <= raw[i] < 127:
          text_parts.append(chr(raw[i]))
        i += 1

    banner_text = "".join(text_parts).strip()
    if banner_text:
      result["banner"] = banner_text
    elif iac_options:
      result["banner"] = "(IAC negotiation only, no text banner)"
    else:
      result["banner"] = "(no banner)"
    result["negotiation_options"] = iac_options

    if banner_text or iac_options:
      findings.append(Finding(
        severity=Severity.MEDIUM,
        cvss_vector=V.WEAK_TRANSPORT,
        title="Telnet service is running (unencrypted remote access).",
        description="Telnet transmits all data including credentials in cleartext.",
        evidence=f"Telnet port {port} is open on {target}.",
        remediation="Replace Telnet with SSH for encrypted remote access.",
        owasp_id="A02:2021",
        cwe_id="CWE-319",
        confidence="certain",
      ))
    else:
      findings.append(Finding(
        severity=Severity.INFO,
        title="Telnet port accepted a connection, no banner or negotiation",
        description="The port accepted a TCP connection but sent no Telnet negotiation or banner.",
        evidence=(f"Telnet port {port} on {target} sent {len(raw)} byte(s), no Telnet negotiation or text banner."
                  if raw else f"Telnet port {port} on {target} sent no bytes."),
        remediation="Verify the service on this port manually.",
        confidence="tentative",
      ))

    # --- 2–4. Default credential check with system fingerprint ---
    def _try_telnet_login(user, passwd, act=False):
      """Attempt Telnet login, return (success, uid_line, uname_line).

      `id` and `uname -a` are sent only when `act` is true; otherwise the
      session is closed as soon as the login outcome is known.
      """
      try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self._target_timeout(5))
        s.connect((target, port))

        # Read until login prompt
        buf = b""
        deadline = _time.time() + 5
        while _time.time() < deadline:
          try:
            chunk = s.recv(1024)
            if not chunk:
              break
            buf += chunk
            if b"login:" in buf.lower() or b"username:" in buf.lower():
              break
          except socket.timeout:
            break

        if b"login:" not in buf.lower() and b"username:" not in buf.lower():
          s.close()
          return False, None, None

        s.sendall(user.encode() + b"\n")

        # Read until password prompt
        buf = b""
        deadline = _time.time() + 5
        while _time.time() < deadline:
          try:
            chunk = s.recv(1024)
            if not chunk:
              break
            buf += chunk
            if b"assword:" in buf:
              break
          except socket.timeout:
            break

        if b"assword:" not in buf:
          s.close()
          return False, None, None

        s.sendall(passwd.encode() + b"\n")
        _time.sleep(1.5)

        # Read response
        resp = b""
        try:
          while True:
            chunk = s.recv(4096)
            if not chunk:
              break
            resp += chunk
        except socket.timeout:
          pass

        resp_text = resp.decode("utf-8", errors="replace")

        # Check for login failure indicators
        fail_indicators = ["incorrect", "failed", "denied", "invalid", "login:"]
        if any(ind in resp_text.lower() for ind in fail_indicators):
          s.close()
          return False, None, None

        # Login succeeded — try to get system info
        uid_line = None
        uname_line = None
        if not act:
          s.close()
          return True, None, None
        try:
          s.sendall(b"id\n")
          _time.sleep(0.5)
          id_resp = s.recv(2048).decode("utf-8", errors="replace")
          for line in id_resp.replace("\r\n", "\n").split("\n"):
            cleaned = line.strip()
            # Remove ANSI/control sequences
            import re
            cleaned = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", cleaned)
            if "uid=" in cleaned:
              uid_line = cleaned
              break
        except Exception:
          pass

        try:
          s.sendall(b"uname -a\n")
          _time.sleep(0.5)
          uname_resp = s.recv(2048).decode("utf-8", errors="replace")
          for line in uname_resp.replace("\r\n", "\n").split("\n"):
            cleaned = line.strip()
            import re
            cleaned = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", cleaned)
            if "linux" in cleaned.lower() or "unix" in cleaned.lower() or "darwin" in cleaned.lower():
              uname_line = cleaned
              break
        except Exception:
          pass

        s.close()
        return True, uid_line, uname_line

      except Exception:
        return False, None, None

    if not self._login_attempts_allowed():
      result["auth_control"] = dict(AUTH_SKIPPED)
      return probe_result(raw_data=result, findings=findings)
    system_info_captured = False
    accepted_creds = []
    proofs = {}
    for user, passwd in _TELNET_DEFAULT_CREDS:
      success, uid_line, uname_line = _try_telnet_login(user, passwd, act=True)
      if success:
        cred = f"{user}:{passwd}"
        accepted_creds.append(cred)
        result["accepted_credentials"].append(cred)
        # The `id`/`uname` capture above is the authenticated action.
        proofs[cred] = " | ".join(p for p in (uid_line, uname_line) if p) or None
        # Check for root access
        if uid_line and "uid=0" in uid_line:
          findings.append(Finding(
            severity=Severity.CRITICAL,
            title=f"Root shell access via Telnet with {user}:{passwd}.",
            description="Root-level shell access was obtained over an unencrypted Telnet session.",
            evidence=f"uid=0 in id output: {uid_line}",
            remediation="Disable root login via Telnet; use SSH with key-based auth instead.",
            owasp_id="A07:2021",
            cwe_id="CWE-250",
            confidence="certain",
          ))

        # Capture system info once
        if not system_info_captured and (uid_line or uname_line):
          parts = []
          if uid_line:
            parts.append(uid_line)
          if uname_line:
            parts.append(uname_line)
          result["system_info"] = " | ".join(parts)
          system_info_captured = True

    # --- 5. Arbitrary credential acceptance test ---
    # Doubles as the negative control for step 4 (RM-069); the default-credential
    # findings are built after it so they can be gated on its outcome.
    # `_try_telnet_login` returns False both for a rejected login and for a
    # failed attempt, so Telnet cannot report `not_run`; a dropped control reads
    # as rejected here. Known limitation, recorded on RM-069.
    control = CONTROL_REJECTED
    import string as _string
    ruser = "".join(random.choices(_string.ascii_lowercase, k=8))
    rpass = "".join(random.choices(_string.ascii_letters + _string.digits, k=12))
    success, _, _ = _try_telnet_login(ruser, rpass)
    if success:
      # See the SSH case: the generated pair is per-run, and `evidence` feeds the
      # content hash, so it belongs in raw_data rather than in the finding.
      result["arbitrary_credentials_accepted"] = f"{ruser}:{rpass}"
      control = CONTROL_ACCEPTED
      findings.append(Finding(
        severity=Severity.MEDIUM,
        cvss_vector=V.INFO_DISCLOSURE_MEDIUM,  # exposed service; no read/write/control vector (RM-269)
        title="Telnet accepts arbitrary credentials (possible deceptive responder)",
        description="Random credentials were accepted. This is consistent with a deceptive responder (honeypot) as well as a broken authentication check; no read, write or control was verified.",
        evidence="Randomly generated credentials were accepted by the Telnet service.",
        remediation="Investigate why the service accepts any credentials; confirm whether it is a honeypot or a misconfiguration.",
        owasp_id="A07:2021",
        cwe_id="CWE-287",
        confidence="tentative",
      ))
    result["auth_control"] = {"random_credentials": control}
    findings += _default_credential_findings(
      "Telnet", accepted_creds, control=control, proofs=proofs,
    )

    return probe_result(raw_data=result, findings=findings)


  @register_probe(
    display_name="rsync service detection",
    description=(
      "rsync banner + module list (#list) probe. Detects exposed "
      "rsync daemon, anonymous module access, leaked filesystem paths."
    ),
    category=CATEGORY_SERVICE_INFO,
    default_cwe=(287, 200),
    default_owasp=("A05:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _service_info_rsync(self, target, port):  # default port: 873
    """
    Rsync service probe: version handshake, module enumeration, auth check.

    Checks performed:

    1. Banner grab — extract rsync protocol version.
    2. Module enumeration — ``#list`` to discover available modules.
    3. Auth check — connect to each module to test unauthenticated access.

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
    raw = {"version": None, "modules": []}

    # --- 1. Connect and receive banner ---
    try:
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.settimeout(self._target_timeout(3))
      sock.connect((target, port))
      banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
    except Exception as e:
      return probe_error(target, port, "rsync", e)

    if not banner.startswith("@RSYNCD:"):
      try:
        sock.close()
      except Exception:
        pass
      # Whatever answered is not rsync, so the reply is arbitrary service
      # output — a timestamped SMTP/HTTP greeting as easily as anything else.
      # It belongs in raw_data; in `description` it reached the content hash
      # and forked the finding between two workers a second apart.
      raw["banner"] = banner[:120]
      findings.append(Finding(
        severity=Severity.INFO,
        title=f"Port {port} open but no rsync banner",
        description="The service did not present an @RSYNCD banner.",
        confidence="tentative",
      ))
      return probe_result(raw_data=raw, findings=findings)

    # Extract protocol version
    proto_version = banner.split(":", 1)[1].strip().split()[0] if ":" in banner else None
    raw["version"] = proto_version

    findings.append(Finding(
      severity=Severity.LOW,
      cvss_vector=V.INFO_DISCLOSURE_LOW,
      title=f"Rsync service detected (protocol {title_value(self, proto_version, 'version')})",
      description=f"Rsync daemon is running on {target}:{port}.",
      evidence="The rsync daemon greeting advertises its protocol version.",
      remediation="Restrict rsync access to trusted networks; require authentication for all modules.",
      cwe_id="CWE-200",
      confidence="certain",
    ))

    # --- 2. Module enumeration ---
    try:
      # Send matching version handshake + list request
      sock.sendall(f"@RSYNCD: {proto_version}\n".encode())
      sock.sendall(b"#list\n")
      # Read module listing until @RSYNCD: EXIT
      module_data = b""
      while True:
        chunk = sock.recv(4096)
        if not chunk:
          break
        module_data += chunk
        if b"@RSYNCD: EXIT" in module_data:
          break
      sock.close()

      modules = []
      for line in module_data.decode("utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line.startswith("@RSYNCD:") or not line:
          continue
        # Format: "module_name\tdescription" or just "module_name"
        parts = line.split("\t", 1)
        mod_name = parts[0].strip()
        mod_desc = parts[1].strip() if len(parts) > 1 else ""
        if mod_name:
          modules.append({"name": mod_name, "description": mod_desc})

      raw["modules"] = modules

      if modules:
        mod_names = ", ".join(m["name"] for m in modules)
        findings.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.INFO_DISCLOSURE_MEDIUM,
          title=f"Rsync module enumeration successful: {title_value(self, mod_names)}",
          description=f"Rsync on {target}:{port} exposes {len(modules)} module(s). "
                      "Exposed modules may allow file read/write.",
          evidence=f"Modules: {mod_names}",
          remediation="Restrict module listing and require authentication for all rsync modules.",
          owasp_id="A01:2021",
          cwe_id="CWE-200",
          confidence="certain",
        ))
    except Exception as e:
      self.P(f"Rsync module enumeration failed on {target}:{port}: {e}", color='y')
      try:
        sock.close()
      except Exception:
        pass

    # --- 3. Test unauthenticated access per module ---
    for mod in raw["modules"]:
      try:
        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock2.settimeout(self._target_timeout(3))
        sock2.connect((target, port))
        sock2.recv(256)  # banner
        sock2.sendall(f"@RSYNCD: {proto_version}\n".encode())
        sock2.sendall(f"{mod['name']}\n".encode())
        resp = sock2.recv(4096).decode("utf-8", errors="ignore")
        sock2.close()

        if "@RSYNCD: OK" in resp:
          findings.append(Finding(
            severity=Severity.CRITICAL,
            cvss_vector=V.UNAUTHENTICATED_READ_WRITE,
            title=f"Rsync module '{title_value(self, mod['name'])}' accessible without authentication",
            description=f"Module '{mod['name']}' on {target}:{port} allows unauthenticated access. "
                        "An attacker can read or write arbitrary files within this module.",
            evidence=f"Connected to module '{mod['name']}', received @RSYNCD: OK",
            remediation=f"Add 'auth users' and 'secrets file' to the [{mod['name']}] section in rsyncd.conf.",
            owasp_id="A01:2021",
            cwe_id="CWE-284",
            confidence="certain",
          ))
        elif "@ERROR" in resp and "auth" in resp.lower():
          raw["modules"] = [
            {**m, "auth_required": True} if m["name"] == mod["name"] else m
            for m in raw["modules"]
          ]
      except Exception:
        pass

    return probe_result(raw_data=raw, findings=findings)
