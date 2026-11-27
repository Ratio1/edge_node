"""Blackbox product detection (RM-166): the fetch helper and the `_web_test_app_detection` probe.

The rules are `app_detection_rules` (shared with the graybox worker, which sends through its own client). This file
holds what is blackbox only: the bounded fetch and the findings built from the rules' data.
"""

import time
from urllib.parse import urlsplit
import zlib

import requests

from ... import cvss_vectors as V
from ...cve_db import exposure_finding, product_cves
from ...data_minimisation import title_value
from ...findings import Finding, Severity, probe_result
from ..probe_registry import register_probe, CATEGORY_WEB_TEST
from . import app_detection_rules as rules
from .discovery import web_base_url, web_scheme

READ_SECONDS = 5
_METHODS = ("GET", "HEAD", "OPTIONS")

_NAMES = {
  "jupyter_server": "Jupyter Server", "streamlit": "Streamlit", "mailpit": "Mailpit",
  "docker": "Docker Engine", "seaweedfs": "SeaweedFS", "wordpress": "WordPress", "laravel": "Laravel",
  "october": "October CMS",
}
# Products the legacy `_web_test_cms_fingerprint` also reports as "<name> <version> detected": a different title keeps
# the two findings apart. Its CVE findings are the same rows, which `_compute_risk_and_findings` keeps once per CVE.
_PROFILED = ("wordpress", "laravel")

# simplicity: no RM-283 catalog row for these yet; revisit when RM-283 adds rows.
# flag -> (title, severity, CWE, CVSS vector, evidence, description, remediation); constant text, no value, no count.
_UNCATALOGUED = {
  "xmlrpc": ("WordPress XML-RPC lists multicall or pingback methods", Severity.MEDIUM, "CWE-288",
             V.BRUTE_FORCE_UNTHROTTLED, "/xmlrpc.php lists {}",
             "The XML-RPC endpoint answers a method listing that includes methods that amplify password guessing or "
             "make the server send requests.",
             "Disable XML-RPC (or block system.multicall and pingback.ping) when no client needs it."),
  "telescope": ("Laravel Telescope dashboard answers with no login", Severity.HIGH, "CWE-306",
                V.SENSITIVE_DATA_EXPOSED, "/telescope/requests answered with the Telescope page",
                "The Telescope debug dashboard is open to anonymous requests; it records requests, queries and mail.",
                "Set APP_ENV=production and gate the Telescope dashboard behind authentication."),
  "horizon": ("Laravel Horizon API answers with no login", Severity.HIGH, "CWE-306",
              V.SENSITIVE_DATA_EXPOSED, "/horizon/api/stats answered with the queue statistics",
              "The Horizon queue API is open to anonymous requests; it exposes queue and job data.",
              "Set APP_ENV=production and gate the Horizon dashboard behind authentication."),
  "env_keys": ("Environment file readable from the web root", Severity.HIGH, "CWE-538",
               V.SENSITIVE_DATA_EXPOSED, "/.env answered with KEY=VALUE lines",
               "The application's environment file is readable from the web; it holds the application's secrets.",
               "Serve the application from public/ only and deny dotfiles; rotate every secret the file held."),
}


def _socket_of(raw):
  """The socket under a urllib3 response, or None when this urllib3 does not expose it."""
  for path in (("_connection", "sock"), ("_fp", "fp", "raw", "_sock")):
    node = raw
    for name in path:
      node = getattr(node, name, None)
    if hasattr(node, "settimeout"):
      return node
  return None


def _read_capped(response, max_seconds, read_timeout):
  """The body of a streamed response, at most `MAX_BODY` decoded bytes, reading at most `MAX_BODY + 1` wire bytes.

  Reads the wire bytes (`decode_content=False`; `read1` returns what has arrived) one bounded pull at a time. A read that fails or stalls ends the
  read: the bytes already in hand are a partial body, not an error. If the server sent gzip or deflate despite
  `Accept-Encoding: identity`, the capped wire bytes are decoded with `max_length`; any other encoding gives no body.
  """
  raw, wire, total = response.raw, [], 0
  pull = getattr(raw, "read1", None) or raw.read
  deadline = time.monotonic() + max_seconds
  sock = _socket_of(raw)
  try:
    while total <= rules.MAX_BODY and time.monotonic() < deadline:
      if sock is not None:  # a read waits for the time left, never longer than the request timeout
        sock.settimeout(max(0.05, min(read_timeout, deadline - time.monotonic())))
      size = rules.MAX_BODY - total + 1
      piece = pull(size, decode_content=False)  # http.client undoes the chunk framing itself
      if not isinstance(piece, bytes) or not piece:  # EOF, or not a stream
        break
      wire.append(piece)
      total += len(piece)
  except Exception:  # a timeout or a protocol error mid-body: keep what arrived
    pass
  body = b"".join(wire)
  encoding = str(response.headers.get("Content-Encoding", "")).strip().lower()
  if encoding in ("", "identity"):
    return body[:rules.MAX_BODY]
  if encoding in ("gzip", "x-gzip", "deflate"):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS if "gzip" in encoding else zlib.MAX_WBITS)
    try:
      return decoder.decompress(body, rules.MAX_BODY)
    except zlib.error:
      return b""
  return b""


class _Bounded:
  """The fields a rule reads from a response whose body was read up to the cap."""

  def __init__(self, status_code, headers, text):
    self.status_code, self.headers, self.text = status_code, headers, text


class BoundedFetch:
  """`fetch(path, method="GET", data=None)` for the blackbox worker, under the §11 read limits.

  Refuses (returns None, sends nothing) a path outside `DETECTION_PATHS`, a method other than GET, HEAD or OPTIONS, and
  a POST that is not one of `READONLY_POSTS`. Follows no redirect, streams the answer and reads at most 64 KB.
  """

  def __init__(self, base_url, timeout, stopped=lambda: False):
    self._base_url, self._timeout, self._stopped = base_url.rstrip("/"), timeout, stopped
    self.host = urlsplit(self._base_url).hostname  # for the rules' asset check

  def __call__(self, path, method="GET", data=None):
    method = str(method).upper()
    if path not in rules.DETECTION_PATHS or self._stopped():
      return None
    if method == "POST":
      if not isinstance(data, (bytes, str)) or (path, data) not in rules.READONLY_POSTS:
        return None
    elif method not in _METHODS or data is not None:
      return None
    headers = {"Accept-Encoding": "identity"}
    if path in rules.JSON_PATHS:
      headers["Accept"] = "application/json"
    if method == "POST":
      headers["Content-Type"] = "text/xml"  # the only listed POST is the xmlrpc call
    response = None
    try:
      response = requests.request(method, self._base_url + path, data=data, timeout=self._timeout, verify=False,
                                  allow_redirects=False, stream=True, headers=headers)
      body = _read_capped(response, READ_SECONDS, self._timeout)
      return _Bounded(response.status_code, response.headers, body.decode("utf-8", "replace"))
    except (requests.RequestException, OSError):
      return None
    finally:
      if response is not None:
        response.close()


class _WebAppDetectionMixin:
  """Product detection of the data apps (Jupyter, Streamlit, SeaweedFS, Mailpit, Docker API)."""

  @register_probe(
    display_name="Application detection",
    description=(
      "Name the product behind a web port from a few constant read-only requests (Jupyter Server, Streamlit, "
      "SeaweedFS, Mailpit, Docker API), its version when visible, and whether its API answers with no login."
    ),
    category=CATEGORY_WEB_TEST,
    default_cwe=(200, 306),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _web_test_app_detection(self, target, port):
    """Detect a data app on `port`; a catch-all host names no product."""
    base_url = web_base_url(target, port, web_scheme(self, port))
    raw = {"product": None, "version": None, "markers": [], "counts": {}, "facts": {}}
    # The catch-all canary is the rules' own, sent through the bounded fetch: `_host_is_catch_all` follows redirects.
    found = rules.detect_application(BoundedFetch(base_url, self._target_timeout(3), self.stop_event.is_set))
    key, version = found["product"], found["version"]
    raw.update(product=key, version=version, markers=found["markers"], counts=found["counts"], facts=found["facts"])
    if key is None:
      return probe_result(raw_data=raw, findings=[])
    name = _NAMES[key]
    cve_data, cve_findings = product_cves(key, version)
    verb = "profile" if key in _PROFILED else "detected"
    title = f"{name} {title_value(self, version, 'version')} {verb}" if version else f"{name} {verb}"
    evidence = "Matched: " + "; ".join(found["markers"])
    findings = [Finding(
      severity=Severity.LOW, cvss_vector=V.INFO_DISCLOSURE_LOW, title=title,
      description=f"{name} identified on {target}:{port}.", evidence=evidence,
      remediation=f"Keep {name} updated and do not expose it to untrusted networks.",
      confidence="certain", product=key, version=version or "", cve_data=cve_data,
    )]
    findings += cve_findings
    for exposure_id in found["exposures"]:
      findings.append(exposure_finding(
        exposure_id, description=f"{name} on {target}:{port} answers an unauthenticated request.",
        evidence=evidence, confidence="certain", product=key, version=version or ""))
    facts = found["facts"]
    present = {"xmlrpc": any((facts.get("xmlrpc") or {}).values()), "telescope": facts.get("telescope"),
               "horizon": facts.get("horizon"), "env_keys": facts.get("env_keys")}
    for flag, (label, severity, cwe, vector, signal, text, remediation) in _UNCATALOGUED.items():
      if present[flag]:
        if flag == "xmlrpc":
          signal = signal.format(" and ".join(m for m, on in (("system.multicall", facts["xmlrpc"]["multicall"]),
                                                             ("pingback.ping", facts["xmlrpc"]["pingback"])) if on))
        findings.append(Finding(
          severity=severity, cvss_vector=vector, title=label, description=f"{text} Seen on {target}:{port}.",
          evidence=signal, remediation=remediation, cwe_id=cwe, confidence="certain", product=key,
          version=version or ""))
    if key == "docker":
      # simplicity: no RM-283 catalog row yet for the Docker API; revisit when RM-283 adds EXP-docker-api-noauth.
      findings.append(Finding(
        severity=Severity.HIGH, cvss_vector=V.RCE_UNCONFIRMED,
        title="Docker Engine API answers without login",
        description=(f"The Docker Engine API on {target}:{port} answers its read-only version routes without "
                     "authentication. Control routes were not called, so a socket proxy or an authorization "
                     "plugin may still refuse them."),
        evidence=evidence, remediation="Do not expose the Docker API over TCP; require TLS client certificates.",
        cwe_id="CWE-306", confidence="firm", product=key, version=version or ""))
    return probe_result(raw_data=raw, findings=findings)
