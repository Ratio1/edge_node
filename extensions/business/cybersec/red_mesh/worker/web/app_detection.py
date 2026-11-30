"""Blackbox product detection (RM-166): the fetch helper and the `_web_test_app_detection` probe.

The rules are `app_detection_rules` (shared with the graybox worker, which sends through its own client). This file
holds what is blackbox only: the bounded fetch and the findings built from the rules' data.
"""

import time
from urllib.parse import urlsplit
import zlib

import requests

from ... import cvss_vectors as V
from ...cve_db import ROLLING_SERIES_PRODUCTS, eol_finding, exposure_finding, product_cves
from ...data_minimisation import title_value
from ...findings import Finding, Severity, probe_port_scope, probe_result
from ..probe_registry import register_probe, CATEGORY_GRAYBOX, CATEGORY_WEB_TEST
from . import app_detection_rules as rules
from .discovery import web_base_url, web_scheme

READ_SECONDS = 5
# RM-166 I-295: a just-started app (Mailpit) can take longer than the 3 s request timeout to send its first answer; one
# request of a host's detection that times out so is asked again with this timeout, once.
COLD_START_SECONDS = 10
_METHODS = ("GET", "HEAD", "OPTIONS")

_NAMES = {
  "jupyter_server": "Jupyter Server", "streamlit": "Streamlit", "mailpit": "Mailpit",
  "docker": "Docker Engine", "seaweedfs": "SeaweedFS", "wordpress": "WordPress", "laravel": "Laravel",
  "october": "October CMS", "odoo": "Odoo", "cpanel": "cPanel", "roundcube": "Roundcube", "cockpit": "Cockpit",
  "nginx": "nginx", "iis": "IIS",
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
  "git_head": ("Git repository metadata readable from the web root", Severity.HIGH, "CWE-538",
               V.SENSITIVE_DATA_EXPOSED, "/.git/HEAD answered with a ref line",
               "The repository's HEAD file is readable from the web; the rest of the repository usually is too, with the "
               "source code and its history.",
               "Deny the .git directory in the web server and deploy from a build that carries no repository."),
  "aspnet": ("ASP.NET version disclosed in a response header", Severity.LOW, "CWE-200",
             V.INFO_DISCLOSURE_LOW, "The X-AspNet-Version header is present",
             "The response names the ASP.NET version, which narrows the search for a matching vulnerability.",
             "Set enableVersionHeader to false in the ASP.NET configuration, or remove the header."),
  "webdav": ("WebDAV answers an OPTIONS request", Severity.MEDIUM, "CWE-749",
             V.INFO_DISCLOSURE_MEDIUM, "OPTIONS / listed WebDAV methods or sent a DAV header",
             "The server advertises WebDAV methods. They are not called; if file-write methods are enabled, "
             "anonymous users may change content.",
             "Remove the WebDAV module when no client needs it, and require authentication on it otherwise."),
  "detailed_errors": ("IIS detailed error pages are enabled", Severity.MEDIUM, "CWE-209",
                      V.INFO_DISCLOSURE_MEDIUM, "A 404 page showed the module, handler and physical path",
                      "Error pages shown to remote users name the handler and the path of the site on disk.",
                      "Set errorMode to DetailedLocalOnly or Custom for remote requests."),
  "tilde": ("IIS answers 8.3 short-name requests", Severity.MEDIUM, "CWE-200",
            V.INFO_DISCLOSURE_MEDIUM, "A short-name wildcard answered 404 and a control wildcard answered 400",
            "The server answers differently when a path wildcard matches an 8.3 short name, which lets file and "
            "folder names be guessed. Only the presence test was sent; no name was enumerated.",
            "Disable 8.3 name creation (fsutil 8dot3name set 1) and recreate the site files, or block the tilde requests."),
  "listing": ("Directory listing enabled", Severity.MEDIUM, "CWE-548", V.INFO_DISCLOSURE_MEDIUM,
              "A constant directory path answered with an autoindex page",
              "The web server lists the files of a directory to anonymous requests.",
              "Disable directory listing (autoindex off in nginx) or put an index page in the directory."),
}
# RM-166 I-310: an endpoint a detection fact shows answering, under the legacy path check's title. fact -> (path, or
# None for the fact's own value, one of the rules' constant paths; severity, CWE, CVSS vector, evidence, description).
_RESOURCES = {
  "backend": (None, Severity.LOW, "CWE-200", V.INFO_DISCLOSURE_LOW, "{} answered with the October backend sign-in",
              "October CMS backend sign-in is reachable — confirms the deployment and its admin login."),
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


def _read_capped(response, max_seconds, read_timeout, limit=rules.MAX_BODY):
  """The body of a streamed response, at most `limit` decoded bytes, reading at most `limit + 1` wire bytes.

  Reads the wire bytes (`decode_content=False`; `read1` returns what has arrived) one bounded pull at a time. A read that fails or stalls ends the
  read: the bytes already in hand are a partial body, not an error. If the server sent gzip or deflate despite
  `Accept-Encoding: identity`, the capped wire bytes are decoded with `max_length`; any other encoding gives no body.
  """
  raw, wire, total = response.raw, [], 0
  pull = getattr(raw, "read1", None) or raw.read
  deadline = time.monotonic() + max_seconds
  sock = _socket_of(raw)
  try:
    while total <= limit and time.monotonic() < deadline:
      if sock is not None:  # a read waits for the time left, never longer than the request timeout
        sock.settimeout(max(0.05, min(read_timeout, deadline - time.monotonic())))
      size = limit - total + 1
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
    return body[:limit]
  if encoding in ("gzip", "x-gzip", "deflate"):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS if "gzip" in encoding else zlib.MAX_WBITS)
    try:
      return decoder.decompress(body, limit)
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
  a POST that is not one of `READONLY_POSTS` (under `roe_strict`, every POST). Follows no redirect, streams the answer
  and reads at most 64 KB (64 bytes for a backup file, which is asked with a Range header).
  """

  def __init__(self, base_url, timeout, stopped=lambda: False, retry_timeout=None, roe_strict=False):
    self._base_url, self._timeout, self._stopped = base_url.rstrip("/"), timeout, stopped
    self._retry_timeout = retry_timeout  # spent on the first read timeout of a GET, HEAD or OPTIONS (RM-166 I-295)
    self.retry_reserved = 1 if retry_timeout else 0  # the retry's slot, charged to TOTAL_MAX up front
    self.roe_strict = bool(roe_strict)  # RM-164/RM-166 I-311: no POST, the fixed read-only ones included
    self.host = urlsplit(self._base_url).hostname  # for the rules' asset check

  def __call__(self, path, method="GET", data=None):
    method = str(method).upper()
    if path not in rules.DETECTION_PATHS or self._stopped():
      return None
    if method == "POST":
      if self.roe_strict or not isinstance(data, (bytes, str)) or (path, data) not in rules.READONLY_POSTS:
        return None
    elif method not in _METHODS or data is not None:
      return None
    headers = {"Accept-Encoding": "identity"}
    if path in rules.JSON_PATHS:
      headers["Accept"] = "application/json"
    if method == "POST":
      headers["Content-Type"] = rules.READONLY_POSTS[(path, data)]
    limit = rules.MAX_BODY
    if path in rules.BACKUPS:
      headers["Range"], limit = rules.RANGE_HEADER, 64
    response = None
    try:
      try:
        response = requests.request(method, self._base_url + path, data=data, timeout=self._timeout, verify=False,
                                    allow_redirects=False, stream=True, headers=headers)
      except requests.ReadTimeout:
        if not self._retry_timeout or method == "POST":  # never send a POST twice
          raise
        timeout, self._retry_timeout = self._retry_timeout, None
        response = requests.request(method, self._base_url + path, data=data, timeout=timeout, verify=False,
                                    allow_redirects=False, stream=True, headers=headers)
      body = _read_capped(response, READ_SECONDS, self._timeout, limit)
      return _Bounded(response.status_code, response.headers, body.decode("utf-8", "replace"))
    except (requests.RequestException, OSError):
      return None
    finally:
      if response is not None:
        response.close()


def app_findings(worker, found, target, port):
  key, version = found["product"], found["version"]
  name = _NAMES[key]
  cve_data, cve_findings = product_cves(key, version)
  verb = "profile" if key in _PROFILED else "detected"
  title = f"{name} {title_value(worker, version, 'version')} {verb}" if version else f"{name} {verb}"
  evidence = "Matched: " + "; ".join(found["markers"])
  findings = [Finding(
    severity=Severity.LOW, cvss_vector=V.INFO_DISCLOSURE_LOW, title=title,
    description=f"{name} identified on {target}:{port}.", evidence=evidence,
    remediation=f"Keep {name} updated and do not expose it to untrusted networks.",
    confidence="certain", product=key, version=version or "", cve_data=cve_data,
  )]
  findings += cve_findings
  eol = eol_finding(key, version) if key in ROLLING_SERIES_PRODUCTS and version else None
  if eol:  # no CVE match on a rolling series, but its end of life is the series'
    findings.append(eol)
  return findings + issue_findings(worker, found, target, port, evidence)


def issue_findings(worker, found, target, port, evidence):
  """The exposure, uncatalogued and Docker findings of a result (an application, or the `server` section)."""
  key, version, facts = found["product"], found["version"], found["facts"]
  name = _NAMES[key]
  findings = []
  for exposure_id in found["exposures"]:
    findings.append(exposure_finding(
      exposure_id, description=f"{name} on {target}:{port} answers an unauthenticated request.",
      evidence=evidence, confidence="certain", product=key, version=version or ""))
  for flag, (path, severity, cwe, vector, signal, text) in _RESOURCES.items():
    if flag in facts:
      path = path or facts[flag]
      findings.append(Finding(
        severity=severity, cvss_vector=vector, title=f"Accessible resource: {path}", description=text,
        evidence=signal.format(path), remediation=f"Restrict access to {path} or remove it from production.",
        owasp_id="A01:2021", cwe_id=cwe, confidence="certain", product=key, version=version or ""))
  for flag, (label, severity, cwe, vector, signal, text, remediation) in _UNCATALOGUED.items():
    present = facts.get(flag)
    if any(present.values()) if isinstance(present, dict) else present:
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
  return findings


def detection_result(worker, found, target, port, probe_id=None):
  """The probe result of one detector result: the raw data and the findings. Shared by the blackbox probe and the graybox pass."""
  key = found["product"]
  raw = {"product": key, "version": found["version"], "markers": found["markers"], "counts": found["counts"],
         "facts": found["facts"]}
  findings = app_findings(worker, found, target, port) if key is not None else []
  server = found.get("server")
  if server:  # nginx or IIS: raw data and its own issues only, no product finding and no CVE lookup
    raw["server"] = {k: server[k] for k in ("product", "version", "markers", "counts", "facts")}
    findings += issue_findings(worker, server, target, port, "Matched: " + "; ".join(server["markers"]))
  return probe_result(raw_data=raw, findings=findings, probe_id=probe_id)


def apply_odoo_direct_port(report):
  """Report `EXP-odoo-direct-port-open` on the direct Odoo port of a merged job report (RM-166, RM-283).

  Needs two ports of one target: Odoo answering as Werkzeug (`facts["direct"]`) and Odoo on another port that does not,
  so a proxy fronts it. A lone direct port reports nothing. Idempotent: the finding is added once.
  simplicity: skipped on a CIDR job (`hosts`), whose per-host keys are not compared; revisit when a CIDR job runs Odoo.
  """
  if report.get("hosts"):
    return
  odoo = {port: info for port, methods in (report.get("web_tests_info") or {}).items()
          for info in [(methods or {}).get("_web_test_app_detection")]
          if isinstance(info, dict) and info.get("product") == "odoo"}
  direct = lambda info: (info.get("facts") or {}).get("direct")  # None (GET / failed or no fact) is neither side
  if not any(direct(info) is False for info in odoo.values()):
    return
  for port, info in odoo.items():
    if direct(info) is True and "/" not in str(port):
      description = f"Odoo on port {port} answers directly (Werkzeug) while another port serves it behind a proxy."
      found = info.setdefault("findings", [])
      if description not in [f.get("description") for f in found]:
        # The port's Odoo product finding is always there and stamped by its worker; its stamp is this finding's source.
        stamped = next((f for f in found if f.get("_source_node_addr")), {})
        source = {k: v for k, v in stamped.items() if k in ("_source_worker_id", "_source_node_addr")}
        with probe_port_scope(int(port)):  # the port is part of the finding id
          new = probe_result(findings=[exposure_finding(
            "EXP-odoo-direct-port-open", description=description, evidence="Server: Werkzeug on port %s" % port,
            confidence="certain", product="odoo")], probe_id="_web_test_app_detection")
        found.extend(dict(f, **source) for f in new["findings"])
        info["vulnerabilities"] = [*(info.get("vulnerabilities") or []), *new["vulnerabilities"]]


# The registry metadata of the probe, also given to the graybox pass's rows (RM-279), so both stamp the same CWE and OWASP.
_REGISTRY_META = dict(
  display_name="Application detection",
  description=(
    "Name the product behind a web port from a few constant read-only requests (Jupyter Server, Streamlit, "
    "SeaweedFS, Mailpit, Docker API, WordPress, Laravel, October CMS, Odoo, cPanel, Roundcube, Cockpit; nginx and "
    "IIS when no application is found), its version when visible, and whether its API answers with no login."
  ),
  default_cwe=(200, 306),
  default_owasp=("A05:2021",),
  cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
)


@register_probe(category=CATEGORY_GRAYBOX, **_REGISTRY_META)
def _graybox_detect_app():
  """Registry row of the graybox pass's findings (probe id `_graybox_detect_app`); the pass is `graybox.worker`."""


class _WebAppDetectionMixin:
  """Product detection of the data apps, CMSs, Odoo, cPanel, Roundcube, Cockpit, and the nginx and IIS server stage."""

  @register_probe(category=CATEGORY_WEB_TEST, **_REGISTRY_META)
  def _web_test_app_detection(self, target, port):
    """Detect a data app on `port`; a catch-all host names no product, except Streamlit (rules.CATCH_ALL_RULES)."""
    base_url = web_base_url(target, port, web_scheme(self, port))
    # The catch-all canary is the rules' own, sent through the bounded fetch: `_host_is_catch_all` follows redirects.
    fetch = BoundedFetch(base_url, self._target_timeout(3), self.stop_event.is_set,
                         retry_timeout=self._target_timeout(COLD_START_SECONDS),
                         roe_strict=getattr(self, "roe_strict", False))
    found = rules.detect_application(fetch)
    return detection_result(self, found, target, port)
