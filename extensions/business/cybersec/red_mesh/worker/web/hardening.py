import re as _re
import time as _time
import secrets as _secrets
import requests
from html import unescape as _html_unescape
from urllib.parse import quote, urlsplit

from ...constants import AUTH_SKIPPED
from ...findings import AffectedAsset, Finding, Severity, probe_result, probe_error
from ...data_minimisation import title_value  # RM-164: target values in titles, minimised under roe_strict
from ... import cvss_vectors as V
from ..probe_registry import register_probe, CATEGORY_WEB_TEST
from .discovery import web_base_url, web_scheme  # RM-165: https wherever the fingerprint saw TLS


class _WebHardeningMixin:
  """
  Audit cookie flags, security headers, CORS policy, redirect handling,
  and HTTP methods (OWASP WSTG-CONF).
  """

  def _http_allow_probe(self, base_url):
    """OPTIONS `Allow` verbs of `base_url` plus whether a bogus verb is refused.

    One OPTIONS request and one bogus-verb canary per endpoint (scheme, host,
    port: virtual hosts share a port), memoised in `state["http_allow"]` so the
    service and web phases agree. `canary_refused` is True when the bogus verb
    answers 4xx or 501; a server that accepts it makes `Allow` and verb statuses
    prove nothing. RM-269.
    """
    memo = self.state.setdefault("http_allow", {})
    if base_url in memo:
      return memo[base_url]
    allow, canary_refused = [], False
    try:
      resp = requests.request("OPTIONS", base_url, timeout=self._target_timeout(3), verify=False)
      allow = [v.strip().upper() for v in (resp.headers.get("Allow") or "").split(",") if v.strip()]
    except Exception:
      pass
    try:
      if getattr(self, "roe_strict", False):  # no extra verbs under roe_strict, as in the service phase
        raise RuntimeError("canary off under roe_strict")
      canary = requests.request("XRMCANARY", base_url, timeout=self._target_timeout(3), verify=False)
      canary_refused = 400 <= canary.status_code < 500 or canary.status_code == 501  # a 500 is a fault, not a refusal
    except Exception:
      pass
    memo[base_url] = {"allow": allow, "canary_refused": canary_refused}
    return memo[base_url]

  @register_probe(
    display_name="Cookie security flags",
    description="Audit Set-Cookie for missing Secure / HttpOnly / SameSite flags.",
    category=CATEGORY_WEB_TEST,
    default_cwe=(614, 1004, 1275),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
  )
  def _web_test_flags(self, target, port):
    """
    Check cookies for Secure/HttpOnly/SameSite and directory listing.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Web port to probe.

    Returns
    -------
    dict
      Structured findings on cookie flags and directory listing.
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    try:
      resp_main = requests.get(base_url, timeout=self._target_timeout(3), verify=False)
      # Check cookies for Secure/HttpOnly flags
      cookies_hdr = resp_main.headers.get("Set-Cookie", "")
      if cookies_hdr:
        # `requests` folds multiple Set-Cookie headers into one comma-joined
        # string — but a lone `Expires=Wed, 21 Oct...` contains a comma too, and
        # a bare split cut the cookie in half, producing a phantom
        # "(unnamed cookie)" finding set from the date fragment. Split only at a
        # comma followed by a `name=` token, which an Expires date never is.
        for cookie in _re.split(r",(?=\s*[^\s;,=]+=)", cookies_hdr):
          # A Set-Cookie without `=` has no name, only content — falling back
          # to the raw header put arbitrary (potentially secret-shaped) bytes
          # into the title and evidence, and since the title feeds the
          # locationless identity fallback, a rotating valueless header
          # re-keyed the finding on every scan. (Splitting on "," is itself
          # imperfect — an Expires date contains one — recorded as follow-up.)
          cookie_name = (
            cookie.strip().split("=")[0] if "=" in cookie else "(unnamed cookie)"
          )
          if "Secure" not in cookie:
            findings_list.append(Finding(
              severity=Severity.MEDIUM,
              title=f"Cookie missing Secure flag: {title_value(self, cookie_name, 'key')}",
              description=f"Cookie will be sent over unencrypted HTTP connections.",
              # The raw Set-Cookie value is a live session token: archiving it is
              # a credential leak, and a per-request value in `evidence` breaks
              # cross-worker dedup (evidence is part of the dedup key).
              evidence=f"Set-Cookie for {cookie_name!r} on {base_url}: no Secure attribute",
              remediation="Add the Secure attribute to this cookie.",
              owasp_id="A05:2021",
              cwe_id="CWE-614",
              confidence="certain",
            ))
          if "HttpOnly" not in cookie:
            findings_list.append(Finding(
              severity=Severity.MEDIUM,
              title=f"Cookie missing HttpOnly flag: {title_value(self, cookie_name, 'key')}",
              description=f"Cookie is accessible to JavaScript, enabling theft via XSS.",
              # The raw Set-Cookie value is a live session token: archiving it is
              # a credential leak, and a per-request value in `evidence` breaks
              # cross-worker dedup (evidence is part of the dedup key).
              evidence=f"Set-Cookie for {cookie_name!r} on {base_url}: no HttpOnly attribute",
              remediation="Add the HttpOnly attribute to this cookie.",
              owasp_id="A05:2021",
              cwe_id="CWE-1004",
              confidence="certain",
            ))
          if "SameSite" not in cookie:
            findings_list.append(Finding(
              severity=Severity.MEDIUM,
              title=f"Cookie missing SameSite flag: {title_value(self, cookie_name, 'key')}",
              description=f"Cookie may be sent with cross-site requests, enabling CSRF.",
              # The raw Set-Cookie value is a live session token: archiving it is
              # a credential leak, and a per-request value in `evidence` breaks
              # cross-worker dedup (evidence is part of the dedup key).
              evidence=f"Set-Cookie for {cookie_name!r} on {base_url}: no SameSite attribute",
              remediation="Add SameSite=Lax or SameSite=Strict to this cookie.",
              owasp_id="A01:2021",
              cwe_id="CWE-1275",
              confidence="certain",
            ))
      # Detect directory listing
      if "Index of /" in resp_main.text:
        findings_list.append(Finding(
          severity=Severity.MEDIUM,
          title="Directory listing exposed",
          description=f"Directory listing is enabled at {base_url}, revealing file structure.",
          evidence=f"'Index of /' found in response body.",
          remediation="Disable directory listing in the web server configuration.",
          owasp_id="A01:2021",
          cwe_id="CWE-548",
          confidence="certain",
        ))
    except Exception as e:
      self.P(f"Cookie/flags probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "flags", e)

    return probe_result(findings=findings_list)


  @register_probe(
    display_name="Security headers audit",
    description=(
      "Check for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, "
      "Referrer-Policy, Permissions-Policy. Reports missing / weak."
    ),
    category=CATEGORY_WEB_TEST,
    default_cwe=(693, 1021),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
  )
  def _web_test_security_headers(self, target, port):
    """
    Flag missing HTTP security headers.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Web port to probe.

    Returns
    -------
    dict
      Structured findings about security headers presence.
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    _HEADER_META = {
      "Content-Security-Policy": (Severity.MEDIUM, "CWE-693", "A05:2021",
        "Prevents XSS and data injection by controlling resource loading."),
      "X-Frame-Options": (Severity.MEDIUM, "CWE-1021", "A05:2021",
        "Prevents clickjacking by controlling iframe embedding."),
      "X-Content-Type-Options": (Severity.LOW, "CWE-693", "A05:2021",
        "Prevents MIME-type sniffing attacks."),
      "Strict-Transport-Security": (Severity.MEDIUM, "CWE-319", "A02:2021",
        "Enforces HTTPS and prevents protocol downgrade attacks."),
      "Referrer-Policy": (Severity.LOW, "CWE-200", "A05:2021",
        "Controls how much referrer information is included with requests."),
    }

    try:
      resp_main = requests.get(base_url, timeout=self._target_timeout(3), verify=False)
      for header, (severity, cwe, owasp, desc) in _HEADER_META.items():
        if header not in resp_main.headers:
          findings_list.append(Finding(
            severity=severity,
            cvss_vector=V.MISSING_HEADER_LOW if severity == Severity.LOW else "",
            title=f"Missing security header: {header}",
            description=desc,
            evidence=f"Header {header} absent from {base_url} response.",
            remediation=f"Add the {header} header to server responses.",
            owasp_id=owasp,
            cwe_id=cwe,
            confidence="certain",
          ))
    except Exception as e:
      self.P(f"Security header probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "security_headers", e)

    return probe_result(findings=findings_list)


  @register_probe(
    display_name="CORS misconfiguration",
    description=(
      "Probe Access-Control-Allow-Origin behavior with crafted "
      "Origin headers. Detects null origin acceptance, "
      "credentials + wildcard, reflected origin."
    ),
    category=CATEGORY_WEB_TEST,
    default_cwe=(942, 346),
    default_owasp=("A05:2021", "A01:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
  )
  def _web_test_cors_misconfiguration(self, target, port):
    """
    Detect overly permissive CORS policies.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Web port to probe.

    Returns
    -------
    dict
      Structured findings related to CORS policy.
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)
    try:
      malicious_origin = "https://attacker.example"
      resp = requests.get(
        base_url,
        timeout=self._target_timeout(3),
        verify=False,
        headers={"Origin": malicious_origin}
      )
      acao = resp.headers.get("Access-Control-Allow-Origin", "")
      acac = resp.headers.get("Access-Control-Allow-Credentials", "")
      if acao == "*" and acac.lower() == "true":
        findings_list.append(Finding(
          severity=Severity.HIGH,
          cvss_vector=V.CORS_CREDENTIALED,
          title="CORS allows credentials with wildcard origin",
          description="Any origin can make credentialed cross-site requests, enabling full account takeover.",
          evidence=f"Access-Control-Allow-Origin: *, Allow-Credentials: true on {base_url}",
          remediation="Never combine Access-Control-Allow-Origin: * with Allow-Credentials: true.",
          owasp_id="A05:2021",
          cwe_id="CWE-942",
          confidence="certain",
        ))
      elif acao in ("*", malicious_origin):
        findings_list.append(Finding(
          severity=Severity.HIGH,
          title=f"CORS misconfiguration: {acao} allowed",
          description=f"CORS policy reflects attacker-controlled origins, enabling cross-site data theft.",
          evidence=f"Access-Control-Allow-Origin: {acao} on {base_url}",
          remediation="Restrict Access-Control-Allow-Origin to trusted domains only.",
          owasp_id="A05:2021",
          cwe_id="CWE-942",
          confidence="certain",
        ))
    except Exception as e:
      self.P(f"CORS probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "cors", e)

    return probe_result(findings=findings_list)


  @staticmethod
  def _redirect_authority(location):
    """Scheme, host and path of a Location header; never the query or fragment.

    Total function: a target that controls the header must not be able to
    crash the probe (`urlsplit` raises on malformed IPv6 authorities) or to
    smuggle a per-request token into `evidence` through the query string.
    """
    try:
      parts = urlsplit(location)
      # `hostname`/`port`, never `netloc`: netloc carries userinfo, so
      # `https://user:secret@evil.example/cb` archived the credential — inside
      # the fix made for the previous credential leak. The path goes too: it
      # carries per-request nonces that churned the dedup key, and the redirect
      # *host* is the load-bearing fact. Hostless shapes render without a
      # fabricated authority.
      host = parts.hostname or ""
      port = f":{parts.port}" if parts.port else ""
      if not host:
        return f"{parts.scheme}:" if parts.scheme else "a URL with no host"
      prefix = f"{parts.scheme}://" if parts.scheme else "//"
      return f"{prefix}{host}{port}"
    except ValueError:
      return "an unparseable URL"

  @register_probe(
    display_name="Open redirect",
    description="Detect open redirect via common redirect parameter names + external host payloads.",
    category=CATEGORY_WEB_TEST,
    default_cwe=(601,),
    default_owasp=("A01:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
  )
  def _web_test_open_redirect(self, target, port):
    """
    Check common redirect parameters for open redirect abuse.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Web port to probe.

    Returns
    -------
    dict
      Structured findings about open redirects.
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)
    try:
      payload = "https://attacker.example"
      redirect_url = base_url.rstrip("/") + f"/login?next={quote(payload, safe=':/')}"
      resp = requests.get(
        redirect_url,
        timeout=self._target_timeout(3),
        verify=False,
        allow_redirects=False
      )
      if 300 <= resp.status_code < 400:
        location = resp.headers.get("Location", "")
        if payload in location:
          findings_list.append(Finding(
            severity=Severity.MEDIUM,
            title="Open redirect via next parameter",
            description="The login endpoint redirects to attacker-controlled URLs via the next parameter.",
            # Authority + path only: the raw Location can carry a per-request
            # token or nonce, which is volatile data in the dedup key.
            # `_redirect_authority` never raises — a hostile header must not
            # turn a confirmed open redirect into a probe error.
            evidence=(
              f"Location points to {self._redirect_authority(location)} "
              f"for {redirect_url}"
            ),
            remediation="Validate redirect targets against an allowlist of trusted domains.",
            owasp_id="A01:2021",
            cwe_id="CWE-601",
            confidence="certain",
          ))
    except Exception as e:
      self.P(f"Open redirect probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "open_redirect", e)

    return probe_result(findings=findings_list)


  @register_probe(
    display_name="HTTP method enumeration",
    description="Enumerate allowed methods via OPTIONS, flag risky ones (PUT/DELETE/TRACE).",
    category=CATEGORY_WEB_TEST,
    default_cwe=(749, 200),
    default_owasp=("A05:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
  )
  def _web_test_http_methods(self, target, port):
    """
    Surface risky HTTP verbs enabled on the root resource.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Web port to probe.

    Returns
    -------
    dict
      Structured findings related to allowed HTTP methods.
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)
    try:
      # PUT/DELETE are rated by `_service_info_http` once it has probed this endpoint; otherwise they
      # count only when the shared OPTIONS helper saw a bogus verb refused (RM-269). One OPTIONS per endpoint.
      # A catch-all host is withheld by the service phase without an OPTIONS probe; it stays withheld here.
      handled = base_url in self.state.get("http_allow", {}) or bool(self._host_is_catch_all(base_url))
      probe = self._http_allow_probe(base_url)
      allow = ", ".join(probe["allow"])
      if allow:
        verbs = ("PUT", "DELETE", "TRACE", "CONNECT") if probe["canary_refused"] and not handled else ("TRACE", "CONNECT")
        listed = {v.strip() for v in allow.upper().split(",")}
        risky = [method for method in verbs if method in listed]
        if risky:
          risky_str = ", ".join(risky)
          findings_list.append(Finding(
            severity=Severity.MEDIUM,
            title=f"Risky HTTP methods enabled: {risky_str}",
            description=f"OPTIONS response lists dangerous methods on {base_url}; no request using them was verified.",
            evidence=f"Allow: {allow}",
            remediation="Disable risky HTTP methods in the web server configuration.",
            owasp_id="A05:2021",
            cwe_id="CWE-749",
            confidence="certain",
          ))
    except Exception as e:
      self.P(f"HTTP methods probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "http_methods", e)

    return probe_result(findings=findings_list)


  # Regex for POST forms and hidden inputs (CSRF detection)
  _FORM_RE = _re.compile(
    r'<form[^>]*method\s*=\s*["\']?post["\']?[^>]*>(.*?)</form>',
    _re.IGNORECASE | _re.DOTALL,
  )
  _HIDDEN_INPUT_RE = _re.compile(
    r'<input[^>]*type\s*=\s*["\']?hidden["\']?[^>]*name\s*=\s*["\']?([^"\'>\s]+)',
    _re.IGNORECASE,
  )
  _FORM_TAG_ACTION_RE = _re.compile(
    r'^<form\b[^>]*?\saction\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))',
    _re.IGNORECASE,
  )
  _CSRF_FIELD_NAMES = frozenset({
    "csrf_token", "_token", "csrfmiddlewaretoken",
    "authenticity_token", "__requestverificationtoken",
    "_csrf", "csrf", "xsrf_token", "_xsrf",
    "anti-forgery-token", "__antiforgerytoken",
  })

  @register_probe(
    display_name="CSRF token presence",
    description=(
      "Detect HTML forms missing CSRF tokens (state-changing forms "
      "without anti-CSRF). Heuristic — false positives possible "
      "on GET-only forms."
    ),
    category=CATEGORY_WEB_TEST,
    default_cwe=(352,),
    default_owasp=("A01:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
  )
  def _web_test_csrf(self, target, port):
    """
    Detect POST forms missing CSRF protection tokens.

    Checks the landing page, /login, /contact, and /register for
    <form method="POST"> tags without a CSRF-like hidden field.

    Parameters
    ----------
    target : str
      Hostname or IP address.
    port : int
      Web port to probe.

    Returns
    -------
    dict
      Structured findings about missing CSRF protection.
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    # One finding per page + normalised action: two forms whose actions differ
    # only in a query or fragment would otherwise print two findings under one
    # `finding_id`, the very symptom this identity exists to remove (RM-117).
    seen = set()
    for path in ("/", "/login", "/contact", "/register"):
      try:
        resp = requests.get(base_url + path, timeout=self._target_timeout(3), verify=False)
        if resp.status_code != 200:
          continue

        # Check response headers for SPA-style CSRF tokens
        has_header_token = any(
          h.lower() in resp.headers
          for h in ("x-csrf-token", "x-xsrf-token")
        )
        if has_header_token:
          continue

        for form_match in self._FORM_RE.finditer(resp.text):
          form_html = form_match.group(1)
          hidden_names = {
            name.lower()
            for name in self._HIDDEN_INPUT_RE.findall(form_html)
          }
          if hidden_names & self._CSRF_FIELD_NAMES:
            continue  # has CSRF token — OK

          action = self._csrf_form_action(form_match.group(0), path)
          identity_action = self._csrf_identity_action(action, path)
          if (path, identity_action) in seen:
            continue
          seen.add((path, identity_action))

          findings_list.append(Finding(
            severity=Severity.MEDIUM,
            title=f"POST form at {path} missing CSRF token",
            description="A form submitting via POST has no hidden CSRF token field, "
                        "making it vulnerable to cross-site request forgery.",
            evidence=f"Form action={action}, hidden fields={sorted(hidden_names) if hidden_names else 'none'}",
            remediation="Add a CSRF token to all state-changing forms.",
            owasp_id="A01:2021",
            cwe_id="CWE-352",
            confidence="firm",
            # Page + normalised action is the identity (RM-117): two forms on
            # one page shared a title, and with no asset `dedup_key` fell back
            # to it, so job 22f4998c printed two findings under one id.
            affected_assets=(AffectedAsset(
              host=target, port=port, url=path,
              parameter=identity_action, method="POST",
            ),),
          ))
      except Exception:
        continue

    return probe_result(findings=findings_list)

  @classmethod
  def _csrf_form_action(cls, form_html, path):
    """The raw `action` of the opening `<form>` tag, or the page path.

    Read from the tag only: searching the whole form picked up `formaction=`
    or `data-action=` from the body when the tag had no action of its own.
    """
    match = cls._FORM_TAG_ACTION_RE.match(form_html)
    if not match:
      return path
    action = next((group for group in match.groups() if group is not None), "")
    return action.strip() or path

  @staticmethod
  def _csrf_identity_action(action, path):
    """The action as an identity input: entities decoded, then the query,
    fragment and each segment's `;param` path parameters dropped, since a
    cache-buster or a session id there would hand the finding a new id on
    every run. The segments after a `;param` stay: `/a;jsessionid=X/delete`
    and `/a;jsessionid=X/update` are two endpoints. The raw action stays in
    `evidence`."""
    decoded = _html_unescape(action)
    stable = _re.split(r"[?#]", decoded, maxsplit=1)[0]
    stable = _re.sub(r";[^/]*", "", stable).strip()
    return stable or path


  # ── A04:2021 — Insecure Design probes ──────────────────────────────

  _ENUM_MESSAGE_VARIANTS = frozenset({
    "user not found", "no such user", "unknown user", "account not found",
    "invalid username", "email not found", "does not exist",
  })

  @register_probe(
    display_name="Account enumeration via login response diff",
    description=(
      "Probe login form with valid-format vs. invalid usernames; "
      "diff response bodies / status / timing for username "
      "enumeration vulnerability."
    ),
    category=CATEGORY_WEB_TEST,
    default_cwe=(204, 203),
    default_owasp=("A04:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  )
  def _web_test_account_enumeration(self, target, port):
    """
    Detect account enumeration via login response differences.

    Compares responses for a definitely-invalid username vs plausibly-real
    usernames.  Differences in status code, body length, or error message
    indicate the server reveals account existence.

    Parameters
    ----------
    target : str
    port : int

    Returns
    -------
    dict
    """
    if not self._login_attempts_allowed():
      return probe_result(raw_data={"auth_control": dict(AUTH_SKIPPED)})
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    login_paths = ["/login", "/api/login", "/auth/login"]
    fake_user = f"nonexistent_user_{_secrets.token_hex(6)}"
    real_candidates = ["admin", "root", "test"]
    password = "WrongPassword123!"

    for path in login_paths:
      url = base_url.rstrip("/") + path
      try:
        resp_fake = requests.post(
          url, data={"username": fake_user, "password": password},
          timeout=self._target_timeout(3), verify=False, allow_redirects=False,
        )
        if resp_fake.status_code == 404:
          continue

        for real_user in real_candidates:
          resp_real = requests.post(
            url, data={"username": real_user, "password": password},
            timeout=self._target_timeout(3), verify=False, allow_redirects=False,
          )
          fake_lower = resp_fake.text.lower()
          real_lower = resp_real.text.lower()
          fake_has_enum = any(m in fake_lower for m in self._ENUM_MESSAGE_VARIANTS)
          real_has_enum = any(m in real_lower for m in self._ENUM_MESSAGE_VARIANTS)
          if fake_has_enum and not real_has_enum:
            findings_list.append(Finding(
              severity=Severity.MEDIUM,
              title="Account enumeration via login: different error messages",
              description=f"Login at {path} returns different error messages for "
                          "valid vs invalid usernames, revealing account existence.",
              evidence="Invalid user response mentions 'not found'; valid user response does not.",
              remediation="Use generic error messages: 'Invalid credentials' for all failures.",
              owasp_id="A04:2021",
              cwe_id="CWE-204",
              confidence="firm",
            ))
            return probe_result(findings=findings_list)

          # Check response length difference (>20%)
          len_fake = len(resp_fake.text)
          len_real = len(resp_real.text)
          if len_fake > 0 and abs(len_real - len_fake) / max(len_fake, 1) > 0.2:
            if resp_fake.status_code == resp_real.status_code:
              findings_list.append(Finding(
                severity=Severity.MEDIUM,
                title="Account enumeration via login: response size differs",
                description=f"Login at {path} returns different-sized responses for "
                            "valid vs invalid usernames.",
                # No username (PII in the archive) and no byte counts
                # (per-request data in the dedup key): the measured sizes vary
                # run to run, so two nodes seeing the same weakness never
                # deduplicated.
                evidence="Login responses for a valid and an invalid username "
                         "differ in size by more than 20%.",
                remediation="Ensure login responses are identical regardless of username validity.",
                owasp_id="A04:2021",
                cwe_id="CWE-204",
                confidence="firm",
              ))
              return probe_result(findings=findings_list)
      except Exception:
        continue

    return probe_result(findings=findings_list)


  _CAPTCHA_KEYWORDS = frozenset({"captcha", "recaptcha", "hcaptcha", "g-recaptcha"})

  @register_probe(
    display_name="Rate limiting (login endpoint)",
    description="Send 5 rapid requests with 500ms spacing; flag if no rate limit enforced.",
    category=CATEGORY_WEB_TEST,
    default_cwe=(307, 770),
    default_owasp=("A04:2021", "A07:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
  )
  def _web_test_rate_limiting(self, target, port):
    """
    Detect missing rate limiting on authentication endpoints.

    Sends 5 login attempts with 500ms spacing and checks for 429 responses,
    rate-limit headers, or CAPTCHA challenges.

    Parameters
    ----------
    target : str
    port : int

    Returns
    -------
    dict
    """
    if not self._login_attempts_allowed():
      return probe_result(raw_data={"auth_control": dict(AUTH_SKIPPED)})
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    login_paths = ["/login", "/api/login", "/auth/login"]
    password = "WrongPassword123!"
    attempt_count = 5

    if self._host_is_catch_all(base_url):
      # The precondition below is "the login path is not a 404"; a catch-all
      # host passes it for paths that do not exist, so five accepted attempts
      # against a phantom endpoint prove nothing (RM-086 item 1).
      for path in login_paths:
        self._withhold_on_catch_all(base_url, "_web_test_rate_limiting", path)
      return probe_result(findings=findings_list)

    for path in login_paths:
      url = base_url.rstrip("/") + path
      try:
        probe_resp = requests.get(url, timeout=self._target_timeout(3), verify=False, allow_redirects=False)
        if probe_resp.status_code == 404:
          continue

        rate_limited = False
        for i in range(attempt_count):
          resp = requests.post(
            url,
            data={"username": f"test_user_{i}", "password": password},
            timeout=self._target_timeout(3), verify=False, allow_redirects=False,
          )
          if resp.status_code == 429:
            rate_limited = True
            break
          if resp.headers.get("Retry-After") or resp.headers.get("X-RateLimit-Remaining"):
            rate_limited = True
            break
          body_lower = resp.text.lower()
          if any(kw in body_lower for kw in self._CAPTCHA_KEYWORDS):
            rate_limited = True
            break
          if i < attempt_count - 1:
            _time.sleep(0.5)

        if not rate_limited:
          findings_list.append(Finding(
            severity=Severity.MEDIUM,
            title=f"No rate limiting on login endpoint ({path})",
            description=f"{attempt_count} rapid login attempts accepted without "
                        "429 response, rate-limit headers, or CAPTCHA challenge.",
            evidence="Repeated rapid login attempts were all accepted with no "
                     "rate limiting signal.",
            remediation="Implement rate limiting on authentication endpoints.",
            owasp_id="A04:2021",
            cwe_id="CWE-307",
            confidence="firm",
          ))
          return probe_result(findings=findings_list)
      except Exception:
        continue

    return probe_result(findings=findings_list)


  # ── A08:2021 — Subresource integrity & mixed content ────────────────

  _SCRIPT_SRC_RE = _re.compile(
    r'<script[^>]*\bsrc\s*=\s*["\']([^"\']+)["\'][^>]*>',
    _re.IGNORECASE,
  )
  _LINK_HREF_RE = _re.compile(
    r'<link[^>]*\brel\s*=\s*["\']stylesheet["\'][^>]*\bhref\s*=\s*["\']([^"\']+)["\']',
    _re.IGNORECASE,
  )
  _INTEGRITY_RE = _re.compile(r'\bintegrity\s*=\s*["\']', _re.IGNORECASE)
  _IMG_SRC_RE = _re.compile(
    r'<img[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', _re.IGNORECASE,
  )
  _IFRAME_SRC_RE = _re.compile(
    r'<iframe[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', _re.IGNORECASE,
  )

  @register_probe(
    display_name="Subresource Integrity (SRI)",
    description="Inspect <script src=...> tags from external origins for missing SRI hashes.",
    category=CATEGORY_WEB_TEST,
    default_cwe=(353,),
    default_owasp=("A08:2021",),
    cvss_template="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N",
  )
  def _web_test_subresource_integrity(self, target, port):
    """
    Detect external scripts/stylesheets loaded without SRI attributes.

    Parameters
    ----------
    target : str
    port : int

    Returns
    -------
    dict
    """
    findings_list = []
    scheme = web_scheme(self, port)
    base_url = web_base_url(target, port, scheme)

    try:
      resp = requests.get(base_url, timeout=self._target_timeout(4), verify=False)
      if resp.status_code != 200:
        return probe_result(findings=findings_list)
      html = resp.text

      for match in self._SCRIPT_SRC_RE.finditer(html):
        src = match.group(1)
        if not src.startswith(("http://", "https://")) or target in src:
          continue
        tag_start = match.start()
        tag_end = html.find(">", match.end()) + 1
        tag_html = html[tag_start:tag_end]
        if self._INTEGRITY_RE.search(tag_html):
          continue
        findings_list.append(Finding(
          severity=Severity.MEDIUM,
          cvss_vector=V.SRI_SCRIPT_MISSING,
          title="External script loaded without SRI",
          description=f"Script from {src[:80]} has no integrity attribute. "
                      "A compromised CDN could serve malicious code.",
          evidence=f'<script src="{src[:80]}" ...> without integrity=',
          remediation="Add integrity= and crossorigin= attributes to external scripts.",
          owasp_id="A08:2021",
          cwe_id="CWE-829",
          confidence="certain",
        ))
        if len(findings_list) >= 5:
          break

      if len(findings_list) < 5:
        for match in self._LINK_HREF_RE.finditer(html):
          href = match.group(1)
          if not href.startswith(("http://", "https://")) or target in href:
            continue
          tag_start = match.start()
          tag_end = html.find(">", match.end()) + 1
          tag_html = html[tag_start:tag_end]
          if self._INTEGRITY_RE.search(tag_html):
            continue
          findings_list.append(Finding(
            severity=Severity.LOW,
            cvss_vector=V.SRI_STYLESHEET_MISSING,
            title="External stylesheet loaded without SRI",
            description=f"Stylesheet from {href[:80]} has no integrity attribute.",
            evidence=f'<link href="{href[:80]}" ...> without integrity=',
            remediation="Add integrity= and crossorigin= attributes to external stylesheets.",
            owasp_id="A08:2021",
            cwe_id="CWE-829",
            confidence="certain",
          ))
          if len(findings_list) >= 5:
            break

    except Exception as e:
      self.P(f"SRI probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "sri", e)

    return probe_result(findings=findings_list)


  @register_probe(
    display_name="Mixed content",
    description="On HTTPS pages, detect resource references over plain HTTP (mixed content).",
    category=CATEGORY_WEB_TEST,
    default_cwe=(311, 319),
    default_owasp=("A02:2021", "A08:2021"),
    cvss_template="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
  )
  def _web_test_mixed_content(self, target, port):
    """
    Detect HTTPS pages loading resources over plain HTTP.

    Only runs on HTTPS ports (443, 8443, or TLS seen by the fingerprint). Active mixed content (scripts) is
    HIGH; passive (images, stylesheets, iframes) is MEDIUM.

    Parameters
    ----------
    target : str
    port : int

    Returns
    -------
    dict
    """
    findings_list = []
    if web_scheme(self, port) != "https":
      return probe_result(findings=findings_list)

    base_url = f"https://{target}" if port == 443 else f"https://{target}:{port}"

    try:
      resp = requests.get(base_url, timeout=self._target_timeout(4), verify=False)
      if resp.status_code != 200:
        return probe_result(findings=findings_list)
      html = resp.text

      for match in self._SCRIPT_SRC_RE.finditer(html):
        src = match.group(1)
        if src.startswith("http://"):
          findings_list.append(Finding(
            severity=Severity.HIGH,
            cvss_vector=V.MIXED_CONTENT_ACTIVE,
            title="Active mixed content: script loaded over HTTP",
            description=f"HTTPS page loads script from {src[:80]} over plain HTTP. "
                        "An attacker can modify the script in transit.",
            evidence=f'<script src="{src[:80]}"> on HTTPS page',
            remediation="Load all scripts over HTTPS.",
            owasp_id="A08:2021",
            cwe_id="CWE-319",
            confidence="certain",
          ))
          if len(findings_list) >= 5:
            break

      if len(findings_list) < 5:
        passive_patterns = [
          (self._LINK_HREF_RE, "stylesheet"),
          (self._IMG_SRC_RE, "image"),
          (self._IFRAME_SRC_RE, "iframe"),
        ]
        for regex, resource_type in passive_patterns:
          for match in regex.finditer(html):
            url = match.group(1)
            if url.startswith("http://"):
              findings_list.append(Finding(
                severity=Severity.MEDIUM,
                title=f"Passive mixed content: {resource_type} loaded over HTTP",
                description=f"HTTPS page loads {resource_type} from {url[:80]} over plain HTTP.",
                evidence=f'{resource_type} src/href="{url[:80]}" on HTTPS page',
                remediation=f"Load all {resource_type}s over HTTPS.",
                owasp_id="A08:2021",
                cwe_id="CWE-319",
                confidence="certain",
              ))
              if len(findings_list) >= 5:
                break
          if len(findings_list) >= 5:
            break

    except Exception as e:
      self.P(f"Mixed content probe failed on {base_url}: {e}", color='y')
      return probe_error(target, port, "mixed_content", e)

    return probe_result(findings=findings_list)
