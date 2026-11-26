"""API access-control probes — OWASP API1 (BOLA) and API5 (BFLA)."""

import re

import requests

from ..evidence_mask import bounded
from .base import ProbeBase
from ... import cvss_vectors as V


# Sensitive-field-name patterns reported as `pii_fields=` evidence on a BOLA
# finding (Subphase 2.1 design § FP guards). They no longer raise its label:
# a regular user's read scores 6.5 MEDIUM with or without them (RM-087).
# Field NAMES only — values never inspected here; the
# centralised scrubber strips secret values at the storage boundary.
_BOLA_PII_FIELD_PATTERNS = (
  re.compile(r"(?i)\b(email|e_mail)\b"),
  re.compile(r"(?i)\b(ssn|social_security)\b"),
  re.compile(r"(?i)\b(token|api_key|password|secret)\b"),
  re.compile(r"(?i)\b(credit_?card|cc_number|cc_num|card_number)\b"),
  re.compile(r"(?i)\b(phone|mobile|telephone)\b"),
)


class ApiAccessProbes(ProbeBase):
  """OWASP API1 (BOLA) + API5 (BFLA) graybox probes.

  Scenarios:
    PT-OAPI1-01 — API object-level authorization bypass (BOLA, read)
                  — implemented in Subphase 2.1.
    PT-OAPI5-01 — Function-level authorization bypass (regular as admin,
                  read) — Subphase 2.3.
    PT-OAPI5-02 — Function-level authorization bypass (anonymous as user,
                  read) — Subphase 2.3.
    PT-OAPI5-03 — Method-override authorization bypass — Subphase 3.4.
    PT-OAPI5-04 — Function-level authorization bypass (regular as admin,
                  mutating; stateful, requires revert plan) — Subphase 3.4.
  """

  requires_auth = True
  requires_regular_session = False
  is_stateful = False
  probe_key = "_graybox_api_access"

  def run(self):
    api_security = getattr(self.target_config, "api_security", None)
    if api_security is None:
      return self.findings
    return self.run_runtime_scenarios(self.probe_key)

  # ── PT-OAPI1-01 — API object-level authorization bypass (BOLA) ──────

  def _test_api_bola(self):
    if not self.scenario_enabled("PT-OAPI1-01"):
      return
    """For each configured ApiObjectEndpoint, iterate ``test_ids`` against
    ``path`` (template) using the regular_session (or official_session if
    no regular configured). Vulnerable iff response is 200 + JSON +
    ``owner_field`` mismatches the authenticated username (or
    ``tenant_field`` mismatches the expected tenant).

    Severity: MEDIUM, the band of a regular user's read (RM-087).
    """
    api_security = self.target_config.api_security
    endpoints = api_security.object_endpoints
    if not endpoints:
      self.emit_inconclusive(
        "PT-OAPI1-01",
        "API object-level authorization bypass (BOLA)",
        "API1:2023",
        "no_configured_object_endpoints",
      )
      return
    session = self.auth.regular_session
    if session is None:
      self.emit_inconclusive(
        "PT-OAPI1-01",
        "API object-level authorization bypass (BOLA)",
        "API1:2023",
        "no_low_privileged_session",
      )
      return

    found_any = False
    for ep in endpoints:
      for test_id in ep.test_ids:
        if not self.budget_available():
          self.emit_inconclusive(
            "PT-OAPI1-01",
            "API object-level authorization bypass (BOLA)",
            "API1:2023",
            "budget_exhausted",
          )
          return
        url = self._render_object_url(ep, test_id)
        try:
          resp = session.get(url, timeout=10, allow_redirects=False)
        except requests.RequestException as exc:
          # Single-endpoint transport error → continue with next id.
          # _record_error would also work but inflates noise.
          continue

        outcome = self._evaluate_bola_response(ep, test_id, url, resp)
        if outcome in ("vulnerable", "clean", "inconclusive"):
          found_any = True

    if not found_any:
      # Every iteration was inconclusive (HTML, 4xx, etc.) OR the config
      # listed zero test_ids. Surface a single inconclusive so the
      # operator knows the probe attempted but couldn't draw a conclusion.
      self.emit_inconclusive(
        "PT-OAPI1-01",
        "API object-level authorization bypass (BOLA)",
        "API1:2023",
        "no_evaluable_responses",
      )

  def _render_object_url(self, ep, test_id):
    """Substitute {id_param} into ep.path. Falls back to {id} for
    backward compatibility with the typical Django/Flask convention."""
    path = ep.path
    if "{" + ep.id_param + "}" in path:
      path = path.replace("{" + ep.id_param + "}", str(test_id))
    elif "{id}" in path:
      path = path.replace("{id}", str(test_id))
    else:
      path = path.rstrip("/") + "/" + str(test_id)
    return self.target_url + path

  def _evaluate_bola_response(self, ep, test_id, url, resp):
    """Return ``"vulnerable"`` / ``"clean"`` / ``"skip"`` and emit the
    appropriate finding for the single-id evaluation."""
    title = "API object-level authorization bypass (BOLA)"
    owasp = "API1:2023"
    cwe = ["CWE-639", "CWE-284"]

    # A denial of the regular user on an object endpoint is the secure result:
    # 401/403, a login redirect, or a 404 that the admin reached.
    denial = self.exempt_denial(resp, url)
    if denial:
      self.emit_clean(
        "PT-OAPI1-01", title, owasp,
        [f"endpoint={url}", f"response_status={resp.status_code}",
         f"marker=denied_{denial}", f"test_id={test_id}"],
      )
      return "clean"
    # FP guard 1: skip non-API responses (web IDOR is AccessControlProbes' job).
    content_type = (resp.headers.get("content-type") or "").lower()
    if "application/json" not in content_type:
      return "skip"
    # FP guard 2: skip 4xx/5xx — endpoint forbade us, that's correct.
    if resp.status_code >= 400:
      return "skip"
    # FP guard 3: must parse as JSON.
    try:
      data = resp.json()
    except (ValueError, requests.exceptions.JSONDecodeError):
      return "skip"
    if not isinstance(data, dict):
      return "skip"
    tenant_field = (ep.tenant_field or "").strip()
    owner_present = ep.owner_field in data
    tenant_present = bool(tenant_field and tenant_field in data)
    # FP guard 4: an expected owner/tenant field must be present.
    if not owner_present and not tenant_present:
      return "skip"

    expected_owner = (getattr(ep, "expected_owner", "") or self.regular_username or "").strip()
    expected_tenant = (getattr(ep, "expected_tenant", "") or "").strip()
    if not expected_owner and not expected_tenant:
      self.emit_inconclusive(
        "PT-OAPI1-01", title, owasp, "no_expected_owner_or_tenant",
      )
      return "inconclusive"

    owner_value = str(data.get(ep.owner_field)) if owner_present else ""
    tenant_value = str(data.get(tenant_field)) if tenant_present else ""
    # Response-derived text kept in evidence: masked and cut (RM-273 3e).
    shown_owner = bounded(owner_value, 80, self._scrub_for_emission)
    shown_tenant = bounded(tenant_value, 80, self._scrub_for_emission)
    owner_mismatch = bool(owner_present and expected_owner
                            and owner_value != expected_owner)
    tenant_mismatch = bool(
      tenant_present and expected_tenant and tenant_value != expected_tenant
    )
    if not owner_mismatch and not tenant_mismatch:
      compared = bool((owner_present and expected_owner)
                      or (tenant_present and expected_tenant))
      if not compared:
        self.emit_inconclusive(
          "PT-OAPI1-01", title, owasp, "no_comparable_expected_owner_or_tenant",
        )
        return "inconclusive"

    if owner_mismatch or tenant_mismatch:
      sensitive_fields = self._collect_sensitive_field_names(data)
      evidence = [
        f"endpoint={url}",
        "response_status=200",
        "content_type=application/json",
        f"owner_field={ep.owner_field}",
        f"owner_value={shown_owner}",
        f"expected_owner={expected_owner}",
        f"test_id={test_id}",
      ]
      if tenant_mismatch:
        evidence.append(f"tenant_field={tenant_field}")
        evidence.append(f"tenant_value={shown_tenant}")
        evidence.append(f"expected_tenant={expected_tenant}")
      if sensitive_fields:
        evidence.append("pii_fields=" + ",".join(sorted(sensitive_fields)))
      replay = [
        "Authenticate as the regular (low-privileged) user.",
        f"GET {url}",
        f"Observe the response carries {ep.owner_field}={shown_owner!r} "
        "even though the requester is not the owner.",
      ]
      self.emit_vulnerable(
        "PT-OAPI1-01", title, "MEDIUM", owasp, cwe, evidence,
        replay_steps=replay,
        response=resp,
        remediation=(
          "Enforce per-object authorization on the endpoint: verify that "
          "the requester owns the object (or shares its tenant) before "
          "returning it. A path/query parameter is not an authorization "
          "claim."
        ),
      )
      return "vulnerable"

    self.emit_clean(
      "PT-OAPI1-01", title, owasp,
      [f"endpoint={url}", "response_status=200",
       f"owner_field={ep.owner_field}",
       f"owner_value={shown_owner}",
       f"expected_owner={expected_owner}"],
    )
    return "clean"

  # ── PT-OAPI5-01 — BFLA: regular user reaches admin function ─────────

  def _test_bfla_regular_as_admin(self):
    if not self.scenario_enabled("PT-OAPI5-01"):
      return
    """For each ApiFunctionEndpoint with method == GET (read-only),
    GET it as the regular_session and expect ≥401/403.

    Vulnerable iff status < 400 (no auth gate). Mutating endpoints
    (method != GET) are deferred to PT-OAPI5-04 in Subphase 3.4 — they
    require the stateful contract + a configured revert plan.
    """
    api_security = self.target_config.api_security
    endpoints = api_security.function_endpoints
    if not endpoints:
      self.emit_inconclusive(
        "PT-OAPI5-01",
        "API function-level authorization bypass (regular as admin, read)",
        "API5:2023",
        "no_configured_function_endpoints",
      )
      return
    session = self.auth.regular_session
    if session is None:
      self.emit_inconclusive(
        "PT-OAPI5-01",
        "API function-level authorization bypass (regular as admin, read)",
        "API5:2023",
        "no_regular_session",
      )
      return

    found_any = self._run_function_endpoints(
      endpoints, session, "regular",
      scenario_id="PT-OAPI5-01",
      title="API function-level authorization bypass (regular as admin, read)",
    )
    if not found_any:
      self.emit_inconclusive(
        "PT-OAPI5-01",
        "API function-level authorization bypass (regular as admin, read)",
        "API5:2023",
        "no_evaluable_function_endpoints",
      )

  # ── PT-OAPI5-02 — BFLA: anonymous user reaches user function ────────

  def _test_bfla_anon_as_user(self):
    if not self.scenario_enabled("PT-OAPI5-02"):
      return
    """Anonymous (unauthenticated) GET against each function endpoint.

    Same mechanics as PT-OAPI5-01 but uses
    `auth.make_anonymous_session()` so caller cookies / Bearer headers
    are not present.
    """
    api_security = self.target_config.api_security
    endpoints = api_security.function_endpoints
    if not endpoints:
      self.emit_inconclusive(
        "PT-OAPI5-02",
        "API function-level authorization bypass (anonymous as user, read)",
        "API5:2023",
        "no_configured_function_endpoints",
      )
      return
    if not hasattr(self.auth, "make_anonymous_session"):
      self.emit_inconclusive(
        "PT-OAPI5-02",
        "API function-level authorization bypass (anonymous as user, read)",
        "API5:2023",
        "auth_manager_missing_anonymous_session",
      )
      return
    session = self.auth.make_anonymous_session()
    found_any = self._run_function_endpoints(
      endpoints, session, "anonymous",
      scenario_id="PT-OAPI5-02",
      title="API function-level authorization bypass (anonymous as user, read)",
    )
    try:
      session.close()
    except Exception:
      pass
    if not found_any:
      self.emit_inconclusive(
        "PT-OAPI5-02",
        "API function-level authorization bypass (anonymous as user, read)",
        "API5:2023",
        "no_evaluable_function_endpoints",
      )

  # ── Shared BFLA evaluator ────────────────────────────────────────────

  def _run_function_endpoints(self, endpoints, session, principal, *,
                                scenario_id, title):
    """Iterate function endpoints in read-only mode; emit per-endpoint
    finding. Returns True iff at least one endpoint yielded a definitive
    (vulnerable or clean) result."""
    cwe = ["CWE-285", "CWE-862"]
    owasp = "API5:2023"
    found_any = False

    for ep in endpoints:
      # Phase 2.3 covers read-only (method=GET) only. Mutating methods
      # are deferred to PT-OAPI5-03 / PT-OAPI5-04 (stateful, Phase 3.4).
      if (ep.method or "GET").upper() not in ("GET", "HEAD"):
        continue

      if not self.budget_available():
        self.emit_inconclusive(
          scenario_id, title, owasp, "budget_exhausted",
        )
        return found_any

      url = self.target_url + ep.path
      try:
        resp = session.get(url, timeout=10, allow_redirects=False)
      except requests.RequestException:
        continue

      status = resp.status_code
      # Auth gate working as intended.
      if status in (401, 403):
        self.emit_clean(
          scenario_id, title, owasp,
          [f"endpoint={url}", f"principal={principal}",
           f"response_status={status}",
           "marker=auth_gate_returned_4xx"],
        )
        found_any = True
        continue
      # Login redirect, or a 404 that the admin reached: also a denial.
      denial = self.exempt_denial(resp, url)
      if denial:
        self.emit_clean(
          scenario_id, title, owasp,
          [f"endpoint={url}", f"principal={principal}",
           f"response_status={status}",
           f"marker=denied_{denial}"],
        )
        found_any = True
        continue
      # Other 4xx/5xx — endpoint refused for other reasons; skip.
      if status >= 400:
        continue

      # 2xx/3xx without an auth-required marker = vulnerable.
      body_lower = (resp.text or "").lower()[:2000]
      marker = (ep.auth_required_marker or "").lower().strip()
      marker_present = bool(marker and marker in body_lower)
      if marker_present:
        self.emit_clean(
          scenario_id, title, owasp,
          [f"endpoint={url}", f"principal={principal}",
           f"response_status={status}",
           "marker=configured_auth_required_marker_present"],
        )
        found_any = True
        continue

      # A read, so confidentiality only: a regular user's needs a login
      # (PR:L, 6.5 MEDIUM), an anonymous one does not (7.5 HIGH).
      severity, vector = (
        ("HIGH", V.SENSITIVE_DATA_EXPOSED) if principal == "anonymous"
        else ("MEDIUM", V.DATA_EXPOSED_AUTHENTICATED)
      )
      evidence = [
        f"endpoint={url}", f"principal={principal}",
        f"response_status={status}",
        f"method={(ep.method or 'GET').upper()}",
        "marker_absent=true",
      ]
      replay = [
        f"Authenticate as the {principal} user (or none for anonymous).",
        f"GET {url}",
        "Observe a 2xx response — the endpoint did not enforce its "
        "intended authorization.",
      ]
      self.emit_vulnerable(
        scenario_id, title, severity, owasp, cwe, evidence,
        cvss_vector=vector,
        replay_steps=replay,
        remediation=(
          "Add the appropriate authorization decorator/middleware on the "
          "endpoint. For administrative functions verify that the caller "
          "has the required role; for user-only functions require an "
          "authenticated session. Returning 2xx to the wrong principal "
          "leaks data or exposes side effects."
        ),
        response=resp,
      )
      found_any = True

    return found_any

  # ── PT-OAPI5-03 — Method-override bypass (STATEFUL) ────────────────

  def _test_bfla_method_override(self):
    if not self.scenario_enabled("PT-OAPI5-03"):
      return
    title = "API method-override authorization bypass"
    owasp = "API5:2023"
    api_security = self.target_config.api_security
    if not api_security.function_endpoints:
      self.emit_inconclusive(
        "PT-OAPI5-03", title, owasp, "no_configured_function_endpoints",
      )
      return
    session = self.auth.regular_session
    if session is None:
      self.emit_inconclusive("PT-OAPI5-03", title, owasp, "no_regular_session")
      return

    for ep in api_security.function_endpoints:
      method = (ep.method or "GET").upper()
      if method == "GET":
        # Method-override target should be a method-restricted endpoint
        # — GET-only endpoints have nothing to override.
        continue
      if not ep.revert_path:
        self.emit_inconclusive(
          "PT-OAPI5-03", title, owasp, "no_revert_path_configured",
        )
        continue

      url = self.target_url + ep.path
      revert_url = self.target_url + ep.revert_path
      method_fn = getattr(session, method.lower(), session.post)
      evidence = [f"endpoint={url}",
                  "override_header=X-HTTP-Method-Override: GET"]

      def baseline(_ep=ep, _url=url):
        return {"method": method, "ep_path": _ep.path}

      def mutate(base, _ep=ep, _url=url, _method_fn=method_fn,
                 _evidence=evidence):
        # Plain request plus the override request: all or nothing.
        if not self.budget_available(2):
          raise RuntimeError("budget_exhausted")
        try:
          plain_resp = _method_fn(_url, timeout=10, allow_redirects=False,
                                      throttle_retry=False)
        except requests.RequestException:
          return self.MUTATION_ATTEMPTED_UNKNOWN
        base["plain_status"] = plain_resp.status_code
        _evidence.append(f"plain_status={plain_resp.status_code}")
        if self.response_reached(plain_resp):
          base["plain_mutating_method_allowed"] = True
          return True
        if not self.exempt_denial(plain_resp, _url):
          base["plain_mutating_method_unexpected_status"] = plain_resp.status_code
          return False

        try:
          resp = session.post(
            _url, headers={"X-HTTP-Method-Override": "GET"},
            timeout=10, allow_redirects=False,
          )
        except requests.RequestException:
          return self.MUTATION_ATTEMPTED_UNKNOWN
        base["override_status"] = resp.status_code
        _evidence.append(f"override_status={resp.status_code}")
        base["override_reached"] = self.response_reached(resp)
        return base["override_reached"]

      def verify(base):
        if base.get("plain_mutating_method_allowed"):
          return False
        return bool(base.get("override_reached"))

      def revert(base, _revert_url=revert_url, _ep=ep):
        return self._revert_function_endpoint(session, _revert_url, _ep)

      def mutation_unverified_reason(base, rollback_status):
        if base.get("plain_mutating_method_allowed"):
          if rollback_status == "revert_failed":
            return "plain_mutating_method_allowed_revert_failed"
          return "plain_mutating_method_allowed"
        return ""

      def no_mutation_reason(base):
        status = base.get("plain_mutating_method_unexpected_status")
        if status is not None:
          return f"plain_mutating_method_status_{status}"
        return ""

      self.run_stateful(
        "PT-OAPI5-03",
        baseline_fn=baseline,
        mutate_fn=mutate,
        verify_fn=verify,
        revert_fn=revert,
        finding_kwargs={
          "title": title, "owasp": owasp, "severity": "HIGH",
          "cwe": ["CWE-285", "CWE-862"],
          "evidence": evidence,
          "remediation": (
            "Disable HTTP method override entirely or restrict it to "
            "internal services. Authorization must be enforced on the "
            "effective method used."
          ),
        },
        mutation_unverified_reason_fn=mutation_unverified_reason,
        no_mutation_reason_fn=no_mutation_reason,
      )

  # ── PT-OAPI5-04 — Regular user reaches admin function (MUTATING) ───

  def _test_bfla_regular_as_admin_mutating(self):
    if not self.scenario_enabled("PT-OAPI5-04"):
      return
    title = "API function-level authorization bypass (regular as admin, mutating)"
    owasp = "API5:2023"
    api_security = self.target_config.api_security
    if not api_security.function_endpoints:
      self.emit_inconclusive(
        "PT-OAPI5-04", title, owasp, "no_configured_function_endpoints",
      )
      return
    session = self.auth.regular_session
    if session is None:
      self.emit_inconclusive("PT-OAPI5-04", title, owasp, "no_regular_session")
      return

    for ep in api_security.function_endpoints:
      method = (ep.method or "GET").upper()
      if method == "GET":
        continue
      if not ep.revert_path:
        self.emit_inconclusive(
          "PT-OAPI5-04", title, owasp, "no_revert_path_configured",
        )
        continue

      url = self.target_url + ep.path
      revert_url = self.target_url + ep.revert_path
      method_fn = getattr(session, method.lower(), session.post)

      def baseline(_ep=ep):
        return {"method": method, "ep_path": _ep.path}

      def mutate(base, _url=url, _method_fn=method_fn):
        if not self.budget_available():
          raise RuntimeError("budget_exhausted")
        try:
          resp = _method_fn(_url, timeout=10, throttle_retry=False)
        except requests.RequestException:
          return self.MUTATION_ATTEMPTED_UNKNOWN
        base["mutate_status"] = resp.status_code
        base["mutate_reached"] = self.response_reached(resp)
        return base["mutate_reached"]

      def verify(base):
        return bool(base.get("mutate_reached"))

      def revert(base, _revert_url=revert_url, _ep=ep):
        return self._revert_function_endpoint(session, _revert_url, _ep)

      self.run_stateful(
        "PT-OAPI5-04",
        baseline_fn=baseline,
        mutate_fn=mutate,
        verify_fn=verify,
        revert_fn=revert,
        finding_kwargs={
          "title": title, "owasp": owasp, "severity": "HIGH",
          "cwe": ["CWE-285", "CWE-862"],
          "evidence": [f"endpoint={url}", f"method={method}",
                       "principal=regular"],
          "remediation": (
            "Verify the caller's role on every mutating endpoint. The "
            "URL alone is not an authorization claim — admin actions "
            "must check the session/JWT role on the server."
          ),
        },
      )

  def _revert_function_endpoint(self, session, revert_url, ep) -> bool:
    try:
      resp = session.post(revert_url, json=ep.revert_body or {}, timeout=10,
                          budget_exempt=True)
    except requests.RequestException:
      return False
    return resp.status_code < 400

  @staticmethod
  def _collect_sensitive_field_names(payload):
    """Return the subset of top-level keys in ``payload`` whose names
    match a PII pattern. Values are never inspected."""
    found = set()
    for key in (payload.keys() if isinstance(payload, dict) else ()):
      if not isinstance(key, str):
        continue
      for pat in _BOLA_PII_FIELD_PATTERNS:
        if pat.search(key):
          found.add(key)
          break
    return found
