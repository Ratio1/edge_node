"""API authentication probes — OWASP API2 (Broken Authentication)."""

import base64
import hashlib
import hmac
import json

import requests

from .base import ProbeBase


def _b64url(data: bytes) -> str:
  return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
  pad = "=" * (-len(s) % 4)
  return base64.urlsafe_b64decode(s + pad)


def _forge_jwt(header: dict, payload: dict, secret: str | None = None) -> str:
  h = _b64url(json.dumps(header, separators=(",", ":")).encode())
  p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
  signing_input = f"{h}.{p}".encode()
  if header.get("alg") == "none":
    return f"{h}.{p}."
  if header.get("alg") == "HS256" and secret is not None:
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"
  return f"{h}.{p}."


def _decode_jwt_payload(token: str) -> dict | None:
  try:
    parts = token.split(".")
    if len(parts) < 2:
      return None
    return json.loads(_b64url_decode(parts[1]))
  except Exception:
    return None


class ApiAuthProbes(ProbeBase):
  """OWASP API2 (Broken Authentication) graybox probes.

  Scenarios:
    PT-OAPI2-01 — JWT missing-signature (alg=none) accepted.
    PT-OAPI2-02 — JWT signed with weak HMAC secret.
    PT-OAPI2-03 — Token not invalidated on logout (stateful, re-auth revert).
  """

  requires_auth = True
  requires_regular_session = False
  is_stateful = False
  probe_key = "_graybox_api_auth"

  def run(self):
    api_security = getattr(self.target_config, "api_security", None)
    if api_security is None:
      return self.findings
    return self.run_runtime_scenarios(self.probe_key)

  # ── helpers ────────────────────────────────────────────────────────

  def _obtain_token(self, *, rollback: bool = False):
    """Return (token, raw_payload) from token_path or configured bearer session."""
    tok = self.target_config.api_security.token_endpoints
    session = self.auth.primary_session
    if session is None:
      return None, None
    if not tok.token_path:
      token = self._configured_session_bearer_token(session)
      return (token, {"source": "configured_bearer_token"}) if token else (None, None)
    url = self.target_url + tok.token_path
    method = (getattr(tok, "token_request_method", "POST") or "POST").upper()
    body = dict(getattr(tok, "token_request_body", {}) or {})
    if self.credential_attempts == "auth_only":
      # RM-164: the supplied issuer's authentication, at most once per scan per worker and by POST only.
      cached = getattr(self, "_issued_token", None)
      if cached is not None or method != "POST":
        return cached or (None, None)
      self._issued_token = (None, None)
    try:
      req = getattr(session, method.lower(), session.post)
      # A rollback re-issues the token even on an exhausted budget.
      extra = {"budget_exempt": True} if rollback else {}
      with self.issuer_login(tok.token_path):
        if method in ("GET", "DELETE"):
          resp = req(url, params=body, timeout=10, **extra)
        else:
          resp = req(url, json=body if body else None, timeout=10, **extra)
    except requests.RequestException:
      return None, None
    if resp.status_code >= 400:
      return None, None
    try:
      data = resp.json()
    except (ValueError, requests.exceptions.JSONDecodeError):
      return None, None
    field = (getattr(tok, "token_response_field", "") or "").strip()
    token = data.get(field) if field else None
    token = token or data.get("token") or data.get("access_token") or data.get("jwt") or ""
    if self.credential_attempts == "auth_only":
      self._issued_token = (token, data)
    return token, data

  def _auth_descriptor(self):
    api_security = getattr(self.target_config, "api_security", None)
    auth = getattr(api_security, "auth", None) if api_security is not None else None
    if auth is None:
      from ..models.target_config import AuthDescriptor
      return AuthDescriptor()
    return auth

  def _configured_session_bearer_token(self, session) -> str:
    auth = self._auth_descriptor()
    header_name = getattr(auth, "bearer_token_header_name", "Authorization") or "Authorization"
    raw = ""
    try:
      raw = (session.headers or {}).get(header_name, "") or ""
    except Exception:
      raw = ""
    scheme = getattr(auth, "bearer_scheme", "Bearer") or ""
    if scheme and raw.lower().startswith((scheme + " ").lower()):
      raw = raw[len(scheme):].strip()
    return raw if raw.count(".") == 2 else ""

  def _auth_headers_for_token(self, token: str) -> dict:
    auth = self._auth_descriptor()
    header_name = getattr(auth, "bearer_token_header_name", "Authorization") or "Authorization"
    scheme = getattr(auth, "bearer_scheme", "Bearer") or "Bearer"
    value = f"{scheme} {token}".strip() if scheme else token
    return {header_name: value}

  # ── PT-OAPI2-01 — alg=none ────────────────────────────────────────

  def _test_jwt_alg_none(self):
    if not self.scenario_enabled("PT-OAPI2-01"):
      return
    title = "API JWT missing-signature accepted (alg=none)"
    owasp = "API2:2023"
    tok = self.target_config.api_security.token_endpoints
    if not tok.protected_path:
      self.emit_inconclusive(
        "PT-OAPI2-01", title, owasp, "no_protected_path_configured",
      )
      return
    real_token, _ = self._obtain_token()
    if not real_token:
      self.emit_inconclusive(
        "PT-OAPI2-01", title, owasp, "token_issuance_failed",
      )
      return
    original_payload = _decode_jwt_payload(real_token) or {}
    forged_payload = dict(original_payload)
    forged_payload["is_admin"] = True
    forged = _forge_jwt({"alg": "none", "typ": "JWT"}, forged_payload)

    url = self.target_url + tok.protected_path
    if not self.budget_available(2):
      self.emit_inconclusive("PT-OAPI2-01", title, owasp, "budget_exhausted")
      return
    session = self.auth.make_anonymous_session()
    try:
      # Baseline: the real token must reach the protected path first, else a
      # denial of the forged token proves nothing.
      baseline = session.get(
        url, headers=self._auth_headers_for_token(real_token),
        timeout=10,
        allow_redirects=False,
      )
      if not self.response_reached(baseline):
        self.emit_endpoint_denied("PT-OAPI2-01")
        return
      resp = session.get(
        url, headers=self._auth_headers_for_token(forged),
        timeout=10,
        allow_redirects=False,
      )
    except requests.RequestException:
      self.emit_inconclusive(
        "PT-OAPI2-01", title, owasp, "protected_path_transport_error",
      )
      return
    finally:
      session.close()

    if self.response_reached(resp):
      self.emit_vulnerable(
        "PT-OAPI2-01", title,
        "CRITICAL", owasp, ["CWE-347", "CWE-327"],
        [f"token_path={tok.token_path}",
         f"protected_path={tok.protected_path}",
         "forged_alg=none",
         f"forged_claim=is_admin",
         f"server_returned_status={resp.status_code}"],
        remediation=(
          "Reject JWTs with alg=none unconditionally. Verify the signing "
          "algorithm against an explicit allowlist before signature "
          "verification."
        ),
        response=resp,
      )
    else:
      self.emit_clean(
        "PT-OAPI2-01", title, owasp,
        [f"forged_alg=none", f"server_returned_status={resp.status_code}"],
      )

  # ── PT-OAPI2-02 — weak HMAC secret ───────────────────────────────

  def _test_jwt_weak_hmac(self):
    if not self.scenario_enabled("PT-OAPI2-02"):
      return
    title = "API JWT signed with weak HMAC secret"
    owasp = "API2:2023"
    tok = self.target_config.api_security.token_endpoints
    if not tok.protected_path:
      self.emit_inconclusive(
        "PT-OAPI2-02", title, owasp, "no_protected_path_configured",
      )
      return
    real_token, _ = self._obtain_token()
    if not real_token:
      self.emit_inconclusive(
        "PT-OAPI2-02", title, owasp, "token_issuance_failed",
      )
      return
    parts = real_token.split(".")
    if len(parts) != 3:
      self.emit_inconclusive(
        "PT-OAPI2-02", title, owasp, "token_not_jwt_shape",
      )
      return
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
      sig = _b64url_decode(sig_b64)
    except Exception:
      self.emit_inconclusive(
        "PT-OAPI2-02", title, owasp, "token_signature_not_base64",
      )
      return

    candidates = list(
      self.target_config.api_security.token_endpoints.weak_secret_candidates
    )
    for secret in candidates:
      if not secret:
        continue
      try:
        expected = hmac.new(secret.encode(), signing_input,
                              hashlib.sha256).digest()
      except Exception:
        continue
      if hmac.compare_digest(expected, sig):
        self.emit_vulnerable(
          "PT-OAPI2-02", title,
          "HIGH", owasp, ["CWE-327", "CWE-521"],
          [f"weak_secret_was=<redacted:len={len(secret)}>",
           f"token_len={len(real_token)}",
           "verification=local_HS256_compare"],
          remediation=(
            "Rotate the JWT signing secret to a high-entropy value (≥32 "
            "random bytes). Store the secret in a secret manager, not in "
            "source / env defaults / framework boilerplate."
          ),
        )
        return
    self.emit_clean(
      "PT-OAPI2-02", title, owasp,
      [f"candidates_tested={len(candidates)}",
       f"token_len={len(real_token)}"],
    )

  # ── PT-OAPI2-03 — Logout doesn't invalidate (STATEFUL) ───────────

  def _test_token_logout_invalidation(self):
    if not self.scenario_enabled("PT-OAPI2-03"):
      return
    title = "API token not invalidated on logout"
    owasp = "API2:2023"
    tok = self.target_config.api_security.token_endpoints
    if not tok.protected_path:
      self.emit_inconclusive(
        "PT-OAPI2-03", title, owasp, "no_protected_path_configured",
      )
      return
    if not tok.logout_path:
      self.emit_inconclusive(
        "PT-OAPI2-03", title, owasp, "no_logout_path_configured",
      )
      return
    if not tok.token_path:
      self.emit_inconclusive(
        "PT-OAPI2-03", title, owasp, "disposable_logout_token_required",
      )
      return

    real_token = [None]
    no_mutation_reason = [""]

    def baseline():
      t, _ = self._obtain_token()
      real_token[0] = t
      if not t:
        raise RuntimeError("token_issuance_failed")
      return t

    def mutate(base):
      if not self.budget_available():
        no_mutation_reason[0] = "budget_exhausted"
        return False
      url = self.target_url + tok.logout_path
      session = self.auth.make_anonymous_session()
      try:
        resp = session.post(
          url, headers=self._auth_headers_for_token(base),
          timeout=10, allow_redirects=False,
        )
      except requests.RequestException:
        return self.MUTATION_ATTEMPTED_UNKNOWN
      finally:
        session.close()
      accepted = resp.status_code < 400
      if not accepted:
        no_mutation_reason[0] = f"logout_status={resp.status_code}"
      return accepted

    def verify(base):
      url = self.target_url + tok.protected_path
      session = self.auth.make_anonymous_session()
      try:
        resp = session.get(
          url, headers=self._auth_headers_for_token(base),
          timeout=10, allow_redirects=False,
        )
      except requests.RequestException as exc:
        raise RuntimeError("protected_path_transport_error") from exc
      finally:
        session.close()
      # Vulnerable iff protected path STILL accepts the supposedly-revoked token.
      return resp.status_code < 400

    def revert(base):
      fresh_token, _ = self._obtain_token(rollback=True)
      return bool(fresh_token)

    self.run_stateful(
      "PT-OAPI2-03",
      baseline_fn=baseline,
      mutate_fn=mutate,
      verify_fn=verify,
      revert_fn=revert,
      no_mutation_reason_fn=lambda base: (
        no_mutation_reason[0] or "logout_request_not_accepted"
      ),
      clean_when_verify_false=True,
      finding_kwargs={
        "title": title, "owasp": owasp, "severity": "MEDIUM",
        "cwe": ["CWE-613"],
        "evidence": [f"token_path={tok.token_path}",
                     f"logout_path={tok.logout_path}",
                     f"protected_path={tok.protected_path}"],
        "replay_steps": [
          "POST to token_path and capture the issued bearer token.",
          "POST to logout_path with that token.",
          "GET protected_path with the same token after logout.",
          "Observe the protected path still returns 2xx — the token "
          "was not invalidated.",
        ],
        "remediation": (
          "Track issued JWTs server-side (e.g., a revocation list keyed "
          "on `jti`) and reject revoked tokens on every request. "
          "Pure-stateless JWTs cannot enforce logout."
        ),
      },
    )
