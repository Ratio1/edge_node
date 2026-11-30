"""Scoped graybox HTTP client.

Centralizes host/path scope checks for runtime graybox traffic while
keeping the existing probe-facing ``requests.Session`` shape.
"""

from __future__ import annotations

import contextlib
import posixpath
import time
from collections.abc import Mapping
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, urlencode, unquote, urljoin, urlsplit, urlunsplit

import requests

from ..constants import (
  GRAYBOX_ANON_ACTION_KEYS,
  GRAYBOX_ANON_ACTION_PATTERNS,
  GRAYBOX_ANON_DEFAULT_CAP,
  GRAYBOX_ANON_METHODS,
  GRAYBOX_BACKOFF_DEADLINE,
  GRAYBOX_HTTP_TIMEOUT,
  GRAYBOX_RETRY_AFTER_MAX,
  GRAYBOX_RETRY_MAX,
)
from .budget import RequestBudgetExhausted, RequestRefused

_RETRYABLE_METHODS = ("GET", "HEAD", "OPTIONS")


def _retry_after_seconds(value):
  """Seconds from a Retry-After header (delta-seconds or HTTP-date); None when absent or invalid."""
  text = str(value or "").strip()
  if not text:
    return None
  try:
    seconds = float(text)
  except ValueError:
    try:
      date = parsedate_to_datetime(text)
      if date.tzinfo is None:  # "-0000" means UTC, not local time
        date = date.replace(tzinfo=timezone.utc)
      seconds = date.timestamp() - time.time()
    except (TypeError, ValueError, IndexError, OverflowError):
      return None
  return seconds if seconds >= 0 else None  # negative or NaN: invalid


class AnonymousRefused(RequestRefused):
  """Refused before sending under auth_mode `none`; `reason` is method_not_allowed,
  body_not_allowed, action_pattern or query_not_allowed."""

  def __init__(self, reason):
    self.reason = reason
    super().__init__(reason)


class GrayboxScopeError(requests.RequestException):
  """Raised before any outbound request when scope validation fails."""


def _decode_repeated(value: str, rounds: int = 3) -> str:
  current = value
  for _ in range(rounds):
    decoded = unquote(current)
    if decoded == current:
      break
    current = decoded
  return current


def _normalize_path(path: str) -> str:
  raw = str(path or "").strip()
  if not raw:
    return ""
  decoded = _decode_repeated(raw)
  parsed = urlsplit(decoded)
  path = parsed.path if parsed.scheme or parsed.netloc else decoded.split("?", 1)[0]
  if not path.startswith("/"):
    path = "/" + path
  parts = [part for part in path.split("/") if part]
  if any(part == ".." for part in parts):
    raise GrayboxScopeError(f"path traversal is outside graybox scope: {raw}")
  normalized = posixpath.normpath(path)
  if normalized == ".":
    normalized = "/"
  if path.endswith("/") and not normalized.endswith("/"):
    normalized += "/"
  return normalized if normalized.startswith("/") else "/" + normalized


def _login_key(path: str) -> str:
  """RM-164: a path compared to `login_path`: normalized, `;params` cut from each segment, lower case."""
  path = "/".join(part.split(";", 1)[0] for part in _normalize_path(path).split("/"))
  return path.rstrip("/").lower() or "/"


def _dial_host(hostname):
  """RM-273 G: `hostname` as requests dials it: a non-ASCII name IDNA (UTS46) encoded, as `PreparedRequest` does."""
  if not hostname or hostname.isascii():
    return hostname
  import idna
  try:
    return idna.encode(hostname, uts46=True).decode("ascii")
  except idna.IDNAError as exc:
    raise GrayboxScopeError("graybox host is not a valid IDNA name") from exc


def _split_target(target_url: str):
  parsed = urlsplit(target_url)
  scheme = parsed.scheme or "http"
  hostname = _dial_host((parsed.hostname or "").lower())  # RM-273 G: a prepared URL carries the IDNA form
  port = parsed.port or (443 if scheme == "https" else 80)
  return parsed, scheme, hostname, port


def normalize_request_url(target_url: str, url_or_path: str) -> str:
  target, scheme, hostname, port = _split_target(target_url)
  raw = str(url_or_path or "").strip()
  parsed = urlsplit(raw)
  if parsed.scheme or parsed.netloc:
    req_scheme = parsed.scheme or scheme
    req_host = _dial_host((parsed.hostname or "").lower())
    req_port = parsed.port or (443 if req_scheme == "https" else 80)
    if req_host != hostname or req_port != port or req_scheme != scheme:
      raise GrayboxScopeError(f"cross-origin graybox request blocked: {raw}")
    path = _normalize_path(parsed.path or "/")
    return urlunsplit((scheme, target.netloc, path, parsed.query, ""))
  # Relative reference: resolve against the target's *base path*, not the
  # origin. `_normalize_path` prepends "/" and so discarded any base path, which
  # meant a link found under `https://host/app` was requested at
  # `https://host/...`. Measured across a base-path x link-type matrix, 10 of 24
  # combinations disagreed with what `discovery.py` produces for the same link
  # via `urljoin`, and every divergent case was a target carrying a base path.
  # Those requests 404, so the probe reports "not vulnerable" for an endpoint it
  # never reached — silent false negatives, invisible whenever the scan target
  # is a bare host, which is why this survived.
  relative = parsed.path or ""
  # *Encoded* traversal only. A literal `..` is ordinary relative-reference
  # resolution (RFC 3986 §5.2): `urljoin` consumes it, clamps at the origin root,
  # and cannot change the netloc — and the netloc check is what actually enforces
  # scope. Rejecting it turned `../users` into a `GrayboxScopeError`, so the
  # probe reported "not vulnerable" for an endpoint it had refused to request:
  # exactly the silent false negative the base-path fix above exists to remove,
  # and `discovery.py` produces such links routinely.
  #
  # What stays blocked is traversal that survives `urljoin` untouched — `%2e%2e`,
  # `..%2f` — because those reach the server as a literal payload for it to
  # decode, and following a discovered link never needs them.
  decoded = _decode_repeated(relative)
  if decoded != relative and any(part == ".." for part in decoded.split("/")):
    raise GrayboxScopeError(f"encoded path traversal is outside graybox scope: {raw}")
  base_path = target.path or "/"
  if not base_path.endswith("/"):
    base_path += "/"
  path = _normalize_path(urljoin(base_path, relative) or "/")
  return urlunsplit((scheme, target.netloc, path, parsed.query, ""))


def path_in_scope(path: str, scope: str) -> bool:
  path = _normalize_path(path)
  scope = _normalize_path(scope)
  if not scope or scope == "/":
    return True
  if path == scope.rstrip("/"):
    return True
  prefix = scope if scope.endswith("/") else scope + "/"
  return path.startswith(prefix)


def _with_history(response, history):
  """Attach the redirect chain we resolved by hand to the response we return.

  `requests` populates `history` only for redirects it followed itself, and this
  client follows them one `allow_redirects=False` hop at a time so each one is
  re-validated against scope. Without this the attribute is permanently empty
  and every caller that reads it concludes no redirect happened.
  """
  if response is not None:
    try:
      response.history = list(history)
    except AttributeError:
      # A stub response that refuses attribute assignment still gets a correct
      # status and body; the chain is a best-effort annotation, not a contract
      # this client can enforce on an arbitrary object.
      pass
  return response


def path_scopes_from_allowlist(target_url: str, entries) -> list[str]:
  scopes = []
  _target, scheme, hostname, port = _split_target(target_url)
  for entry in entries or []:
    raw = str(entry or "").strip()
    if not raw:
      continue
    parsed = urlsplit(raw)
    if parsed.scheme or parsed.netloc:
      req_scheme = parsed.scheme or scheme
      try:
        req_host = _dial_host((parsed.hostname or "").lower())
      except GrayboxScopeError:
        continue  # an entry with an invalid IDN host matches nothing; it must not break every launch
      req_port = parsed.port or (443 if req_scheme == "https" else 80)
      if req_scheme == scheme and req_host == hostname and req_port == port and parsed.path:
        scopes.append(_normalize_path(parsed.path))
      continue
    if raw.startswith("/"):
      scopes.append(_normalize_path(raw))
  deduped = []
  for scope in scopes:
    if scope not in deduped:
      deduped.append(scope)
  return deduped


def _append_path(paths, value):
  value = str(value or "").strip()
  if value:
    paths.append(value)


def collect_target_config_paths(config: dict) -> list[str]:
  """Collect known request paths from canonical GrayboxTargetConfig dict."""
  if not isinstance(config, dict):
    return []
  paths = []
  for key in (
    "login_path", "logout_path", "password_reset_path",
    "password_reset_confirm_path",
  ):
    _append_path(paths, config.get(key))

  access = config.get("access_control") or {}
  for item in access.get("idor_endpoints") or []:
    _append_path(paths, item.get("path") if isinstance(item, dict) else "")
  for item in access.get("admin_endpoints") or []:
    _append_path(paths, item.get("path") if isinstance(item, dict) else "")

  misconfig = config.get("misconfig") or {}
  for path in misconfig.get("debug_paths") or []:
    _append_path(paths, path)
  jwt_cfg = misconfig.get("jwt_endpoints") or {}
  _append_path(paths, jwt_cfg.get("token_path"))
  _append_path(paths, jwt_cfg.get("protected_path"))

  injection = config.get("injection") or {}
  for section in (
    "ssrf_endpoints", "xss_endpoints", "ssti_endpoints",
    "cmd_endpoints", "header_endpoints", "json_type_endpoints",
  ):
    for item in injection.get(section) or []:
      _append_path(paths, item.get("path") if isinstance(item, dict) else "")

  business = config.get("business_logic") or {}
  for section in ("workflow_endpoints", "record_endpoints"):
    for item in business.get(section) or []:
      _append_path(paths, item.get("path") if isinstance(item, dict) else "")

  api = config.get("api_security") or {}
  for section in (
    "object_endpoints", "property_endpoints", "function_endpoints",
    "resource_endpoints",
  ):
    for item in api.get(section) or []:
      if not isinstance(item, dict):
        continue
      _append_path(paths, item.get("path"))
      _append_path(paths, item.get("revert_path"))
  for flow in api.get("business_flows") or []:
    if not isinstance(flow, dict):
      continue
    _append_path(paths, flow.get("path"))
    _append_path(paths, flow.get("verify_path"))
    _append_path(paths, flow.get("revert_path"))
  token = api.get("token_endpoints") or {}
  _append_path(paths, token.get("token_path"))
  _append_path(paths, token.get("protected_path"))
  _append_path(paths, token.get("logout_path"))
  auth = api.get("auth") or {}
  _append_path(paths, auth.get("authenticated_probe_path"))
  _append_path(paths, auth.get("api_logout_path"))
  inventory = api.get("inventory_paths") or {}
  for path in inventory.get("openapi_candidates") or []:
    _append_path(paths, path)
  for path in inventory.get("version_sibling_candidates") or []:
    _append_path(paths, path)
  for path in inventory.get("deprecated_paths") or []:
    _append_path(paths, path)
  _append_path(paths, inventory.get("canonical_probe_path"))
  for path in api.get("debug_path_candidates") or []:
    _append_path(paths, path)

  return paths


def validate_target_config_paths(target_url: str, target_config: dict, allowlist) -> list[str]:
  try:
    scopes = path_scopes_from_allowlist(target_url, allowlist)
  except GrayboxScopeError as exc:  # an invalid IDN target host: a launch error, not an exception
    return [str(exc)]
  if not scopes:
    return []
  errors = []
  for raw_path in collect_target_config_paths(target_config):
    try:
      url = normalize_request_url(target_url, raw_path)
      path = urlsplit(url).path
    except GrayboxScopeError as exc:
      errors.append(str(exc))
      continue
    if not any(path_in_scope(path, scope) for scope in scopes):
      errors.append(f"configured path {raw_path!r} is outside authorized scope {scopes}")
  return errors


class _ScopedAdapter(requests.adapters.BaseAdapter):
  """Check the prepared URL and Host at the final boundary, including auth retries."""

  def __init__(self, adapter, client):
    self._adapter = adapter
    self._client = client

  def send(self, request, **kwargs):
    from ..worker.transport_guard import pin_connects
    self._client._validate_bound_url(request.url)
    self._client._validate_bound_headers(request.headers)
    # RM-273 G: `request.url` is prepared (IDNA host), the name urllib3 dials. Inside `_request`'s pin the check
    # reuses the approved addresses (one lookup per hop); a raw send or an auth-hook resend is pinned here.
    _url, pin = self._client._check_url(request.url, kwargs.get("timeout"))
    # Not charged: an auth object or hook that resends here bypasses `_admit`. No caller
    # supplies one today; RM-273 P4.4 (Digest/NTLM) must charge here.
    with pin_connects(pin):
      response = self._adapter.send(request, **kwargs)
    # Requests auth hooks can retry through response.connection.send directly.
    response.connection = self
    return response

  def close(self):
    self._adapter.close()


class ScopedSession:
  """Small proxy that preserves the ``requests.Session`` API used by probes."""

  def __init__(self, session, client: "GrayboxHttpClient"):
    object.__setattr__(self, "_session", session)
    object.__setattr__(self, "_client", client)

  def __getattr__(self, name):
    # RM-273 G: an unbound client that checks private targets guards its transport too.
    guarded = self._client._bound_target is not None or not self._client._allow_private_targets
    if guarded and name in {"get_adapter", "adapters", "resolve_redirects"}:
      raise GrayboxScopeError("guarded graybox sessions do not expose raw transport")
    return getattr(self._session, name)

  def __setattr__(self, name, value):
    if name in {"_session", "_client"}:
      object.__setattr__(self, name, value)
    else:
      setattr(self._session, name, value)

  def __enter__(self):
    return self  # RM-273 G: never the raw session, or a `with` block would skip the check and the pin

  def __exit__(self, *args):
    self.close()

  def request(self, method, url, **kwargs):
    return self._client.request(self._session, method, url, **kwargs)

  def send(self, request, **kwargs):
    if self._client._bound_target is not None:
      raise GrayboxScopeError("bound graybox sessions require the scoped request interface")
    self._client._guard_transport(self._session)  # RM-273 G: a raw send is checked and pinned too
    return self._session.send(request, **kwargs)

  def get(self, url, **kwargs):
    return self.request("GET", url, **kwargs)

  def post(self, url, **kwargs):
    return self.request("POST", url, **kwargs)

  def put(self, url, **kwargs):
    return self.request("PUT", url, **kwargs)

  def patch(self, url, **kwargs):
    return self.request("PATCH", url, **kwargs)

  def delete(self, url, **kwargs):
    return self.request("DELETE", url, **kwargs)

  def head(self, url, **kwargs):
    return self.request("HEAD", url, **kwargs)

  def options(self, url, **kwargs):
    return self.request("OPTIONS", url, **kwargs)

  def close(self):
    return self._session.close()


class GrayboxHttpClient:
  """Runtime host/path scope guard for graybox HTTP traffic."""

  def __init__(
    self,
    target_url: str,
    *,
    allowlist=None,
    target_config=None,
    gateway_api_key="",
    gateway_bearer_token="",
    gateway_bearer_refresh_token="",
    request_budget=None,
    safety=None,
    execution_binding=None,
    allow_private_targets=False,
    auth_mode="required",
    credential_attempts="allowed",
  ):
    if auth_mode not in ("required", "none"):
      raise ValueError(f"unknown auth_mode: {auth_mode!r}")
    # RM-164: under effective `auth_only` a request with a body to `login_path` is refused unless the
    # principal-login marker is set (only the supplied principals' own login sets it).
    self.credential_attempts = credential_attempts
    self._principal_login = False
    self._base_path = urlsplit(target_url).path.rstrip("/")
    self.use_login_path(getattr(target_config, "login_path", "") if target_config is not None else "")
    # `none`: read-only anonymous rules and capped reads in `request` (RM-273 Phase 3c).
    self.auth_mode = auth_mode
    self._row = {"scenario_id": "", "cap": GRAYBOX_ANON_DEFAULT_CAP, "allow_query": False}
    self._record = {"refusals": [], "cuts": [], "crawl_refused": 0}
    # Imported lazily: asset validation itself uses this module's path helper.
    from ..tenancy.execution import binding_value
    binding = binding_value(execution_binding)
    self._bound_target = None
    if binding is not None:
      target = binding.to_dict()["asset_target"]
      if target["kind"] != "webapp":
        raise GrayboxScopeError("graybox requires a webapp execution target")
      self._bound_target = (target["url"], target["allowedPathPrefix"])
    # The shared per-scan RequestBudget, charged here for every hop actually
    # issued (see `_admit`). Optional: legacy callers and tests construct the
    # client without one and are unaffected.
    self._request_budget = request_budget
    self._safety = safety
    # RM-273 P2: session recovery hook (see `set_session_recovery`); `_recovering` keeps the
    # liveness and login requests the hook itself sends from recursing into it.
    self._recover = None
    self._recovering = False
    # RM-273 (D30): the worker passes the engagement's flag; without it private targets are refused.
    self._allow_private_targets = allow_private_targets
    self.target_url = target_url.rstrip("/")
    self.scopes = path_scopes_from_allowlist(target_url, allowlist)
    discovery = getattr(target_config, "discovery", None)
    scope_prefix = getattr(discovery, "scope_prefix", "") if discovery else ""
    if scope_prefix and not self.scopes:
      self.scopes = [_normalize_path(scope_prefix)]
    self._protected_headers, self._protected_params = self._build_gateway_auth(
      target_config,
      gateway_api_key=gateway_api_key,
      gateway_bearer_token=gateway_bearer_token,
      gateway_bearer_refresh_token=gateway_bearer_refresh_token,
    )

  @staticmethod
  def _value(source, key, default=None):
    if isinstance(source, dict):
      return source.get(key, default)
    return getattr(source, key, default)

  @classmethod
  def _gateway_auth_descriptor(cls, target_config):
    api_security = cls._value(target_config, "api_security")
    if api_security is None:
      return None
    return cls._value(api_security, "gateway_auth")

  @classmethod
  def _build_gateway_auth(
    cls,
    target_config,
    *,
    gateway_api_key="",
    gateway_bearer_token="",
    gateway_bearer_refresh_token="",
  ):
    gateway_auth = cls._gateway_auth_descriptor(target_config)
    if gateway_auth is None:
      return {}, {}
    auth_type = cls._value(gateway_auth, "auth_type", "") or ""
    if auth_type == "bearer" and gateway_bearer_token:
      scheme = cls._value(gateway_auth, "bearer_scheme", "Bearer") or ""
      header_name = cls._value(
        gateway_auth, "bearer_token_header_name", "Authorization",
      ) or "Authorization"
      value = f"{scheme} {gateway_bearer_token}".strip() if scheme else gateway_bearer_token
      return {header_name: value}, {}
    if auth_type == "api_key" and gateway_api_key:
      location = cls._value(gateway_auth, "api_key_location", "header") or "header"
      if location == "query":
        param_name = cls._value(gateway_auth, "api_key_query_param", "api_key") or "api_key"
        return {}, {param_name: gateway_api_key}
      header_name = cls._value(gateway_auth, "api_key_header_name", "X-Gateway-Key") or "X-Gateway-Key"
      return {header_name: gateway_api_key}, {}
    return {}, {}

  @staticmethod
  def _coerce_mapping(value):
    if not value:
      return {}
    if isinstance(value, Mapping):
      return dict(value)
    try:
      return dict(value)
    except (TypeError, ValueError):
      return {}

  @staticmethod
  def _set_protected_value(container, key, value):
    normalized = str(key or "").strip().lower()
    if normalized:
      for existing in list(container.keys()):
        if str(existing or "").strip().lower() == normalized:
          container.pop(existing, None)
    container[key] = value

  def _with_protected_gateway_auth(self, kwargs):
    if not self._protected_headers and not self._protected_params:
      return kwargs
    merged = dict(kwargs)
    if self._protected_headers:
      headers = self._coerce_mapping(merged.get("headers"))
      for key, value in self._protected_headers.items():
        self._set_protected_value(headers, key, value)
      merged["headers"] = headers
    if self._protected_params:
      params = self._coerce_mapping(merged.get("params"))
      for key, value in self._protected_params.items():
        self._set_protected_value(params, key, value)
      merged["params"] = params
    return merged

  @staticmethod
  def _without_protected_query_values(url: str, protected_params: Mapping) -> str:
    if not protected_params:
      return url
    parsed = urlsplit(url)
    if not parsed.query:
      return url
    protected_names = {
      str(key or "").strip().lower()
      for key in protected_params.keys()
      if str(key or "").strip()
    }
    if not protected_names:
      return url
    query_items = [
      (key, value)
      for key, value in parse_qsl(parsed.query, keep_blank_values=True)
      if str(key or "").strip().lower() not in protected_names
    ]
    return urlunsplit((
      parsed.scheme,
      parsed.netloc,
      parsed.path,
      urlencode(query_items, doseq=True),
      parsed.fragment,
    ))

  def wrap_session(self, session):
    if (isinstance(session, ScopedSession)
        and (session._client is self or self._bound_target is None)):
      return session
    return ScopedSession(session, self)

  def _guard_transport(self, session):
    # RM-273 G: an unbound client mounts the adapter too while it checks private targets, so every send is pinned.
    if self._bound_target is None and self._allow_private_targets:
      return
    while isinstance(session, ScopedSession):
      session = session._session
    if not isinstance(session, requests.Session):
      if self._bound_target is None:
        return  # a stand-in session (a test double) has no transport to pin
      raise GrayboxScopeError("bound graybox requests require a guarded requests session")
    for prefix, adapter in list(session.adapters.items()):
      if not isinstance(adapter, _ScopedAdapter) or adapter._client is not self:
        session.mount(prefix, _ScopedAdapter(adapter, self))

  def validate_url(self, url_or_path: str) -> str:
    return self._check_url(url_or_path)[0]

  def _check_url(self, url_or_path, timeout=None):
    """`validate_url`, also returning the connect pin for the URL's host: `(host as urllib3 dials it, approved
    addresses, seconds of the connect timeout its lookup left)`, or None when nothing was resolved (a literal IP,
    or `allow_private_targets`)."""
    url = normalize_request_url(self.target_url, url_or_path)
    self._validate_bound_url(url)
    pin = None
    if not self._allow_private_targets:
      from .safety import SafetyControls
      from ..worker.response_fingerprint import resolve_host
      from ..worker.transport_guard import connect_pin
      host = _dial_host(urlsplit(url).hostname)
      connect = timeout[0] if isinstance(timeout, tuple) else timeout
      connect = connect if isinstance(connect, (int, float)) else GRAYBOX_HTTP_TIMEOUT[0]
      approved, budget = [], connect

      def resolve(name, _port):
        # RM-273 G: inside a pinned hop (the adapter's re-check) the approved addresses answer, so one hop
        # resolves once; otherwise one lookup bounded by the connect timeout, whose rest the connect gets.
        nonlocal budget
        pinned = connect_pin(name)
        if pinned is not None:
          addresses, budget = pinned
        else:
          started = time.monotonic()
          addresses, error = resolve_host(name, timeout=connect, ordered=True)
          if error or not addresses:
            raise OSError(error or "no address")
          budget = connect - (time.monotonic() - started)
        approved.extend(addresses)
        return [(None, None, None, "", (address, 0)) for address in addresses]
      # Re-checked on every request and fail-closed on a resolve error.
      reason = SafetyControls.private_target_reason(host, resolver=resolve, fail_closed=True)
      if reason:
        raise GrayboxScopeError(reason)
      pin = (host, approved, budget) if approved else None
    path = urlsplit(url).path
    if self.scopes and not any(path_in_scope(path, scope) for scope in self.scopes):
      raise GrayboxScopeError(f"out-of-scope graybox request blocked: {path}")
    return url, pin

  def _validate_bound_url(self, url):
    if self._bound_target is None:
      return
    from ..tenancy.assets import normalize_target
    target_url, prefix = self._bound_target
    try:
      parsed = urlsplit(url)
      normalize_target({
        "kind": "webapp", "url": urlunsplit(parsed._replace(query="", fragment="")),
        "allowedPathPrefix": prefix,
      })
      if _split_target(url)[1:] != _split_target(target_url)[1:]:
        raise ValueError("Different execution origin")
    except (TypeError, ValueError, UnicodeError) as exc:
      raise GrayboxScopeError("request is outside the bound graybox target") from exc

  def _validate_bound_headers(self, headers):
    """Keep virtual-host routing within the origin, before and after header merging."""
    if self._bound_target is None or headers is None:
      return
    from ..tenancy.assets import _normalize_url
    try:
      target_url, _prefix = self._bound_target
      scheme = urlsplit(target_url).scheme
      if any(not isinstance(name, str) for name in headers):
        raise ValueError("Ambiguous header names")
      hosts = [(name, value) for name, value in headers.items()
               if name.strip().lower() == "host"]
      if len(hosts) > 1:
        raise ValueError("Ambiguous Host headers")
      for name, value in hosts:
        if name != name.strip() or not isinstance(value, str):
          raise ValueError("Invalid Host header")
        origin, path = _normalize_url(f"{scheme}://{value}/")
        if path != "/" or _split_target(origin)[1:] != _split_target(target_url)[1:]:
          raise ValueError("Different execution authority")
    except (AttributeError, TypeError, ValueError, UnicodeError) as exc:
      raise GrayboxScopeError("Host header is outside the bound graybox target") from exc

  def _admit(self, budget_exempt=False, min_delay=None):
    """Gate every hop before it is sent: stop check, breaker, charge, pace.

    The one admission point for outbound traffic. A refused hop raises and
    sends nothing; callers never receive a stand-in response. A stop seen during
    pacing leaves that one hop charged and unsent. The stop check runs again
    after pacing: no request leaves once a stop is seen.
    """
    if self._safety is not None:
      self._safety.check_admission(budget_exempt)
    if self._request_budget is not None:
      if not self._request_budget.consume(1, exempt=budget_exempt):
        raise RequestBudgetExhausted()
    if self._safety is not None:
      if budget_exempt:
        self._safety.throttle(min_delay, interruptible=False)
      else:
        self._safety.throttle(min_delay)
      self._safety.check_admission(budget_exempt)

  def set_session_recovery(self, fn):
    """Register `fn(raw_session, response) -> "reauthenticated" | "lost" | None`.

    Called after a 401/403/3xx on a non-exempt hop; the manager decides whether the session
    is really dead (a 403 is usually an authorization denial) and re-authenticates it in place.
    """
    self._recover = fn

  @contextlib.contextmanager
  def recovery_paused(self):
    """No recovery hook for requests sent inside (the manager's own checks and logins)."""
    self._recovering = True
    try:
      yield
    finally:
      self._recovering = False

  def _recover_session(self, session, response):
    with self.recovery_paused():
      return self._recover(session, response)

  def _backoff_wait(self, method, response, retries, deadline, allowed):
    """Seconds to wait before retrying a throttled safe request, or None for no retry."""
    if (not allowed or self._safety is None or self._safety.breaker_open
        or method.upper() not in _RETRYABLE_METHODS
        or response.status_code not in (429, 503) or retries >= GRAYBOX_RETRY_MAX
        or self._safety.prepaid_active):
      return None
    wait = _retry_after_seconds(response.headers.get("Retry-After"))
    if wait is None:
      wait = float(2 ** retries)
    # Never retry earlier than the target asked; when it asks for too long, do not retry.
    if wait > GRAYBOX_RETRY_AFTER_MAX or time.time() + wait > deadline:
      return None
    return wait

  # ── auth_mode none: rules, capped reads, record (RM-273 Phase 3c) ──────

  @contextlib.contextmanager
  def principal_login(self):
    """The supplied principal's own login (or the token call to `login_path`): the `auth_only` rule lets it pass."""
    held, self._principal_login = self._principal_login, True
    try:
      yield
    finally:
      self._principal_login = held

  def use_login_path(self, login_path):
    """The login path the `auth_only` rule guards: the operator's, then the one the form search found (RM-274).
    Base-path aware like `ProbeBase._login_url_path`."""
    self._login_path = _login_key(self._base_path + "/" + login_path.lstrip("/")) \
      if isinstance(login_path, str) and login_path else ""

  def _login_check(self, method, url, kwargs, hop=False):
    """Refuse, and record, a body or query (credentials in `params`) sent to `login_path` under `auth_only`
    outside the principal login. On a redirect `hop` the URL query is the server's Location, not the caller's."""
    if self.credential_attempts == "allowed" or self._principal_login or not self._login_path:
      return
    params = kwargs.get("params")
    if hop and params and self._protected_params:  # a hop carries the merged gateway keys: only the caller's count
      params = {k: v for k, v in self._coerce_mapping(params).items() if k not in self._protected_params}
    if not (any(kwargs.get(name) is not None for name in ("data", "json", "files"))
            or params or (urlsplit(url).query and not hop)):
      return
    if _login_key(urlsplit(url).path) != self._login_path:
      return
    if len(self._record["refusals"]) < 200:
      self._record["refusals"].append({
        "scenario_id": self._row["scenario_id"], "reason": "login_probe_suppressed_by_roe",
        "method": method.upper(), "path": urlsplit(url).path})
    raise AnonymousRefused("login_probe_suppressed_by_roe")

  def set_row(self, scenario_id, cap_bytes=GRAYBOX_ANON_DEFAULT_CAP, allow_query=False):
    """The active runner-table row: its read cap (0 = header-only) and whether a query is allowed."""
    self._row = {"scenario_id": scenario_id, "cap": int(cap_bytes), "allow_query": bool(allow_query)}

  def record(self):
    """Refusals {scenario_id, reason, method, path}, cuts {scenario_id, cap_bytes, bytes_read, path}, crawl_refused."""
    return {"refusals": list(self._record["refusals"]), "cuts": list(self._record["cuts"]),
            "crawl_refused": self._record["crawl_refused"]}

  def reset_record(self):
    self._record = {"refusals": [], "cuts": [], "crawl_refused": 0}

  def note_crawl_refused(self):
    self._record["crawl_refused"] += 1

  @staticmethod
  def _action_segments(path):
    segments = _decode_repeated(str(path or "")).split("/")
    return segments, [i for i, seg in enumerate(segments) if any(
      pattern in seg.lower().replace("-", "").replace("_", "").replace(".", "")
      for pattern in GRAYBOX_ANON_ACTION_PATTERNS)]

  @classmethod
  def action_hit(cls, path, query_keys=()):
    """True when a path segment or query key names a state-changing action."""
    return bool(cls._action_segments(path)[1]) or any(
      str(key).strip().lower().removesuffix("[]") in GRAYBOX_ANON_ACTION_KEYS
      for key in query_keys)

  @staticmethod
  def _param_keys(params):
    """Query keys of a `params` value; None when it is not a mapping, a query string or pairs."""
    if not params:
      return []
    if isinstance(params, (str, bytes)):
      text = params.decode("latin-1") if isinstance(params, bytes) else params
      return [key for key, _ in parse_qsl(text, keep_blank_values=True)]
    name = lambda key: key.decode("latin-1") if isinstance(key, bytes) else str(key)  # requests sends a bytes key as text
    if isinstance(params, Mapping):
      return [name(key) for key in params]
    try:
      pairs = [tuple(pair) for pair in params]
    except TypeError:
      return None
    return [name(pair[0]) for pair in pairs] if all(len(pair) == 2 for pair in pairs) else None

  def _anon_check(self, method, url, kwargs=None):
    """Refuse before sending; evaluated on the caller's request and again on each redirect hop."""
    kwargs = kwargs if kwargs is not None else {}
    params = kwargs.get("params")
    if params is not None and not isinstance(params, (str, bytes, Mapping, list, tuple)):
      try:  # a one-shot iterator: checked and sent as the same list
        kwargs["params"] = list(params)
      except TypeError:
        pass
    parts = urlsplit(url)
    keys = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True)]
    extra = self._param_keys(kwargs.get("params"))
    keys += extra or []
    path = parts.path
    if method.upper() not in GRAYBOX_ANON_METHODS:
      reason = "method_not_allowed"
    elif any(kwargs.get(name) is not None for name in ("data", "json", "files")):
      reason = "body_not_allowed"
    elif self.action_hit(path, keys):
      reason = "action_pattern"
      segments, hits = self._action_segments(path)
      if hits:  # keep up to the matched segment: later ones may hold a reset token
        path = "/".join(segments[:hits[0] + 1]) + ("/…" if hits[0] + 1 < len(segments) else "")
    elif extra is None or (keys and not self._row["allow_query"]):
      reason = "query_not_allowed"
    else:
      if self._request_budget is not None and self._request_budget.bytes_remaining <= 0:
        raise RequestBudgetExhausted()
      return
    # simplicity: the refusal list is bounded, later ones are dropped; revisit when a report needs all
    if len(self._record["refusals"]) < 200:
      self._record["refusals"].append({
        "scenario_id": self._row["scenario_id"], "reason": reason,
        "method": method.upper(), "path": path})
    raise AnonymousRefused(reason)

  def _cap_body(self, resp):
    """Keep at most the smaller of the row cap and the job bytes left; `.text/.json/.content` see only that."""
    if not isinstance(resp, requests.Response):
      return
    cap = self._row["cap"]
    if self._request_budget is not None:
      cap = min(cap, self._request_budget.bytes_remaining)
    cap = max(0, cap)
    chunks, done, spilled = [], False, 0  # spilled: wire bytes taken but not kept
    try:
      if resp._content is not False:  # a non-streaming transport already read it
        full = resp._content or b""
        chunks, cut, spilled = [full[:cap]], len(full) > cap, max(0, len(full) - cap)  # all of it was taken
      else:
        got = 0
        while got < cap:  # raw wire bytes, never decoded: a decoder reads ahead of what it returns
          chunk = resp.raw.read(min(cap - got, 8192), decode_content=False)
          if not chunk:
            break
          chunks.append(chunk)
          got += len(chunk)
        # Never read past the cap. A body that reached it is cut unless Content-Length says it ends exactly here.
        length = str(resp.headers.get("Content-Length", "")).strip()
        cut = got >= cap > 0 and length != str(got)
      encoding = str(resp.headers.get("Content-Encoding", "")).strip().lower()
      if encoding not in ("", "identity") and any(chunks):  # compressed bytes are not the body: keep nothing, the verdict is inconclusive
        spilled += len(b"".join(chunks))
        chunks, cut = [], True
      done = True
    finally:
      resp.close()
      body = b"".join(chunks)
      if not done:  # a read that raised: the bytes taken still count, and the body counts as cut
        cut = True
      if self._request_budget is not None:
        self._request_budget.consume_bytes(len(body) + spilled)
      if cut and 200 <= resp.status_code < 300:
        self._record["cuts"].append({
          "scenario_id": self._row["scenario_id"], "cap_bytes": cap, "bytes_read": len(body),
          "path": urlsplit(resp.url or "").path})
    resp._content, resp._content_consumed = body, True

  def request(self, session, method, url, **kwargs):
    response = self._request(session, method, url, **kwargs)
    if self.auth_mode == "none":
      self._cap_body(response)
    return response

  def _request(self, session, method, url, **kwargs):
    allow_redirects = bool(kwargs.pop("allow_redirects", False))
    # Rollback traffic is exempt from the refusal (still charged): budget
    # exhaustion must never prevent an undo from completing.
    budget_exempt = bool(kwargs.pop("budget_exempt", False))
    # Per-request pacing override (e.g. a rate-limit burst's tighter spacing).
    throttle_min_delay = kwargs.pop("throttle_min_delay", None)
    # A caller whose verdict reads the 429 itself opts out of the backoff retry.
    throttle_retry = bool(kwargs.pop("throttle_retry", True))
    from ..worker.transport_guard import pin_connects
    deadline = time.time() + GRAYBOX_BACKOFF_DEADLINE
    if kwargs.get("timeout") is None:
      kwargs["timeout"] = GRAYBOX_HTTP_TIMEOUT
    safe_url, pin = self._check_url(url, kwargs["timeout"])
    self._guard_transport(session)
    if self._bound_target is not None:
      self._validate_bound_headers(session.headers)
      self._validate_bound_headers(kwargs.get("headers"))
    self._login_check(method, safe_url, kwargs)
    if self.auth_mode == "none":
      # Before gateway parameters merge; `stream` is forced so every hop is read capped.
      self._anon_check(method, safe_url, kwargs)
      kwargs["stream"] = True
      kwargs["headers"] = {**(kwargs.get("headers") or {}), "Accept-Encoding": "identity"}  # wire bytes = body bytes
    kwargs = self._with_protected_gateway_auth(kwargs)
    if self._protected_params:
      safe_url = self._without_protected_query_values(safe_url, self._protected_params)
    current_url = safe_url
    response = None
    # We resolve redirects ourselves so every hop re-enters `validate_url`, which
    # means `requests` never populates `response.history` — it only does that for
    # chains *it* followed. Callers reasonably read `history` as "we were
    # redirected": `auth_strategies._is_login_success` gates its login-form check
    # on it, and with an always-empty history that check rejected every
    # post-login page carrying a password input (a change-password widget, a nav
    # login box, an SPA shell), so `authenticate()` returned None and the whole
    # authenticated scan was skipped while every scenario behind the login
    # reported "not vulnerable". Record the chain we consumed so the attribute
    # means what the `requests` contract says it means.
    history = []
    # One loop issues every request: a call without redirects or retries is one hop.
    max_hops = 5 if allow_redirects else 1
    hop = 0
    retries = 0
    retrying = False
    recovered = False
    while hop < max_hops:
      # Every hop, the first included, is charged and paced here, so the budget
      # equals the requests really sent whichever probe (or discovery, or auth)
      # sent them. Redirect hops were once charged to nobody: one redirecting
      # call issued five real requests against a single consume. A backoff retry
      # is a hop like any other.
      if response is not None and not retrying:
        history.append(response)
      retrying = False
      if hop and self._bound_target is not None:
        self._validate_bound_headers(session.headers)
        self._validate_bound_headers(kwargs.get("headers"))
      # Last gate before the wire, after every validation: a charged hop is a sent hop.
      self._admit(budget_exempt, throttle_min_delay)
      # RM-273 G: the connect goes to the addresses this hop's check approved, not a second lookup's answer.
      # Not pinned: `allow_private_targets` (nothing checked) and a proxied request (the proxy resolves the target).
      with pin_connects(pin):
        response = session.request(method, current_url, allow_redirects=False, **kwargs)
      if self._safety is not None:
        self._safety.record_response(response.status_code)
      status = response.status_code
      if (self._recover is not None and not budget_exempt and not self._recovering
          and not recovered and (status in (401, 403) or 300 <= status < 400)):
        outcome = self._recover_session(session, response)
        if outcome in ("lost", "reauthenticated"):
          recovered = True
          # Any renewal degrades the run: CSRF tokens and flow cookies a probe read before it no
          # longer match, so a later denial is not evidence of a guard.
          if self._safety is not None:
            self._safety.note_degraded(
              "session_lost" if outcome == "lost" else "session_reauthenticated")
          # Only GET/HEAD/OPTIONS are replayed; a POST returns its original response.
          if outcome == "reauthenticated" and method.upper() in _RETRYABLE_METHODS:
            response.close()
            retrying = True
            continue
      # An exempt hop (rollback, cleanup logout) is never backoff-retried: no sleep outlives a stop.
      wait = self._backoff_wait(method, response, retries, deadline,
                                throttle_retry and not budget_exempt)
      if wait is not None:
        response.close()
        self._safety.sleep(wait)
        retries += 1
        retrying = True
        continue
      if not allow_redirects:
        return response
      if response.status_code not in (301, 302, 303, 307, 308):
        return _with_history(response, history)
      location = response.headers.get("Location", "")
      if not location:
        return _with_history(response, history)
      previous_url = getattr(response, "url", None)
      if not isinstance(previous_url, str) or not previous_url:
        previous_url = current_url
      current_url, pin = self._check_url(urljoin(previous_url, location), kwargs["timeout"])
      hop += 1
      if response.status_code in (301, 302, 303) and method != "HEAD":
        method = "GET"
        kwargs.pop("data", None)
        kwargs.pop("json", None)
      if hop < max_hops:  # a 307/308 keeps the body: the hop to `login_path` is checked as well
        self._login_check(method, current_url, kwargs, hop=True)
      if self.auth_mode == "none" and hop < max_hops:  # a Location never sent is not evaluated
        response.close()
        response._content, response._content_consumed = b"", True
        self._anon_check(method, current_url)
    return _with_history(response, history)
