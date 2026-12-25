"""Tests for AuthManager."""

import time
import unittest
from unittest.mock import MagicMock, patch, PropertyMock

from extensions.business.cybersec.red_mesh.graybox.auth import AuthManager
from extensions.business.cybersec.red_mesh.graybox.models.target_config import GrayboxTargetConfig
from extensions.business.cybersec.red_mesh.constants import GRAYBOX_SESSION_MAX_AGE


def _make_auth(**overrides):
  """Build an AuthManager with defaults."""
  defaults = dict(
    target_url="http://testapp.local:8000",
    target_config=GrayboxTargetConfig(),
    verify_tls=False,
  )
  defaults.update(overrides)
  return AuthManager(**defaults)


def _mock_response(status=200, text="", url="http://testapp.local:8000/dashboard/",
                   history=None, cookies=None, content_type="text/html",
                   headers=None):
  """Build a mock requests.Response."""
  resp = MagicMock()
  resp.status_code = status
  resp.text = text
  resp.url = url
  resp.history = history or []
  resp.headers = {"content-type": content_type}
  if headers:
    resp.headers.update(headers)
  resp.json.return_value = {}
  if cookies is not None:
    resp.cookies = cookies
  return resp


class TestCsrfAutoDetect(unittest.TestCase):

  # After Subphase 1.5 commit #3, CSRF auto-detection lives on FormAuth
  # (the form-login strategy). These tests drive the strategy directly.

  def _form_auth(self, csrf_field=""):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import FormAuth
    cfg = GrayboxTargetConfig(csrf_field=csrf_field)
    return FormAuth("http://testapp.local:8000", cfg)

  def test_csrf_autodetect_django(self):
    """Finds Django csrfmiddlewaretoken."""
    fa = self._form_auth()
    html = '<input type="hidden" name="csrfmiddlewaretoken" value="abc123">'
    field, token = fa._extract_csrf(html)
    self.assertEqual(field, "csrfmiddlewaretoken")
    self.assertEqual(token, "abc123")

  def test_csrf_autodetect_flask(self):
    """Finds Flask/WTForms csrf_token."""
    fa = self._form_auth()
    html = '<input type="hidden" name="csrf_token" value="flask-token-xyz">'
    field, token = fa._extract_csrf(html)
    self.assertEqual(field, "csrf_token")
    self.assertEqual(token, "flask-token-xyz")

  def test_csrf_autodetect_rails(self):
    """Finds Rails authenticity_token."""
    fa = self._form_auth()
    html = '<input name="authenticity_token" type="hidden" value="rails-tok">'
    field, token = fa._extract_csrf(html)
    self.assertEqual(field, "authenticity_token")
    self.assertEqual(token, "rails-tok")

  def test_csrf_autodetect_fallback(self):
    """Fallback finds generic hidden input with 'csrf' in name."""
    fa = self._form_auth()
    html = '<input type="hidden" name="my_csrf_thing" value="custom-tok">'
    field, token = fa._extract_csrf(html)
    self.assertEqual(field, "my_csrf_thing")
    self.assertEqual(token, "custom-tok")

  def test_csrf_configured_override(self):
    """Configured csrf_field overrides auto-detection."""
    fa = self._form_auth(csrf_field="custom_token")
    html = '<input name="custom_token" value="override-val" type="hidden">'
    field, token = fa._extract_csrf(html)
    self.assertEqual(field, "custom_token")
    self.assertEqual(token, "override-val")

  def test_csrf_field_property(self):
    """AuthManager.detected_csrf_field surfaces what FormAuth observed."""
    fa = self._form_auth()
    html = '<input type="hidden" name="csrf_token" value="x">'
    fa._extract_csrf(html)
    # FormAuth tracks last_detected_csrf_field via authenticate() — for
    # the standalone-helper case used in this test, the field is the
    # second return value of _extract_csrf. The AuthManager-level
    # detected_csrf_field property is asserted in TestAuthManagerLifecycle.
    self.assertIsNone(fa.last_detected_csrf_field)  # _extract_csrf alone does not set it

  def test_csrf_none_when_missing(self):
    """Returns (None, None) when no CSRF field found."""
    fa = self._form_auth()
    field, token = fa._extract_csrf("<form><input name='username'></form>")
    self.assertIsNone(field)
    self.assertIsNone(token)

  def test_extract_csrf_value_public_api(self):
    """Static extract_csrf_value works for probes."""
    html = '<input type="hidden" name="csrf_token" value="pub-tok">'
    val = AuthManager.extract_csrf_value(html, "csrf_token")
    self.assertEqual(val, "pub-tok")


class TestBearerAuthStrategy(unittest.TestCase):
  """OWASP API Top 10 (Subphase 1.5 commit #6) — Bearer-token strategy."""

  def _bearer(self, **auth_kwargs):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import BearerAuth
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      GrayboxTargetConfig, ApiSecurityConfig, AuthDescriptor,
    )
    desc = AuthDescriptor(**{"auth_type": "bearer", **auth_kwargs})
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=desc))
    return BearerAuth("http://api.example", cfg, verify_tls=True)

  def test_authenticate_stamps_default_header(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ba = self._bearer()
    sess = ba.authenticate(Credentials(bearer_token="abc.def.ghi"))
    self.assertIsNotNone(sess)
    self.assertEqual(sess.headers["Authorization"], "Bearer abc.def.ghi")

  def test_authenticate_custom_header_and_scheme(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ba = self._bearer(bearer_token_header_name="X-Auth-Token", bearer_scheme="Token")
    sess = ba.authenticate(Credentials(bearer_token="xyz"))
    self.assertEqual(sess.headers["X-Auth-Token"], "Token xyz")

  def test_authenticate_empty_token_fails(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ba = self._bearer()
    self.assertIsNone(ba.authenticate(Credentials()))

  def test_refresh_reauthenticates(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ba = self._bearer()
    creds = Credentials(bearer_token="t1")
    ba.authenticate(creds)
    self.assertTrue(ba.refresh(creds))

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_preflight_skipped_when_no_probe_path(self, mock_requests):
    """Empty `authenticated_probe_path` means no preflight HTTP traffic."""
    ba = self._bearer()
    self.assertIsNone(ba.preflight())
    mock_requests.head.assert_not_called()

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_preflight_401_is_allowed_before_token_is_sent(self, mock_requests):
    import requests as real_requests
    mock_requests.head.return_value = _mock_response(status=401)
    mock_requests.RequestException = real_requests.RequestException
    ba = self._bearer(authenticated_probe_path="/api/me")
    err = ba.preflight()
    self.assertIsNone(err)


class TestApiKeyAuthStrategy(unittest.TestCase):
  """OWASP API Top 10 (Subphase 1.5 commit #7) — API-key strategy."""

  def _api_key(self, **auth_kwargs):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import ApiKeyAuth
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      GrayboxTargetConfig, ApiSecurityConfig, AuthDescriptor,
    )
    desc = AuthDescriptor(**{"auth_type": "api_key", **auth_kwargs})
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=desc))
    return ApiKeyAuth("http://api.example", cfg, verify_tls=True)

  def test_header_placement(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ak = self._api_key(api_key_location="header", api_key_header_name="X-Custom-Key")
    sess = ak.authenticate(Credentials(api_key="SECRET"))
    self.assertEqual(sess.headers["X-Custom-Key"], "SECRET")
    # No params used in header mode
    self.assertEqual(sess.params or {}, {})

  def test_query_placement(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ak = self._api_key(api_key_location="query", api_key_query_param="apikey")
    sess = ak.authenticate(Credentials(api_key="QSECRET"))
    self.assertEqual(sess.params, {"apikey": "QSECRET"})
    # No Authorization header set in query mode
    self.assertNotIn("Authorization", sess.headers)

  def test_unknown_location_fails(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ak = self._api_key(api_key_location="weird")
    self.assertIsNone(ak.authenticate(Credentials(api_key="x")))

  def test_empty_key_fails(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    ak = self._api_key()
    self.assertIsNone(ak.authenticate(Credentials()))


class TestAuthManagerStrategyDispatch(unittest.TestCase):
  """AuthManager.build_strategy routes by `auth_type` (Subphase 1.5 commits #5-#7)."""

  def _auth_with(self, auth_type):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      GrayboxTargetConfig, ApiSecurityConfig, AuthDescriptor,
    )
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=AuthDescriptor(auth_type=auth_type)))
    return AuthManager("http://api.example", cfg)

  def test_dispatch_form(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import FormAuth
    self.assertIsInstance(self._auth_with("form")._build_strategy(), FormAuth)

  def test_dispatch_bearer(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import BearerAuth
    self.assertIsInstance(self._auth_with("bearer")._build_strategy(), BearerAuth)

  def test_dispatch_api_key(self):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import ApiKeyAuth
    self.assertIsInstance(self._auth_with("api_key")._build_strategy(), ApiKeyAuth)

  def test_dispatch_unknown(self):
    auth = self._auth_with("bogus")
    with self.assertRaises(ValueError):
      auth._build_strategy()


class TestAuthManagerNativeApiCredentials(unittest.TestCase):
  """AuthManager preserves token/key credentials through strategy dispatch."""

  def _auth_with_descriptor(self, **auth_kwargs):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    desc = AuthDescriptor(**auth_kwargs)
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=desc))
    return AuthManager("http://api.example", cfg, verify_tls=False)

  def _mock_session(self, status=200):
    session = MagicMock()
    session.headers = {}
    session.params = {}
    session.get.return_value = _mock_response(status=status)
    session.head.return_value = _mock_response(status=status)
    return session

  def _layered_auth_with_descriptor(self):
    from .conftest import private_ok_client
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor, GatewayAuthDescriptor,
    )
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(
      auth=AuthDescriptor(
        auth_type="bearer",
        authenticated_probe_path="/api/me",
      ),
      gateway_auth=GatewayAuthDescriptor(
        auth_type="api_key",
        api_key_header_name="X-Gateway-Key",
      ),
    ))
    client = private_ok_client(
      "http://api.example",
      target_config=cfg,
      gateway_api_key="GATEWAY-KEY",
    )
    return AuthManager(
      "http://api.example",
      cfg,
      verify_tls=False,
      http_client=client,
    )

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_authenticate_bearer_stamps_token_and_validates_after_auth(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials

    session = self._mock_session(status=200)
    mock_requests.Session.return_value = session

    auth = self._auth_with_descriptor(
      auth_type="bearer",
      authenticated_probe_path="/api/me",
    )
    ok = auth.authenticate(Credentials(bearer_token="TOKEN-123"))

    self.assertTrue(ok)
    self.assertIs(auth.official_session, session)
    self.assertEqual(session.headers["Authorization"], "Bearer TOKEN-123")
    session.get.assert_called_once_with(
      "http://api.example/api/me",
      timeout=10,
      allow_redirects=False,
    )

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_bearer_validation_method_falls_back_to_get_without_override(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials

    session = self._mock_session(status=200)
    mock_requests.Session.return_value = session

    auth = self._auth_with_descriptor(
      auth_type="bearer",
      authenticated_probe_path="/api/me",
      authenticated_probe_method="POST",
    )
    ok = auth.authenticate(Credentials(bearer_token="TOKEN-123"))

    self.assertTrue(ok)
    session.get.assert_called_once_with(
      "http://api.example/api/me",
      timeout=10,
      allow_redirects=False,
    )
    session.post.assert_not_called()

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_bearer_validation_method_allows_post_with_override(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials

    session = self._mock_session(status=200)
    session.post.return_value = _mock_response(status=200)
    mock_requests.Session.return_value = session

    auth = self._auth_with_descriptor(
      auth_type="bearer",
      authenticated_probe_path="/api/me",
      authenticated_probe_method="POST",
      allow_non_readonly_auth_validation_method=True,
    )
    ok = auth.authenticate(Credentials(bearer_token="TOKEN-123"))

    self.assertTrue(ok)
    session.post.assert_called_once_with(
      "http://api.example/api/me",
      timeout=10,
      allow_redirects=False,
    )

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_authenticate_api_key_query_validates_with_session_params(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials

    session = self._mock_session(status=200)
    mock_requests.Session.return_value = session

    auth = self._auth_with_descriptor(
      auth_type="api_key",
      authenticated_probe_path="/api/me",
      api_key_location="query",
      api_key_query_param="apikey",
    )
    ok = auth.authenticate(Credentials(api_key="KEY-123"))

    self.assertTrue(ok)
    self.assertIs(auth.official_session, session)
    self.assertEqual(session.params, {"apikey": "KEY-123"})
    session.get.assert_called_once()

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_authenticate_bearer_rejects_unauthorized_probe_path(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials

    session = self._mock_session(status=401)
    mock_requests.Session.return_value = session

    auth = self._auth_with_descriptor(
      auth_type="bearer",
      authenticated_probe_path="/api/me",
    )
    ok = auth.authenticate(Credentials(bearer_token="BAD-TOKEN"))

    self.assertFalse(ok)
    self.assertIsNone(auth.official_session)
    session.close.assert_called_once()
    self.assertIn("official_login_failed", auth._auth_errors)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_bearer_validation_request_carries_gateway_auth(
    self, mock_strategy_requests, mock_auth_requests,
  ):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    import requests as real_requests

    session = MagicMock()
    session.headers = {}
    session.params = {}
    session.request.return_value = _mock_response(status=200)
    mock_strategy_requests.Session.return_value = session
    mock_strategy_requests.RequestException = real_requests.RequestException

    anon_session = MagicMock()
    anon_session.headers = {}
    anon_session.params = {}
    anon_session.request.return_value = _mock_response(status=401)
    mock_auth_requests.Session.return_value = anon_session
    mock_auth_requests.RequestException = real_requests.RequestException

    auth = self._layered_auth_with_descriptor()
    ok = auth.authenticate(Credentials(bearer_token="APP-TOKEN"))

    self.assertTrue(ok)
    self.assertEqual(session.headers["Authorization"], "Bearer APP-TOKEN")
    validation_call = session.request.call_args_list[0]
    self.assertEqual(validation_call.args[0], "GET")
    self.assertEqual(validation_call.kwargs["headers"]["X-Gateway-Key"], "GATEWAY-KEY")
    self.assertNotIn("APP-TOKEN", str(validation_call.kwargs["headers"]))

  def test_gateway_fixture_rejection_records_gateway_block_diagnostic(self):
    auth = self._layered_auth_with_descriptor()
    session = MagicMock()
    session.get.return_value = _mock_response(
      status=403,
      headers={
        "X-RedMesh-Fixture-Layer": "gateway",
        "Proxy-Status": 'RedMeshGateway; error="invalid_gateway_key"',
      },
    )

    valid, retryable = auth._validate_authenticated_session(session)

    self.assertFalse(valid)
    self.assertFalse(retryable)
    self.assertEqual(
      auth._auth_diagnostics[-1]["classification"],
      "gateway_block_likely",
    )
    self.assertEqual(auth._auth_diagnostics[-1]["stage"], "authenticated_probe_rejected")

  def test_app_fixture_rejection_records_app_auth_diagnostic(self):
    auth = self._layered_auth_with_descriptor()
    session = MagicMock()
    session.get.return_value = _mock_response(
      status=401,
      headers={"X-RedMesh-Fixture-Layer": "app"},
    )

    valid, retryable = auth._validate_authenticated_session(session)

    self.assertFalse(valid)
    self.assertFalse(retryable)
    self.assertEqual(
      auth._auth_diagnostics[-1]["classification"],
      "app_auth_likely",
    )

  def test_unmarked_gateway_rejection_records_ambiguous_diagnostic(self):
    auth = self._layered_auth_with_descriptor()
    session = MagicMock()
    session.get.return_value = _mock_response(status=403)

    valid, retryable = auth._validate_authenticated_session(session)

    self.assertFalse(valid)
    self.assertFalse(retryable)
    self.assertEqual(
      auth._auth_diagnostics[-1]["classification"],
      "ambiguous_auth_failure",
    )


class TestLayeredFormAuthGateway(unittest.TestCase):

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_form_login_get_and_post_carry_gateway_auth(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_credentials import Credentials
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import FormAuth
    from .conftest import private_ok_client
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor, GatewayAuthDescriptor,
    )

    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(
      auth=AuthDescriptor(authenticated_probe_path="/dashboard/"),
      gateway_auth=GatewayAuthDescriptor(
        auth_type="api_key",
        api_key_header_name="X-Gateway-Key",
      ),
    ))
    client = private_ok_client(
      "http://testapp.local:8000",
      target_config=cfg,
      gateway_api_key="GATEWAY-KEY",
    )
    raw_session = MagicMock()
    raw_session.headers = {}
    raw_session.params = {}
    raw_session.cookies.get_dict.return_value = {"sessionid": "abc"}
    raw_session.request.side_effect = [
      _mock_response(
        text=('<form method="post"><input type="hidden" name="csrf_token" value="tok">'
              '<input name="username"><input type="password" name="password"></form>'),
        url="http://testapp.local:8000/auth/login/",
      ),
      _mock_response(
        url="http://testapp.local:8000/dashboard/",
        history=[MagicMock()],
      ),
    ]
    mock_requests.Session.return_value = raw_session

    strategy = FormAuth(
      "http://testapp.local:8000",
      cfg,
      verify_tls=False,
      http_client=client,
    )
    session = strategy.authenticate(Credentials(username="admin", password="secret"))

    self.assertIsNotNone(session)
    self.assertEqual(raw_session.request.call_count, 2)
    get_headers = raw_session.request.call_args_list[0].kwargs["headers"]
    post_headers = raw_session.request.call_args_list[1].kwargs["headers"]
    self.assertEqual(get_headers["X-Gateway-Key"], "GATEWAY-KEY")
    self.assertEqual(post_headers["X-Gateway-Key"], "GATEWAY-KEY")
    self.assertEqual(post_headers["X-CSRFToken"], "tok")


class TestAuthenticatedSessionHardening(unittest.TestCase):
  """B2 (PR406 remediation) — tighten bearer/API-key validation.

  Validation must:
    * use allow_redirects=False so a 302->200 login page can't masquerade
      as an authenticated 2xx;
    * reject 3xx/401/403/>=400;
    * cross-check with an anonymous request and require a marker /
      identity assertion when both are 2xx.
  """

  def _build_auth(self, **auth_kwargs):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    desc = AuthDescriptor(**{"auth_type": "bearer", "authenticated_probe_path": "/api/me", **auth_kwargs})
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=desc))
    return AuthManager("http://api.example", cfg, verify_tls=False)

  def _session_with(self, status, body="", json_value=None, content_type="application/json"):
    sess = MagicMock()
    sess.headers = {}
    sess.params = {}
    resp = _mock_response(status=status, text=body, content_type=content_type)
    if json_value is not None:
      resp.json.return_value = json_value
    sess.get.return_value = resp
    sess.head.return_value = resp
    sess.post.return_value = resp
    return sess, resp

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_3xx_redirect_to_login_is_rejected(self, mock_auth_requests):
    auth = self._build_auth()
    sess, _ = self._session_with(status=302, body="", content_type="text/html")
    sess.get.return_value.headers = {"location": "/login"}
    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertFalse(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_401_is_rejected(self, mock_auth_requests):
    auth = self._build_auth()
    sess, _ = self._session_with(status=401)
    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertFalse(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_authenticated_2xx_and_anonymous_401_is_accepted(self, mock_auth_requests):
    """The clean delta case — anonymous request is rejected, no marker required."""
    auth = self._build_auth()
    sess, _ = self._session_with(status=200, json_value={"user": "alice"})

    anon_session = MagicMock()
    anon_resp = _mock_response(status=401)
    anon_session.request.return_value = anon_resp
    mock_auth_requests.Session.return_value = anon_session
    import requests as real_requests
    mock_auth_requests.RequestException = real_requests.RequestException

    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertTrue(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_anonymous_control_response_uses_gateway_only_session(self, mock_auth_requests):
    from .conftest import private_ok_client
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor, GatewayAuthDescriptor,
    )
    import requests as real_requests

    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(
      auth=AuthDescriptor(
        auth_type="bearer",
        authenticated_probe_path="/api/me",
      ),
      gateway_auth=GatewayAuthDescriptor(
        auth_type="api_key",
        api_key_header_name="X-Gateway-Key",
      ),
    ))
    client = private_ok_client(
      "http://api.example",
      target_config=cfg,
      gateway_api_key="GATEWAY-KEY",
    )
    auth = AuthManager(
      "http://api.example",
      cfg,
      verify_tls=False,
      http_client=client,
    )
    anon_session = MagicMock()
    anon_session.headers = {}
    anon_session.params = {}
    anon_session.request.return_value = _mock_response(status=401)
    mock_auth_requests.Session.return_value = anon_session
    mock_auth_requests.RequestException = real_requests.RequestException

    resp = auth._anonymous_control_response("GET", "http://api.example/api/me")

    self.assertEqual(resp.status_code, 401)
    headers = anon_session.request.call_args.kwargs["headers"]
    self.assertEqual(headers["X-Gateway-Key"], "GATEWAY-KEY")
    self.assertNotIn("Authorization", anon_session.headers)
    self.assertNotIn("Authorization", headers)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_anonymous_also_2xx_without_marker_is_rejected(self, mock_auth_requests):
    """Endpoint is public — bearer token tells us nothing, must fail."""
    auth = self._build_auth()
    sess, _ = self._session_with(status=200, body="welcome")

    anon_session = MagicMock()
    anon_resp = _mock_response(status=200, text="welcome")
    anon_session.request.return_value = anon_resp
    mock_auth_requests.Session.return_value = anon_session
    import requests as real_requests
    mock_auth_requests.RequestException = real_requests.RequestException

    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertFalse(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_marker_only_in_authenticated_response_is_accepted(self, mock_auth_requests):
    auth = self._build_auth(authenticated_probe_success_marker='"principal":"alice"')
    sess, _ = self._session_with(
      status=200, body='{"principal":"alice"}'
    )

    anon_session = MagicMock()
    anon_resp = _mock_response(status=200, text='{"public":true}')
    anon_session.request.return_value = anon_resp
    mock_auth_requests.Session.return_value = anon_session
    import requests as real_requests
    mock_auth_requests.RequestException = real_requests.RequestException

    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertTrue(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_identity_json_path_distinguishes_authenticated_from_anonymous(self, mock_auth_requests):
    auth = self._build_auth(authenticated_probe_identity_json_path="user.id")
    sess, _ = self._session_with(
      status=200, body="", json_value={"user": {"id": "alice-123"}},
    )

    anon_session = MagicMock()
    anon_resp = _mock_response(status=200, text="")
    anon_resp.json.return_value = {"user": {"id": ""}}
    anon_session.request.return_value = anon_resp
    mock_auth_requests.Session.return_value = anon_session
    import requests as real_requests
    mock_auth_requests.RequestException = real_requests.RequestException

    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertTrue(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_identity_json_path_missing_in_authenticated_is_rejected(self, mock_auth_requests):
    auth = self._build_auth(authenticated_probe_identity_json_path="user.id")
    sess, _ = self._session_with(status=200, body="", json_value={"user": {}})
    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertFalse(valid)
    self.assertFalse(retryable)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_success_status_allowlist_filters_unexpected_2xx(self, mock_auth_requests):
    auth = self._build_auth(
      authenticated_probe_success_statuses=(204,),
    )
    sess, _ = self._session_with(status=200)
    valid, retryable = auth._validate_authenticated_session(sess)
    self.assertFalse(valid)
    self.assertFalse(retryable)

  def test_safe_identity_path_traversal_only_dotted_keys(self):
    """The traversal helper must not evaluate arbitrary expressions."""
    payload = {"user": {"id": "alice"}}
    self.assertEqual(AuthManager._traverse_identity_path(payload, "user.id"), "alice")
    # Missing path returns None
    self.assertIsNone(AuthManager._traverse_identity_path(payload, "user.missing"))
    # Non-dict mid-path returns None
    self.assertIsNone(AuthManager._traverse_identity_path(payload, "user.id.deeper"))
    # Empty/invalid path returns None
    self.assertIsNone(AuthManager._traverse_identity_path(payload, ""))
    self.assertIsNone(AuthManager._traverse_identity_path(None, "any"))


class TestFormAuthIsVerifiedLikeEveryOtherAuthType(unittest.TestCase):
  """The short-circuit removal had no test, so restoring it stayed green.

  `_validate_authenticated_session` used to return `(True, False)` immediately
  for `auth_type == "form"`, so the anonymous-control delta — the only check
  that actually proves a session is authenticated — never ran for form auth.
  Combined with form-login success being inferred from cookie presence, that
  left the most common auth type with no verification at all.
  """

  def _auth(self, **auth_kwargs):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    desc = AuthDescriptor(**{
      "auth_type": "form",
      "authenticated_probe_path": "/account",
      **auth_kwargs,
    })
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=desc))
    return AuthManager("http://api.example", cfg, verify_tls=False)

  def _session(self, status=200, body=""):
    sess = MagicMock()
    sess.headers = {}
    sess.params = {}
    resp = _mock_response(status=status, text=body, content_type="text/html")
    sess.get.return_value = resp
    sess.head.return_value = resp
    sess.post.return_value = resp
    return sess

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_form_auth_does_not_skip_validation(self, mock_auth_requests):
    # A 3xx to the probe path is the shape an unauthenticated session produces.
    # Under the short-circuit this returned success without issuing a request.
    auth = self._auth()
    sess = self._session(status=302)
    sess.get.return_value.headers = {"location": "/auth/login/?next=/account"}
    valid, _retryable = auth._validate_authenticated_session(sess)
    self.assertFalse(valid, "form auth was accepted without being validated")
    self.assertTrue(
      sess.get.called or sess.head.called,
      "form auth returned a verdict without issuing the probe request",
    )

  @patch("extensions.business.cybersec.red_mesh.graybox.auth.requests")
  def test_form_auth_with_no_probe_path_still_returns_early(self, mock_auth_requests):
    # The early return that makes removing the short-circuit safe: with nothing
    # configured to probe, there is no verification to perform.
    auth = self._auth(authenticated_probe_path="")
    sess = self._session(status=200)
    self.assertEqual(auth._validate_authenticated_session(sess), (True, False))


class TestLoginSuccessDetection(unittest.TestCase):

  def _check(self, auth, response, cookies=None):
    """Helper to call FormAuth._is_login_success with a mock session.

    After Subphase 1.5 commit #3, login-success heuristics live on FormAuth;
    the AuthManager-level _is_login_success was removed. ``auth`` is kept
    in the signature for backward compatibility with the per-test bodies
    that still build an AuthManager for fixture reasons; the call site
    delegates to the FormAuth static helper.
    """
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import FormAuth
    session = MagicMock()
    session.cookies.get_dict.return_value = cookies or {}
    return FormAuth._is_login_success(response, session, "http://testapp.local:8000/auth/login/")

  def test_login_success_redirect_with_cookies(self):
    """Redirect away from login + cookies -> success."""
    auth = _make_auth()
    resp = _mock_response(url="http://testapp.local:8000/dashboard/", history=[MagicMock()])
    self.assertTrue(self._check(auth, resp, cookies={"sessionid": "abc"}))

  def test_login_redirect_no_cookies(self):
    """Redirect without cookies -> failure."""
    auth = _make_auth()
    resp = _mock_response(url="http://testapp.local:8000/dashboard/", history=[MagicMock()])
    self.assertFalse(self._check(auth, resp, cookies={}))

  def test_login_success_spa(self):
    """No redirect, cookies set -> success (SPA login)."""
    auth = _make_auth()
    resp = _mock_response(url="http://testapp.local:8000/auth/login/")
    self.assertTrue(self._check(auth, resp, cookies={"token": "jwt-val"}))


  def test_a_failed_login_that_re_renders_the_form_is_not_success(self):
    """
    The decisive case, and the one cookie-presence could never see.

    Every mainstream framework sets a session cookie on the login page itself,
    *before* authenticating — Django's `sessionid`, Rails' `_session_id`, PHP's
    `PHPSESSID`. So a rejected login arrives with a cookie set, and the old
    final `return has_cookies` read that as success. The scan then proceeds
    believing it is authenticated while every request is anonymous: findings
    behind the login are silently missed, and the whole authenticated run is a
    false negative.

    The response body still rendering a password field is the assertion that
    distinguishes them, and it needs no configuration.
    """
    auth = _make_auth()
    rejected = _mock_response(
      status=200,
      url="http://testapp.local:8000/auth/login/",
      # Deliberately carries none of the _FORM_AUTH_FAILURE_MARKERS: plenty of
      # apps re-render the form with no message, or a localised one.
      text='<form method="post"><input name="user"><input type="password" name="pw"></form>',
    )
    self.assertFalse(
      self._check(auth, rejected, cookies={"sessionid": "set-before-auth"}),
      "a re-rendered login form was accepted as a successful login because a "
      "session cookie was present",
    )

  def test_a_password_field_defeats_even_a_redirect(self):
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/auth/login/?next=/dashboard/",
      history=[MagicMock()],
      text='<input type="password" name="password">',
    )
    self.assertFalse(self._check(auth, resp, cookies={"sessionid": "x"}))

  def test_a_genuine_post_login_page_still_succeeds(self):
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/dashboard/",
      history=[MagicMock()],
      text="<h1>Welcome back</h1><a href=/logout>Sign out</a>",
    )
    self.assertTrue(self._check(auth, resp, cookies={"sessionid": "abc"}))

  def test_the_password_field_is_recognised_however_it_is_written(self):
    """The comment claims "any attribute order and with either quoting style,
    or none". Every existing case used `type="password"` first and double-quoted,
    so narrowing the pattern to that one literal stayed green — the tolerance
    the comment promises was asserted nowhere, and a target re-rendering its form
    with single quotes would have read as a successful login.
    """
    auth = _make_auth()
    for markup in (
      '<input type="password" name="pw">',
      "<input type='password' name='pw'>",
      "<input type=password name=pw>",
      '<input name="pw" type="password">',
      '<input class="c" id="pw" type="password" required>',
      '<input  type = "password"  name="pw" />',
      '<INPUT TYPE="PASSWORD" NAME="PW">',
    ):
      with self.subTest(markup=markup):
        resp = _mock_response(
          status=200, url="http://testapp.local:8000/auth/login/", text=markup,
        )
        self.assertFalse(
          self._check(auth, resp, cookies={"sessionid": "x"}),
          "a re-rendered login form was read as a successful login",
        )

  def test_a_change_password_widget_on_the_dashboard_is_not_a_rejection(self):
    """The mirror failure of the bug above, with the same end result.

    A dashboard that ships a change-password form, a persistent nav login box,
    or an SPA shell with a hidden password field is a real and common shape. If
    the password-field assertion fires there, the whole authenticated scan is
    aborted and every finding behind the login goes unlooked-for — which is what
    the assertion exists to prevent. Landing on a page we were redirected *to*,
    away from the login endpoint, is the signal that separates the two.
    """
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/dashboard/",
      history=[MagicMock()],
      text=(
        "<h1>Welcome back</h1>"
        '<form action="/account/password"><input type="password" name="new"></form>'
      ),
    )
    self.assertTrue(self._check(auth, resp, cookies={"sessionid": "abc"}))

  def test_a_data_type_attribute_is_not_a_password_field(self):
    """`\\btype` also matched `data-type` — the boundary sits after the hyphen.

    A component-library attribute on any post-login page would then read as a
    re-rendered login form and abort the scan.
    """
    auth = _make_auth()
    resp = _mock_response(
      status=200,
      url="http://testapp.local:8000/auth/login/",
      text='<input data-type="password-strength" name="q">',
    )
    self.assertTrue(self._check(auth, resp, cookies={"sessionid": "abc"}))

  def test_login_failure_multiword(self):
    """'login failed' in body -> failure."""
    auth = _make_auth()
    resp = _mock_response(text="<p>Login failed. Please try again.</p>")
    self.assertFalse(self._check(auth, resp, cookies={"sessionid": "x"}))

  def test_login_no_false_negative(self):
    """Page with 'failed' in dashboard text (not a failure marker) -> success if cookies set."""
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/dashboard/",
      text="<p>3 failed login attempts detected on your account.</p>",
      history=[MagicMock()],
    )
    self.assertTrue(self._check(auth, resp, cookies={"sessionid": "x"}))

  def test_hidden_failure_marker_is_not_rejection(self):
    """Recorded WordPress 6.8 dashboard after a good login: an aria-hidden events
    widget carries "An error occurred. Please try again."."""
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/wp-admin/",
      text='<p class="community-events-error-occurred" aria-hidden="true">'
           'An error occurred. Please try again.</p>',
      history=[MagicMock()],
    )
    self.assertTrue(self._check(auth, resp, cookies={"wordpress_logged_in_x": "v"}))

  def test_failure_marker_back_on_login_page_is_rejection(self):
    """A redirect back to the login path with a marker stays a rejection."""
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/auth/login/?error=1",
      text="<p>Invalid password.</p>",
      history=[MagicMock()],
    )
    self.assertFalse(self._check(auth, resp, cookies={"sessionid": "x"}))

  def test_login_failure_json_error(self):
    """JSON {"error": "bad creds"} -> failure."""
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/auth/login/",
      content_type="application/json",
    )
    resp.json.return_value = {"error": "bad credentials"}
    self.assertFalse(self._check(auth, resp, cookies={}))

  def test_login_failure_json_success_false(self):
    """JSON {"success": false} -> failure."""
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/auth/login/",
      content_type="application/json",
    )
    resp.json.return_value = {"success": False}
    self.assertFalse(self._check(auth, resp, cookies={}))

  def test_login_success_json(self):
    """JSON {"authenticated": true} + cookies -> success."""
    auth = _make_auth()
    resp = _mock_response(
      url="http://testapp.local:8000/auth/login/",
      content_type="application/json",
    )
    resp.json.return_value = {"authenticated": True}
    self.assertTrue(self._check(auth, resp, cookies={"token": "jwt"}))

  def test_login_failure_status(self):
    """401 -> failure."""
    auth = _make_auth()
    resp = _mock_response(status=401)
    self.assertFalse(self._check(auth, resp, cookies={"sessionid": "x"}))


class TestAuthManagerLifecycle(unittest.TestCase):

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_try_credentials_public(self, mock_requests):
    """try_credentials returns session on success, None on failure."""
    auth = _make_auth()
    # Mock login flow: GET returns CSRF, POST redirects with cookies
    mock_session = MagicMock()
    mock_session.get.return_value = _mock_response(
      text='<input type="hidden" name="csrf_token" value="tok">'
    )
    post_resp = _mock_response(
      url="http://testapp.local:8000/dashboard/",
      history=[MagicMock()],
    )
    mock_session.post.return_value = post_resp
    mock_session.cookies.get_dict.return_value = {"sessionid": "abc"}
    mock_requests.Session.return_value = mock_session

    result = auth.try_credentials("admin", "pass")
    self.assertIsNotNone(result)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_make_anonymous_session(self, mock_requests):
    """make_anonymous_session returns a fresh session."""
    auth = _make_auth()
    session = auth.make_anonymous_session()
    self.assertIsNotNone(session)

  def test_session_expiry(self):
    """is_expired returns True after GRAYBOX_SESSION_MAX_AGE."""
    auth = _make_auth()
    auth._created_at = time.time() - GRAYBOX_SESSION_MAX_AGE - 1
    self.assertTrue(auth.is_expired)

  def test_session_not_expired(self):
    """is_expired returns False for fresh session."""
    auth = _make_auth()
    auth._created_at = time.time()
    self.assertFalse(auth.is_expired)

  def test_auth_state_reflects_session_status(self):
    """auth_state exposes a typed snapshot of current session state."""
    auth = _make_auth()
    auth.official_session = MagicMock()
    auth.regular_session = None
    auth._auth_errors = ["official_login_failed"]
    auth._refresh_count = 2

    state = auth.auth_state

    self.assertTrue(state.official_authenticated)
    self.assertFalse(state.regular_authenticated)
    self.assertEqual(state.refresh_count, 2)
    self.assertEqual(state.auth_errors, ("official_login_failed",))

  def test_regular_only_state_has_an_authenticated_session(self):
    auth = _make_auth()
    auth.regular_session = MagicMock()
    self.assertTrue(auth.auth_state.has_authenticated_session)
    auth.regular_session = None
    self.assertFalse(auth.auth_state.has_authenticated_session)

  def test_cleanup_closes_sessions(self):
    """cleanup() closes all sessions."""
    auth = _make_auth()
    auth.official_session = MagicMock()
    auth.regular_session = MagicMock()
    auth.anon_session = MagicMock()
    auth._created_at = time.time()
    auth.cleanup()
    auth.official_session is None  # already set to None
    auth.regular_session is None
    auth.anon_session is None
    self.assertEqual(auth._created_at, 0.0)

  def test_ensure_sessions_failed_refresh_clears_stale_sessions(self):
    """Failed refresh tears down stale sessions instead of leaving mixed state."""
    auth = _make_auth()
    auth.official_session = MagicMock()
    auth.regular_session = MagicMock()
    auth._created_at = time.time() - GRAYBOX_SESSION_MAX_AGE - 1

    with patch.object(auth, "authenticate", return_value=False) as mock_auth:
      result = auth.ensure_sessions({"username": "admin", "password": "secret"})

    self.assertFalse(result)
    self.assertIsNone(auth.official_session)
    self.assertIsNone(auth.regular_session)
    self.assertEqual(auth.auth_state.refresh_count, 1)
    mock_auth.assert_called_once()

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  @patch("extensions.business.cybersec.red_mesh.graybox.auth.time.sleep")
  def test_authenticate_retries_transient_transport_error(self, mock_sleep, mock_requests):
    """Transient transport failures retry once before giving up."""
    import requests as real_requests

    auth = _make_auth()
    first_session = MagicMock()
    second_session = MagicMock()
    first_session.get.side_effect = real_requests.ConnectionError("temporary failure")
    second_session.get.return_value = _mock_response(
      text='<input type="hidden" name="csrf_token" value="tok">'
    )
    second_session.post.return_value = _mock_response(
      url="http://testapp.local:8000/dashboard/",
      history=[MagicMock()],
    )
    second_session.cookies.get_dict.return_value = {"sessionid": "abc"}
    # After Subphase 1.5 commit #3, only FormAuth.make_session() consumes
    # auth_strategies.requests.Session(); the anon session lives on the
    # AuthManager side of the import boundary and uses auth.requests.
    mock_requests.Session.side_effect = [first_session, second_session]
    mock_requests.RequestException = real_requests.RequestException

    result = auth.authenticate({"username": "admin", "password": "secret"})

    self.assertTrue(result)
    self.assertIs(auth.official_session, second_session)
    mock_sleep.assert_called_once()
    self.assertEqual(auth._auth_errors, [])

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_preflight_unreachable(self, mock_requests):
    """preflight_check returns error for unreachable target."""
    import requests as real_requests
    mock_requests.head.side_effect = real_requests.ConnectionError("refused")
    mock_requests.RequestException = real_requests.RequestException
    auth = _make_auth()
    err = auth.preflight_check()
    self.assertIsNotNone(err)
    self.assertIn("unreachable", err.lower())

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_preflight_login_404(self, mock_requests):
    """preflight_check returns error if an override login page returns 404."""
    mock_requests.head.return_value = _mock_response(status=200)
    mock_requests.get.return_value = _mock_response(status=404)
    mock_requests.RequestException = Exception
    auth = _make_auth(target_config=GrayboxTargetConfig(login_path="/custom/login"))
    err = auth.preflight_check()
    self.assertIsNotNone(err)
    self.assertIn("404", err)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_preflight_ok(self, mock_requests):
    """preflight_check returns None when target and login page are reachable."""
    mock_requests.head.return_value = _mock_response(status=200)
    mock_requests.get.return_value = _mock_response(status=200)
    mock_requests.RequestException = Exception
    auth = _make_auth()
    err = auth.preflight_check()
    self.assertIsNone(err)


class TestLoginSuccessIsJudgedOnTheRealClientsResponse(unittest.TestCase):
  """
  Every other test of `_is_login_success` hands it a response whose `history`
  was fabricated by `_mock_response`. Behind the real client that attribute was
  always empty: `GrayboxHttpClient.request` resolves redirects itself, one
  `allow_redirects=False` hop at a time, so `requests` never populated it. So
  `navigated_away` was permanently False and the password-field check rejected
  every post-login page that happened to carry one — a change-password widget, a
  persistent nav login box, an SPA shell. `authenticate()` returned None, the
  authenticated scan never ran, and every scenario behind the login reported
  "not vulnerable".

  This drives FormAuth through a real client so the fabricated state cannot hide
  the defect.
  """

  def _run(self, responses, allowlist):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import FormAuth
    from .conftest import private_ok_client

    client = private_ok_client("http://testapp.local:8000", allowlist=allowlist)
    underlying = MagicMock()
    underlying.cookies.get_dict.side_effect = (
      lambda: {"sessionid": "abc"} if underlying.request.call_count > 1 else {})
    underlying.request.side_effect = responses
    control = MagicMock()
    control.cookies.get_dict.return_value = {}
    control.request.return_value = _mock_response(
      status=302, url="http://testapp.local:8000/dashboard/",
      headers={"Location": "/auth/login/"})

    strategy = FormAuth(
      "http://testapp.local:8000",
      GrayboxTargetConfig(),
      verify_tls=False,
      http_client=client,
    )
    creds = MagicMock(username="admin", password="hunter2")
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests.Session",
      side_effect=[underlying, control],
    ):
      return strategy.authenticate(creds)

  def test_a_dashboard_carrying_a_password_widget_still_authenticates(self):
    login_form = '<form method="post"><input type="password" name="password"></form>'
    session = self._run(
      [
        _mock_response(
          status=200, url="http://testapp.local:8000/auth/login/", text=login_form,
        ),
        _mock_response(
          status=302, url="http://testapp.local:8000/auth/login/",
          headers={"Location": "/dashboard/"},
        ),
        _mock_response(
          status=200, url="http://testapp.local:8000/dashboard/",
          text='<h1>Welcome back</h1>'
               '<form action="/account/password">'
               '<input type="password" name="new"></form>',
        ),
      ],
      allowlist=["/auth/", "/dashboard/"],
    )
    self.assertIsNotNone(
      session,
      "a dashboard reached by redirect was rejected because it renders a "
      "change-password field, so the whole authenticated scan was skipped",
    )

  def test_a_re_rendered_login_form_is_still_rejected(self):
    """The guard the above must not disarm: no redirect, form still showing."""
    login_form = '<form method="post"><input type="password" name="password"></form>'
    self.assertIsNone(
      self._run(
        [
          _mock_response(
            status=200, url="http://testapp.local:8000/auth/login/", text=login_form,
          ),
          _mock_response(
            status=200, url="http://testapp.local:8000/auth/login/", text=login_form,
          ),
        ],
        allowlist=["/auth/"],
      ),
    )


class TestRegularOnlyAuthentication(unittest.TestCase):
  """RM-219: a scan with regular credentials only, admin (official) absent."""

  def _form_session(self, cookies=None, rejected=False):
    session = MagicMock()
    session.get.return_value = _mock_response(
      text='<input type="hidden" name="csrfmiddlewaretoken" value="tok">'
    )
    if rejected:
      session.post.return_value = _mock_response(
        url="http://testapp.local:8000/auth/login/",
        text='<input type="password" name="password">',
      )
      session.cookies.get_dict.return_value = {"csrftoken": "c"}
    else:
      session.post.return_value = _mock_response(
        url="http://testapp.local:8000/dashboard/", history=[MagicMock()],
      )
      jar = dict(cookies or {"sessionid": "s", "csrftoken": "c"})
      session.cookies.get_dict.side_effect = lambda: dict(jar)
      session._jar = jar
    return session

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_form_regular_only_logs_in_as_regular_with_no_official_request(self, mock_requests):
    session = self._form_session()
    mock_requests.Session.return_value = session
    auth = _make_auth()

    ok = auth.authenticate({"username": "", "password": ""},
                           {"username": "user", "password": "pw"})

    self.assertTrue(ok)
    self.assertIsNone(auth.official_session)
    self.assertIs(auth.regular_session, session)
    self.assertIs(auth.primary_session, session)
    self.assertEqual(auth.primary_principal, "regular")
    self.assertEqual(auth.admin_context, "absent")
    # One login: one GET of the login page and one POST, both as regular.
    self.assertEqual(session.post.call_count, 1)
    self.assertEqual(session.post.call_args.kwargs["data"]["username"], "user")

  def test_bearer_and_api_key_regular_only(self):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    for auth_type, creds, header in (
      ("bearer", {"bearer_token": "REG-TOKEN"}, "Authorization"),
      ("api_key", {"api_key": "REG-KEY"}, "X-Api-Key"),
    ):
      with self.subTest(auth_type=auth_type), patch(
        "extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests",
      ) as mock_requests:
        session = MagicMock()
        session.headers = {}
        session.params = {}
        mock_requests.Session.return_value = session
        cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(
          auth=AuthDescriptor(auth_type=auth_type),
        ))
        auth = AuthManager("http://api.example", cfg, verify_tls=False)

        self.assertTrue(auth.authenticate(None, creds))
        self.assertIsNone(auth.official_session)
        self.assertIs(auth.primary_session, session)
        self.assertIn(header, session.headers)
        # Only the regular principal built a session.
        self.assertEqual(mock_requests.Session.call_count, 1)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_rejected_regular_login_fails_and_names_the_principal(self, mock_requests):
    mock_requests.Session.return_value = self._form_session(rejected=True)
    auth = _make_auth()

    self.assertFalse(auth.authenticate(None, {"username": "user", "password": "bad"}))
    reason = auth.failure_reason()
    self.assertIn("Regular login rejected", reason)
    self.assertIn("no official credentials configured", reason)
    self.assertIn("login_rejected", reason)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_no_credentials_at_all_sends_nothing(self, mock_requests):
    auth = _make_auth()
    self.assertFalse(auth.authenticate(None, None))
    mock_requests.Session.assert_not_called()
    self.assertIn("no official or regular credentials", auth.failure_reason())

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_rejected_official_login_names_official(self, mock_requests):
    mock_requests.Session.return_value = self._form_session(rejected=True)
    auth = _make_auth()
    self.assertFalse(auth.authenticate({"username": "admin", "password": "bad"},
                                       {"username": "user", "password": "pw"}))
    self.assertTrue(auth.failure_reason().startswith("Official (admin) login rejected"))

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_ensure_sessions_does_not_reauthenticate_without_official(self, mock_requests):
    session = self._form_session()
    mock_requests.Session.return_value = session
    auth = _make_auth()
    regular = {"username": "user", "password": "pw"}
    self.assertTrue(auth.authenticate(None, regular))

    for _ in range(5):
      self.assertTrue(auth.ensure_sessions(None, regular))

    self.assertEqual(auth._refresh_count, 0)
    self.assertEqual(session.post.call_count, 1)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_server_side_logout_triggers_relogin(self, mock_requests):
    first = self._form_session()
    second = self._form_session()
    mock_requests.Session.side_effect = [first, second]
    auth = _make_auth()
    regular = {"username": "user", "password": "pw"}
    self.assertTrue(auth.authenticate(None, regular))

    # The server ended the session: the session cookie is gone, CSRF stays.
    del first._jar["sessionid"]
    self.assertTrue(auth.needs_refresh())
    self.assertTrue(auth.ensure_sessions(None, regular))
    self.assertIs(auth.primary_session, second)
    self.assertEqual(auth._refresh_count, 1)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_a_one_shot_flash_cookie_disappearing_is_not_a_logout(self, mock_requests):
    session = self._form_session(
      cookies={"sessionid": "s", "messages": "flash", "csrftoken": "c"})
    mock_requests.Session.return_value = session
    auth = _make_auth()
    self.assertTrue(auth.authenticate(None, {"username": "user", "password": "pw"}))
    del session._jar["messages"]
    self.assertFalse(auth.needs_refresh())
    del session._jar["sessionid"]  # every login cookie gone: logged out
    self.assertTrue(auth.needs_refresh())

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_probe_path_revalidates_the_primary_session_at_most_once_a_minute(self, mock_requests):
    import time
    mock_requests.Session.return_value = self._form_session()
    auth = _make_auth()
    self.assertTrue(auth.authenticate(None, {"username": "user", "password": "pw"}))
    def rejected(session):
      auth._auth_diagnostics.append({"stage": "authenticated_probe_rejected"})
      return False, False
    with patch.object(auth, "_authenticated_probe_path", return_value="/api/me"), \
         patch.object(auth, "_validate_authenticated_session",
                      side_effect=rejected) as validate:
      # Just authenticated: inside the 60 s window, no extra request.
      self.assertFalse(auth.needs_refresh())
      validate.assert_not_called()
      # Window over, and the probe path now rejects the session (a logout that
      # keeps the cookie, or a revoked bearer token): refresh.
      auth._liveness_checked_at = time.time() - 61
      self.assertTrue(auth.needs_refresh())
      self.assertEqual(validate.call_count, 1)
      validate.assert_called_with(auth.primary_session)
      # Checked again within the window: no further request.
      self.assertFalse(auth.needs_refresh())
      self.assertEqual(validate.call_count, 1)

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_probe_path_login_page_without_marker_or_identity_is_a_logout(self, mock_requests):
    """A 200 login page at the probe path lacks the configured marker or
    identity, or (form one-hop rule) a public page the anonymous control also
    gets: the session ended."""
    import time
    for stage in ("authenticated_probe_marker_missing",
                  "authenticated_probe_identity_missing",
                  "authenticated_probe_public_control"):
      with self.subTest(stage=stage):
        mock_requests.Session.return_value = self._form_session()
        auth = _make_auth()
        self.assertTrue(auth.authenticate(None, {"username": "user", "password": "pw"}))
        auth._liveness_checked_at = time.time() - 61

        def login_page(session, stage=stage):
          auth._auth_diagnostics.append({"stage": stage, "status": 200})
          return False, False
        with patch.object(auth, "_authenticated_probe_path", return_value="/api/me"), \
             patch.object(auth, "_validate_authenticated_session", side_effect=login_page):
          self.assertTrue(auth.needs_refresh())

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_probe_path_429_or_5xx_is_not_a_logout(self, mock_requests):
    import time
    mock_requests.Session.return_value = self._form_session()
    auth = _make_auth()
    self.assertTrue(auth.authenticate(None, {"username": "user", "password": "pw"}))
    auth._liveness_checked_at = time.time() - 61

    def throttled(session):
      auth._auth_diagnostics.append({"stage": "authenticated_probe_error", "status": 429})
      return False, False
    with patch.object(auth, "_authenticated_probe_path", return_value="/api/me"), \
         patch.object(auth, "_validate_authenticated_session", side_effect=throttled):
      self.assertFalse(auth.needs_refresh())

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_probe_path_transport_error_is_not_a_logout(self, mock_requests):
    import time
    mock_requests.Session.return_value = self._form_session()
    auth = _make_auth()
    self.assertTrue(auth.authenticate(None, {"username": "user", "password": "pw"}))
    auth._liveness_checked_at = time.time() - 61
    with patch.object(auth, "_authenticated_probe_path", return_value="/api/me"), \
         patch.object(auth, "_validate_authenticated_session",
                      return_value=(False, True)):
      self.assertFalse(auth.needs_refresh())

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_no_probe_path_means_no_liveness_request(self, mock_requests):
    import time
    mock_requests.Session.return_value = self._form_session()
    auth = _make_auth()
    self.assertTrue(auth.authenticate(None, {"username": "user", "password": "pw"}))
    auth._liveness_checked_at = time.time() - 61
    with patch.object(auth, "_validate_authenticated_session") as validate:
      self.assertFalse(auth.needs_refresh())
      validate.assert_not_called()

  @patch("extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests")
  def test_form_authenticate_resets_last_response(self, mock_requests):
    from extensions.business.cybersec.red_mesh.graybox.auth_strategies import FormAuth
    mock_requests.Session.return_value = self._form_session()
    strategy = FormAuth(
      "http://testapp.local:8000", GrayboxTargetConfig(), verify_tls=False)
    strategy.last_response = "stale"
    with patch.object(strategy, "make_session", side_effect=RuntimeError("stop")):
      with self.assertRaises(RuntimeError):
        strategy.authenticate({"username": "u", "password": "p"})
    self.assertIsNone(strategy.last_response)

  def test_cleanup_closes_each_distinct_session_once(self):
    auth = _make_auth()
    shared = MagicMock()
    auth.official_session = shared
    auth.regular_session = shared
    auth.cleanup()
    shared.close.assert_called_once()
    self.assertEqual(shared.get.call_count, 1)  # one logout request


class TestFormAuthFollowsOneInScopeRedirect(unittest.TestCase):
  """RM-071 Phase 2: a cookie session may be redirected; a bearer token may not."""

  def _authenticate(self, app, probe_path):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    from .conftest import private_ok_client
    from . import graybox_app_fixture as fx
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=AuthDescriptor(
      auth_type="form", authenticated_probe_path=probe_path)))
    client = private_ok_client(fx.BASE)
    auth = AuthManager(fx.BASE, cfg, verify_tls=False, http_client=client)
    with patch("requests.Session", side_effect=app.session_factory), patch("time.sleep"):
      ok = auth.authenticate("", {"username": "alice", "password": "pw"})
    return auth, ok

  def test_append_slash_301_after_login_authenticates_after_exactly_one_hop(self):
    from . import graybox_app_fixture as fx
    app = fx.DjangoApp()
    _auth, ok = self._authenticate(app, "/dashboard")
    self.assertTrue(ok)
    paths = [p for _sid, _m, p in app.log]
    start = paths.index("/dashboard")  # the login's own redirect to /dashboard/ comes before it
    # the probe and its one hop, then the anonymous control on the destination
    self.assertEqual(paths[start:], ["/dashboard", "/dashboard/", "/dashboard/"])

  def test_a_redirect_to_the_login_path_is_rejected_without_following_it(self):
    from . import graybox_app_fixture as fx
    app = fx.DjangoApp(mfa_pending=True)
    auth, ok = self._authenticate(app, "/dashboard/")
    self.assertFalse(ok)
    self.assertEqual(auth._auth_diagnostics[-1]["stage"], "authenticated_probe_redirect")
    log = app.log
    last = max(i for i, (_s, _m, p) in enumerate(log) if p == "/dashboard/")
    self.assertNotIn(fx.LOGIN, [p for _s, _m, p in log[last + 1:]])

  def test_a_form_redirect_to_another_origin_is_not_requested(self):
    auth = self._form_auth()
    sess = MagicMock()
    sess.get.return_value = _mock_response(
      status=302, headers={"Location": "http://evil.example/account/"})
    self.assertEqual(auth._validate_authenticated_session(sess), (False, False))
    self.assertEqual(sess.get.call_count, 1)
    self.assertEqual(auth._auth_diagnostics[-1]["stage"], "authenticated_probe_redirect")

  def _form_auth(self, **kwargs):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=AuthDescriptor(
      auth_type="form", authenticated_probe_path="/account", **kwargs)))
    return AuthManager("http://api.example", cfg, verify_tls=False)

  def test_a_target_sent_bad_port_in_location_rejects_instead_of_raising(self):
    auth = self._form_auth()
    for location in ("http://api.example:99999/account/", "http://[bad/"):
      with self.subTest(location=location):
        sess = MagicMock()
        sess.get.return_value = _mock_response(status=302, headers={"Location": location})
        self.assertEqual(auth._validate_authenticated_session(sess), (False, False))
        self.assertEqual(sess.get.call_count, 1)

  def test_a_form_redirect_to_the_logout_path_is_not_followed(self):
    # Following it would end the very session being checked.
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    cfg = GrayboxTargetConfig(logout_path="/auth/logout/", api_security=ApiSecurityConfig(
      auth=AuthDescriptor(auth_type="form", authenticated_probe_path="/account")))
    auth = AuthManager("http://api.example", cfg, verify_tls=False)
    sess = MagicMock()
    sess.get.return_value = _mock_response(status=302, headers={"Location": "/auth/logout/"})
    self.assertEqual(auth._validate_authenticated_session(sess), (False, False))
    self.assertEqual(sess.get.call_count, 1)

  def test_an_explicit_default_port_is_the_same_origin(self):
    auth = self._form_auth()
    sess = MagicMock()
    sess.get.side_effect = [
      _mock_response(status=301, headers={"Location": "http://api.example:80/account/"}),
      _mock_response(status=200),
    ]
    with patch.object(auth, "_anonymous_control_response",
                      return_value=_mock_response(status=302)):
      self.assertEqual(auth._validate_authenticated_session(sess), (True, False))
    self.assertEqual(sess.get.call_args.args[0], "http://api.example/account/")

  def test_a_form_redirect_to_a_public_page_is_rejected_by_the_control(self):
    # The hop lands on a 200 page the anonymous control also gets: nothing proves the login.
    auth = self._form_auth()
    sess = MagicMock()
    sess.get.side_effect = [
      _mock_response(status=302, headers={"Location": "/welcome/"}),
      _mock_response(status=200, text="public"),
    ]
    with patch.object(auth, "_anonymous_control_response",
                      return_value=_mock_response(status=200, text="public")) as control:
      self.assertEqual(auth._validate_authenticated_session(sess), (False, False))
    self.assertEqual(control.call_args.args[1], "http://api.example/welcome/")
    self.assertEqual(auth._auth_diagnostics[-1]["stage"], "authenticated_probe_public_control")

  def test_a_form_303_after_a_post_probe_is_followed_with_get(self):
    auth = self._form_auth(
      authenticated_probe_method="POST", allow_non_readonly_auth_validation_method=True)
    sess = MagicMock()
    sess.post.return_value = _mock_response(status=303, headers={"Location": "/account/"})
    sess.get.return_value = _mock_response(status=200)
    with patch.object(auth, "_anonymous_control_response",
                      return_value=_mock_response(status=401)) as control:
      auth._validate_authenticated_session(sess)
    self.assertEqual(sess.post.call_count, 1)
    self.assertEqual(sess.get.call_args.args[0], "http://api.example/account/")
    self.assertEqual(control.call_args.args[0], "GET")

  def test_bearer_still_rejects_a_non_login_301_without_following_it(self):
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      ApiSecurityConfig, AuthDescriptor,
    )
    cfg = GrayboxTargetConfig(api_security=ApiSecurityConfig(auth=AuthDescriptor(
      auth_type="bearer", authenticated_probe_path="/api/me")))
    auth = AuthManager("http://api.example", cfg, verify_tls=False)
    sess = MagicMock()
    sess.get.return_value = _mock_response(status=301, headers={"Location": "/api/me/"})
    self.assertEqual(auth._validate_authenticated_session(sess), (False, False))
    self.assertEqual(sess.get.call_count, 1)


if __name__ == '__main__':
  unittest.main()
