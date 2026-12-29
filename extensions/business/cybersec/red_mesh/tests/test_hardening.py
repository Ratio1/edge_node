import json
import threading
import unittest
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch
import requests

from .conftest import mock_plugin_modules


class TestLlmRetryHardening(unittest.TestCase):

  def test_call_llm_agent_api_retries_transient_connection_error(self):
    from extensions.business.cybersec.red_mesh.mixins.redmesh_llm_agent import _RedMeshLlmAgentMixin

    class MockHost(_RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def semaphore_get_env(self):
        return {"API_IP": "127.0.0.1", "API_PORT": "8080"}

      def P(self, *_args, **_kwargs):
        return None

      def Pd(self, *_args, **_kwargs):
        return None

    class Response:
      status_code = 200

      @staticmethod
      def json():
        return {"analysis": "ok"}

    host = MockHost()
    original_request = requests.Session.request
    calls = {"count": 0}

    def flaky_post(*_args, **_kwargs):
      calls["count"] += 1
      if calls["count"] == 1:
        raise requests.exceptions.ConnectionError("temporary")
      return Response()

    requests.Session.request = flaky_post
    try:
      result = host._call_llm_agent_api("/chat", payload={"messages": []})
    finally:
      requests.Session.request = original_request

    self.assertEqual(result["analysis"], "ok")
    self.assertEqual(calls["count"], 2)

  def test_call_llm_agent_api_returns_error_after_retry_exhaustion(self):
    from extensions.business.cybersec.red_mesh.mixins.redmesh_llm_agent import _RedMeshLlmAgentMixin

    class MockHost(_RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def semaphore_get_env(self):
        return {"API_IP": "127.0.0.1", "API_PORT": "8080"}

      def __init__(self):
        self.audit_events = []

      def P(self, *_args, **_kwargs):
        return None

      def Pd(self, *_args, **_kwargs):
        return None

      def _log_audit_event(self, event, payload):
        self.audit_events.append((event, payload))

    host = MockHost()
    original_request = requests.Session.request
    calls = {"count": 0}

    def refused_post(*_args, **_kwargs):
      calls["count"] += 1
      raise requests.exceptions.ConnectionError("refused")

    requests.Session.request = refused_post
    try:
      result = host._call_llm_agent_api("/chat", payload={"messages": []})
    finally:
      requests.Session.request = original_request

    self.assertEqual(calls["count"], 2)
    self.assertEqual(result["status"], "retry_exhausted")
    self.assertTrue(result["retryable"])
    self.assertEqual(host.audit_events[-1][0], "retry_exhausted")

  def test_a_timeout_and_a_provider_change_are_final_and_keep_their_cause(self):
    from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as module

    class MockHost(module._RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def semaphore_get_env(self):
        return {"API_IP": "127.0.0.1", "API_PORT": "8080"}

      def P(self, *_args, **_kwargs):
        return None

      Pd = P

    def reply(status, body=None):
      response = MagicMock(status_code=status, text="upstream text with status 200 and 540 s")
      response.json.side_effect = None if body is not None else ValueError("not JSON")
      response.json.return_value = body
      return response

    def coded(code, **extra):
      return {"detail": {"code": code, "detail": "stopped with status 200 after 540 s", **extra}}

    for name, outcome, error, limit in (
      ("own limit", requests.exceptions.ReadTimeout("busy"), "llm_call_timeout", 990),
      ("agent limit", reply(504, coded("llm_call_timeout", limit_seconds=540)), "llm_call_timeout", 540),
      ("limit without a number", reply(504, coded("llm_call_timeout", limit_seconds=None)), "llm_call_timeout", None),
      ("HTTP front", reply(504), "llm_call_timeout", None),
      ("provider changed", reply(409, coded("llm_provider_changed")), "llm_provider_changed", None),
    ):
      with self.subTest(name), patch.object(module.requests.Session, "request", side_effect=[outcome]) as post:
        result = MockHost()._call_llm_agent_api("/chat", payload={"messages": []})
        self.assertEqual((result["error"], result.get("limit_seconds")), (error, limit))
        self.assertEqual(post.call_count, 1)
        self.assertEqual(post.call_args.kwargs["timeout"], 990)

  def test_a_body_that_stalls_after_the_headers_is_a_final_timeout(self):
    from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as module

    class MockHost(module._RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def P(self, *_args, **_kwargs):
        return None

      Pd = P

    release, posts = threading.Event(), []

    class Stalled(BaseHTTPRequestHandler):
      def log_message(self, *_args):
        return

      def do_POST(self):
        posts.append(self.path)
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", "100")
        self.end_headers()
        self.wfile.write(b"{")
        self.wfile.flush()
        release.wait(5)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Stalled)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    self.addCleanup(server.server_close)
    self.addCleanup(server.shutdown)
    self.addCleanup(release.set)
    with patch.object(module, "LLM_AGENT_CALL_TIMEOUT_SECONDS", 0.3):
      result = MockHost()._call_llm_agent_api(
        "/chat", payload={"messages": []}, address=("127.0.0.1", server.server_port))
    self.assertEqual((result["error"], posts), ("llm_call_timeout", ["/chat"]))

  def test_a_connect_timeout_is_a_refused_connection_and_not_a_model_timeout(self):
    from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as module

    class MockHost(module._RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def P(self, *_args, **_kwargs):
        return None

      Pd = P

    results = []
    for failure in (requests.exceptions.ConnectTimeout("dropped"), requests.exceptions.ConnectionError("refused")):
      with patch.object(module.requests.Session, "request", side_effect=failure) as request:
        results.append(MockHost()._call_llm_agent_api("/chat", payload={}, address=("127.0.0.1", 8080)))
      self.assertEqual(request.call_count, 2)
    self.assertEqual(results[0], results[1])
    self.assertNotEqual(results[0]["error"], "llm_call_timeout")

  def test_a_full_queue_is_tried_again(self):
    from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as module

    class MockHost(module._RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def semaphore_get_env(self):
        return {"API_IP": "127.0.0.1", "API_PORT": "8080"}

      def P(self, *_args, **_kwargs):
        return None

      Pd = P

    busy = MagicMock(status_code=503, text="{}")
    busy.json.return_value = {}
    with patch.object(module.requests.Session, "request", return_value=busy) as post:
      result = MockHost()._call_llm_agent_api("/chat", payload={"messages": []})
    self.assertEqual((post.call_count, result["http_status"]), (2, 503))

  def test_call_llm_agent_api_does_not_retry_non_retryable_provider_rejection(self):
    from extensions.business.cybersec.red_mesh.mixins.redmesh_llm_agent import _RedMeshLlmAgentMixin

    class MockHost(_RedMeshLlmAgentMixin):
      cfg_llm_agent = {"ENABLED": True}

      def semaphore_get_env(self):
        return {"API_IP": "127.0.0.1", "API_PORT": "8080"}

      def P(self, *_args, **_kwargs):
        return None

      def Pd(self, *_args, **_kwargs):
        return None

    class Response:
      status_code = 500
      text = '{"detail":"Third-party API returned status 400"}'

      @staticmethod
      def json():
        return {"detail": "Third-party API returned status 400"}

    host = MockHost()
    original_request = requests.Session.request
    calls = {"count": 0}

    def rejected_post(*_args, **_kwargs):
      calls["count"] += 1
      return Response()

    requests.Session.request = rejected_post
    try:
      result = host._call_llm_agent_api("/chat", payload={"messages": []})
    finally:
      requests.Session.request = original_request

    self.assertEqual(calls["count"], 1)
    self.assertEqual(result["status"], "provider_request_error")
    self.assertEqual(result["provider_status"], 400)
    self.assertFalse(result["retryable"])


class TestAuditLogHardening(unittest.TestCase):

  def test_audit_log_uses_bounded_deque(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = PentesterApi01Plugin.__new__(PentesterApi01Plugin)
    plugin._audit_log = deque(maxlen=3)
    plugin.time = lambda: 123.0
    plugin.ee_addr = "0xnode"
    plugin.ee_id = "node-1"
    plugin.json_dumps = json.dumps
    plugin.P = lambda *_args, **_kwargs: None

    for idx in range(5):
      plugin._log_audit_event(f"event-{idx}", {"ordinal": idx})

    self.assertIsInstance(plugin._audit_log, deque)
    self.assertEqual(plugin._audit_log.maxlen, 3)
    self.assertEqual(len(plugin._audit_log), 3)
    self.assertEqual([entry["event"] for entry in plugin._audit_log], ["event-2", "event-3", "event-4"])
