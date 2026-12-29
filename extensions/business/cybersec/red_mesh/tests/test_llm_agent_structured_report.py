"""Phase 4 PR-4.1 plumbing — `_run_structured_report_sections` adapter
test (post-merge followup #4 / option B).

Verifies the LLM Agent mixin's adapter that bridges:
  - the existing `/chat` HTTP endpoint (returns OpenAI-shape JSON), to
  - the chat-callable signature `generate_exec_summary` expects:
      (messages, max_tokens, temperature) -> str

The adapter must:
  - return None when the LLM agent is disabled
  - return None when the chat endpoint returns an error
  - extract `choices[0].message.content` correctly on success
  - persist the dict form of LlmReportSections on success
  - tolerate errors from generate_exec_summary itself (return None)
  - read the provider and window from one `/status` call and pin the provider

The adapter tests mock `_call_llm_agent_api`; `AgentHttpTests` replaces
`requests` below it and answers in the agent's own HTTP shapes.
"""
from __future__ import annotations

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh.llm_secret_mask import config_secrets
from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent
from extensions.business.cybersec.red_mesh.mixins.redmesh_llm_agent import _RedMeshLlmAgentMixin as LlmAgentMixin
from extensions.business.cybersec.red_mesh.services.finalization import _llm_failure_reason


def _valid_llm_response_content() -> str:
  """A complete LlmReportSections JSON the validator accepts."""
  return json.dumps({
    "executive_headline": "Critical Apache exposure requires immediate remediation and retesting.",
    "background_draft": "Engagement targeted the perimeter of the example.com infrastructure to assess external exposure.",
    "overall_posture": "The external surface shows a high-severity finding requiring prompt remediation; otherwise hardening is acceptable.",
    "recommendation_summary": [
      "Patch the Apache HTTP server to 2.4.51 to remediate CVE-2021-41773.",
      "Disable mod_cgi until the Apache upgrade has been verified end-to-end.",
      "Rotate any credentials disclosed via configuration files exposed by the path-traversal flaw.",
    ],
    "strategic_roadmap": {
      "near_term": ["Upgrade Apache to 2.4.51 within 48 hours."],
      "mid_term": ["Establish a monthly external-perimeter scan cadence."],
      "long_term": ["Adopt continuous attack-surface management tooling."],
    },
    "attack_chain_narratives": [
      "Apache path traversal exposes /etc/passwd and httpd.conf, providing the credentials to access internal services from the public-facing host.",
    ],
    "coverage_gaps": [
      "Internal-segment scanning was out of scope; lateral-movement risk from the breached perimeter remains unassessed.",
    ],
    "conclusion": "Posture is acceptable once the Apache CVE is closed; perimeter hardening is otherwise in line with industry baselines.",
  })


LOCAL_AGENT = {
  "provider": "local", "model": None, "prompt_profile": "local_cybersecqwen_quota_v1",
  "timeout_seconds_requested": 540, "timeout_seconds_effective": 540, "timeout_seconds": 540, "model_n_ctx": 4096,
  "value_sources": {"provider": "default", "model": "default", "timeout_seconds": "card", "model_n_ctx": "semaphore"},
  "ignored_keys": [],
}
REMOTE_AGENT = {
  **LOCAL_AGENT, "provider": "remote", "model": "remote-model", "prompt_profile": "remote_rich_v1",
  "model_n_ctx": None, "value_sources": {**LOCAL_AGENT["value_sources"], "provider": "card"},
}


class _FakeOwner(LlmAgentMixin):
  """Minimal stand-in for the plugin instance LlmAgentMixin runs on.

  Inherits from the mixin so helper methods (e.g. diagnostic logging)
  are resolvable on the owner just as they would be on a real plugin.
  """

  def __init__(
    self, *,
    enabled: bool = True,
    chat_response: dict | None = None,
    chat_raises: Exception | None = None,
    agent_config: dict | None = None,
  ):
    self._agent_config = LOCAL_AGENT if agent_config is None else agent_config
    self._enabled = enabled
    self._chat_response = chat_response
    self._chat_raises = chat_raises
    self._calls: list[dict] = []
    self._logs: list[str] = []

  # Mixin uses self.P for logging.
  def P(self, msg, *_args, **_kwargs):
    self._logs.append(str(msg))

  # Mixin uses self.Pd for debug logging.
  def Pd(self, msg, *_args, **_kwargs):
    pass

  @property
  def cfg_llm_agent(self):
    return {"ENABLED": self._enabled}

  def get_upstream_config(self):
    return {"LLM_AGENT": {"ENABLED": self._enabled}}

  def _materialize_per_node_config(self, config):
    return config

  def semaphore_get_env(self):
    return {"API_IP": "127.0.0.1", "API_PORT": "8080"}

  def _semaphore_get_keys(self):
    return ["llm_agent"]

  def _call_llm_agent_api(self, *, endpoint: str, method: str, payload: dict | None = None, **_options):
    if endpoint == "/status":
      return {"status": "ok", "config": self._agent_config}
    self._calls.append({
      "endpoint": endpoint,
      "method": method,
      "payload": payload,
    })
    if self._chat_raises is not None:
      raise self._chat_raises
    return self._chat_response or {}


# Bind the mixin method to the fake owner.
def _run(owner: _FakeOwner, **kwargs):
  return LlmAgentMixin._run_structured_report_sections.__get__(owner)(**kwargs)


class StructuredReportAdapterTests(unittest.TestCase):
  def setUp(self):
    self._orig_live_llm = os.environ.get("LIVE_LLM")

  def tearDown(self):
    if self._orig_live_llm is None:
      os.environ.pop("LIVE_LLM", None)
    else:
      os.environ["LIVE_LLM"] = self._orig_live_llm

  # -----------------------------------------------------------------
  def test_a_password_the_model_wrote_is_masked_in_the_returned_report_and_log(self):
    reply = json.loads(_valid_llm_response_content())
    reply["conclusion"] = "Act now. The password is Velvet99x."
    owner = _FakeOwner(
      chat_response={"choices": [{"message": {"content": json.dumps(reply)}}]}, agent_config=REMOTE_AGENT)
    findings = [{"severity": "HIGH", "title": "x", "cve": ["CVE-2021-41773"]}]
    out = _run(owner, job_id="job-1", findings=findings, aggregated_report={})
    self.assertNotIn("Velvet99x", json.dumps(out) + " ".join(owner._logs))
    self.assertIn("***", json.dumps(out))

  def test_the_jobs_secrets_are_masked_before_either_prompt_is_built(self):
    # The chat call is replaced, so only the masking of the input can hide a short password here.
    for agent in (LOCAL_AGENT, REMOTE_AGENT):
      with self.subTest(provider=agent["provider"]):
        owner = _FakeOwner(agent_config=agent)
        _run(owner, job_id="j1", findings=[{"severity": "HIGH", "title": "Sign in as qa / Ab12 works"}],
             aggregated_report={}, job_secrets=config_secrets({"username": "qa", "password": "Ab12"}))
        prompt = json.dumps(owner._calls[0]["payload"])
        self.assertIn("qa / ***", prompt)
        self.assertNotIn("Ab12", prompt)

  def test_a_failure_before_any_model_call_is_logged_without_a_password(self):
    owner = _FakeOwner()
    out = _run(owner, job_id="j1", findings=[], aggregated_report={},
               before_provider_call=MagicMock(side_effect=RuntimeError("The password is Velvet99x.")))
    self.assertEqual(owner._calls, [])
    self.assertNotIn("Velvet99x", json.dumps(out) + " ".join(owner._logs))
    self.assertTrue(any("stopped before any model call" in line and "***" in line for line in owner._logs))

  def test_returns_none_when_llm_disabled(self):
    owner = _FakeOwner(enabled=False, chat_response={"choices": [{"message": {"content": "x"}}]})
    out = _run(owner, job_id="j1", findings=[], aggregated_report={})
    self.assertIsNone(out)
    self.assertEqual(owner._calls, [])  # never called the chat endpoint

  def test_extracts_assistant_content_on_success(self):
    owner = _FakeOwner(chat_response={
      "choices": [{"message": {"content": _valid_llm_response_content()}}],
    })
    out = _run(
      owner, job_id="j1",
      findings=[{
        "severity": "CRITICAL",
        "title": "Apache RCE",
        "cve": ["CVE-2021-41773"],
        "port": 80,
        "protocol": "http",
        "probe": "service_http",
        "category": "service",
      }],
      aggregated_report={"total_findings": 1, "total_open_ports": 1, "total_services": 1},
    )
    self.assertIsNotNone(out)
    self.assertIsInstance(out, dict)
    self.assertIn("background_draft", out)
    self.assertIn("recommendation_summary", out)
    # Endpoint hit at least once. generate_exec_summary may retry
    # corrective-style if the validator flags missing content; we
    # don't assert exact attempt count because that's the service's
    # business, not the adapter's.
    self.assertGreaterEqual(len(owner._calls), 1)
    self.assertEqual(owner._calls[0]["endpoint"], "/chat")
    self.assertEqual(owner._calls[0]["method"], "POST")
    # The /chat payload carries the OpenAI message shape.
    self.assertIn("messages", owner._calls[0]["payload"])
    self.assertGreater(len(owner._calls[0]["payload"]["messages"]), 0)
    self.assertNotIn("response_format", owner._calls[0]["payload"])
    self.assertEqual(out["prompt_profile"], "local_cybersecqwen_quota_v1")
    self.assertEqual(out["provider_path"], "local")

  def test_remote_profile_uses_json_object_response_format(self):
    owner = _FakeOwner(agent_config=REMOTE_AGENT, chat_response={
      "choices": [{"message": {"content": _valid_llm_response_content()}}],
    })
    out = _run(
      owner,
      job_id="j1",
      findings=[{
        "severity": "HIGH",
        "title": "Authorization bypass",
        "port": 443,
      }],
      aggregated_report={"total_findings": 1},
    )

    self.assertIsNotNone(out)
    self.assertEqual(out["prompt_profile"], "remote_rich_v1")
    self.assertEqual(out["provider_path"], "remote")
    self.assertEqual(
      owner._calls[0]["payload"]["response_format"],
      {"type": "json_object"},
    )
    self.assertEqual(owner._calls[0]["payload"]["temperature"], 0.25)
    self.assertEqual(owner._calls[0]["payload"]["max_tokens"], 3072)
    self.assertEqual(owner._calls[0]["payload"]["provider"], "remote")
    self.assertEqual(out["model"], "remote-model")

  def test_remote_report_sends_twelve_findings(self):
    owner = _FakeOwner(agent_config=REMOTE_AGENT, chat_response={
      "choices": [{"message": {"content": _valid_llm_response_content()}}],
    })
    findings = [{"severity": "HIGH", "title": f"Finding {n}", "port": 443} for n in range(30)]
    _run(owner, job_id="j1", findings=findings, aggregated_report={})
    self.assertIn('"included_findings":12,"truncated_findings":18', owner._calls[0]["payload"]["messages"][1]["content"])

  def test_persists_fallback_skeleton_on_validation_failure(self):
    # LLM returns parseable but content-empty JSON twice — corrective
    # retry won't fix it, so generate_exec_summary returns the
    # fallback skeleton with error=True. We still want to persist the
    # dict so Appendix C can show what happened.
    bad_json = json.dumps({"background_draft": ""})
    owner = _FakeOwner(chat_response={
      "choices": [{"message": {"content": bad_json}}],
    })
    out = _run(owner, job_id="j1", findings=[], aggregated_report={})
    self.assertIsNotNone(out)
    self.assertIsInstance(out, dict)
    # The skeleton has every field, just with empty values.
    self.assertIn("background_draft", out)

  def test_kept_report_stores_only_the_removals_and_logs_no_removed_text(self):
    content = json.loads(_valid_llm_response_content())
    claim = "The host is compromised."
    # The long headline adds a length warning, which a kept report does not store.
    content.update(executive_headline="Exposed service. " * 20, conclusion=f"Act now.\n\n{claim}")
    owner = _FakeOwner(chat_response={"choices": [{"message": {"content": json.dumps(content)}}]})
    out = _run(owner, job_id="j1", findings=[{"severity": "HIGH", "title": "x", "cve": ["CVE-2021-41773"]}],
               aggregated_report={})
    self.assertNotIn("error", out)
    self.assertEqual(out["conclusion"], "Act now.")
    self.assertEqual(out["validation"], {"ok": True, "errors": [], "warnings": [
      {"code": "unsupported_claim_removed", "field": "conclusion", "message": claim}]})
    removal_logs = [line for line in owner._logs if "Unsupported claims removed" in line]
    self.assertEqual(len(removal_logs), 1)
    self.assertFalse(any("compromised" in line for line in owner._logs), owner._logs)

  def test_dropped_value_is_not_logged_as_an_unsupported_claim(self):
    content = {**json.loads(_valid_llm_response_content()), "coverage_gaps": ["Phishing.", 7]}
    owner = _FakeOwner(chat_response={"choices": [{"message": {"content": json.dumps(content)}}]})
    out = _run(owner, job_id="j1", findings=[{"severity": "HIGH", "title": "x", "cve": ["CVE-2021-41773"]}],
               aggregated_report={})
    self.assertEqual([w["code"] for w in out["validation"]["warnings"]], ["section_value_dropped"])
    self.assertEqual([line for line in owner._logs if "LLM report of job" in line],
                     ["Non-text values left out of the LLM report of job j1: coverage_gaps"])

  def test_clean_report_stores_no_validation(self):
    owner = _FakeOwner(chat_response={"choices": [{"message": {"content": _valid_llm_response_content()}}]})
    out = _run(owner, job_id="j1", findings=[{"severity": "HIGH", "title": "x", "cve": ["CVE-2021-41773"]}],
               aggregated_report={})
    self.assertNotIn("error", out)
    self.assertNotIn("validation", out)

  def test_persists_fallback_when_chat_returns_error(self):
    # Chat endpoint returns an error envelope. The adapter's
    # closure returns "" → generate_exec_summary treats that as a
    # failure → returns the marker-populated fallback skeleton.
    # The dict is still persisted so Appendix C can show what
    # happened.
    owner = _FakeOwner(chat_response={"error": "API key missing", "status": "error"})
    out = _run(owner, job_id="j1", findings=[], aggregated_report={})
    self.assertIsNotNone(out)
    self.assertIsInstance(out, dict)
    # background_draft is populated with the validation-failed marker.
    self.assertIn("AI generation failed validation", out["background_draft"])

  def test_persists_fallback_when_chat_endpoint_raises(self):
    # _call_llm_agent_api raises. generate_exec_summary catches the
    # exception inside its own try/except (services/llm_structured.py
    # treats an llm_call exception as failure) and returns the
    # fallback skeleton. Adapter's outer try/except is for
    # generate_exec_summary itself raising, which is rare.
    owner = _FakeOwner(chat_raises=RuntimeError("HTTP 500"))
    out = _run(owner, job_id="j1", findings=[], aggregated_report={})
    self.assertIsNotNone(out)
    self.assertIsInstance(out, dict)
    self.assertIn("AI generation failed validation", out["background_draft"])

  def test_upstream_http_status_survives_in_structured_call_log(self):
    from extensions.business.cybersec.red_mesh.mixins import redmesh_llm_agent as mod
    owner = _FakeOwner(chat_response={"status": "error", "error": "llm_agent_api_returned_status",
                                      "upstream_status": 429, "detail": "LLM Agent API returned status 429"})
    def call_once(**kwargs):
      kwargs["llm_call"]([], 100, 0.1)
    with patch.object(mod, "generate_exec_summary", call_once):
      self.assertIsNone(_run(owner, job_id="j1", findings=[], aggregated_report={}))
    self.assertTrue(any("HTTP status 429" in message for message in owner._logs), owner._logs)

  def test_persists_fallback_when_choices_empty(self):
    owner = _FakeOwner(chat_response={"choices": []})
    out = _run(owner, job_id="j1", findings=[], aggregated_report={})
    self.assertIsNotNone(out)
    self.assertIn("AI generation failed validation", out["background_draft"])

  def test_failure_emits_per_attempt_diagnostic_log(self):
    # Both attempts return prose instead of JSON. The launcher must
    # log per-attempt diagnostics (length, parser hints, code, head/tail)
    # so a future operator can triage similar issues from the journal
    # without needing a re-run.
    prose = "I'm sorry, I cannot produce that output. Please rephrase."
    owner = _FakeOwner(chat_response={
      "choices": [{"message": {"content": prose}}],
    })
    _run(owner, job_id="job-prose", findings=[], aggregated_report={})

    diag_lines = [line for line in owner._logs if "[LLM-DIAG]" in line]
    self.assertGreaterEqual(len(diag_lines), 1,
                            f"expected per-attempt diagnostics, got: {owner._logs}")
    # Each diagnostic carries the job id, attempt number, response length,
    # chunk name, validation code, the parser-hint flags, and bounded
    # head/tail snippets.
    first = diag_lines[0]
    self.assertIn("job=job-prose", first)
    self.assertIn("attempt=1", first)
    self.assertIn("chunk=posture", first)
    self.assertIn("elapsed=", first)
    self.assertIn("raw_len=", first)
    self.assertIn("codes=json_parse_failed", first)
    self.assertIn("appears_prose", first)
    self.assertIn("no_open_brace", first)
    self.assertIn("head=", first)

  def test_fixture_cache_env_does_not_gate_runtime_chat_endpoint(self):
    for live_llm_value in (None, "0"):
      with self.subTest(LIVE_LLM=live_llm_value):
        if live_llm_value is None:
          os.environ.pop("LIVE_LLM", None)
        else:
          os.environ["LIVE_LLM"] = live_llm_value

        owner = _FakeOwner(chat_response={
          "choices": [{"message": {"content": _valid_llm_response_content()}}],
        })
        out = _run(
          owner,
          job_id="j1",
          findings=[{
            "severity": "CRITICAL",
            "title": "Apache RCE",
            "cve": ["CVE-2021-41773"],
            "port": 80,
            "protocol": "http",
            "probe": "service_http",
            "category": "service",
          }],
          aggregated_report={
            "total_findings": 1,
            "total_open_ports": 1,
            "total_services": 1,
          },
        )

        self.assertIsNotNone(out)
        self.assertFalse(out.get("error", False))
        self.assertGreaterEqual(len(owner._calls), 1)
        self.assertEqual(owner._calls[0]["endpoint"], "/chat")


class _HttpOwner(LlmAgentMixin):
  """The real mixin, HTTP call included, on a plugin card."""

  def __init__(self, card=None, env=None, semaphored_keys=("llm_agent",)):
    self._card = {"LLM_AGENT": {"ENABLED": True}} if card is None else card
    self.cfg_llm_agent = self._card["LLM_AGENT"]
    self.env = {"API_IP": "127.0.0.1", "API_HOST": "10.0.0.1", "API_PORT": "8080"} if env is None else env
    self.semaphored_keys = list(semaphored_keys)
    self.logs = []

  def P(self, message, *_args, **_kwargs):
    self.logs.append(str(message))

  def Pd(self, *_args, **_kwargs):
    pass

  def semaphore_get_env(self):
    return self.env

  def _semaphore_get_keys(self):
    return self.semaphored_keys

  def get_upstream_config(self):
    return self._card

  def _materialize_per_node_config(self, config):
    """Stand in for the framework: the overlay of this node, `node-a`."""
    overlay = config.pop("PER_NODE_CONFIG", {}).get("byNode", {}).get("node-a", {})
    return {**config, **overlay}

  def effective_configs(self):
    return [json.loads(line.split(": ", 1)[1]) for line in self.logs if line.startswith("LLM effective config")]

  def effective_config(self):
    lines = self.effective_configs()
    assert len(lines) == 1, lines
    return lines[0]


def _http(status, body):
  response = MagicMock(status_code=status, text=json.dumps(body))
  response.json.return_value = body
  return response


def _status(config, **changes):
  return _http(200, {"result": {"status": "ok", "metrics": {}, "config": {**config, **changes}}})


def _reply(content=None, model="engine-model"):
  return _http(200, {"choices": [{"message": {"content": content or _valid_llm_response_content()}}],
                     "model": model, "provider": "local", "usage": {}})


class AgentHttpTests(unittest.TestCase):
  FINDINGS = [{"severity": "HIGH", "title": f"Finding {n}", "description": "Long text. " * 40, "port": 443,
               "cve": ["CVE-2021-41773"]} for n in range(24)]

  def run_report(self, owner, status, replies, **kwargs):
    with patch.object(requests.Session, "request", side_effect=[status, *replies]) as request:
      out = _run(owner, job_id="j1", findings=self.FINDINGS, aggregated_report={}, **kwargs)
    self.urls = [call.args[1] for call in request.call_args_list]
    self.status_reads = sum(url.endswith("/status") for url in self.urls)
    self.posts = [call.kwargs["json"] for call in request.call_args_list if call.args[0] == "POST"]
    return out

  def test_one_status_read_pins_the_provider_and_one_finding_set_for_all_chunks(self):
    owner = _HttpOwner()
    out = self.run_report(owner, _status(LOCAL_AGENT, model_n_ctx=8192), [_reply()] * 3)
    self.assertNotIn("error", out)
    self.assertEqual(self.status_reads, 1)
    self.assertEqual([body["provider"] for body in self.posts], ["local"] * 3)
    self.assertEqual([body["max_tokens"] for body in self.posts], [1024, 1536, 1536])
    contexts = {body["messages"][0]["content"].split("context JSON:\n")[1].split("\n\n")[0] for body in self.posts}
    self.assertEqual(len(contexts), 1)
    self.assertEqual(out["model"], "engine-model")

  def test_the_address_is_read_at_each_analysis(self):
    owner = _HttpOwner()
    self.run_report(owner, _status(LOCAL_AGENT), [_reply()] * 3)
    owner.env = {"API_HOST": "10.0.0.9", "API_PORT": "9001"}
    self.run_report(owner, _status(LOCAL_AGENT), [_reply()] * 3)
    self.assertEqual(self.urls, ["http://10.0.0.9:9001/status"] + ["http://10.0.0.9:9001/chat"] * 3)

  def test_a_report_stays_at_the_address_that_answered_the_status(self):
    owner = _HttpOwner()

    def answer(method, url, **_kwargs):
      if method == "GET":
        owner.env = {"API_IP": "10.0.0.2", "API_PORT": "9999"}
        return _status(LOCAL_AGENT)
      return _reply()

    with patch.object(requests.Session, "request", side_effect=answer) as request:
      _run(owner, job_id="j1", findings=self.FINDINGS, aggregated_report={})
    self.assertEqual([call.args[1] for call in request.call_args_list],
                     ["http://127.0.0.1:8080/status"] + ["http://127.0.0.1:8080/chat"] * 3)

  def test_scan_data_follows_no_redirect_and_no_environment_proxy(self):
    seen = []

    class Agent(BaseHTTPRequestHandler):
      def log_message(self, *_args):
        return

      def do_POST(self):
        seen.append(self.path)
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(307)
        self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", "0")
        self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Agent)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    self.addCleanup(server.server_close)
    self.addCleanup(server.shutdown)
    # Port 9 answers nobody: a call through the proxy would never reach the agent.
    proxy = {name: "http://127.0.0.1:9" for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")}
    with patch.dict(os.environ, {**proxy, "no_proxy": "", "NO_PROXY": ""}):
      result = _HttpOwner()._call_llm_agent_api(
        "/chat", payload={}, attempts=1, address=("127.0.0.1", server.server_port))
    self.assertEqual((seen, result["http_status"]), (["/chat"], 307))

  def test_no_call_starts_after_the_limit_of_the_report(self):
    """Each call takes its full 990 s here, and every other attempt fails.

    The limit is the status read and three chunks, or the status read, the remote report and one correction.
    """
    for agent, answered in ((LOCAL_AGENT, [1980, 2970, 3960]), (REMOTE_AGENT, [1980, 2970])):
      with self.subTest(provider=agent["provider"]):
        clock = [0.0]

        def slow(method, url, **_kwargs):
          clock[0] += 990
          if method == "GET":
            return _status(agent)
          posts.append(clock[0])
          return _http(500, {"detail": "x"}) if len(posts) % 2 else _reply(replies[agent["provider"]])

        posts, owner, replies = [], _HttpOwner(), {"local": None, "remote": "not json"}
        with patch.object(redmesh_llm_agent, "time", MagicMock(monotonic=lambda: clock[0])), \
             patch.object(requests.Session, "request", side_effect=slow):
          out = _run(owner, job_id="j1", findings=self.FINDINGS, aggregated_report={})
        self.assertTrue(out["error"])
        self.assertEqual(posts, answered)
        self.assertEqual(_llm_failure_reason(owner), "llm_call_timeout")

  def test_a_remote_reply_without_the_sent_model_keeps_the_status_model(self):
    owner = _HttpOwner()
    out = self.run_report(owner, _status(REMOTE_AGENT), [_reply(model="upstream-alias")])
    self.assertNotIn("error", out)
    self.assertEqual((out["model"], owner.effective_config()["model"]), ("remote-model", "remote-model"))

  def test_an_unusable_agent_status_fails_the_analysis_without_a_model_call(self):
    for name, env, status in (
      ("no address", {}, None),
      ("the address of another plugin", {"HOST": "10.0.0.5", "PORT": "9000", "API_IP": "10.0.0.5"}, None),
      ("bad port", {"API_IP": "127.0.0.1", "API_PORT": "soon"}, None),
      ("refused", None, requests.exceptions.ConnectionError("refused")),
      ("own limit", None, requests.exceptions.ReadTimeout("busy")),
      ("front limit", None, _http(504, {})),
      ("server error", None, _http(500, {"detail": "broken"})),
      ("no config", None, _http(200, {"status": "ok"})),
      ("unknown provider", None, _status(LOCAL_AGENT, provider="auto")),
      ("no window", None, _status(LOCAL_AGENT, model_n_ctx=None)),
    ):
      with self.subTest(name):
        owner = _HttpOwner(env=env)
        out = self.run_report(owner, status, [])
        self.assertTrue(out["error"])
        self.assertTrue(owner._last_structured_llm_failed)
        self.assertEqual(_llm_failure_reason(owner), "llm_agent_unreachable")
        self.assertLessEqual(self.status_reads, 1)
        self.assertEqual(self.posts, [])
        owner.effective_config()

  def test_a_final_code_is_the_failure_reason_and_stops_every_further_call(self):
    timeout = _http(504, {"detail": {"code": "llm_call_timeout", "detail": "x", "limit_seconds": 60}})
    changed = _http(409, {"detail": {"code": "llm_provider_changed", "detail": "x"}})
    for agent in (LOCAL_AGENT, REMOTE_AGENT):
      for failure, reason in ((timeout, "llm_call_timeout"), (changed, "llm_provider_changed"),
                              (requests.exceptions.ReadTimeout("busy"), "llm_call_timeout")):
        with self.subTest(provider=agent["provider"], reason=reason, failure=type(failure).__name__):
          owner = _HttpOwner()
          out = self.run_report(owner, _status(agent), [failure])
          self.assertTrue(out["error"])
          self.assertEqual(_llm_failure_reason(owner), reason)
          self.assertEqual(len(self.posts), 1)

  def test_an_error_reply_without_the_call_values_keeps_those_of_the_status(self):
    for failure in (_http(504, {"detail": {"code": "llm_call_timeout", "detail": "x", "limit_seconds": 60}}),
                    _http(500, {"detail": {"detail": "llm_request_failed"}})):
      with self.subTest(status=failure.status_code):
        owner = _HttpOwner()
        out = self.run_report(owner, _status(REMOTE_AGENT), [failure] * 4)
        self.assertTrue(out["error"])
        line = owner.effective_config()
        self.assertEqual((out["model"], line["model"], line["timeout_seconds_effective"]),
                         ("remote-model", "remote-model", 540))
        self.assertNotIn("timeout None", " ".join(owner.logs))

  def test_a_window_without_room_for_one_finding_is_its_own_reason(self):
    owner = _HttpOwner()
    out = self.run_report(owner, _status(LOCAL_AGENT, model_n_ctx=512), [])
    self.assertTrue(out["error"])
    self.assertEqual(_llm_failure_reason(owner), "llm_window_too_small")
    self.assertEqual(owner.effective_config()["model_n_ctx"], 512)

  def test_a_denied_execution_reads_no_agent(self):
    owner = _HttpOwner()
    denied = MagicMock(side_effect=RuntimeError("Automatic analysis execution unavailable"))
    self.run_report(owner, None, [], before_provider_call=denied)
    self.assertEqual(_llm_failure_reason(owner), "execution_authority_denied")
    self.assertEqual(self.status_reads, 0)

  def test_the_effective_config_line_shows_values_and_sources_and_no_secret(self):
    card = {"LLM_AGENT": {"ENABLED": True, "TIMEOUT": 600}, "LLM_API_TOKEN": "secret-value"}
    owner = _HttpOwner(card=card)
    status = _status(LOCAL_AGENT, timeout_seconds_requested=2000, timeout_seconds_effective=900,
                     ignored_keys=["REQUEST_TIMEOUT"], api_url="http://user:secret-value@host")
    self.run_report(owner, status, [_reply()] * 3)
    line = owner.effective_config()
    sent = line.pop("findings_sent")
    self.assertTrue(1 <= sent < 24)
    self.assertIn(f'"included_findings":{sent}', self.posts[0]["messages"][0]["content"])
    self.assertEqual(line, {
      "enabled": True, "provider": "local", "model": "engine-model",
      "timeout_seconds_requested": 2000, "timeout_seconds_effective": 900, "model_n_ctx": 4096,
      "output_limits": [512, 768, 768], "findings_total": 24,
      "sources": {"enabled": "card", "provider": "default", "model": "reply", "timeout_seconds": "card",
                  "model_n_ctx": "semaphore", "output_limits": "window", "findings": "window"},
      "ignored_keys": {"pentester": ["LLM_AGENT.TIMEOUT", "LLM_API_TOKEN"], "llm_agent": ["REQUEST_TIMEOUT"]},
    })
    self.assertNotIn("secret-value", " ".join(owner.logs))

  def test_the_enabled_switch_is_labelled_with_the_place_it_comes_from(self):
    node_env = {"LLM_AGENT": {"ENABLED": True}}
    for card, block, source in (
      ({}, {"ENABLED": True}, "node"),
      ({"LLM_AGENT": {"ENABLED": True}}, {"ENABLED": True}, "card"),
      ({"LLM_AGENT": {}}, {}, "default"),
    ):
      with self.subTest(card=card):
        owner = _HttpOwner(card={"LLM_AGENT": {}, **card})
        owner._card, owner.cfg_llm_agent, owner._environment_variables = card, block, node_env

        owner._log_llm_effective_config(
          "job-1", agent={}, model="", output_limits=(), scan_summary={}, ignored=[])

        self.assertEqual(owner.effective_configs()[0]["sources"]["enabled"], source)

  def test_an_ignored_key_is_warned_about_once(self):
    owner = _HttpOwner(card={"LLM_AGENT": {"ENABLED": True, "MODEL": "x"}, "LLM_API_RETRIES": 5})
    owner._check_llm_card()
    self.run_report(owner, _status(LOCAL_AGENT), [_reply()] * 3)
    warnings = [line for line in owner.logs if "is ignored" in line]
    self.assertEqual(len(warnings), 2, warnings)

  def test_analysis_without_the_agent_semaphore_names_the_missing_setting_once(self):
    old_card = {"LLM_AGENT": {"ENABLED": True}, "LLM_AGENT_API_PORT": 5083}
    for card, keys, expected in (
      (old_card, (), 1),
      (old_card, ("llm_agent",), 0),  # wired, and the agent may still start
      ({"LLM_AGENT": {"ENABLED": False}}, (), 0),
    ):
      with self.subTest(card=card, keys=keys):
        owner = _HttpOwner(card=card, env={}, semaphored_keys=keys)
        owner._check_llm_card()
        owner._check_llm_card()
        self.assertEqual(sum("SEMAPHORED_KEYS" in line for line in owner.logs), expected, owner.logs)

  def test_an_agent_without_an_address_names_the_setting_in_the_stored_failure(self):
    owner = _HttpOwner(env={})
    out = self.run_report(owner, None, [])
    self.assertIn("SEMAPHORED_KEYS", out["validation"]["errors"][0]["message"])
    self.assertEqual(sum("SEMAPHORED_KEYS" in line for line in owner.logs), 1, owner.logs)

  def test_a_block_that_is_not_an_object_is_warned_about_once_and_keeps_analysis_off(self):
    for value, expected in (("true", 1), (True, 1), ([], 1), (None, 0), ({}, 0)):
      with self.subTest(value=value):
        owner = _HttpOwner(card={"LLM_AGENT": value})
        owner.CONFIG = {}
        owner._check_llm_card()
        owner._check_llm_card()
        self.assertEqual(sum('LLM_AGENT must be an object such as {"ENABLED": true}' in line for line in owner.logs),
                         expected, owner.logs)
        self.assertFalse(owner._get_llm_agent_config()["ENABLED"])

  def test_a_switch_typed_in_the_wrong_case_is_named_and_not_guessed(self):
    for block, warned, enabled in (
      ({"enabled": True}, 1, False), ({"Enabled": True}, 1, False),
      ({"ENABLED": True, "enabled": False}, 1, True), ({}, 0, False),
    ):
      with self.subTest(block=block):
        owner = _HttpOwner(card={"LLM_AGENT": block}, semaphored_keys=("llm_agent",))
        owner.cfg_llm_agent, owner.CONFIG = block, {}
        owner._check_llm_card()
        owner._check_llm_card()
        self.assertEqual(sum('the key is "ENABLED"' in line for line in owner.logs), warned, owner.logs)
        self.assertEqual(owner._get_llm_agent_config()["ENABLED"], enabled)

  def test_keys_set_only_for_this_node_are_named_once_and_count_as_the_card(self):
    owner = _HttpOwner(card={"LLM_AGENT": {}, "PER_NODE_CONFIG": {"byNode": {
      "node-a": {"LLM_AGENT": {"ENABLED": True, "MODEL": "secret-value"}, "LLM_API_RETRIES": 5},
      "node-b": {"LLM_AGENT_API_HOST": "10.0.0.1"}}}})
    owner.cfg_llm_agent = {"ENABLED": True}  # as the framework merges it
    for _ in range(2):
      self.run_report(owner, _status(LOCAL_AGENT), [_reply()] * 3)
    warnings = [line for line in owner.logs if "is ignored" in line]
    self.assertEqual(len(warnings), 2, warnings)
    line = json.loads([line for line in owner.logs if line.startswith("LLM effective config")][-1].split(": ", 1)[1])
    self.assertEqual(line["ignored_keys"]["pentester"], ["LLM_AGENT.MODEL", "LLM_API_RETRIES"])
    self.assertEqual(line["sources"]["enabled"], "card")
    self.assertNotIn("secret-value", " ".join(owner.logs))


if __name__ == "__main__":
  unittest.main()
