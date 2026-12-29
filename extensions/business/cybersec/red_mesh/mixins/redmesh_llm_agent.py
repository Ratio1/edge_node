"""
LLM Agent API Mixin for RedMesh Pentester.

This mixin provides LLM integration methods for analyzing scan results
via the RedMesh LLM Agent API.

Usage:
  class PentesterApi01Plugin(_LlmAgentMixin, BasePlugin):
    ...
"""

import requests
import json
import time

from urllib3.exceptions import ReadTimeoutError

from ..credential_redaction import mask_log_excerpt, mask_report_credentials, mask_report_object
from ..llm_input_builder import build_llm_input
from ..llm_secret_mask import mask_llm_request, mask_secrets, probe_secrets
from ..models.llm_output import SECTION_VALUE_DROPPED, removal_validation
from ..services.config import (
  DEFAULT_LLM_AGENT_CONFIG,
  configured_layers,
  get_llm_agent_config,
  ignored_llm_keys,
  setting_source,
)
from ..services.resilience import run_bounded_retry
from ..services.llm_structured import (
  FINAL_LLM_CODES,
  LLM_AGENT_UNREACHABLE,
  LLM_CALL_TIMEOUT,
  LLM_PROVIDER_CHANGED,
  PROVIDER_PATH_LOCAL,
  PROVIDER_PATH_REMOTE,
  REMOTE_KEY_MISSING,
  REMOTE_MODEL_MISSING,
  REMOTE_URL_MISSING,
  REMOTE_PROVIDER_STATUS,
  LlmCallError,
  build_response_format_for_prompt_profile,
  build_sized_local_input,
  failed_llm_result,
  generate_exec_summary,
  local_output_limits,
  resolve_prompt_profile,
)

# Above the agent's own limits (at most 900 s for a model call, 960 s for its HTTP front), so that the
# agent reports a slow model call before this side gives up.
LLM_AGENT_CALL_TIMEOUT_SECONDS = 990
LLM_CHAT_ATTEMPTS = 2
REMOTE_REPORT_CALLS = 2  # the report and one correction

_NON_RETRYABLE_HTTP_STATUSES = {400, 401, 403, 404, 409, 410, 413, 422}
_NON_RETRYABLE_PROVIDER_STATUSES = _NON_RETRYABLE_HTTP_STATUSES
_RETRYABLE_REMOTE_4XX = {408, 409, 425, 429}  # every other 4xx of the remote provider is permanent

# What the agent says a failed call used. An agent without these fields is still understood.
_CALL_FIELDS = (("provider", "provider", ""), ("requested_model", "model", ""), ("timeout_seconds", "timeout", " s"))


def _describe_call(reply: dict) -> str:
  return ", ".join(f"{name} {reply[key]}{unit}" for key, name, unit in _CALL_FIELDS if reply.get(key))


# The agent passes on these two statuses of the remote provider. Fixed texts: the provider's own can quote the key.
_REMOTE_REJECTIONS = {
  401: "The remote LLM provider rejected REMOTE_LLM_API_KEY",
  402: "The remote LLM provider account has no balance",
}


class _RedMeshLlmAgentMixin(object):
  """
  Mixin providing LLM Agent API integration for RedMesh plugins.

  This mixin expects the host class to have the following config attributes:
  - cfg_llm_agent: dict-like nested config block, or equivalent config_data/CONFIG block

  And the following methods/attributes:
  - self.semaphore_get_env(): what the LLM Agent API publishes, its address included
  - self._semaphore_get_keys(): the semaphores in SEMAPHORED_KEYS
  - self.get_upstream_config(): the plugin's own card, without inherited defaults
  - self._materialize_per_node_config(): the card with this node's PER_NODE_CONFIG applied
  - self.r1fs: R1FS instance
  - self.P(): logging method
  - self.Pd(): debug logging method
  """

  def __init__(self, **kwargs):
    super(_RedMeshLlmAgentMixin, self).__init__(**kwargs)
    return

  def _get_llm_agent_config(self) -> dict:
    return get_llm_agent_config(self)

  def _check_llm_card(self) -> list[str]:
    """Log each problem of the card's LLM settings once, without values. Return the names of the ignored keys."""
    card, _node = configured_layers(self)
    ignored = ignored_llm_keys(card)
    problems = [f"Configuration key {key} is ignored. Delete it from the plugin configuration." for key in ignored]
    if card.get("LLM_AGENT") is not None and not isinstance(card["LLM_AGENT"], dict):
      problems.append('LLM_AGENT must be an object such as {"ENABLED": true}. AI analysis stays off.')
    if self._get_llm_agent_config()["ENABLED"] and not self._semaphore_get_keys():
      problems.append(
        "SEMAPHORED_KEYS is not set, so AI analysis will fail. Set it to the semaphore of the LLM agent plugin.")
    block = card.get("LLM_AGENT")
    if isinstance(block, dict):
      for key in block:
        if key != "ENABLED" and str(key).upper() == "ENABLED":  # a case variant of the switch: safe to log
          problems.append(f'LLM_AGENT key "{key}" is not read: the key is "ENABLED" in capitals.')
    warned = self.__dict__.setdefault("_warned_llm_problems", set())
    for problem in problems:
      if problem not in warned:
        warned.add(problem)
        self.P(problem, color='y')
    return ignored

  def _get_llm_agent_address(self) -> tuple[str, int] | None:
    """Host and port the LLM Agent API publishes now, or None. Read once per analysis: a restarted agent moves.

    The generic HOST and PORT are not read: another plugin wired to this one can publish them too.
    """
    env = self.semaphore_get_env() or {}
    host = env.get('API_IP') or env.get('API_HOST')
    port = env.get('API_PORT')
    try:
      port = int(port)
    except (TypeError, ValueError):
      return None
    return (str(host), port) if host and port > 0 else None

  def _extract_provider_http_status(self, error_details) -> int | None:
    """Best-effort extraction of an upstream provider HTTP status from error details."""
    if isinstance(error_details, dict):
      for key in ("status_code", "http_status", "provider_status"):
        value = error_details.get(key)
        if isinstance(value, int):
          return value
      detail = error_details.get("detail") or error_details.get("error")
      if isinstance(detail, str):
        return self._extract_provider_http_status(detail)

    if isinstance(error_details, str):
      marker = "status "
      if marker in error_details:
        tail = error_details.split(marker, 1)[1]
        digits = "".join(ch for ch in tail if ch.isdigit())
        if digits:
          try:
            return int(digits)
          except ValueError:
            return None
    return None

  def _is_non_retryable_llm_error(self, result: dict | None) -> bool:
    """Return True when an LLM/API error is permanent and retrying is wasteful."""
    if not isinstance(result, dict) or "error" not in result:
      return False

    if result["error"] in FINAL_LLM_CODES:
      return True

    http_status = result.get("http_status")
    if isinstance(http_status, int) and http_status in _NON_RETRYABLE_HTTP_STATUSES:
      return True

    provider_status = result.get("provider_status")
    if isinstance(provider_status, int) and provider_status in _NON_RETRYABLE_PROVIDER_STATUSES:
      return True

    return result.get("status") in {"api_request_error", "provider_request_error"}

  def _call_llm_agent_api(
      self,
      endpoint: str,
      method: str = "POST",
      payload: dict = None,
      before_provider_call=None,
      attempts: int = LLM_CHAT_ATTEMPTS,
      address: tuple[str, int] | None = None,
      deadline: float | None = None,
      secrets=None,
  ) -> dict:
    """
    Make HTTP request to the LLM Agent API.

    Parameters
    ----------
    endpoint : str
      API endpoint to call (e.g., "/chat", "/status").
    method : str, optional
      HTTP method (default: "POST").
    payload : dict, optional
      JSON payload for POST requests.
    attempts : int, optional
      Total tries for connection and server errors. A timeout and a provider change are never repeated.
    address : tuple, optional
      Host and port of the agent. An analysis passes the one that answered its `/status`.
    deadline : float, optional
      `time.monotonic()` value after which no further attempt starts.
    secrets : KnownSecrets, optional
      The job's secrets, masked in the payload before it is sent.

    Returns
    -------
    dict
      API response or error object.
    """
    llm_cfg = self._get_llm_agent_config()
    if not llm_cfg["ENABLED"]:
      return {"error": "llm_agent_disabled", "detail": "LLM Agent API is not enabled", "status": "disabled"}

    address = address or self._get_llm_agent_address()
    if address is None:
      return {"error": LLM_AGENT_UNREACHABLE, "detail": "LLM Agent API publishes no address", "status": "config_error"}

    payload = mask_llm_request(payload, secrets)  # every request to the model passes here
    url = f"http://{address[0]}:{address[1]}/{endpoint.lstrip('/')}"

    def _attempt():
      if deadline is not None and time.monotonic() >= deadline:
        return self._llm_timeout_error(None, "report")
      if before_provider_call is not None:
        before_provider_call()
      self.Pd(f"Calling LLM Agent API: {method} {url}")

      # Caught here: the retry helper swallows exceptions, so a timeout would be repeated and lose its cause.
      try:
        with requests.Session() as session:
          session.trust_env = False  # scan data goes to the agent only, never through an environment proxy
          response = session.request(
            method.upper(), url, timeout=LLM_AGENT_CALL_TIMEOUT_SECONDS, allow_redirects=False,
            **({} if method.upper() == "GET" else {"json": payload or {}}),
          )
      except requests.exceptions.ConnectTimeout:
        raise  # no model call ran: the same as a refused connection
      except requests.exceptions.Timeout:
        return self._llm_timeout_error(LLM_AGENT_CALL_TIMEOUT_SECONDS)
      except requests.exceptions.ConnectionError as exc:
        # requests reports a body that stalls after the headers this way.
        if exc.args and isinstance(exc.args[0], ReadTimeoutError):
          return self._llm_timeout_error(LLM_AGENT_CALL_TIMEOUT_SECONDS)
        raise

      if response.status_code != 200:
        details = response.text
        try:
          details = response.json()
        except Exception:
          pass

        final = details.get("detail") if isinstance(details, dict) else None
        final = final if isinstance(final, dict) else {}
        used = {key: final[key] for key, _name, _unit in _CALL_FIELDS if final.get(key)}
        # The agent's HTTP front answers 504 without a code when its own limit ends the call.
        if response.status_code == 504:
          return {**self._llm_timeout_error(final.get("limit_seconds")), **used}
        if response.status_code == 409 and final.get("code") == LLM_PROVIDER_CHANGED:
          return {
            "error": LLM_PROVIDER_CHANGED, "detail": "The LLM provider changed during the analysis",
            "status": "api_request_error", "http_status": 409,
          }
        if final.get("detail") == REMOTE_KEY_MISSING:
          return {
            "error": REMOTE_KEY_MISSING, "detail": "The LLM agent has no usable REMOTE_LLM_API_KEY",
            "status": "config_error", **used,
          }
        for code, name in ((REMOTE_URL_MISSING, "REMOTE_LLM_API_URL"), (REMOTE_MODEL_MISSING, "REMOTE_LLM_MODEL")):
          if final.get("detail") == code:
            return {"error": code, "detail": f"The LLM agent has no usable {name}", "status": "config_error", **used}
        if final.get("detail") == REMOTE_PROVIDER_STATUS and response.status_code in _REMOTE_REJECTIONS:
          return {
            "error": REMOTE_PROVIDER_STATUS, "detail": _REMOTE_REJECTIONS[response.status_code],
            "status": "provider_request_error", "http_status": response.status_code, **used,
          }

        # A request the remote provider refuses as such (a wrong model or path) is refused again: name its status.
        upstream = final.get("upstream_status")
        if final.get("detail") == REMOTE_PROVIDER_STATUS and isinstance(upstream, int) \
            and 400 <= upstream < 500 and upstream not in _RETRYABLE_REMOTE_4XX:
          return {
            "error": REMOTE_PROVIDER_STATUS, "detail": f"The remote LLM provider returned status {upstream}",
            "status": "provider_request_error", "upstream_status": upstream, "provider_status": upstream, **used,
          }

        result = {
          "error": "llm_agent_api_returned_status", "upstream_status": response.status_code, "detail": f"LLM Agent API returned status {response.status_code}",
          "status": "api_error",
          "details": details,
          "http_status": response.status_code,
          **used,
        }
        if response.status_code in _NON_RETRYABLE_HTTP_STATUSES:
          result["status"] = "api_request_error"

        provider_status = self._extract_provider_http_status(details)
        if provider_status is not None:
          result["provider_status"] = provider_status
          if provider_status in _NON_RETRYABLE_PROVIDER_STATUSES:
            result["status"] = "provider_request_error"

        return {
          **result,
          "retryable": not self._is_non_retryable_llm_error(result),
        }

      # Unwrap response if FastAPI wrapped it (extract 'result' from envelope)
      response_data = response.json()
      if isinstance(response_data, dict) and "result" in response_data:
        return response_data["result"]
      return response_data

    def _is_success(response_data):
      if not isinstance(response_data, dict):
        return False
      if "error" not in response_data:
        return True
      return self._is_non_retryable_llm_error(response_data)

    try:
      result = run_bounded_retry(self, "llm_agent_api", attempts, _attempt, is_success=_is_success)
    except requests.exceptions.ConnectionError:
      self.P(f"LLM Agent API not reachable at {url}", color='y')
      return {"error": "llm_agent_unreachable", "detail": "LLM Agent API not reachable", "status": "connection_error"}
    except Exception as e:
      self.P(f"Error calling LLM Agent API: {e}", color='r')
      return {"error": "llm_request_failed", "detail": str(e), "status": "error"}

    if result is None:
      self.P("LLM Agent API call exhausted retries without a response", color='y')
      return {
        "error": "llm_agent_no_response", "detail": "LLM Agent API call exhausted retries without a response",
        "status": "retry_exhausted",
        "retryable": True,
      }
    if not isinstance(result, dict):
      self.P("LLM Agent API returned an invalid response", color='y')
      return {
        "error": "llm_agent_invalid_response", "detail": "LLM Agent API returned an invalid response",
        "status": "invalid_response",
        "retryable": True,
      }

    if isinstance(result, dict) and "error" in result:
      status = result.get("status")
      call = _describe_call(result)
      call = f" ({call})" if call else ""
      if status == "connection_error":
        self.P(f"LLM Agent API not reachable at {url}", color='y')
      elif status == "timeout":
        self.P(f"LLM Agent API request timed out{call}", color='y')
      elif self._is_non_retryable_llm_error(result):
        provider_status = result.get("provider_status")
        detail = result.get("details")
        suffix = f" (provider_status={provider_status})" if provider_status else ""
        self.P(f"LLM Agent API request rejected{suffix}: {result.get('error')}{call}", color='y')
        if detail:
          self.Pd(f"LLM Agent API rejection details: {mask_log_excerpt(str(detail))}")
      else:
        self.P(f"LLM Agent API call failed: {result.get('error')}{call}", color='y')
      return result
    return result

  @staticmethod
  def _llm_timeout_error(limit_seconds, what: str = "call") -> dict:
    limit = f" of {limit_seconds} s" if isinstance(limit_seconds, (int, float)) else ""
    return {
      "error": LLM_CALL_TIMEOUT, "detail": f"The LLM {what} reached its limit{limit}", "status": "timeout",
      "limit_seconds": limit_seconds, "http_status": 504,
    }

  def _read_llm_agent_status(self, address: tuple[str, int] | None) -> dict:
    """The active settings from one `/status` call. Any failure is final: the provider is never guessed."""
    if address is None:
      raise LlmCallError(
        LLM_AGENT_UNREACHABLE,
        "LLM Agent API publishes no address: check SEMAPHORED_KEYS and that the agent plugin is ready")
    response = self._call_llm_agent_api(endpoint="/status", method="GET", attempts=1, address=address)
    error = response.get("error")
    if error:
      raise LlmCallError(LLM_AGENT_UNREACHABLE, f"LLM Agent API status is unavailable: {error}")
    config = response.get("config")
    config = config if isinstance(config, dict) else {}
    provider, window = config.get("provider"), config.get("model_n_ctx")
    if provider not in (PROVIDER_PATH_LOCAL, PROVIDER_PATH_REMOTE):
      raise LlmCallError(LLM_AGENT_UNREACHABLE, "LLM Agent API status names no provider")
    if provider == PROVIDER_PATH_LOCAL and (type(window) is not int or window <= 0):
      raise LlmCallError(LLM_AGENT_UNREACHABLE, "LLM Agent API status names no context window")
    return config

  def _log_llm_effective_config(self, job_id, *, agent, model, output_limits, scan_summary, ignored):
    """One line with every active LLM value and its source. Named fields only, so no secret can reach the log."""
    block = self.cfg_llm_agent
    enabled_source = "default"
    if isinstance(block, dict) and block.get("ENABLED") is not None:
      enabled_source = setting_source(self, "LLM_AGENT", block, DEFAULT_LLM_AGENT_CONFIG)
    sources = agent.get("value_sources")
    sources = sources if isinstance(sources, dict) else {}
    derived = "window" if agent.get("provider") == PROVIDER_PATH_LOCAL else "constant"
    agent_ignored = agent.get("ignored_keys")
    line = {
      "enabled": True,
      "provider": agent.get("provider"),
      "model": model,
      "timeout_seconds_requested": agent.get("timeout_seconds_requested"),
      "timeout_seconds_effective": agent.get("timeout_seconds_effective"),
      "model_n_ctx": agent.get("model_n_ctx"),
      "output_limits": list(output_limits),
      "findings_sent": scan_summary.get("included_findings"),
      "findings_total": scan_summary.get("total_findings"),
      "sources": {
        "enabled": enabled_source,
        **{key: sources.get(key) for key in ("provider", "model", "timeout_seconds", "model_n_ctx")},
        # A local model name, and a name other than the one in the status, come from a reply.
        **({"model": "reply"} if model and (
          agent.get("provider") == PROVIDER_PATH_LOCAL or model != agent.get("model")) else {}),
        **({"output_limits": derived, "findings": derived} if output_limits else {}),
      },
      "ignored_keys": {
        "pentester": ignored,
        "llm_agent": [str(key) for key in agent_ignored] if isinstance(agent_ignored, list) else [],
      },
    }
    self.P(f"LLM effective config for job {job_id}: {json.dumps(line, default=str)}")

  def _collect_node_reports(self, workers: dict) -> dict:
    """
    Collect individual node reports from all workers.

    Parameters
    ----------
    workers : dict
      Worker entries from job_specs containing report_cid or result.

    Returns
    -------
    dict
      Mapping {addr: report_dict} for each worker with data.
    """
    all_reports = {}

    for addr, worker_entry in workers.items():
      report = None
      report_cid = worker_entry.get("report_cid")

      # Try to fetch from R1FS first
      if report_cid:
        try:
          report = self.r1fs.get_json(report_cid)
          self.Pd(f"Fetched report from R1FS for worker {addr}: CID {report_cid}")
        except Exception as e:
          self.P(f"Failed to fetch report from R1FS for {addr}: {e}", color='y')

      # Fallback to direct result
      if not report:
        report = worker_entry.get("result")

      if report:
        all_reports[addr] = report

    if not all_reports:
      self.P("No reports found to collect", color='y')

    return all_reports

  def _run_structured_report_sections(
      self,
      job_id: str,
      findings: list,
      aggregated_report: dict,
      engagement: dict | None = None,
      before_provider_call=None,
      triage: dict | None = None,
      job_secrets=None,
  ) -> dict | None:
    """
    Run the Phase 4 structured-LLM call and return the dict form
    of LlmReportSections, or None when:
      - LLM Agent is disabled
      - the analysis raised an unexpected error
    A known failure returns the fallback skeleton with `error` set and its cause in `validation`.

    The provider and window come from one `/status` call; every `/chat` goes to the address that answered
    it and names that provider, so the agent refuses the call if its provider has changed since the
    prompt was prepared.

    The returned dict is persisted on PassReport.llm_report_sections
    and surfaced to the frontend by the archive normalization in
    Navigator's lib/api/jobs.ts. The Phase 6/7 PDF orchestrator
    consumes it for the Executive Summary, attack-chain narratives,
    coverage gaps, and conclusion subsections.

    Failures are silent on purpose — the renderer's no-data
    fallbacks already handle a missing payload. The legacy
    llm_analysis markdown path is unaffected; this runs in addition
    to it, not instead of it.
    """
    llm_cfg = get_llm_agent_config(self)
    self._last_structured_llm_failed = None
    self._last_structured_llm_validation = None
    self._last_structured_llm_profile = None
    self._last_structured_llm_provider_path = None
    if not llm_cfg.get("ENABLED"):
      return None

    # `job_secrets` holds what only the job's configuration names.
    secrets = probe_secrets(findings, aggregated_report) | job_secrets
    started = time.monotonic()
    ignored = self._check_llm_card()
    address = self._get_llm_agent_address()
    agent, model_name, output_limits, scan_summary = {}, "", (), {}
    response_format = None
    call_timeout = None  # of the last call that named it
    logged = None

    def log_effective_config():
      # After the status read, a reply may name another model or timeout: the card can be edited at any time.
      nonlocal logged
      used = agent
      if call_timeout not in (None, agent.get("timeout_seconds_effective")):
        sources = agent.get("value_sources")
        used = {
          **agent, "timeout_seconds_effective": call_timeout, "timeout_seconds_requested": None,
          "value_sources": {**(sources if isinstance(sources, dict) else {}), "timeout_seconds": "reply"},
        }
      if (model_name, call_timeout) != logged:
        logged = (model_name, call_timeout)
        self._log_llm_effective_config(
          job_id, agent=used, model=model_name, output_limits=output_limits,
          scan_summary=scan_summary, ignored=ignored,
        )

    def raw_chat_call(messages: list, max_tokens: int, temperature: float) -> str:
      """Adapter — turns the LLM Agent /chat HTTP response into the
      raw assistant content string generate_exec_summary expects."""
      nonlocal model_name, call_timeout
      payload = {
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "provider": agent["provider"],
      }
      if response_format is not None:
        payload["response_format"] = response_format
      if before_provider_call is not None:
        before_provider_call()
      response = self._call_llm_agent_api(
        endpoint="/chat",
        method="POST",
        payload=payload,
        address=address,
        deadline=deadline,
        **({"secrets": secrets} if secrets else {}),
        **({"before_provider_call": before_provider_call} if before_provider_call is not None else {}),
      )
      reply = response if isinstance(response, dict) else {}
      # Only a successful reply names the local model. For a remote call the name is the one the agent
      # sent, which may have been edited since the status read.
      failed = not isinstance(response, dict) or "error" in response
      model_key = "model" if not failed and agent["provider"] == PROVIDER_PATH_LOCAL else "requested_model"
      model_name = str(reply.get(model_key) or model_name)
      call_timeout = reply.get("timeout_seconds") or call_timeout
      if failed:
        status = response.get("status") if isinstance(response, dict) else "invalid_response"
        error = response.get("error") if isinstance(response, dict) else "invalid response"
        detail = response.get("detail") if isinstance(response, dict) else None
        upstream_status = (response.get("upstream_status", response.get("http_status"))
                           if isinstance(response, dict) else None)
        call = _describe_call(reply)
        call = f"; {call}" if call else ""
        message = f"LLM Agent API {status}: {error}; HTTP status {upstream_status}{call}; {detail}"
        if error in FINAL_LLM_CODES:
          raise LlmCallError(error, message)
        raise RuntimeError(message)
      log_effective_config()
      choices = response.get("choices") or []
      if not choices:
        return ""
      message = choices[0].get("message") or {}
      content = message.get("content")
      return str(content) if content else ""

    try:
      if before_provider_call is not None:
        try:
          before_provider_call()
        except Exception as exc:
          raise LlmCallError("llm_call_failed", str(exc)) from exc
      agent = self._read_llm_agent_status(address)
      profile = resolve_prompt_profile(provider_path=agent["provider"])
      self._last_structured_llm_profile = profile.id
      self._last_structured_llm_provider_path = profile.provider_path
      model_name = str(agent.get("model") or "")
      context = {
        "findings": findings or [], "aggregated_report": aggregated_report,
        "engagement": engagement, "triage": triage,
        "secrets": secrets,  # masks what the prompt takes, before it is shortened
      }
      window = {}
      if profile.provider_path == PROVIDER_PATH_LOCAL:
        window = {"model_n_ctx": agent["model_n_ctx"]}
        output_limits = local_output_limits(agent["model_n_ctx"])
        chat_calls = len(output_limits)
        prepared_input = build_sized_local_input(**context, **window)
      else:
        prepared_input = build_llm_input(**context, max_findings=profile.default_max_findings)
        output_limits = (profile.default_max_tokens,)
        chat_calls = REMOTE_REPORT_CALLS
        response_format = build_response_format_for_prompt_profile(profile)
      # The status read and the chat calls. No call starts after it; a running call may overshoot.
      deadline = started + (1 + chat_calls) * LLM_AGENT_CALL_TIMEOUT_SECONDS
      scan_summary = prepared_input.scan_summary
      result = generate_exec_summary(
        llm_call=raw_chat_call,
        prepared_input=prepared_input,
        secrets=secrets,  # masked in every reply
        prompt_profile=profile.id,
        **window,
      )
    except LlmCallError as exc:
      self.P(
        f"LLM analysis of job {job_id} stopped before any model call: {exc.code}: "
        f"{mask_report_credentials(mask_secrets(str(exc), secrets))}",
        color='y',
      )
      result = failed_llm_result(exc.code, str(exc), provider_path=agent.get("provider"))
    except Exception as exc:
      self.P(
        f"Structured LLM call failed for job {job_id}: {mask_report_credentials(mask_secrets(str(exc), secrets))}",
        color='y',
      )
      self._last_structured_llm_failed = True
      log_effective_config()
      return None

    log_effective_config()  # writes nothing when a reply already did
    self._last_structured_llm_failed = bool(result.error)
    self._last_structured_llm_validation = mask_secrets(result.validation.to_dict(), secrets)
    if result.error:
      # Fallback skeleton — let the frontend render the
      # "[AI generation failed validation]" marker rather than
      # showing the empty fields. We surface the populated dict
      # though so the AI-disclosure appendix can show what
      # validation tripped on.
      self.P(
        f"Structured LLM validation failed for job {job_id} "
        f"after {result.attempts} attempts; persisting fallback skeleton.",
        color='y',
      )
      self._log_structured_llm_failure_diagnostics(job_id, result, secrets)

    sections = result.sections.to_dict()
    sections["model"] = model_name
    sections["prompt_profile"] = result.prompt_profile
    sections["provider_path"] = result.provider_path
    if result.error:
      sections["validation"] = result.validation.to_dict()
      sections["error"] = True
      sections["attempts"] = result.attempts
      sections["diagnostics"] = {
        "attempt_logs": self._public_structured_llm_attempt_logs(result),
      }
    elif removals := removal_validation(result.validation):
      sections["validation"] = removals
      # Names the sections only: the removed text belongs in the stored report, not in the node's log.
      logged_fields = {}
      for warning in removals["warnings"]:
        what = ("Non-text values left out of" if warning["code"] == SECTION_VALUE_DROPPED
                else "Unsupported claims removed from")
        logged_fields.setdefault(what, set()).add(warning["field"])
      for what, fields in logged_fields.items():
        self.P(f"{what} the LLM report of job {job_id}: {', '.join(sorted(fields))}", color='y')
    # Everything stored or served from this report (sections, warnings, errors) passes both masks here: the job's
    # secrets by exact match, then whatever the text itself shows as a password.
    return mask_report_object(mask_secrets(sections, secrets))

  @staticmethod
  def _public_structured_llm_attempt_logs(result):
    public_logs = []
    for log in getattr(result, "attempt_logs", ()) or ():
      public_logs.append({
        "attempt": log.get("attempt"),
        "chunk": log.get("chunk") or None,
        "elapsed_seconds": log.get("elapsed_seconds"),
        "raw_len": log.get("raw_len"),
        "validation_codes": list(log.get("validation_codes") or []),
      })
    return public_logs

  def _log_structured_llm_failure_diagnostics(self, job_id, result, secrets=None):
    """Verbose per-attempt diagnostics for an LLM structured-report failure.

    Emits one summary line per failed attempt with parser hints
    (truncation/prose/brace balance), validation codes, response length,
    and bounded head/tail snippets — enough to triage similar failures
    from the launcher journal without re-running the scan or capturing
    the raw response separately.
    """
    attempt_logs = getattr(result, "attempt_logs", ()) or ()
    if not attempt_logs:
      return
    for log in attempt_logs:
      head, tail = (
        self._sanitize_llm_diag_text(mask_secrets(log.get(key, ""), secrets) if secrets else log.get(key, ""))
        for key in ("raw_head", "raw_tail"))
      codes = ",".join(log.get("validation_codes") or []) or "-"
      hints = []
      if log.get("appears_truncated"):
        hints.append("appears_truncated")
      if log.get("appears_prose"):
        hints.append("appears_prose")
      if not log.get("has_open_brace"):
        hints.append("no_open_brace")
      if not log.get("has_close_brace"):
        hints.append("no_close_brace")
      hint_str = ",".join(hints) or "-"
      chunk = log.get("chunk") or "-"
      elapsed = log.get("elapsed_seconds")
      elapsed_part = f" elapsed={elapsed}s" if elapsed is not None else ""
      self.P(
        f"[LLM-DIAG] job={job_id} attempt={log.get('attempt')} chunk={chunk}{elapsed_part} "
        f"raw_len={log.get('raw_len')} codes={codes} hints={hint_str} "
        f"head={head!r} tail={tail!r}",
        color='y',
      )

  @staticmethod
  def _sanitize_llm_diag_text(value):
    """Make a head/tail snippet safe for a single grep-friendly log line."""
    if not isinstance(value, str):
      return ""
    return value.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
