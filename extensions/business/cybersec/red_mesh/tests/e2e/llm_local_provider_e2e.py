#!/usr/bin/env python3
"""
Live check of the local LLM path on a running node.

It calls the REDMESH_LLM_AGENT_API of the node, which calls its LLM_INFERENCE_API and the real model.
Run it where the agent's port is reachable, normally inside the node container:

  python3 extensions/business/cybersec/red_mesh/tests/e2e/llm_local_provider_e2e.py --agent-url http://127.0.0.1:<port>

Steps:
  1. /status       the provider is local and the context window comes from the inference semaphore
  2. /health       the inference plugin answers
  3. /chat         a request prepared for the remote provider gets the 409 llm_provider_changed, with no model call
  4. /chat         a short completion from the local model
  5. /analyze_scan a short summary of a scan result with one open port
  6. /status       the model name is the one of the last completion

It stops at the first failed step, and before any model call when the provider is not local. Steps 4 and 5 use
the CPU of the node, up to the agent's LLM_TIMEOUT_SECONDS each: do not run it during a scan. It prints the
active settings and the names of ignored keys. It neither needs nor prints a credential.
"""

from __future__ import annotations

import argparse
import json
from urllib import error, request

# The limit that the Pentester uses for the same calls: above every limit of the agent.
CALL_TIMEOUT_SECONDS = 990
MESSAGES = [{"role": "user", "content": "Say OK."}]


def call(url: str, body: dict | None = None, timeout: int = CALL_TIMEOUT_SECONDS) -> tuple[int, dict]:
  """Send a GET, or a POST when there is a body. Return the HTTP status and the decoded reply."""
  data = None if body is None else json.dumps(body).encode("utf-8")
  req = request.Request(url, data=data, headers={"Content-Type": "application/json"})
  try:
    with request.urlopen(req, timeout=timeout) as response:
      return response.status, json.loads(response.read())
  except error.HTTPError as exc:
    return exc.code, json.loads(exc.read())


def check(condition: bool, step: str, reply) -> None:
  if not condition:
    raise SystemExit(f"FAIL {step}: {json.dumps(reply)[:1000]}")
  print(f"OK   {step}")


def run(agent_url: str) -> None:
  status, reply = call(f"{agent_url}/status")
  config = reply.get("config") or {}
  print(json.dumps({key: config.get(key) for key in (
    "provider", "model", "timeout_seconds_requested", "timeout_seconds_effective", "model_n_ctx", "value_sources",
    "ignored_keys",
  )}, indent=2))
  check(status == 200 and config.get("provider") == "local", "the provider is local", reply)
  check((config.get("value_sources") or {}).get("model_n_ctx") == "semaphore",
        f"the window of {config.get('model_n_ctx')} tokens comes from the inference semaphore", reply)

  status, reply = call(f"{agent_url}/health")
  check(status == 200 and reply.get("available") is True, "the inference plugin answers", reply)

  status, reply = call(f"{agent_url}/chat", {"messages": MESSAGES, "max_tokens": 16, "provider": "remote"})
  check(status == 409 and reply["detail"]["code"] == "llm_provider_changed", "another provider is refused", reply)

  status, reply = call(f"{agent_url}/chat", {"messages": MESSAGES, "max_tokens": 16, "provider": "local"})
  check(status == 200 and bool(reply["choices"][0]["message"]["content"].strip()), "the model completes a chat", reply)

  status, reply = call(f"{agent_url}/analyze_scan", {
    "scan_results": {"open_ports": [80], "service_info": {"80": {"service": "http"}}},
    "analysis_type": "quick_summary",
    "provider": "local",
  })
  check(status == 200 and bool(reply["content"]) and reply["scan_summary"]["open_ports"] == 1,
        "the model summarizes a scan", reply)

  model = reply["model"]
  status, reply = call(f"{agent_url}/status")
  check(status == 200 and bool(model) and reply["config"]["model"] == model, f"the active model is {model}", reply)


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument("--agent-url", default="http://127.0.0.1:5083",
                      help="Address of REDMESH_LLM_AGENT_API (default: %(default)s).")
  run(parser.parse_args().agent_url.rstrip("/"))
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
