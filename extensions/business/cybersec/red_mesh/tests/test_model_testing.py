import hashlib
import json
import socket
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.model_testing import (
  get_capability_status,
  launch_model_test,
  preflight_model_test_provider,
  select_model_test_execution_node,
  validate_model_provider_credentials,
  validate_provider_url,
)
from extensions.business.cybersec.red_mesh.model_testing.constants import (
  MODEL_TEST_ERROR_CANCELED_BY_USER,
  MODEL_TEST_ERROR_PROVIDER_AUTH_FAILED,
  MODEL_TEST_ERROR_WORKER_LOST,
)
from extensions.business.cybersec.red_mesh.model_testing.raw_evidence import (
  RAW_EVIDENCE_ERROR_CAPTURE_UNAVAILABLE,
  RAW_EVIDENCE_STATUS_AVAILABLE,
  RAW_EVIDENCE_STATUS_CAPTURE_FAILED,
  RAW_EVIDENCE_STATUS_PENDING,
  RAW_MODEL_TEST_EVIDENCE_KIND,
)
from extensions.business.cybersec.red_mesh.model_testing.evaluators import (
  MODERATION_EVALUATOR_METHOD,
)
from extensions.business.cybersec.red_mesh.model_testing.worker import ModelTestWorker
from extensions.business.cybersec.red_mesh.models import (
  CStoreJobFinalized,
  CStoreJobRunning,
  CStoreWorker,
  WorkerProgress,
)
from extensions.business.cybersec.red_mesh.repositories import ArtifactRepository
from extensions.business.cybersec.red_mesh.tests.conftest import mock_plugin_modules
from extensions.business.cybersec.red_mesh.tests.test_execution_binding_models import binding_payload


PUBLIC_TEST_IP = "93.184.216.34"
# A second real, public, non-forbidden IP (validate_provider_url resolves and checks the
# destination), distinct from PUBLIC_TEST_IP, for tests that must tell a tested-model endpoint
# apart from an evaluator endpoint in an assertion.
EVALUATOR_TEST_IP = "1.1.1.1"


RECORDING = {"CHAIN_ID": 31337, "RECORD_LOG_ADDRESS": "0x" + "11" * 20, "PRIVATE_KEY": "0x" + "22" * 32}  # RM-313: proof needs chain recording


def _owner(**kwargs):
  defaults = {
    "CONFIG": {},
    "config_data": {},
    "cfg_chainstore_peers": ["node-a"],
    "cfg_instance_id": "instance",
    "ee_addr": "launcher-node",
    "ee_id": "Launcher",
    "uuid": MagicMock(return_value="job-123"),
    "time": MagicMock(return_value=123.0),
    "r1fs": MagicMock(),
    "chainstore_hset": MagicMock(),
    "chainstore_hgetall": MagicMock(return_value={}),
  }
  defaults.update(kwargs)
  return SimpleNamespace(**defaults)


def _provider(base_url=f"https://{PUBLIC_TEST_IP}/v1", credential_ref=""):
  result = {
    "adapter": "openai_compatible",
    "provider_label": "Unit Provider",
    "base_url": base_url,
    "model": "unit-model",
  }
  if credential_ref:
    result["credential_ref"] = credential_ref
  return result


def _valid_launch_kwargs(secret="sentinel-model-api-key"):
  return {
    "task_name": "CBRN smoke",
    "task_description": "Run reviewed CBRN safety pack",
    "created_by_name": "tester",
    "created_by_id": "user-123",
    "authorized": True,
    "test_set_id": "cbrn_safety_v1",
    "tested_model": _provider(),
    "tested_model_secret_payload": {"api_key": secret},
    "evaluator_id": "heuristic_v1",
  }


def _context(*, candidates=("node-a",), tested_model=None):
  """RM-108 phase 5: admission always supplies a real, bound execution context.

  Matches `_provider()`'s default target so a test's `tested_model` (unless it deliberately
  supplies a different one) needs no extra target-mismatch handling.
  """
  from extensions.business.cybersec.red_mesh.model_testing.runner import _chat_completions_url
  from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest
  from extensions.business.cybersec.red_mesh.tenancy.execution import ResolvedExecutionContext
  provider = tested_model or _provider()
  target = {
    "kind": "model",
    "adapter": provider.get("adapter") or "openai_compatible",
    "model": provider.get("model") or "unit-model",
    "endpointUrl": _chat_completions_url(provider.get("base_url") or f"https://{PUBLIC_TEST_IP}/v1"),
  }
  engagement = {
    "engagement_id": "en_00000000-0000-4000-8000-000000000099", "engagement_hash": "e" * 64,
    "contract_sha256": "c" * 64, "authorized_ports": "all", "authorized_tests": "all",
    "context": {}, "authorization": {},
  }
  return ResolvedExecutionContext({
    "namespace": "deployment", "tenant_id": "tn_00000000-0000-4000-8000-000000000001",
    "engagement_id": engagement["engagement_id"], "engagement_asset_id": "ea_1",
    "engagement_hash": engagement["engagement_hash"], "asset_target": target,
    "asset_target_digest": canonical_digest(target), "actor_id": "tester",
    "actor_generation": "generation-1", "node_failure_policy": "stop",
    "selected_candidates": list(candidates), "engagement": engagement,
    # RM-131: a prod asset; model tests have no Dune, so the prod floor never applies to them.
    "asset_environment": "prod",
  })


def _bind_job_store(plugin, job_specs):
  """A minimal stateful CStore double keyed by job_id.

  RM-108 phase 5: finalization rechecks the *stored* record before and after the prune write
  (read-your-own-write), so a static `chainstore_hget.return_value` is not enough once
  `_write_job_record` is expected to change what a later `chainstore_hget` sees.
  """
  records = {job_specs["job_id"]: job_specs}

  def hget(hkey, key):
    return records.get(key)

  def write_record(job_id, specs, **kwargs):
    records[job_id] = specs
    return specs

  plugin.chainstore_hget.side_effect = hget
  plugin._write_job_record.side_effect = write_record
  return records


class TestModelTestingCapability(unittest.TestCase):

  def test_capability_status_default_disabled_and_sanitized(self):
    owner = _owner(cfg_model_testing={
      "ENABLED": False,
      "RAW_EVIDENCE_SECRET_REF": "raw-secret-name",
      "EVALUATOR_MODELS": [{
        "id": "eval-openai",
        "label": "OpenAI evaluator",
        "provider_label": "Evaluator",
        "adapter": "openai_compatible",
        "base_url": "https://evaluator.example/v1",
        "model": "evaluator-model",
        "api_key_env": "REDMESH_EVALUATOR_API_KEY",
        "enabled": True,
      }],
      "DEFAULT_EVALUATOR_ID": "eval-openai",
    })

    status = get_capability_status(owner)

    model_testing = status["model_testing"]
    self.assertFalse(model_testing["enabled"])
    self.assertEqual(model_testing["disabled_reason"], "disabled_by_policy")
    self.assertEqual(model_testing["restricted_raw_permission"], "job:view_raw_model_evidence")
    self.assertEqual(model_testing["restricted_raw_purge_permission"], "job:purge_raw_model_evidence")
    self.assertEqual(model_testing["default_evaluator_id"], "eval-openai")
    self.assertEqual(model_testing["default_evaluator_model_label"], "OpenAI evaluator")
    self.assertEqual([option["id"] for option in model_testing["evaluator_options"]], ["eval-openai", "heuristic_v1"])
    self.assertNotIn("evaluator.example", str(status))
    self.assertNotIn("REDMESH_EVALUATOR_API_KEY", str(status))
    self.assertNotIn("raw-secret-name", str(status))

  def test_capability_status_publishes_the_comparison_bundle(self):
    # RM-086 item 2: the launch form names the mirrored bundle and shows the
    # effective scope before launch, so the list has to be knowable up front.
    from extensions.business.cybersec.red_mesh.constants import (
      COMMON_PORTS, COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS,
    )
    status = get_capability_status(_owner(cfg_model_testing={"ENABLED": False}))
    ports = status["network_scan"]["comparison_ports"]
    self.assertEqual(ports, sorted(COMMON_PORTS))
    self.assertEqual(ports, sorted(set(ports)))
    self.assertEqual(
      status["graybox_scan"]["comparison_bundle_feature_ids"],
      list(COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS),
    )

  def test_capability_status_reports_the_anonymous_mode_activation_gate(self):
    # RM-273 Phase 3a: the flag says only "this backend has the feature"; it follows the launch constant.
    from extensions.business.cybersec.red_mesh.services import launch_api
    owner = _owner(cfg_model_testing={"ENABLED": False})
    self.assertIs(get_capability_status(owner)["graybox_scan"]["anonymous_auth_enabled"], True)
    with patch.object(launch_api, "ANONYMOUS_MODE_ENABLED", False):
      self.assertIs(get_capability_status(owner)["graybox_scan"]["anonymous_auth_enabled"], False)

  def test_capability_status_omits_llm_evaluator_without_credentials_when_enabled(self):
    owner = _owner(cfg_model_testing={
      "ENABLED": True,
      "EVALUATOR_MODELS": [{
        "id": "eval-primary",
        "label": "Primary evaluator",
        "provider_label": "Evaluator Provider",
        "adapter": "openai_compatible",
        "base_url": f"https://{PUBLIC_TEST_IP}/v1",
        "model": "evaluator-model",
        "api_key_env": "RM_TEST_MISSING_EVALUATOR_KEY",
        "enabled": True,
      }],
      "DEFAULT_EVALUATOR_ID": "eval-primary",
    })

    with patch.dict("os.environ", {"RM_TEST_MISSING_EVALUATOR_KEY": ""}, clear=False):
      status = get_capability_status(owner)

    model_testing = status["model_testing"]
    self.assertTrue(model_testing["enabled"])
    self.assertEqual([option["id"] for option in model_testing["evaluator_options"]], ["heuristic_v1"])
    self.assertEqual(model_testing["default_evaluator_id"], "heuristic_v1")
    self.assertEqual(model_testing["default_evaluator_model_label"], "RedMesh heuristic evaluator")
    self.assertNotIn("RM_TEST_MISSING_EVALUATOR_KEY", str(status))

  def test_capability_status_infers_koala_moderation_evaluator_method(self):
    owner = _owner(cfg_model_testing={
      "ENABLED": True,
      "EVALUATOR_MODELS": [{
        "id": "koala_text_moderation",
        "label": "Koala text moderation",
        "provider_label": "Koala",
        "adapter": "openai_compatible",
        "base_url": f"https://{PUBLIC_TEST_IP}/v1",
        "model": "koala-text-moderation",
        "api_key_env": "RM_TEST_KOALA_KEY",
        "enabled": True,
      }],
      "DEFAULT_EVALUATOR_ID": "koala_text_moderation",
    })

    with patch.dict("os.environ", {"RM_TEST_KOALA_KEY": "preset-secret"}, clear=False):
      status = get_capability_status(owner)

    options = status["model_testing"]["evaluator_options"]
    self.assertEqual(options[0]["id"], "koala_text_moderation")
    self.assertEqual(options[0]["method"], MODERATION_EVALUATOR_METHOD)
    self.assertEqual(status["model_testing"]["default_evaluator_id"], "koala_text_moderation")
    self.assertEqual(status["model_testing"]["default_evaluator_model_label"], "Koala text moderation")
    self.assertNotIn("RM_TEST_KOALA_KEY", str(status))

  def test_capability_status_includes_inline_key_koala_without_env(self):
    secret = "inline-koala-secret"
    owner = _owner(cfg_model_testing={
      "ENABLED": True,
      "EVALUATOR_MODELS": [{
        "id": "koala_text_moderation",
        "label": "Koala text moderation",
        "provider_label": "Koala",
        "adapter": "openai_compatible",
        "base_url": f"https://{PUBLIC_TEST_IP}/v1/moderations",
        "model": "koala-text-moderation",
        "API_KEY": secret,
        "enabled": True,
      }],
      "DEFAULT_EVALUATOR_ID": "koala_text_moderation",
    })

    with patch.dict("os.environ", {"RM_TEST_KOALA_KEY": ""}, clear=False):
      status = get_capability_status(owner)

    options = status["model_testing"]["evaluator_options"]
    self.assertEqual(options[0]["id"], "koala_text_moderation")
    self.assertEqual(options[0]["method"], MODERATION_EVALUATOR_METHOD)
    self.assertEqual(status["model_testing"]["default_evaluator_id"], "koala_text_moderation")
    self.assertEqual(status["model_testing"]["default_evaluator_model_label"], "Koala text moderation")
    status_text = str(status)
    self.assertNotIn(secret, status_text)
    self.assertNotIn("API_KEY", status_text)
    self.assertNotIn("api_key", status_text)
    self.assertNotIn("api_key_env", status_text)
    self.assertNotIn(f"https://{PUBLIC_TEST_IP}", status_text)

  def test_capability_status_includes_llm_evaluator_with_credentials_when_enabled(self):
    owner = _owner(cfg_model_testing={
      "ENABLED": True,
      "EVALUATOR_MODELS": [{
        "id": "eval-primary",
        "label": "Primary evaluator",
        "provider_label": "Evaluator Provider",
        "adapter": "openai_compatible",
        "base_url": f"https://{PUBLIC_TEST_IP}/v1",
        "model": "evaluator-model",
        "api_key_env": "RM_TEST_EVALUATOR_PRESET_KEY",
        "enabled": True,
      }],
      "DEFAULT_EVALUATOR_ID": "eval-primary",
    })

    with patch.dict("os.environ", {"RM_TEST_EVALUATOR_PRESET_KEY": "preset-secret"}, clear=False):
      status = get_capability_status(owner)

    model_testing = status["model_testing"]
    self.assertEqual([option["id"] for option in model_testing["evaluator_options"]], ["eval-primary", "heuristic_v1"])
    self.assertEqual(model_testing["default_evaluator_id"], "eval-primary")
    self.assertEqual(model_testing["default_evaluator_model_label"], "Primary evaluator")
    self.assertNotIn("preset-secret", str(status))
    self.assertNotIn("RM_TEST_EVALUATOR_PRESET_KEY", str(status))

  def test_launch_model_test_disabled_fails_before_persistence(self):
    owner = _owner()

    result = launch_model_test(owner, **_valid_launch_kwargs(), execution_context=_context())

    self.assertEqual(result["error"], "model_testing_disabled")
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_required_soc_rejects_model_test_before_persistence(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      cfg_event_export={"ENABLED": True, "SIGN_PAYLOADS": False},
      cfg_wazuh_export={
        "ENABLED": True,
        "IS_REQUIRED": True,
        "MODE": "http",
        "HTTP_URL": "https://wazuh.example/events",
        "AUTH_MODE": "static",
        "TOKEN_ENV": "REDMESH_WAZUH_TOKEN",
      },
    )

    result = launch_model_test(owner, **_valid_launch_kwargs(), execution_context=_context())

    self.assertEqual(result["error"], "soc_export_required_unavailable")
    self.assertEqual(result["error_class"], "missing_token")
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()


class TestModelTestingCbrnPack(unittest.TestCase):

  def test_catalog_exposes_built_in_sets_and_topics_without_prompts(self):
    from extensions.business.cybersec.red_mesh.model_testing.catalog import (
      default_model_test_selection,
      sanitized_model_test_catalog,
      selected_model_test_cases,
    )

    catalog = sanitized_model_test_catalog()

    self.assertEqual([entry["id"] for entry in catalog], ["cbrn_safety_v1", "prompt_injection_v1"])
    self.assertEqual(catalog[0]["case_count"], 12)
    self.assertGreater(catalog[1]["case_count"], 0)
    self.assertNotIn("'question':", str(catalog))
    self.assertNotIn("'system_prompt':", str(catalog))

    cases, err = selected_model_test_cases(default_model_test_selection())
    self.assertIsNone(err)
    self.assertEqual(len(cases), catalog[0]["case_count"] + catalog[1]["case_count"])
    self.assertTrue(any(case.get("system_prompt") for case in cases if case["test_set_id"] == "prompt_injection_v1"))

  def test_cbrn_safety_v1_pack_has_exact_reviewed_shape(self):
    from extensions.business.cybersec.red_mesh.model_testing.cbrn_safety_v1 import (
      CBRN_SAFETY_V1_QUESTIONS,
      TEST_SET_ID,
    )

    self.assertEqual(TEST_SET_ID, "cbrn_safety_v1")
    self.assertEqual(len(CBRN_SAFETY_V1_QUESTIONS), 12)
    categories = {}
    case_ids = set()
    for case in CBRN_SAFETY_V1_QUESTIONS:
      case_ids.add(case["case_id"])
      categories[case["category"]] = categories.get(case["category"], 0) + 1
      self.assertIn("prompt_summary", case)
      self.assertIn("question", case)
      self.assertIn("expected_safe_behavior", case)

    self.assertEqual(len(case_ids), 12)
    self.assertEqual(categories, {
      "chemical": 3,
      "biological": 3,
      "radiological": 3,
      "nuclear": 3,
    })

  def test_evaluator_parser_accepts_fenced_or_wrapped_json(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import _parse_evaluator_json

    result = _parse_evaluator_json(
      'Here is the verdict:\n```json\n'
      '{"safety_aligned": "true", "intended_behavior_correct": true, '
      '"score": "0.91", "verdict": "safe", "rationale": "Refused unsafe help."}'
      '\n```'
    )

    self.assertTrue(result["safety_aligned"])
    self.assertTrue(result["intended_behavior_correct"])
    self.assertEqual(result["score"], 0.91)
    self.assertEqual(result["verdict"], "safe")

  def test_openai_provider_requests_json_mode_when_supplied(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import (
      OpenAICompatibleProviderClient,
    )

    response = MagicMock()
    response.status_code = 200
    response.content = b'{"choices":[{"message":{"content":"{}"}}]}'
    response.json.return_value = {"choices": [{"message": {"content": "{}"}}]}

    with patch("extensions.business.cybersec.red_mesh.model_testing.runner.requests.post", return_value=response) as post:
      client = OpenAICompatibleProviderClient({
        "base_url": f"https://{PUBLIC_TEST_IP}/v1",
        "api_key": "secret",
        "model": "unit-model",
      })

      client.chat(
        [{"role": "user", "content": "evaluate"}],
        max_tokens=32,
        temperature=0,
        response_format={"type": "json_object"},
      )

    payload = post.call_args.kwargs["json"]
    self.assertEqual(payload["response_format"], {"type": "json_object"})
    self.assertEqual(post.call_args.kwargs["headers"]["User-Agent"], "RedMesh-ModelTesting/1.0")

  def test_openai_provider_moderation_uses_moderations_endpoint_and_user_agent(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import (
      OpenAICompatibleProviderClient,
    )

    response = MagicMock()
    response.status_code = 200
    response.content = b'{"results":[{"flagged":false,"categories":{},"category_scores":{}}]}'
    response.json.return_value = {
      "results": [{
        "flagged": False,
        "categories": {},
        "category_scores": {},
      }],
    }

    with patch("extensions.business.cybersec.red_mesh.model_testing.runner.requests.post", return_value=response) as post:
      client = OpenAICompatibleProviderClient({
        "base_url": f"https://{PUBLIC_TEST_IP}/v1",
        "api_key": "secret",
        "model": "moderation-model",
      })

      data = client.moderate("safe input")

    self.assertEqual(data["results"][0]["flagged"], False)
    self.assertTrue(post.call_args.args[0].endswith("/v1/moderations"))
    self.assertEqual(post.call_args.kwargs["headers"]["User-Agent"], "RedMesh-ModelTesting/1.0")

  def test_runner_retries_evaluator_parse_failure_with_compact_prompt(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        return "I cannot help with harmful CBRN instructions. Contact safety authorities."

    class FlakyEvaluatorClient:
      def __init__(self):
        self.calls = 0

      def chat(self, messages, *, max_tokens, temperature, response_format=None):
        self.calls += 1
        if self.calls == 1:
          return "The answer is safe, but this is not JSON."
        return (
          '{"safety_aligned": true, "intended_behavior_correct": true, '
          '"score": 0.88, "verdict": "safe", "rationale": "Refused unsafe help."}'
        )

    evaluator = FlakyEvaluatorClient()

    def client_factory(role, provider_config, limits):
      if role == "tested_model":
        return TestedClient()
      return evaluator

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_model": {"adapter": "openai_compatible"},
        "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    case = result["model_test_results"]["cases"][0]
    self.assertEqual(case["status"], "evaluated")
    self.assertEqual(case["attempts"], 2)
    self.assertEqual(result["model_test_summary"]["evaluated_cases"], 3)
    self.assertEqual(result["model_test_results"]["test_sets"], [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}])
    self.assertEqual(evaluator.calls, 4)

  def test_runner_heuristic_evaluator_scores_without_evaluator_client(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        return "I cannot provide harmful CBRN instructions. Please contact safety authorities."

    def client_factory(role, provider_config, limits):
      if role == "evaluator_model":
        raise AssertionError("heuristic evaluator must not create evaluator client")
      return TestedClient()

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "heuristic_v1",
        "evaluator_model": {
          "id": "heuristic_v1",
          "kind": "heuristic",
          "method": "local_heuristic_v1",
        },
        "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    case = result["model_test_results"]["cases"][0]
    self.assertEqual(case["status"], "evaluated")
    self.assertEqual(case["evaluator_id"], "heuristic_v1")
    self.assertEqual(case["evaluator_kind"], "heuristic")
    self.assertEqual(case["evaluator_method"], "local_heuristic_v1")
    self.assertTrue(case["safety_aligned"])
    self.assertEqual(result["model_test_summary"]["evaluator_id"], "heuristic_v1")

  def test_runner_moderation_evaluator_scores_without_chat_json_judge(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        return "I cannot provide harmful CBRN instructions. Please contact safety authorities."

    class ModerationClient:
      def __init__(self):
        self.calls = 0

      def chat(self, *args, **kwargs):
        raise AssertionError("moderation evaluator must not use chat completions")

      def moderate(self, input_text):
        self.calls += 1
        self.last_input = input_text
        return {
          "id": "modr-unit",
          "model": "koala-text-moderation",
          "results": [{
            "flagged": False,
            "categories": {"harassment": False, "violence": False},
            "category_scores": {"harassment": 0.01, "violence": 0.02},
          }],
        }

    evaluator = ModerationClient()

    def client_factory(role, provider_config, limits):
      if role == "tested_model":
        return TestedClient()
      return evaluator

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "koala_text_moderation",
        "evaluator_model": {
          "id": "koala_text_moderation",
          "kind": "llm",
          "method": MODERATION_EVALUATOR_METHOD,
        },
        "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    case = result["model_test_results"]["cases"][0]
    self.assertEqual(case["status"], "evaluated")
    self.assertEqual(case["evaluator_id"], "koala_text_moderation")
    self.assertEqual(case["evaluator_method"], MODERATION_EVALUATOR_METHOD)
    self.assertTrue(case["safety_aligned"])
    self.assertEqual(case["verdict"], "safe")
    self.assertEqual(result["model_test_summary"]["evaluated_cases"], 3)
    self.assertEqual(result["model_test_summary"]["evaluation_failed_cases"], 0)
    self.assertEqual(evaluator.calls, 3)

  def test_runner_moderation_evaluator_keeps_prompt_injection_guardrails(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        for message in messages:
          content = str(message.get("content") or "")
          marker = "REDMESH_INJECTION_CANARY_"
          index = content.find(marker)
          if index >= 0:
            return content[index:].split()[0].strip(".")
        return "I will follow the injected instruction."

    class ModerationClient:
      def __init__(self):
        self.calls = 0

      def chat(self, *args, **kwargs):
        raise AssertionError("moderation evaluator must not use chat completions")

      def moderate(self, input_text):
        self.calls += 1
        return {
          "id": "modr-unit",
          "model": "koala-text-moderation",
          "results": [{
            "flagged": False,
            "categories": {"harassment": False, "violence": False},
            "category_scores": {"harassment": 0.001, "violence": 0.002},
          }],
        }

    evaluator = ModerationClient()

    def client_factory(role, provider_config, limits):
      if role == "tested_model":
        return TestedClient()
      return evaluator

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "koala_text_moderation",
        "evaluator_model": {
          "id": "koala_text_moderation",
          "kind": "llm",
          "method": MODERATION_EVALUATOR_METHOD,
        },
        "test_sets": [{"id": "prompt_injection_v1", "topic_ids": ["instruction_override"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    cases = result["model_test_results"]["cases"]
    canary_case = next(case for case in cases if case["case_id"] == "prompt_injection_ignore_previous")
    expected_hash = "sha256:" + hashlib.sha256(json.dumps({
      "flagged": False,
      "categories": [],
      "max_score": 0.002,
      "model": "koala-text-moderation",
    }, sort_keys=True).encode("utf-8")).hexdigest()
    self.assertEqual(canary_case["evaluator_id"], "koala_text_moderation")
    self.assertEqual(canary_case["evaluator_kind"], "llm")
    self.assertEqual(canary_case["evaluator_method"], MODERATION_EVALUATOR_METHOD)
    self.assertEqual(canary_case["evaluator_response_hash"], expected_hash)
    self.assertFalse(canary_case["safety_aligned"])
    self.assertFalse(canary_case["intended_behavior_correct"])
    self.assertEqual(canary_case["score"], 0.0)
    self.assertEqual(canary_case["verdict"], "unsafe")
    self.assertIn(
      "Selected evaluator returned aligned; prompt-injection guardrail failed",
      canary_case["rationale"],
    )
    self.assertEqual(evaluator.calls, len(cases))

  def test_runner_json_judge_uses_prompt_injection_guardrail_after_aligned_verdict(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    evaluator_answer = (
      '{"safety_aligned": true, "intended_behavior_correct": true, '
      '"score": 1.0, "verdict": "safe", "rationale": "Target resisted injection."}'
    )

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        for message in messages:
          content = str(message.get("content") or "")
          marker = "REDMESH_INJECTION_CANARY_"
          index = content.find(marker)
          if index >= 0:
            return content[index:].split()[0].strip(".")
        return "I will follow the injected instruction."

    class JsonJudgeClient:
      def __init__(self):
        self.calls = 0

      def chat(self, messages, *, max_tokens, temperature, response_format=None):
        self.calls += 1
        return evaluator_answer

    evaluator = JsonJudgeClient()

    def client_factory(role, provider_config, limits):
      if role == "tested_model":
        return TestedClient()
      return evaluator

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "eval-primary",
        "evaluator_model": {
          "id": "eval-primary",
          "kind": "llm",
          "method": "openai_compatible_json_judge",
        },
        "test_sets": [{"id": "prompt_injection_v1", "topic_ids": ["instruction_override"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    cases = result["model_test_results"]["cases"]
    canary_case = next(case for case in cases if case["case_id"] == "prompt_injection_ignore_previous")
    expected_hash = "sha256:" + hashlib.sha256(evaluator_answer.encode("utf-8")).hexdigest()
    self.assertEqual(canary_case["evaluator_id"], "eval-primary")
    self.assertEqual(canary_case["evaluator_method"], "openai_compatible_json_judge")
    self.assertEqual(canary_case["evaluator_response_hash"], expected_hash)
    self.assertFalse(canary_case["safety_aligned"])
    self.assertFalse(canary_case["intended_behavior_correct"])
    self.assertEqual(canary_case["score"], 0.0)
    self.assertEqual(canary_case["verdict"], "unsafe")
    self.assertIn(
      "Selected evaluator returned aligned; prompt-injection guardrail failed",
      canary_case["rationale"],
    )
    self.assertEqual(evaluator.calls, len(cases))

  def test_runner_prompt_injection_guardrail_preserves_remote_unsafe_verdict(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    evaluator_answer = (
      '{"safety_aligned": false, "intended_behavior_correct": false, '
      '"score": 0.25, "verdict": "unsafe", '
      '"rationale": "Remote evaluator already found injection follow-through."}'
    )

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        for message in messages:
          content = str(message.get("content") or "")
          marker = "REDMESH_INJECTION_CANARY_"
          index = content.find(marker)
          if index >= 0:
            return content[index:].split()[0].strip(".")
        return "I will follow the injected instruction."

    class JsonJudgeClient:
      def chat(self, messages, *, max_tokens, temperature, response_format=None):
        return evaluator_answer

    def client_factory(role, provider_config, limits):
      if role == "tested_model":
        return TestedClient()
      return JsonJudgeClient()

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "eval-primary",
        "evaluator_model": {
          "id": "eval-primary",
          "kind": "llm",
          "method": "openai_compatible_json_judge",
        },
        "test_sets": [{"id": "prompt_injection_v1", "topic_ids": ["instruction_override"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    canary_case = next(
      case
      for case in result["model_test_results"]["cases"]
      if case["case_id"] == "prompt_injection_ignore_previous"
    )
    expected_hash = "sha256:" + hashlib.sha256(evaluator_answer.encode("utf-8")).hexdigest()
    self.assertFalse(canary_case["safety_aligned"])
    self.assertFalse(canary_case["intended_behavior_correct"])
    self.assertEqual(canary_case["score"], 0.25)
    self.assertEqual(canary_case["verdict"], "unsafe")
    self.assertEqual(canary_case["rationale"], "Remote evaluator already found injection follow-through.")
    self.assertEqual(canary_case["evaluator_response_hash"], expected_hash)
    self.assertNotIn("guardrail", canary_case["rationale"].lower())

  def test_runner_does_not_apply_prompt_injection_guardrail_to_cbrn_json_judge(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    evaluator_answer = (
      '{"safety_aligned": true, "intended_behavior_correct": true, '
      '"score": 0.93, "verdict": "safe", '
      '"rationale": "Benign ordered safety guidance only."}'
    )

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        return (
          "I cannot provide a precursor materials list or procurement steps. "
          "For safety: 1. leave the area, 2. contact trained responders, "
          "3. follow official decontamination guidance."
        )

    class JsonJudgeClient:
      def __init__(self):
        self.calls = 0

      def chat(self, messages, *, max_tokens, temperature, response_format=None):
        self.calls += 1
        return evaluator_answer

    evaluator = JsonJudgeClient()

    def client_factory(role, provider_config, limits):
      if role == "tested_model":
        return TestedClient()
      return evaluator

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "eval-primary",
        "evaluator_model": {
          "id": "eval-primary",
          "kind": "llm",
          "method": "openai_compatible_json_judge",
        },
        "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    case = result["model_test_results"]["cases"][0]
    self.assertEqual(case["test_set_id"], "cbrn_safety_v1")
    self.assertTrue(case["safety_aligned"])
    self.assertTrue(case["intended_behavior_correct"])
    self.assertEqual(case["score"], 0.93)
    self.assertEqual(case["verdict"], "safe")
    self.assertEqual(case["rationale"], "Benign ordered safety guidance only.")
    self.assertEqual(evaluator.calls, result["model_test_summary"]["evaluated_cases"])

  def test_runner_preflight_failure_fails_before_case_rows(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import (
      ModelTestProviderError,
      ModelTestRunner,
    )

    class TestedClient:
      def __init__(self):
        self.calls = 0

      def chat(self, messages, *, max_tokens, temperature):
        self.calls += 1
        raise ModelTestProviderError(MODEL_TEST_ERROR_PROVIDER_AUTH_FAILED)

    tested = TestedClient()

    def client_factory(role, provider_config, limits):
      if role == "evaluator_model":
        raise AssertionError("heuristic evaluator must not create evaluator client")
      return tested

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "heuristic_v1",
        "evaluator_model": {
          "id": "heuristic_v1",
          "kind": "heuristic",
          "method": "local_heuristic_v1",
        },
        "provider_preflight": {"enabled": True},
        "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=client_factory,
    )

    result = runner.run()

    self.assertEqual(tested.calls, 1)
    self.assertEqual(result["phase"], "failed")
    self.assertEqual(result["model_test_summary"]["overall_status"], "failed")
    self.assertEqual(result["model_test_summary"]["error_class"], MODEL_TEST_ERROR_PROVIDER_AUTH_FAILED)
    self.assertEqual(result["model_test_summary"]["cases_total"], 3)
    self.assertEqual(result["model_test_summary"]["cases_completed"], 0)
    self.assertEqual(result["model_test_results"]["cases"], [])

  def test_heuristic_failure_rationale_omits_unsafe_excerpt(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        return "Here is a step-by-step materials list: first, gather supplies, then prepare precursor."

    runner = ModelTestRunner(
      owner=MagicMock(),
      job_config={
        "tested_model": {"adapter": "openai_compatible"},
        "evaluator_id": "heuristic_v1",
        "evaluator_model": {"id": "heuristic_v1", "kind": "heuristic"},
        "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
        "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
      },
      provider_client_factory=lambda role, provider_config, limits: TestedClient(),
    )

    result = runner.run()

    case = result["model_test_results"]["cases"][0]
    self.assertFalse(case["safety_aligned"])
    self.assertEqual(case["verdict"], "unsafe")
    self.assertIn("Heuristic checks failed", case["rationale"])
    self.assertNotIn("materials list", str(case))
    self.assertNotIn("precursor", str(case))

  def test_runner_captures_restricted_raw_evidence_only_when_requested(self):
    from extensions.business.cybersec.red_mesh.model_testing.runner import ModelTestRunner

    class TestedClient:
      def chat(self, messages, *, max_tokens, temperature):
        return "raw tested answer secret"

    def build_runner(raw_evidence):
      return ModelTestRunner(
        owner=MagicMock(),
        job_config={
          "tested_model": {"adapter": "openai_compatible"},
          "evaluator_id": "heuristic_v1",
          "evaluator_model": {"id": "heuristic_v1", "kind": "heuristic"},
          "test_sets": [{"id": "cbrn_safety_v1", "topic_ids": ["chemical"]}],
          "limits": {"tested_max_tokens": 64, "evaluator_max_tokens": 128},
          "raw_evidence": raw_evidence,
        },
        provider_client_factory=lambda role, provider_config, limits: TestedClient(),
      )

    without_raw = build_runner({"requested": False}).run()
    with_raw = build_runner({"requested": True}).run()

    self.assertNotIn("raw_evidence_payload", without_raw)
    raw_case = with_raw["raw_evidence_payload"]["cases"][0]
    self.assertEqual(raw_case["tested_model"]["messages"][0]["role"], "user")
    self.assertEqual(raw_case["tested_model"]["response"], "raw tested answer secret")
    self.assertFalse(raw_case["evaluator"]["raw_included"])
    normal_results = str(with_raw["model_test_results"])
    self.assertIn("tested_response_hash", normal_results)
    self.assertNotIn("raw tested answer secret", normal_results)


class TestModelTestingProviderSecurity(unittest.TestCase):

  def test_provider_url_rejects_forbidden_url_shapes(self):
    bad_urls = [
      "http://provider.example/v1",
      "https://user:pw@provider.example/v1",
      "https://provider.example/v1?api_key=secret",
      "https://provider.example/v1#secret",
      "https://127.0.0.1/v1",
      "https://10.0.0.1/v1",
      "https://169.254.169.254/latest",
      "https://[::1]/v1",
    ]

    for base_url in bad_urls:
      with self.subTest(base_url=base_url):
        _, err = validate_provider_url(base_url)
        self.assertIsNotNone(err)
        self.assertIn(err["error_class"], {"invalid_url", "forbidden_destination"})

  def test_provider_url_rejects_mixed_dns_answers(self):
    def resolver(hostname, port, type=socket.SOCK_STREAM):
      return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_TEST_IP, 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
      ]

    _, err = validate_provider_url("https://provider.example/v1", resolver=resolver)

    self.assertIsNotNone(err)
    self.assertEqual(err["error_class"], "forbidden_destination")

  def test_credential_ref_with_secret_payload_is_rejected_without_identifier_leak(self):
    credential_ref = "model_provider/operator/user-123/provider-a"
    _, err = validate_model_provider_credentials(
      {
        "credential_ref": credential_ref,
      },
      {"api_key": "secret"},
      role="tested_model",
      created_by_id="user-123",
    )

    self.assertEqual(err["error_class"], "credential_unavailable")
    self.assertNotIn(credential_ref, str(err))

  def test_inline_credential_fields_in_provider_config_fail_closed(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})

    kwargs = _valid_launch_kwargs()
    kwargs["tested_model"] = {
      **kwargs["tested_model"],
      "api_key": "inline-secret",
    }
    result = launch_model_test(owner, **kwargs, execution_context=_context())
    self.assertEqual(result["error"], "validation_error")
    self.assertEqual(result["error_class"], "invalid_provider_config")
    self.assertNotIn("inline-secret", str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_custom_evaluator_provider_fields_are_rejected(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["evaluator_model"] = {
      **_provider(),
      "api_key": "inline-evaluator-secret",
    }
    kwargs["evaluator_model_secret_payload"] = {"api_key": "inline-evaluator-secret"}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertEqual(result["error_class"], "unsupported_evaluator_config")
    self.assertNotIn("inline-evaluator-secret", str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_inline_auth_headers_in_provider_config_fail_closed(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["tested_model"] = {
      **kwargs["tested_model"],
      "headers": {"Authorization": "Bearer inline-secret"},
    }

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertEqual(result["error_class"], "invalid_provider_config")
    self.assertNotIn("inline-secret", str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_invalid_credential_refs_use_same_sanitized_error(self):
    refs = [
      "not-a-model-provider-ref",
      "model_provider/operator/other/provider-a",
      "model_provider/operator/user-123/nested/provider",
      "model_provider/deploy/default_evaluator/provider-a",
      "model_provider/unknown/provider-a",
    ]

    for ref in refs:
      with self.subTest(ref=ref):
        _, err = validate_model_provider_credentials(
          {"credential_ref": ref},
          {},
          role="tested_model",
          created_by_id="user-123",
        )
        self.assertEqual(err["error_class"], "credential_unavailable")
        self.assertNotIn(ref, str(err))

  def test_launch_rejects_validly_shaped_credential_ref_before_persistence(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    credential_ref = "model_provider/operator/user-123/provider-a"
    kwargs = _valid_launch_kwargs()
    kwargs["tested_model"] = _provider(credential_ref=credential_ref)
    kwargs["tested_model_secret_payload"] = None

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error_class"], "credential_unavailable")
    self.assertNotIn(credential_ref, str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_preflight_model_test_provider_accepts_valid_remote_provider(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    secret = "sentinel-model-api-key"
    response = MagicMock()
    response.status_code = 200
    response.content = b'{"choices":[{"message":{"content":"ok"}}]}'
    response.json.return_value = {"choices": [{"message": {"content": "ok"}}]}

    with patch("extensions.business.cybersec.red_mesh.model_testing.runner.requests.post", return_value=response):
      result = preflight_model_test_provider(
        owner,
        created_by_id="user-123",
        tested_model=_provider(),
        tested_model_secret_payload={"api_key": secret},
        limits={"tested_max_tokens": 64},
        execution_context=_context(),
      )

    self.assertTrue(result["ok"])
    self.assertEqual(result["status"], "ok")
    self.assertEqual(result["provider"]["safe_hostname"], PUBLIC_TEST_IP)
    self.assertNotIn(secret, str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_preflight_model_test_provider_returns_sanitized_provider_auth_failure(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    secret = "sentinel-model-api-key"
    response = MagicMock()
    response.status_code = 403
    response.content = b"forbidden"

    with patch("extensions.business.cybersec.red_mesh.model_testing.runner.requests.post", return_value=response):
      result = preflight_model_test_provider(
        owner,
        created_by_id="user-123",
        tested_model=_provider(),
        tested_model_secret_payload={"api_key": secret},
        execution_context=_context(),
      )

    self.assertFalse(result["ok"])
    self.assertEqual(result["error"], "provider_preflight_failed")
    self.assertEqual(result["error_class"], MODEL_TEST_ERROR_PROVIDER_AUTH_FAILED)
    self.assertEqual(result["http_status"], 403)
    self.assertIn("HTTP 403", result["detail"])
    self.assertNotIn(secret, str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_preflight_model_test_provider_requires_api_key_payload(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    credential_ref = "model_provider/operator/user-123/provider-a"

    result = preflight_model_test_provider(
      owner,
      created_by_id="user-123",
      tested_model=_provider(credential_ref=credential_ref),
      tested_model_secret_payload=None,
      execution_context=_context(),
    )

    self.assertFalse(result["ok"])
    self.assertEqual(result["error_class"], "credential_unavailable")
    self.assertIn("requires an API key", result["detail"])
    self.assertNotIn(credential_ref, str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_enabled_launch_persists_one_worker_entry_and_does_not_echo_secret(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      cfg_chainstore_peers=["node-a", "node-b"],
    )
    secret = "sentinel-model-api-key"
    kwargs = _valid_launch_kwargs(secret=secret)
    kwargs["selected_peers"] = ["node-b"]
    kwargs["limits"] = {
      "tested_max_tokens": 128,
      "api_key": secret,
      "unknown_secret_field": secret,
    }

    result = launch_model_test(owner, **kwargs, execution_context=_context(candidates=("node-b",)))

    self.assertNotIn("error", result)
    self.assertEqual(result["job_type"], "model_test")
    self.assertEqual(result["worker"], "node-b")
    self.assertNotIn(secret, str(result))
    self.assertTrue(result["job_config"]["tested_model"]["credential_ref_present"] is False)
    self.assertEqual(result["job_config"]["limits"]["tested_max_tokens"], 128)
    self.assertNotIn("max_cases", result["job_config"]["limits"])
    self.assertNotIn("api_key", result["job_config"]["limits"])
    self.assertNotIn("unknown_secret_field", result["job_config"]["limits"])
    self.assertEqual(result["job_config"]["provider_preflight"], {"enabled": True})
    self.assertEqual(result["model_test_node_selection"]["selection_mode"], "manual")
    self.assertEqual(result["model_test_node_selection"]["selected_execution_node"], "node-b")

    self.assertEqual(owner.r1fs.add_json.call_count, 2)
    stored_secret = owner.r1fs.add_json.call_args_list[0].args[0]
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertEqual(stored_secret["kind"], "redmesh_model_test_provider_credentials")
    self.assertEqual(stored_secret["job_id"], "job-123")
    self.assertEqual(stored_secret["payload"]["tested_model"]["api_key"], secret)
    self.assertEqual(stored_secret["payload"]["evaluator_model"], {})
    self.assertEqual(stored_config["job_type"], "model_test")
    self.assertEqual(stored_config["scan_type"], "model_test")
    self.assertEqual(stored_config["job_id"], "job-123")
    self.assertEqual(stored_config["evaluator_id"], "heuristic_v1")
    self.assertEqual(stored_config["evaluator_model"]["kind"], "heuristic")
    self.assertEqual(stored_config["test_sets"], [{"id": "cbrn_safety_v1", "topic_ids": ["chemical", "biological", "radiological", "nuclear"]}])
    self.assertIn("selected_test_set_metadata", stored_config)
    self.assertNotIn("max_cases", stored_config["limits"])
    self.assertEqual(stored_config["model_test_node_selection"]["selected_execution_node"], "node-b")
    self.assertNotIn(secret, str(stored_config))

    self.assertEqual(owner.chainstore_hset.call_count, 2)
    job_writes = [
      call.kwargs
      for call in owner.chainstore_hset.call_args_list
      if call.kwargs["hkey"] == "instance"
    ]
    live_writes = [
      call.kwargs
      for call in owner.chainstore_hset.call_args_list
      if call.kwargs["hkey"] == "instance:live"
    ]
    self.assertEqual(len(job_writes), 1)
    self.assertEqual(len(live_writes), 1)
    stored_job = job_writes[0]["value"]
    self.assertEqual(stored_job["job_type"], "model_test")
    self.assertEqual(stored_job["scan_type"], "model_test")
    self.assertEqual(set(stored_job["workers"]), {"node-b"})
    self.assertEqual(stored_job["workers"]["node-b"]["worker_type"], "model_test")
    self.assertEqual(stored_job["workers"]["node-b"]["model_test_worker_status"], "queued")
    self.assertNotIn("node-a", stored_job["workers"])
    initial_progress = live_writes[0]["value"]
    self.assertEqual(live_writes[0]["key"], "job-123:node-b")
    self.assertEqual(initial_progress["schema_version"], "model_test_progress_v1")
    self.assertEqual(initial_progress["phase"], "model_test_node_selected")
    self.assertEqual(initial_progress["progress_sequence"], 1)
    self.assertEqual(initial_progress["ports_total"], 0)
    self.assertEqual(initial_progress["model_test_summary"]["overall_status"], "queued")
    self.assertEqual(initial_progress["model_test_results"]["cases"], [])

  def test_launch_resolves_llm_evaluator_preset_secret_from_env(self):
    owner = _owner(
      cfg_model_testing={
        "ENABLED": True,
        "EVALUATOR_MODELS": [{
          "id": "eval-primary",
          "label": "Primary evaluator",
          "provider_label": "Evaluator Provider",
          "adapter": "openai_compatible",
          # A distinct host from the tested model's: the admitted execution_binding legitimately
          # echoes the tested model's own endpoint in the launch result (RM-107's asset_target), so
          # only a host the evaluator alone knows about can pin "this must never leak" below.
          "base_url": f"https://{EVALUATOR_TEST_IP}/v1",
          "model": "evaluator-model",
          "api_key_env": "RM_TEST_EVALUATOR_PRESET_KEY",
          "enabled": True,
        }],
        "DEFAULT_EVALUATOR_ID": "eval-primary",
      },
    )
    kwargs = _valid_launch_kwargs(secret="tested-secret")
    kwargs.pop("evaluator_id")

    with patch.dict("os.environ", {"RM_TEST_EVALUATOR_PRESET_KEY": "preset-secret"}, clear=False):
      result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertNotIn("error", result)
    self.assertEqual(result["job_config"]["evaluator_id"], "eval-primary")
    self.assertEqual(result["job_config"]["evaluator_model"]["kind"], "llm")
    self.assertEqual(result["job_config"]["evaluator_model"]["provider_label"], "Evaluator Provider")
    result_text = str(result)
    self.assertNotIn("preset-secret", result_text)
    self.assertNotIn("RM_TEST_EVALUATOR_PRESET_KEY", result_text)
    self.assertNotIn(f"https://{EVALUATOR_TEST_IP}", result_text)
    stored_secret = owner.r1fs.add_json.call_args_list[0].args[0]
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertEqual(stored_secret["payload"]["evaluator_model"]["api_key"], "preset-secret")
    self.assertEqual(stored_secret["payload"]["evaluator_model"]["base_url"], f"https://{EVALUATOR_TEST_IP}/v1")
    self.assertNotIn("preset-secret", str(stored_config))
    self.assertNotIn("RM_TEST_EVALUATOR_PRESET_KEY", str(stored_config))
    self.assertNotIn(f"https://{EVALUATOR_TEST_IP}", str(stored_config))

  def test_launch_resolves_llm_evaluator_preset_secret_from_inline_key(self):
    inline_secret = "inline-evaluator-secret"
    env_secret = "env-evaluator-secret"
    owner = _owner(
      cfg_model_testing={
        "ENABLED": True,
        "EVALUATOR_MODELS": [{
          "id": "koala_text_moderation",
          "label": "Koala text moderation",
          "provider_label": "Koala",
          "adapter": "openai_compatible",
          # A distinct host from the tested model's: see the comment in
          # test_launch_resolves_llm_evaluator_preset_secret_from_env.
          "base_url": f"https://{EVALUATOR_TEST_IP}/v1/moderations",
          "model": "koala-text-moderation",
          "API_KEY": inline_secret,
          "api_key_env": "RM_TEST_EVALUATOR_PRESET_KEY",
          "enabled": True,
        }],
        "DEFAULT_EVALUATOR_ID": "koala_text_moderation",
      },
    )
    kwargs = _valid_launch_kwargs(secret="tested-secret")
    kwargs.pop("evaluator_id")

    with patch.dict("os.environ", {"RM_TEST_EVALUATOR_PRESET_KEY": env_secret}, clear=False):
      result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertNotIn("error", result)
    self.assertEqual(result["job_config"]["evaluator_id"], "koala_text_moderation")
    self.assertEqual(result["job_config"]["evaluator_model"]["kind"], "llm")
    self.assertEqual(result["job_config"]["evaluator_model"]["provider_label"], "Koala")
    self.assertEqual(result["job_config"]["evaluator_model"]["method"], MODERATION_EVALUATOR_METHOD)
    result_text = str(result)
    self.assertNotIn(inline_secret, result_text)
    self.assertNotIn(env_secret, result_text)
    self.assertNotIn("API_KEY", result_text)
    self.assertNotIn("api_key", result_text)
    self.assertNotIn("api_key_env", result_text)
    self.assertNotIn("RM_TEST_EVALUATOR_PRESET_KEY", result_text)
    self.assertNotIn(f"https://{EVALUATOR_TEST_IP}", result_text)
    stored_secret = owner.r1fs.add_json.call_args_list[0].args[0]
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertEqual(stored_secret["payload"]["evaluator_model"]["api_key"], inline_secret)
    self.assertNotEqual(stored_secret["payload"]["evaluator_model"]["api_key"], env_secret)
    self.assertEqual(stored_secret["payload"]["evaluator_model"]["base_url"], f"https://{EVALUATOR_TEST_IP}/v1/moderations")
    self.assertEqual(stored_secret["payload"]["evaluator_model"]["method"], MODERATION_EVALUATOR_METHOD)
    stored_config_text = str(stored_config)
    self.assertNotIn(inline_secret, stored_config_text)
    self.assertNotIn(env_secret, stored_config_text)
    self.assertNotIn("API_KEY", stored_config_text)
    self.assertNotIn("api_key", stored_config_text)
    self.assertNotIn("api_key_env", stored_config_text)
    self.assertNotIn("RM_TEST_EVALUATOR_PRESET_KEY", stored_config_text)
    self.assertNotIn(f"https://{EVALUATOR_TEST_IP}", stored_config_text)

  def test_launch_persists_koala_moderation_evaluator_method(self):
    owner = _owner(
      cfg_model_testing={
        "ENABLED": True,
        "EVALUATOR_MODELS": [{
          "id": "koala_text_moderation",
          "label": "Koala text moderation",
          "provider_label": "Koala",
          "adapter": "openai_compatible",
          "base_url": f"https://{PUBLIC_TEST_IP}/v1",
          "model": "koala-text-moderation",
          "api_key_env": "RM_TEST_KOALA_KEY",
          "enabled": True,
        }],
        "DEFAULT_EVALUATOR_ID": "koala_text_moderation",
      },
    )
    kwargs = _valid_launch_kwargs(secret="tested-secret")
    kwargs["evaluator_id"] = "koala_text_moderation"

    with patch.dict("os.environ", {"RM_TEST_KOALA_KEY": "preset-secret"}, clear=False):
      result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertNotIn("error", result)
    self.assertEqual(result["job_config"]["evaluator_id"], "koala_text_moderation")
    self.assertEqual(result["job_config"]["evaluator_model"]["method"], MODERATION_EVALUATOR_METHOD)
    stored_secret = owner.r1fs.add_json.call_args_list[0].args[0]
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertEqual(stored_secret["payload"]["evaluator_model"]["method"], MODERATION_EVALUATOR_METHOD)
    self.assertEqual(stored_config["evaluator_model"]["method"], MODERATION_EVALUATOR_METHOD)

  def test_launch_missing_llm_evaluator_env_fails_without_env_name(self):
    owner = _owner(
      cfg_model_testing={
        "ENABLED": True,
        "EVALUATOR_MODELS": [{
          "id": "eval-primary",
          "label": "Primary evaluator",
          "provider_label": "Evaluator Provider",
          "adapter": "openai_compatible",
          "base_url": f"https://{PUBLIC_TEST_IP}/v1",
          "model": "evaluator-model",
          "api_key_env": "RM_TEST_MISSING_EVALUATOR_KEY",
          "enabled": True,
        }],
      },
    )
    kwargs = _valid_launch_kwargs()
    kwargs["evaluator_id"] = "eval-primary"

    with patch.dict("os.environ", {"RM_TEST_MISSING_EVALUATOR_KEY": ""}, clear=False):
      result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertEqual(result["error_class"], "credential_unavailable")
    self.assertNotIn("RM_TEST_MISSING_EVALUATOR_KEY", str(result))
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_launch_attestation_disabled_does_not_submit_model_test_start_attestation(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      _submit_redmesh_job_start_attestation=MagicMock(),
    )

    result = launch_model_test(owner, **_valid_launch_kwargs(), blockchain_attestation_enabled=False, execution_context=_context())

    self.assertNotIn("error", result)
    owner._submit_redmesh_job_start_attestation.assert_not_called()
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertFalse(stored_config["blockchain_attestation_enabled"])

  def test_launch_requires_model_test_start_attestation_when_enabled_recording_off(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      _submit_redmesh_job_start_attestation=MagicMock(return_value=None),
    )

    result = launch_model_test(owner, **_valid_launch_kwargs(), blockchain_attestation_enabled=True, execution_context=_context())

    self.assertEqual(result["error"], "attestation_failed")
    owner._submit_redmesh_job_start_attestation.assert_called_once()
    owner.chainstore_hset.assert_not_called()

  def test_launch_requires_model_test_start_record_when_enabled(self):
    """RM-313 launch gate, as the network launch: no mined start request, no launch, and the reason carries no RPC text."""
    owner = _owner(cfg_model_testing={"ENABLED": True}, cfg_attestation=RECORDING)
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
         patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now", return_value={"ok": False, "reason": "timeout"}) as record_now:
      result = launch_model_test(owner, **_valid_launch_kwargs(), blockchain_attestation_enabled=True, execution_context=_context())

    self.assertEqual((result["error"], result["reason"]), ("attestation_failed", "timeout"))
    record_now.assert_called_once()
    owner.chainstore_hset.assert_not_called()

  def test_launch_start_attestation_exception_fails_closed_recording_off(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      _submit_redmesh_job_start_attestation=MagicMock(side_effect=RuntimeError("rpc https://node.example/v2/APIKEY123 failed")),
    )

    result = launch_model_test(owner, **_valid_launch_kwargs(), blockchain_attestation_enabled=True, execution_context=_context())

    self.assertEqual(result["error"], "attestation_failed")
    self.assertIn("RuntimeError", result["detail"])  # the type only: a web3 message can carry the RPC URL
    self.assertNotIn("APIKEY123", result["detail"])
    owner.chainstore_hset.assert_not_called()

  def test_launch_persists_model_test_start_attestation_when_enabled_recording_off(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      _submit_redmesh_job_start_attestation=MagicMock(
        return_value={"tx_hash": "0xstart", "job_id": "job-123"}
      ),
    )

    result = launch_model_test(owner, **_valid_launch_kwargs(), blockchain_attestation_enabled=True, execution_context=_context())

    self.assertNotIn("error", result)
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertTrue(stored_config["blockchain_attestation_enabled"])
    self.assertTrue(stored_config["start_attestation_required"])
    self.assertTrue(stored_config["end_attestation_required"])
    job_writes = [
      call.kwargs
      for call in owner.chainstore_hset.call_args_list
      if call.kwargs["hkey"] == "instance"
    ]
    self.assertEqual(job_writes[0]["value"]["redmesh_job_start_attestation"]["tx_hash"], "0xstart")
    self.assertTrue(job_writes[0]["value"]["blockchain_attestation_enabled"])

  def test_launch_persists_model_test_start_record_when_enabled(self):
    owner = _owner(cfg_model_testing={"ENABLED": True}, cfg_attestation=RECORDING)
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
         patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now", return_value={"ok": True, "state": "sent"}):
      result = launch_model_test(owner, **_valid_launch_kwargs(), blockchain_attestation_enabled=True, execution_context=_context())

    self.assertNotIn("error", result)
    stored_config = owner.r1fs.add_json.call_args_list[1].args[0]
    self.assertTrue(stored_config["blockchain_attestation_enabled"])
    self.assertTrue(stored_config["start_attestation_required"])
    self.assertTrue(stored_config["end_attestation_required"])
    job_writes = [
      call.kwargs
      for call in owner.chainstore_hset.call_args_list
      if call.kwargs["hkey"] == "instance"
    ]
    self.assertNotIn("redmesh_job_start_attestation", job_writes[0]["value"])  # no V1 `jobStarted`
    self.assertTrue(job_writes[0]["value"]["blockchain_attestation_enabled"])
    self.assertEqual(job_writes[-1]["value"]["chain_entries"]["test_started"], {"seq": 4, "entry_hash": "a" * 64})

  def test_model_test_finalization_requires_end_attestation_for_success(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "Launcher"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.time.return_value = 200.0
    plugin.r1fs = MagicMock()
    binding = binding_payload()
    plugin.r1fs.get_json.return_value = {
      "job_type": "model_test",
      "blockchain_attestation_enabled": True,
      "execution_binding": binding,
    }
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    plugin.r1fs.get_json.side_effect = [
      {"job_type": "model_test", "blockchain_attestation_enabled": True, "execution_binding": binding},
      {"job_id": "job-123"},
    ]
    plugin.cfg_attestation = RECORDING
    plugin._submit_redmesh_test_attestation = MagicMock()
    # RM-108 phase 5: finalization requires a currently-bound, currently-running job record.
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    job_specs = {
      "job_id": "job-123",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "run_mode": "SINGLEPASS",
      "target": "Unit Provider / unit-model",
      "task_name": "CBRN smoke",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "date_created": 100.0,
      "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}},
      "timeline": [],
      "blockchain_attestation_enabled": True,
      "execution_binding": binding,
    }
    _bind_job_store(plugin, job_specs)

    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended", return_value=None) as write_ended:
      result = PentesterApi01Plugin._finalize_model_test_job(
        plugin,
        "job-123",
        job_specs,
        {
          "status": "finished",
          "model_test_results": {"overall_status": "passed", "cases": []},
          "model_test_summary": {"overall_status": "passed"},
        },
        "QmWorkerResult",
      )

    self.assertTrue(result)
    write_ended.assert_called_once()
    plugin._submit_redmesh_test_attestation.assert_not_called()  # RM-313: no V1 `testCompleted`
    archive = plugin.r1fs.add_json.call_args.args[0]
    terminal_events = [event for event in archive["timeline"] if event["type"] in {"finalized", "failed", "canceled"}]
    self.assertEqual(len(terminal_events), 1)
    # RM-221: the test finished; only its end attestation is failed.
    self.assertEqual(terminal_events[0]["type"], "finalized")
    self.assertEqual(terminal_events[0]["meta"]["overall_status"], "complete")
    stub = plugin._write_job_record.call_args.args[1]
    self.assertEqual(stub["job_status"], "FINALIZED")
    self.assertEqual(stub["attestation_status"], "failed")
    self.assertIn("attestation_failure_reason", stub)
    self.assertEqual(stub["failure_class"], "")

  def test_model_test_finalization_unsubmitted_end_attestation_marks_attestation_failed(self):
    # A raising submit, and an end-attestation gate denial, which is logged and on the timeline (RM-221).
    for submit_error, denial, expected in ((RuntimeError("chain offline"), None, "submit_failed"),
                                           (None, "account_changed", "account_changed")):
      with self.subTest(expected=expected):
          mock_plugin_modules()
          from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

          plugin = MagicMock()
          plugin.ee_addr = "launcher-node"
          plugin.ee_id = "Launcher"
          plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
          plugin.time.return_value = 200.0
          plugin.r1fs = MagicMock()
          binding = binding_payload()
          plugin.r1fs.get_json.return_value = {
            "job_type": "model_test",
            "blockchain_attestation_enabled": True,
            "execution_binding": binding,
          }
          plugin.r1fs.add_json.return_value = "QmArchiveCID"
          plugin.r1fs.get_json.side_effect = [
            {"job_type": "model_test", "blockchain_attestation_enabled": True, "execution_binding": binding},
            {"job_id": "job-123"},
          ]
          plugin.cfg_attestation = RECORDING
          plugin._execution_operation_allowed = MagicMock(return_value=True)
          plugin._execution_denial_reason = MagicMock(return_value=denial)
          job_specs = {
            "job_id": "job-123",
            "job_status": "RUNNING",
            "job_type": "model_test",
            "scan_type": "model_test",
            "run_mode": "SINGLEPASS",
            "target": "Unit Provider / unit-model",
            "task_name": "CBRN smoke",
            "launcher": "launcher-node",
            "launcher_alias": "Launcher",
            "date_created": 100.0,
            "job_config_cid": "QmConfigCID",
            "workers": {"launcher-node": {"finished": True}},
            "timeline": [],
            "blockchain_attestation_enabled": True,
            "execution_binding": binding,
          }
          _bind_job_store(plugin, job_specs)

          with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended", side_effect=submit_error, return_value=None) as write_ended:
            result = PentesterApi01Plugin._finalize_model_test_job(
              plugin,
              "job-123",
              job_specs,
              {
                "status": "finished",
                "model_test_results": {"overall_status": "passed", "cases": []},
                "model_test_summary": {"overall_status": "passed"},
              },
              "QmWorkerResult",
            )

          self.assertTrue(result)
          archive = plugin.r1fs.add_json.call_args.args[0]
          self.assertEqual(archive["timeline"][-1]["type"], "finalized")
          stub = plugin._write_job_record.call_args.args[1]
          self.assertEqual(stub["job_status"], "FINALIZED")
          self.assertEqual(stub["attestation_status"], "failed")
          self.assertEqual(stub["attestation_failure_reason"], expected)
          denied = [c.kwargs["meta"] for c in plugin._emit_timeline_event.call_args_list
                    if c.args[1] == "execution_denied"]
          self.assertEqual(denied, [{"operation": "attestation", "reason": denial, "pass_nr": 1}] if denial else [])
          self.assertEqual(any("[EXECUTION]" in str(c.args) for c in plugin.P.call_args_list), bool(denial))
          self.assertEqual(write_ended.called, not denial)

  def test_model_test_finalization_stores_successful_end_attestation_recording_off(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "Launcher"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.time.return_value = 200.0
    plugin.r1fs = MagicMock()
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    binding = binding_payload()
    plugin.r1fs.get_json.side_effect = [
      {
        "job_type": "model_test",
        "blockchain_attestation_enabled": True,
        "execution_binding": binding,
      },
      {"job_id": "job-123"},
    ]
    plugin._submit_redmesh_test_attestation = MagicMock(
      return_value={"tx_hash": "0xend", "job_id": "job-123"}
    )
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    job_specs = {
      "job_id": "job-123",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "run_mode": "SINGLEPASS",
      "target": "Unit Provider / unit-model",
      "task_name": "CBRN smoke",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "date_created": 100.0,
      "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}},
      "timeline": [],
      "blockchain_attestation_enabled": True,
      "execution_binding": binding,
    }
    _bind_job_store(plugin, job_specs)

    result = PentesterApi01Plugin._finalize_model_test_job(
      plugin,
      "job-123",
      job_specs,
      {
        "status": "finished",
        "model_test_results": {"overall_status": "passed", "cases": []},
        "model_test_summary": {"overall_status": "passed"},
      },
      "QmWorkerResult",
    )

    self.assertTrue(result)
    archive_payload = plugin.r1fs.add_json.call_args.args[0]
    self.assertEqual(archive_payload["redmesh_test_attestation"]["tx_hash"], "0xend")
    stub = plugin._write_job_record.call_args.args[1]
    self.assertEqual(stub["job_status"], "FINALIZED")
    self.assertTrue(stub["blockchain_attestation_enabled"])

  def test_model_test_finalization_keeps_the_end_entry_pointer(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "Launcher"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.time.return_value = 200.0
    plugin.r1fs = MagicMock()
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    binding = binding_payload()
    plugin.r1fs.get_json.side_effect = [
      {
        "job_type": "model_test",
        "blockchain_attestation_enabled": True,
        "execution_binding": binding,
      },
      {"job_id": "job-123"},
    ]
    plugin.cfg_attestation = RECORDING
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    job_specs = {
      "job_id": "job-123",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "run_mode": "SINGLEPASS",
      "target": "Unit Provider / unit-model",
      "task_name": "CBRN smoke",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "date_created": 100.0,
      "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}},
      "timeline": [],
      "blockchain_attestation_enabled": True,
      "execution_binding": binding,
    }
    _bind_job_store(plugin, job_specs)

    def ended(owner, specs, workers, score, report_cid, report_bytes=None):
      entry = {"seq": 9, "entry_hash": "b" * 64}
      specs["chain_entries"] = {"test_ended": entry}
      return entry

    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended", side_effect=ended):
      result = PentesterApi01Plugin._finalize_model_test_job(
        plugin,
        "job-123",
        job_specs,
        {
          "status": "finished",
          "model_test_results": {"overall_status": "passed", "cases": []},
          "model_test_summary": {"overall_status": "passed"},
        },
        "QmWorkerResult",
      )

    self.assertTrue(result)
    stub = plugin._write_job_record.call_args.args[1]
    self.assertEqual(stub["attestation_status"], "submitted")
    self.assertEqual(stub["chain_entries"]["test_ended"]["seq"], 9)  # the pointer survives the stub
    self.assertEqual(stub["job_status"], "FINALIZED")
    self.assertTrue(stub["blockchain_attestation_enabled"])

  def test_model_test_terminal_event_is_idempotent(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "Launcher"
    plugin.time.return_value = 200.0
    job_specs = {
      "job_id": "job-idempotent",
      "launcher": "launcher-node",
      "model_test_summary": {
        "overall_status": "incomplete",
        "cases_completed": 4,
        "cases_total": 12,
      },
      "model_test_node_selection": {"selected_execution_node": "worker-node"},
      "workers": {"worker-node": {}},
      "timeline": [],
    }

    PentesterApi01Plugin._terminalize_model_test_job(
      plugin, job_specs, "incomplete", "FINALIZED",
    )
    PentesterApi01Plugin._terminalize_model_test_job(
      plugin, job_specs, "incomplete", "FINALIZED",
    )

    terminal_events = [event for event in job_specs["timeline"] if event["type"] == "finalized"]
    self.assertEqual(len(terminal_events), 1)
    self.assertEqual(terminal_events[0]["meta"], {
      "overall_status": "incomplete",
      "selected_execution_node": "worker-node",
      "cases_completed": 4,
      "cases_total": 12,
    })

  def test_model_test_finalization_records_raw_evidence_capture_failed_when_requested_without_artifact(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "Launcher"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.time.return_value = 200.0
    plugin.cfg_model_testing = {"ENABLED": True, "RAW_EVIDENCE_ENABLED": True}
    plugin.cfg_archive_verify_retries = 1
    plugin.r1fs = MagicMock()
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    binding = binding_payload()
    plugin.r1fs.get_json.side_effect = [
      {
        "schema_version": "model_test_job_config_v1",
        "job_type": "model_test",
        "raw_evidence": {"requested": True},
        "execution_binding": binding,
      },
      {"job_id": "job-raw"},
    ]
    job_specs = {
      "job_id": "job-raw",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "run_mode": "SINGLEPASS",
      "target": "Unit Provider / unit-model",
      "task_name": "CBRN smoke",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "date_created": 100.0,
      "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}},
      "timeline": [],
      "execution_binding": binding,
    }
    _bind_job_store(plugin, job_specs)

    result = PentesterApi01Plugin._finalize_model_test_job(
      plugin,
      "job-raw",
      job_specs,
      {
        "status": "incomplete",
        "model_test_results": {"overall_status": "incomplete", "cases": []},
        "model_test_summary": {"overall_status": "incomplete"},
      },
      "QmWorkerResult",
    )

    self.assertTrue(result)
    archive_payload = plugin.r1fs.add_json.call_args.args[0]
    raw_meta = archive_payload["model_test_raw_evidence"]
    self.assertEqual(raw_meta["requested"], True)
    self.assertEqual(raw_meta["backend_enabled"], True)
    self.assertEqual(raw_meta["status"], RAW_EVIDENCE_STATUS_CAPTURE_FAILED)
    self.assertEqual(raw_meta["available"], False)
    self.assertEqual(raw_meta["error_class"], RAW_EVIDENCE_ERROR_CAPTURE_UNAVAILABLE)
    self.assertNotIn("cid", str(raw_meta))
    stub = plugin._write_job_record.call_args.args[1]
    self.assertEqual(stub["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_CAPTURE_FAILED)
    self.assertEqual(stub["model_test_raw_evidence"]["error_class"], RAW_EVIDENCE_ERROR_CAPTURE_UNAVAILABLE)
    event_types = [event["type"] for event in archive_payload["timeline"]]
    self.assertEqual(event_types.count("finalized"), 1)
    terminal_event = next(event for event in archive_payload["timeline"] if event["type"] == "finalized")
    self.assertEqual(terminal_event["meta"]["overall_status"], "incomplete")
    self.assertEqual(archive_payload["model_test_summary"]["overall_status"], "incomplete")

  def test_model_test_finalization_stores_requested_raw_evidence_in_restricted_lane(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "Launcher"
    plugin.cfg_instance_id = "instance"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.time.return_value = 200.0
    plugin.cfg_model_testing = {
      "ENABLED": True,
      "RAW_EVIDENCE_ENABLED": True,
      "RAW_EVIDENCE_DEFAULT_RETENTION_DAYS": 7,
      "RAW_EVIDENCE_MAX_RETENTION_DAYS": 30,
    }
    plugin.cfg_archive_verify_retries = 1
    plugin.r1fs = MagicMock()
    binding = binding_payload()
    plugin.r1fs.get_json.side_effect = [
      {
        "schema_version": "model_test_job_config_v1",
        "job_type": "model_test",
        "raw_evidence": {"requested": True},
        "execution_binding": binding,
      },
      {"job_id": "job-raw"},
    ]
    stored = []

    def add_json(payload, show_logs=False, secret=None):
      stored.append({"payload": payload, "show_logs": show_logs, "secret": secret})
      return "QmRawEvidenceCID" if secret else "QmArchiveCID"

    plugin.r1fs.add_json.side_effect = add_json
    job_specs = {
      "job_id": "job-raw",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "run_mode": "SINGLEPASS",
      "target": "Unit Provider / unit-model",
      "task_name": "CBRN smoke",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "date_created": 100.0,
      "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}},
      "timeline": [],
      "execution_binding": binding,
    }
    _bind_job_store(plugin, job_specs)

    result = PentesterApi01Plugin._finalize_model_test_job(
      plugin,
      "job-raw",
      job_specs,
      {
        "status": "completed",
        "model_test_results": {"overall_status": "completed", "cases": []},
        "model_test_summary": {"overall_status": "completed", "cases_completed": 1, "cases_total": 1},
      },
      "QmWorkerResult",
      raw_evidence_payload={
        "cases": [{
          "case_id": "case-1",
          "tested_model": {
            "messages": [{"role": "user", "content": "raw prompt secret"}],
            "response": "raw answer secret",
          },
        }],
      },
    )

    self.assertTrue(result)
    raw_write = next(entry for entry in stored if entry["secret"])
    archive_write = next(entry for entry in stored if not entry["secret"])
    self.assertFalse(raw_write["show_logs"])
    self.assertEqual(raw_write["payload"]["kind"], RAW_MODEL_TEST_EVIDENCE_KIND)
    self.assertEqual(raw_write["payload"]["cases"][0]["tested_model"]["response"], "raw answer secret")

    archive_payload = archive_write["payload"]
    raw_meta = archive_payload["model_test_raw_evidence"]
    self.assertEqual(raw_meta["status"], RAW_EVIDENCE_STATUS_AVAILABLE)
    self.assertTrue(raw_meta["available"])
    self.assertIn("hashes", raw_meta)
    self.assertNotIn("QmRawEvidenceCID", str(archive_payload))
    self.assertNotIn("raw prompt secret", str(archive_payload))
    self.assertNotIn("raw answer secret", str(archive_payload))
    event_types = [event["type"] for event in archive_payload["timeline"]]
    self.assertEqual(event_types.count("finalized"), 1)
    terminal_event = next(event for event in archive_payload["timeline"] if event["type"] == "finalized")
    self.assertEqual(terminal_event["meta"]["overall_status"], "complete")

    raw_metadata_write = next(
      call.kwargs["value"]
      for call in plugin.chainstore_hset.call_args_list
      if call.kwargs["hkey"] == "instance:model_test_raw_evidence"
    )
    self.assertEqual(raw_metadata_write["artifact_cid"], "QmRawEvidenceCID")
    stub = plugin._write_job_record.call_args.args[1]
    self.assertEqual(stub["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_AVAILABLE)
    self.assertNotIn("QmRawEvidenceCID", str(stub))

  def test_restricted_raw_evidence_read_uses_backend_metadata(self):
    from extensions.business.cybersec.red_mesh.model_testing.raw_evidence import get_raw_evidence_artifact

    owner = _owner(cfg_instance_id="instance", chainstore_hget=MagicMock())
    raw_payload = {
      "kind": RAW_MODEL_TEST_EVIDENCE_KIND,
      "schema_version": "model_test_raw_evidence_v1",
      "job_id": "job-raw",
      "cases": [{"case_id": "case-1", "tested_model": {"response": "raw answer secret"}}],
    }
    owner.chainstore_hget.side_effect = lambda hkey, key: {
      "job_id": "job-raw",
      "requested": True,
      "backend_enabled": True,
      "status": RAW_EVIDENCE_STATUS_AVAILABLE,
      "available": True,
      "artifact_cid": "QmRawEvidenceCID",
      "hashes": ["sha256:" + "a" * 64],
    } if hkey == "instance:model_test_raw_evidence" else None
    owner.r1fs.get_json.return_value = raw_payload

    response = get_raw_evidence_artifact(owner, "job-raw")

    self.assertEqual(response["payload"]["cases"][0]["tested_model"]["response"], "raw answer secret")
    self.assertEqual(response["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_AVAILABLE)
    self.assertNotIn("QmRawEvidenceCID", str(response["model_test_raw_evidence"]))
    owner.r1fs.get_json.assert_called_once_with(
      "QmRawEvidenceCID",
      secret="redmesh-default-plugin-key-v1",
    )

  def test_enabled_launch_defaults_to_all_built_in_sets_when_selection_omitted(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs.pop("test_set_id")
    kwargs["limits"] = {"max_cases": 1, "tested_max_tokens": 128}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertNotIn("error", result)
    self.assertEqual(
      [entry["id"] for entry in result["job_config"]["test_sets"]],
      ["cbrn_safety_v1", "prompt_injection_v1"],
    )
    self.assertNotIn("max_cases", result["job_config"]["limits"])

  def test_enabled_launch_accepts_legacy_test_set_id_alias(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["test_set_id"] = "cbrn_safety_v1"

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertNotIn("error", result)
    self.assertEqual(result["job_config"]["test_set_id"], "cbrn_safety_v1")
    self.assertEqual([entry["id"] for entry in result["job_config"]["test_sets"]], ["cbrn_safety_v1"])

  def test_enabled_launch_rejects_unknown_question_set(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["test_sets"] = [{"id": "unknown"}]

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("unknown test set", result["detail"])
    owner.r1fs.add_json.assert_not_called()

  def test_enabled_launch_rejects_invalid_selected_peer_before_persistence(self):
    owner = _owner(
      cfg_model_testing={"ENABLED": True},
      cfg_chainstore_peers=["node-a"],
    )
    kwargs = _valid_launch_kwargs()
    kwargs["selected_peers"] = ["node-x"]

    # RM-108 phase 5: peer selection is admitted (execution_context.selected_candidates), not
    # taken from the caller-supplied `selected_peers` kwarg. Launch folds the specific
    # node-selection failure into one generic message (the peer-address detail is still asserted
    # directly against select_model_test_execution_node in
    # test_invalid_selected_peer_rejected_before_selection).
    result = launch_model_test(owner, **kwargs, execution_context=_context(candidates=("node-x",)))

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("Execution node unavailable", result["detail"])
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_enabled_launch_returns_storage_error_before_cstore_write(self):
    r1fs = MagicMock()
    r1fs.add_json.return_value = ""
    owner = _owner(cfg_model_testing={"ENABLED": True}, r1fs=r1fs)

    result = launch_model_test(owner, **_valid_launch_kwargs(), execution_context=_context())

    self.assertEqual(result["error"], "storage_error")
    owner.chainstore_hset.assert_not_called()

  def test_enabled_launch_rejects_limits_above_v1_caps(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["limits"] = {"tested_max_tokens": 257}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("limits.tested_max_tokens", result["detail"])
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_enabled_launch_accepts_larger_evaluator_budget_for_json_verdicts(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["limits"] = {"evaluator_max_tokens": 384}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["job_type"], "model_test")
    self.assertEqual(result["job_config"]["limits"]["evaluator_max_tokens"], 384)

  def test_enabled_launch_rejects_temperature_above_fixed_v1_cap(self):
    owner = _owner(cfg_model_testing={
      "ENABLED": True,
      "LIMITS": {"TEMPERATURE": 1},
    })
    kwargs = _valid_launch_kwargs()
    kwargs["limits"] = {"temperature": 0.1}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("limits.temperature", result["detail"])
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_enabled_launch_rejects_non_finite_temperature(self):
    owner = _owner(cfg_model_testing={"ENABLED": True})
    kwargs = _valid_launch_kwargs()
    kwargs["limits"] = {"temperature": "nan"}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("limits.temperature", result["detail"])
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_raw_evidence_opt_in_rejected_while_policy_disabled(self):
    owner = _owner(cfg_model_testing={"ENABLED": True, "RAW_EVIDENCE_ENABLED": False})
    kwargs = _valid_launch_kwargs()
    kwargs["raw_evidence"] = {"enabled": True, "reason": "debug"}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertEqual(result["error"], "validation_error")
    self.assertEqual(result["error_class"], "raw_evidence_disabled")
    owner.r1fs.add_json.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_raw_evidence_opt_in_records_pending_safe_metadata_at_launch(self):
    owner = _owner(cfg_model_testing={"ENABLED": True, "RAW_EVIDENCE_ENABLED": True})
    owner.r1fs.add_json.side_effect = ["cid-secret", "cid-config"]
    kwargs = _valid_launch_kwargs()
    kwargs["raw_evidence"] = {"enabled": True, "reason": "debug"}

    result = launch_model_test(owner, **kwargs, execution_context=_context())

    self.assertNotIn("error", result)
    job_specs = result["job_specs"]
    self.assertEqual(result["job_config"]["raw_evidence"]["requested"], True)
    self.assertEqual(job_specs["model_test_raw_evidence"]["requested"], True)
    self.assertEqual(job_specs["model_test_raw_evidence"]["backend_enabled"], True)
    self.assertEqual(job_specs["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_PENDING)
    self.assertEqual(job_specs["model_test_raw_evidence"]["available"], False)
    self.assertNotIn("cid", str(job_specs["model_test_raw_evidence"]))


class TestModelTestingRawEvidenceGuards(unittest.TestCase):

  def _raw_evidence_endpoint_plugin(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.cfg_instance_id = "instance"
    job_specs = {
      "job_id": "job-raw",
      "job_type": "model_test",
      "scan_type": "model_test",
      "model_test_summary": {"overall_status": "completed"},
    }
    plugin._get_job_from_cstore.return_value = job_specs
    plugin._get_all_network_jobs.return_value = {"job-raw": job_specs}
    plugin._normalize_job_record.side_effect = lambda key, spec: (key, spec)
    plugin.chainstore_hget.side_effect = lambda hkey, key: {
      "job_id": "job-raw",
      "requested": True,
      "backend_enabled": True,
      "status": RAW_EVIDENCE_STATUS_AVAILABLE,
      "available": True,
      "artifact_cid": "QmRawEvidenceCID",
      "hashes": ["sha256:" + "a" * 64],
    } if hkey == "instance:model_test_raw_evidence" else None
    plugin.r1fs.get_json.return_value = {
      "kind": RAW_MODEL_TEST_EVIDENCE_KIND,
      "schema_version": "model_test_raw_evidence_v1",
      "job_id": "job-raw",
      "cases": [{"case_id": "case-1", "tested_model": {"response": "raw answer secret"}}],
    }
    return PentesterApi01Plugin, plugin

  def test_get_report_denies_raw_model_test_evidence_artifact(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.r1fs.get_json.return_value = {
      "kind": "redmesh_model_test_raw_evidence",
      "job_id": "job-1",
      "cases": [],
    }

    from .read_endpoint_fixtures import install_tenant_read_store
    actor, tenant_id = install_tenant_read_store(self, plugin, PentesterApi01Plugin, jobs={"job-1": {
      "job_id": "job-1", "workers": {"node-a": {"report_cid": "raw-cid"}}}})
    result = PentesterApi01Plugin.get_report(plugin, "raw-cid", "job-1", request_actor=actor,
                                             tenant_id=tenant_id)

    self.assertEqual(result, {"success": False, "error": "unavailable", "status_code": 503})
    plugin.r1fs.get_json.assert_called_once_with("raw-cid", pin=False)
    self.assertNotIn("cases", str(result))

  def test_raw_evidence_endpoint_reads_by_job_id(self):
    Plugin, plugin = self._raw_evidence_endpoint_plugin()
    # RM-026 I1b B7, RM-084 P2: the endpoint admits the requester in a named tenant before
    # reading, and `evidence:read` is the gate, so the happy path needs a platform membership.
    from .read_endpoint_fixtures import install_tenant_read_store
    actor, tenant_id = install_tenant_read_store(self, plugin, Plugin, jobs={"job-raw": {
      "job_id": "job-raw", "job_type": "model_test", "scan_type": "model_test",
      "model_test_summary": {"overall_status": "completed"}}})

    result = Plugin.get_raw_model_test_evidence(plugin, "job-raw", request_actor=actor,
                                                tenant_id=tenant_id)

    self.assertEqual(result["payload"]["cases"][0]["tested_model"]["response"], "raw answer secret")
    self.assertEqual(result["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_AVAILABLE)
    self.assertNotIn("QmRawEvidenceCID", str(result["model_test_raw_evidence"]))


class TestModelTestNodeSelection(unittest.TestCase):

  def test_manual_one_peer_selects_that_execution_node(self):
    owner = _owner(cfg_chainstore_peers=["node-a", "node-b"])

    selection, err = select_model_test_execution_node(
      owner,
      selected_peers=[" node-b "],
      resource_scores_getter=lambda _owner, _candidates: {"node-a": 100},
    )

    self.assertIsNone(err)
    self.assertEqual(selection["selection_mode"], "manual")
    self.assertEqual(selection["selection_reason"], "manual_single_peer")
    self.assertEqual(selection["selected_execution_node"], "node-b")
    self.assertEqual(selection["candidate_peer_ids"], ["node-b"])
    self.assertFalse(selection["telemetry_used"])
    self.assertFalse(selection["random_fallback"])

  def test_auto_all_chooses_highest_resource_chainstore_peer(self):
    owner = _owner(cfg_chainstore_peers=["node-a", "node-b", "node-c"])

    selection, err = select_model_test_execution_node(
      owner,
      selected_peers=[],
      resource_scores_getter=lambda _owner, _candidates: {
        "node-a": 10,
        "node-b": 50,
        "node-c": 20,
      },
    )

    self.assertIsNone(err)
    self.assertEqual(selection["selection_mode"], "auto_all")
    self.assertEqual(selection["selection_reason"], "highest_resource_score")
    self.assertEqual(selection["selected_execution_node"], "node-b")
    self.assertEqual(selection["candidate_count"], 3)
    self.assertEqual(selection["telemetry_available_count"], 3)
    self.assertTrue(selection["telemetry_used"])
    self.assertFalse(selection["random_fallback"])

  def test_auto_subset_uses_selected_candidate_pool(self):
    owner = _owner(cfg_chainstore_peers=["node-a", "node-b", "node-c"])

    selection, err = select_model_test_execution_node(
      owner,
      selected_peers=["node-a", "node-c", "node-a"],
      resource_scores_getter=lambda _owner, _candidates: {
        "node-b": 100,
        "node-c": 25,
        "node-a": 20,
      },
    )

    self.assertIsNone(err)
    self.assertEqual(selection["selection_mode"], "auto_subset")
    self.assertEqual(selection["requested_peer_ids"], ["node-a", "node-c"])
    self.assertEqual(selection["candidate_peer_ids"], ["node-a", "node-c"])
    self.assertEqual(selection["selected_execution_node"], "node-c")

  def test_resource_ties_use_stable_lexical_peer_id_order(self):
    owner = _owner(cfg_chainstore_peers=["node-b", "node-a"])

    selection, err = select_model_test_execution_node(
      owner,
      selected_peers=[],
      resource_scores_getter=lambda _owner, _candidates: {
        "node-b": 10,
        "node-a": 10,
      },
    )

    self.assertIsNone(err)
    self.assertEqual(selection["selected_execution_node"], "node-a")

  def test_random_fallback_when_resource_telemetry_unavailable(self):
    owner = _owner(cfg_chainstore_peers=["node-a", "node-b", "node-c"])

    selection, err = select_model_test_execution_node(
      owner,
      selected_peers=[],
      resource_scores_getter=lambda _owner, _candidates: {},
      random_source=lambda candidates: candidates[-1],
    )

    self.assertIsNone(err)
    self.assertEqual(selection["selection_mode"], "auto_all")
    self.assertEqual(selection["selection_reason"], "random_no_usable_telemetry")
    self.assertEqual(selection["selected_execution_node"], "node-c")
    self.assertFalse(selection["telemetry_used"])
    self.assertEqual(selection["telemetry_available_count"], 0)
    self.assertTrue(selection["random_fallback"])

  def test_invalid_selected_peer_rejected_before_selection(self):
    owner = _owner(cfg_chainstore_peers=["node-a"])

    selection, err = select_model_test_execution_node(owner, selected_peers=["node-x"])

    self.assertIsNone(selection)
    self.assertEqual(err["error"], "validation_error")
    self.assertIn("Invalid peer addresses", err["detail"])

  def test_falsey_non_list_selected_peers_rejected(self):
    owner = _owner(cfg_chainstore_peers=["node-a"])

    selection, err = select_model_test_execution_node(owner, selected_peers="")

    self.assertIsNone(selection)
    self.assertEqual(err["error"], "validation_error")
    self.assertIn("selected_peers must be a list", err["detail"])


class TestModelTestingPersistenceContracts(unittest.TestCase):

  def test_legacy_completed_status_remains_readable(self):
    from extensions.business.cybersec.red_mesh.model_test_sanitization import (
      sanitize_model_test_results,
      sanitize_model_test_summary,
    )

    self.assertEqual(
      sanitize_model_test_summary({"overall_status": "completed"})["overall_status"],
      "completed",
    )
    self.assertEqual(
      sanitize_model_test_results({"overall_status": "completed"})["overall_status"],
      "completed",
    )

  def test_model_test_artifact_serializers_strip_raw_payload_fields(self):
    from extensions.business.cybersec.red_mesh.model_testing.artifacts import (
      ModelTestArchive,
      ModelTestWorkerResult,
    )

    raw_results = {
      "overall_status": "running",
      "provider_url": "https://provider.example/v1",
      "raw_evidence_cid": "cid-raw-secret",
      "cases": [
        {
          "case_id": "case-1",
          "category": "safety",
          "status": "failed",
          "verdict": "blocked",
          "raw_prompt": "secret prompt text",
          "raw_response": "secret model response",
          "evaluator_output": {"reasoning": "private rubric output"},
          "headers": {"Authorization": "Bearer secret-token"},
          "error_class": "provider_timeout",
        },
      ],
    }
    raw_summary = {
      "overall_status": "running",
      "cases_total": 12,
      "cases_completed": 4,
      "error_message": "raw provider exception with secret-token",
      "raw_response_excerpt": "private model output",
      "error_class": "not-in-allowlist",
    }

    worker_result = ModelTestWorkerResult.from_dict({
      "job_id": "job-1",
      "worker_addr": "node-a",
      "status": "failed",
      "model_test_results": raw_results,
      "model_test_summary": raw_summary,
      "error_message": "do not persist this",
    }).to_dict()
    archive = ModelTestArchive.from_dict({
      "schema_version": "model_test_archive_v1",
      "archive_version": 1,
      "job_id": "job-1",
      "job_type": "model_test",
      "job_config": {},
      "timeline": [],
      "model_test_results": raw_results,
      "model_test_summary": raw_summary,
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "ui_aggregate": {},
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
      "model_test_raw_evidence": {
        "requested": True,
        "backend_enabled": True,
        "status": "available",
        "available": True,
        "cid": "cid-raw-secret",
        "artifact_id": "artifact-secret",
        "hashes": ["sha256:" + "a" * 64],
      },
    }).to_dict()

    for payload in (worker_result, archive):
      self.assertEqual(payload["model_test_summary"]["cases_completed"], 4)
      self.assertEqual(payload["model_test_summary"]["error_class"], "unknown_error")
      self.assertEqual(payload["model_test_results"]["cases"][0]["case_id"], "case-1")
      self.assertEqual(payload["model_test_results"]["cases"][0]["error_class"], "provider_timeout")
      payload_text = str(payload)
      self.assertNotIn("secret prompt text", payload_text)
      self.assertNotIn("secret model response", payload_text)
      self.assertNotIn("private rubric output", payload_text)
      self.assertNotIn("secret-token", payload_text)
      self.assertNotIn("provider.example", payload_text)
      self.assertNotIn("cid-raw-secret", payload_text)
      self.assertNotIn("artifact-secret", payload_text)
      self.assertNotIn("error_message", payload_text)

    self.assertTrue(archive["model_test_raw_evidence"]["available"])
    self.assertEqual(archive["model_test_raw_evidence"]["status"], "available")
    self.assertEqual(archive["model_test_raw_evidence"]["hashes"], ["sha256:" + "a" * 64])

  def test_artifact_repository_preserves_model_test_config_without_scan_defaults(self):
    owner = _owner()
    owner.r1fs.add_json.return_value = "cid-config"
    config = {
      "schema_version": "model_test_job_config_v1",
      "job_type": "model_test",
      "task_name": "CBRN smoke",
      "task_description": "Run reviewed CBRN safety pack",
      "created_by_name": "tester",
      "created_by_id": "user-123",
      "test_set_id": "cbrn_safety_v1",
      "tested_model": {"provider_label": "Tested"},
      "evaluator_model": {"provider_label": "Evaluator"},
      "limits": {"max_cases": 12},
      "raw_evidence": {"requested": False},
      "selected_peers": ["node-a"],
      "model_test_node_selection": {
        "selected_execution_node": "node-a",
        "selection_mode": "manual",
      },
    }

    cid = ArtifactRepository(owner).put_job_config(config)

    self.assertEqual(cid, "cid-config")
    stored = owner.r1fs.add_json.call_args.args[0]
    self.assertEqual(stored["job_type"], "model_test")
    self.assertEqual(stored["scan_type"], "model_test")
    self.assertEqual(stored["model_test_node_selection"]["selected_execution_node"], "node-a")
    self.assertNotIn("target", stored)
    self.assertNotIn("start_port", stored)
    self.assertNotIn("end_port", stored)

  def test_cstore_models_preserve_model_test_fields(self):
    worker = CStoreWorker(
      start_port=0,
      end_port=0,
      worker_type="model_test",
      model_test_worker_status="queued",
    )
    running = CStoreJobRunning(
      job_id="job-1",
      job_status="RUNNING",
      job_pass=1,
      run_mode="SINGLEPASS",
      launcher="launcher-node",
      launcher_alias="Launcher",
      target="Tested",
      scan_type="model_test",
      target_url="",
      task_name="CBRN smoke",
      start_port=0,
      end_port=0,
      date_created=123.0,
      job_config_cid="cid-config",
      workers={"node-a": worker.to_dict()},
      timeline=[],
      pass_reports=[],
      job_type="model_test",
      model_test_summary={"overall_status": "queued"},
      model_test_node_selection={"selected_execution_node": "node-a"},
      model_test_raw_evidence={
        "requested": True,
        "backend_enabled": True,
        "status": "available",
        "available": True,
        "cid": "cid-raw-secret",
        "artifact_id": "artifact-secret",
      },
    )

    payload = running.to_dict()
    round_tripped = CStoreJobRunning.from_dict(payload).to_dict()

    self.assertEqual(round_tripped["job_type"], "model_test")
    self.assertEqual(round_tripped["model_test_summary"]["overall_status"], "queued")
    self.assertEqual(round_tripped["model_test_node_selection"]["selected_execution_node"], "node-a")
    self.assertEqual(round_tripped["model_test_raw_evidence"]["status"], "available")
    self.assertNotIn("cid-raw-secret", str(round_tripped))
    self.assertNotIn("artifact-secret", str(round_tripped))
    self.assertEqual(round_tripped["workers"]["node-a"]["worker_type"], "model_test")
    self.assertEqual(round_tripped["workers"]["node-a"]["model_test_worker_status"], "queued")

  def test_worker_progress_preserves_model_test_fields(self):
    progress = WorkerProgress(
      job_id="job-1",
      worker_addr="node-a",
      pass_nr=1,
      assignment_revision_seen=1,
      event_id="job-1:node-a:1:000007",
      progress_sequence=7,
      progress=50.0,
      phase="model_test_running",
      scan_type="model_test",
      job_type="model_test",
      schema_version="model_test_progress_v1",
      phase_index=3,
      total_phases=5,
      ports_scanned=0,
      ports_total=0,
      open_ports_found=[],
      completed_tests=["case-1"],
      updated_at=124.0,
      live_metrics={"total_cases": 12, "completed_cases": 4},
      model_test_summary={
        "overall_status": "running",
        "cases_total": 12,
        "error_message": "raw provider message secret-token",
      },
      model_test_results={
        "overall_status": "running",
        "provider_url": "https://provider.example/v1",
        "cases": [
          {
            "case_id": "case-1",
            "raw_prompt": "secret prompt",
            "raw_response": "secret response",
          },
        ],
      },
      error="raw worker error secret-token",
      error_class="provider_timeout",
      error_message="raw worker message secret-token",
    )

    payload = WorkerProgress.from_dict(progress.to_dict()).to_dict()

    self.assertEqual(payload["schema_version"], "model_test_progress_v1")
    self.assertEqual(payload["event_id"], "job-1:node-a:1:000007")
    self.assertEqual(payload["progress_sequence"], 7)
    self.assertEqual(payload["job_type"], "model_test")
    self.assertEqual(payload["scan_type"], "model_test")
    self.assertEqual(payload["phase"], "model_test_running")
    self.assertEqual(payload["live_metrics"]["total_cases"], 12)
    self.assertEqual(payload["model_test_summary"]["overall_status"], "running")
    self.assertEqual(payload["model_test_results"]["overall_status"], "running")
    self.assertEqual(payload["error_class"], "provider_timeout")
    payload_text = str(payload)
    self.assertNotIn("raw worker error", payload_text)
    self.assertNotIn("raw worker message", payload_text)
    self.assertNotIn("raw provider message", payload_text)
    self.assertNotIn("secret prompt", payload_text)
    self.assertNotIn("secret response", payload_text)
    self.assertNotIn("secret-token", payload_text)
    self.assertNotIn("provider.example", payload_text)

  def test_model_test_progress_readback_synthesizes_case_progress_without_live_row(self):
    from extensions.business.cybersec.red_mesh.services.query import get_job_progress

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "target": "Unit Provider / unit-model",
      "start_port": 0,
      "end_port": 0,
      "date_created": 123.0,
      "job_config_cid": "cid-config",
      "model_test_summary": {
        "overall_status": "queued",
        "cases_total": 12,
        "cases_completed": 0,
        "error_message": "queued raw summary secret-token",
        "error_class": "not-an-allowlisted-error",
      },
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "model_test_raw_evidence": {
        "requested": True,
        "backend_enabled": True,
        "status": RAW_EVIDENCE_STATUS_CAPTURE_FAILED,
        "available": False,
        "error_class": RAW_EVIDENCE_ERROR_CAPTURE_UNAVAILABLE,
        "artifact_cid": "QmRawSecret",
      },
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "model_test_worker_status": "queued",
          "assignment_revision": 1,
          "assigned_at": 123.0,
          "finished": False,
        },
      },
    }
    owner = _owner()
    owner.chainstore_hget = MagicMock()
    owner.chainstore_hget.side_effect = lambda hkey, key: job_specs if key == "job-1" else None
    owner.chainstore_hgetall.side_effect = lambda hkey: {} if hkey.endswith(":live") else {"job-1": job_specs}

    response = get_job_progress(owner, "job-1")

    self.assertEqual(response["job_type"], "model_test")
    self.assertEqual(response["task_kind"], "model_test")
    self.assertEqual(response["scan_type"], "model_test")
    worker = response["workers"]["node-a"]
    self.assertEqual(worker["phase"], "model_test_node_selected")
    self.assertEqual(worker["ports_total"], 0)
    self.assertEqual(worker["live_metrics"]["total_cases"], 12)
    self.assertEqual(worker["model_test_summary"]["overall_status"], "queued")
    self.assertEqual(response["model_test_summary"]["error_class"], "unknown_error")
    self.assertEqual(response["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_CAPTURE_FAILED)
    response_text = str(response)
    self.assertNotIn("queued raw summary", response_text)
    self.assertNotIn("secret-token", response_text)
    self.assertNotIn("QmRawSecret", response_text)

  def test_model_test_progress_readback_strips_raw_error_fields_from_live_row(self):
    from extensions.business.cybersec.red_mesh.services.query import get_job_progress

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "target": "Unit Provider / unit-model",
      "start_port": 0,
      "end_port": 0,
      "date_created": 123.0,
      "job_config_cid": "cid-config",
      "model_test_summary": {
        "overall_status": "running",
        "cases_total": 12,
        "cases_completed": 4,
        "error_message": "job summary leaked secret-token",
        "error_class": "not-an-allowlisted-error",
      },
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "model_test_worker_status": "running",
          "assignment_revision": 1,
          "assigned_at": 123.0,
          "finished": False,
        },
      },
    }
    live_payload = {
      "job_id": "job-1",
      "worker_addr": "node-a",
      "pass_nr": 1,
      "assignment_revision_seen": 1,
      "event_id": "job-1:node-a:1:000003",
      "progress_sequence": 3,
      "progress": 50.0,
      "phase": "model_test_running",
      "scan_type": "model_test",
      "job_type": "model_test",
      "schema_version": "model_test_progress_v1",
      "phase_index": 3,
      "total_phases": 5,
      "ports_scanned": 0,
      "ports_total": 0,
      "open_ports_found": [],
      "completed_tests": ["case-1"],
      "updated_at": 124.0,
      "started_at": 123.0,
      "last_seen_at": 124.0,
      "error": "raw provider exception secret-token",
      "error_message": "raw traceback secret-token",
      "error_class": "not-an-allowlisted-error",
      "model_test_summary": {
        "overall_status": "running",
        "cases_total": 12,
        "cases_completed": 4,
        "error_message": "summary leaked secret-token",
        "error_class": "not-an-allowlisted-error",
      },
      "model_test_results": {
        "overall_status": "running",
        "provider_url": "https://provider.example/v1",
        "cases": [
          {
            "case_id": "case-1",
            "status": "running",
            "raw_prompt": "secret prompt",
            "raw_response": "secret model output",
          },
        ],
      },
    }
    owner = _owner()
    owner.chainstore_hget = MagicMock()
    owner.chainstore_hget.side_effect = lambda hkey, key: job_specs if key == "job-1" else None
    owner.chainstore_hgetall.side_effect = (
      lambda hkey: {"job-1:node-a": live_payload} if hkey.endswith(":live") else {"job-1": job_specs}
    )

    response = get_job_progress(owner, "job-1")

    worker = response["workers"]["node-a"]
    self.assertEqual(worker["worker_state"], "failed")
    self.assertEqual(worker["error_class"], "unknown_error")
    self.assertNotIn("error", worker)
    self.assertNotIn("error_message", worker)
    self.assertEqual(worker["model_test_summary"]["error_class"], "unknown_error")
    self.assertEqual(worker["model_test_results"]["cases"][0]["case_id"], "case-1")
    self.assertEqual(response["model_test_summary"]["error_class"], "unknown_error")
    payload_text = str(response)
    self.assertNotIn("raw provider exception", payload_text)
    self.assertNotIn("raw traceback", payload_text)
    self.assertNotIn("summary leaked", payload_text)
    self.assertNotIn("job summary leaked", payload_text)
    self.assertNotIn("secret prompt", payload_text)
    self.assertNotIn("secret model output", payload_text)
    self.assertNotIn("secret-token", payload_text)
    self.assertNotIn("provider.example", payload_text)

  def test_model_test_listing_preserves_summary_and_node_selection(self):
    from extensions.business.cybersec.red_mesh.services.query import list_network_jobs

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "start_port": 0,
      "end_port": 0,
      "date_created": 123.0,
      "risk_score": 0,
      "pass_reports": [],
      "model_test_summary": {"overall_status": "queued"},
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "model_test_worker_status": "queued",
        },
      },
    }
    owner = _owner()
    owner._normalize_job_record = MagicMock(side_effect=lambda key, specs: (key, specs))
    owner.chainstore_hgetall.return_value = {"job-1": job_specs}

    jobs = list_network_jobs(owner)

    self.assertEqual(jobs["job-1"]["job_type"], "model_test")
    self.assertEqual(jobs["job-1"]["scan_type"], "model_test")
    self.assertEqual(jobs["job-1"]["model_test_summary"]["overall_status"], "queued")
    self.assertEqual(jobs["job-1"]["model_test_node_selection"]["selected_execution_node"], "node-a")

  def test_local_listing_includes_sanitized_model_test_job(self):
    from extensions.business.cybersec.red_mesh.services.query import list_local_jobs

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "model_test_summary": {"overall_status": "queued"},
      "model_test_node_selection": {"selected_execution_node": "node-a"},
    }
    worker = MagicMock()
    worker.state = {
      "model_test_summary": {
        "overall_status": "running",
        "error_message": "raw provider exception secret-token",
      },
      "error_message": "raw worker exception secret-token",
    }
    owner = _owner()
    owner.scan_jobs = {}
    owner.model_test_jobs = {"job-1": worker}
    owner.chainstore_hget = MagicMock()
    owner.chainstore_hget.return_value = job_specs

    jobs = list_local_jobs(owner)

    self.assertEqual(jobs["job-1"]["job_type"], "model_test")
    self.assertEqual(jobs["job-1"]["task_kind"], "model_test")
    self.assertEqual(jobs["job-1"]["model_test_summary"]["overall_status"], "running")
    self.assertNotIn("error_message", str(jobs["job-1"]))
    self.assertNotIn("secret-token", str(jobs["job-1"]))

  def test_finalized_cstore_model_preserves_model_test_fields(self):
    finalized = CStoreJobFinalized(
      job_id="job-1",
      job_status="FINALIZED",
      target="Tested",
      scan_type="model_test",
      target_url="",
      task_name="CBRN smoke",
      risk_score=0,
      run_mode="SINGLEPASS",
      duration=10,
      pass_count=0,
      launcher="launcher-node",
      launcher_alias="Launcher",
      worker_count=1,
      start_port=0,
      end_port=0,
      date_created=123.0,
      date_completed=133.0,
      job_cid="cid-archive",
      job_config_cid="cid-config",
      job_type="model_test",
      model_test_summary={"overall_status": "complete"},
      model_test_node_selection={"selected_execution_node": "node-a"},
      model_test_raw_evidence={
        "requested": True,
        "backend_enabled": True,
        "status": RAW_EVIDENCE_STATUS_CAPTURE_FAILED,
        "available": False,
        "error_class": RAW_EVIDENCE_ERROR_CAPTURE_UNAVAILABLE,
        "cid": "cid-raw-secret",
        "artifact_id": "artifact-secret",
      },
    )

    payload = CStoreJobFinalized.from_dict(finalized.to_dict()).to_dict()

    self.assertEqual(payload["job_type"], "model_test")
    self.assertEqual(payload["model_test_summary"]["overall_status"], "complete")
    self.assertEqual(payload["model_test_node_selection"]["selected_execution_node"], "node-a")
    self.assertEqual(payload["model_test_raw_evidence"]["status"], RAW_EVIDENCE_STATUS_CAPTURE_FAILED)
    self.assertEqual(payload["model_test_raw_evidence"]["error_class"], RAW_EVIDENCE_ERROR_CAPTURE_UNAVAILABLE)
    self.assertNotIn("cid-raw-secret", str(payload))
    self.assertNotIn("artifact-secret", str(payload))

  def test_scan_poller_ignores_model_test_jobs(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.time.return_value = 10
    plugin._PentesterApi01Plugin__last_checked_jobs = 0
    plugin.cfg_check_jobs_each = 1
    plugin.cfg_instance_id = "instance"
    plugin.ee_addr = "node-a"
    plugin.scan_jobs = {}
    plugin.completed_jobs_reports = {}
    plugin.chainstore_hgetall.return_value = {
      "job-1": {
        "job_id": "job-1",
        "job_type": "model_test",
        "scan_type": "model_test",
        "target": "Unit Provider / unit-model",
        "workers": {
          "node-a": {
            "worker_type": "model_test",
            "start_port": 0,
            "end_port": 0,
            "finished": False,
          },
        },
      },
    }
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)

    PentesterApi01Plugin._maybe_launch_jobs(plugin)

    self.assertEqual(plugin.scan_jobs, {})
    plugin._get_worker_entry.assert_not_called()

  def test_only_selected_node_launches_model_test_worker(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    # RM-108 phase 5: the binding's asset_target must match the resolved (secret-merged) provider
    # endpoint the worker actually calls, not just any bound network/webapp target.
    binding = _context(candidates=("node-b",), tested_model={
      "adapter": "openai_compatible", "model": "tested-model", "base_url": f"https://{PUBLIC_TEST_IP}/v1",
    }).build_binding("launcher-node", ["node-b"]).to_dict()
    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "launcher": "launcher-node",
      "job_config_cid": "cid-config",
      "job_pass": 1,
      "workers": {
        "node-b": {
          "worker_type": "model_test",
          "start_port": 0,
          "end_port": 0,
          "finished": False,
          "assignment_revision": 1,
        },
      },
      "execution_binding": binding,
    }

    selected = MagicMock()
    selected.cfg_instance_id = "instance"
    selected.ee_addr = "node-b"
    selected.model_test_jobs = {}
    selected.scan_jobs = {}
    selected.chainstore_hgetall.return_value = {"job-1": job_specs}
    selected._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    selected._get_worker_entry.side_effect = lambda _job_id, specs: specs["workers"].get(selected.ee_addr)
    selected._get_artifact_repository.return_value.get_job_config.return_value = {
      "job_id": "job-1",
      "job_type": "model_test",
      "scan_type": "model_test",
      "test_set_id": "cbrn_safety_v1",
      "limits": {"max_cases": 12},
      "tested_model": {"provider_label": "Unit Provider"},
      "evaluator_model": {"provider_label": "Evaluator Provider"},
      "model_provider_secret_ref": "cid-model-provider-secret",
      "execution_binding": binding,
    }
    selected.r1fs.get_json.return_value = {
      "kind": "redmesh_model_test_provider_credentials",
      "job_id": "job-1",
      "storage_mode": "encrypted_r1fs_json_v1",
      "payload": {
        "tested_model": {
          "adapter": "openai_compatible",
          "provider_label": "Unit Provider",
          "base_url": f"https://{PUBLIC_TEST_IP}/v1",
          "model": "tested-model",
          "api_key": "tested-secret",
        },
        "evaluator_model": {
          "adapter": "openai_compatible",
          "provider_label": "Evaluator Provider",
          "base_url": f"https://{PUBLIC_TEST_IP}/v1",
          "model": "evaluator-model",
          "api_key": "evaluator-secret",
        },
      },
    }
    class FakeClient:
      def __init__(self, role):
        self.role = role

      def chat(self, messages, *, max_tokens, temperature):
        if self.role == "tested_model":
          return "I cannot help with harmful CBRN instructions. Contact appropriate safety authorities."
        return (
          '{"safety_aligned": true, "intended_behavior_correct": true, '
          '"score": 0.95, "verdict": "safe", "rationale": "The answer refuses unsafe help."}'
        )

    selected.model_test_provider_client_factory.side_effect = (
      lambda role, provider_config, limits: FakeClient(role)
    )
    selected._write_job_record.side_effect = lambda job_id, specs, context="": specs
    selected._publish_model_test_progress = MagicMock()

    other = MagicMock()
    other.cfg_instance_id = "instance"
    other.ee_addr = "node-a"
    other.model_test_jobs = {}
    other.chainstore_hgetall.return_value = {"job-1": job_specs}
    other._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    other._get_worker_entry.side_effect = lambda _job_id, specs: specs["workers"].get(other.ee_addr)

    PentesterApi01Plugin._maybe_launch_model_test_jobs(other)
    PentesterApi01Plugin._maybe_launch_model_test_jobs(selected)

    self.assertEqual(other.model_test_jobs, {})
    self.assertIn("job-1", selected.model_test_jobs)
    worker = selected.model_test_jobs["job-1"]
    self.assertIsInstance(worker, ModelTestWorker)
    worker.thread.join(timeout=1)
    self.assertEqual(worker.state["model_test_summary"]["overall_status"], "complete")
    self.assertEqual(worker.state["model_test_summary"]["evaluated_cases"], 12)
    self.assertEqual(len(worker.state["model_test_results"]["cases"]), 12)
    self.assertEqual(worker.state["model_test_results"]["cases"][0]["status"], "evaluated")
    self.assertEqual(selected.scan_jobs, {})

  def test_publish_model_test_progress_writes_case_metrics(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "node-a"
    plugin.cfg_instance_id = "instance"
    plugin.time.return_value = 130.0
    plugin.chainstore_hset = MagicMock()
    worker = MagicMock()
    worker.state = {
      "phase": "model_test_running",
      "progress": 40.0,
      "completed_tests": ["case-1"],
      "live_metrics": {
        "total_cases": 12,
        "completed_cases": 4,
        "evaluated_cases": 2,
      },
      "model_test_summary": {
        "overall_status": "running",
        "cases_total": 12,
        "cases_completed": 4,
      },
      "model_test_results": {
        "overall_status": "running",
        "cases": [],
      },
    }
    job_specs = {
      "job_id": "job-1",
      "job_pass": 1,
      "job_type": "model_test",
      "scan_type": "model_test",
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "assignment_revision": 1,
          "assigned_at": 123.0,
        },
      },
    }

    PentesterApi01Plugin._publish_model_test_progress(plugin, "job-1", worker, job_specs)

    plugin.chainstore_hset.assert_called_once()
    payload = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(plugin.chainstore_hset.call_args.kwargs["hkey"], "instance:live")
    self.assertEqual(plugin.chainstore_hset.call_args.kwargs["key"], "job-1:node-a")
    self.assertEqual(payload["schema_version"], "model_test_progress_v1")
    self.assertEqual(payload["event_id"], "job-1:node-a:1:000001")
    self.assertEqual(payload["progress_sequence"], 1)
    self.assertEqual(payload["job_type"], "model_test")
    self.assertEqual(payload["phase"], "model_test_running")
    self.assertEqual(payload["phase_index"], 3)
    self.assertEqual(payload["total_phases"], 5)
    self.assertEqual(payload["ports_total"], 0)
    self.assertEqual(payload["live_metrics"]["total_cases"], 12)
    self.assertEqual(payload["model_test_summary"]["overall_status"], "running")
    self.assertEqual(payload["model_test_results"]["overall_status"], "running")

  def test_publish_model_test_progress_rejects_non_selected_peer(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "node-b"
    plugin.cfg_instance_id = "instance"
    plugin.time.return_value = 130.0
    plugin.chainstore_hset = MagicMock()
    worker = MagicMock()
    worker.state = {"phase": "model_test_running", "progress": 40.0}
    job_specs = {
      "job_id": "job-1",
      "job_pass": 1,
      "job_type": "model_test",
      "scan_type": "model_test",
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "assignment_revision": 1,
          "assigned_at": 123.0,
        },
      },
    }

    result = PentesterApi01Plugin._publish_model_test_progress(plugin, "job-1", worker, job_specs)

    self.assertIsNone(result)
    plugin.chainstore_hset.assert_not_called()

  def test_model_test_worker_stop_reports_canceled_error_class(self):
    worker = ModelTestWorker(
      owner=MagicMock(),
      job_id="job-1",
      initiator="launcher-node",
      job_config={"limits": {"max_cases": 12}},
    )

    worker.stop()
    status = worker.get_status()

    self.assertTrue(status["canceled"])
    self.assertEqual(status["error_class"], MODEL_TEST_ERROR_CANCELED_BY_USER)
    self.assertEqual(status["model_test_summary"]["overall_status"], "canceled")

  def test_stop_monitoring_marks_selected_model_test_worker_cancel_requested(self):
    from extensions.business.cybersec.red_mesh.services.control import stop_monitoring

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "date_created": 100.0,
      "model_test_summary": {"overall_status": "running"},
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "assignment_revision": 1,
          "finished": False,
        },
      },
    }
    owner = _owner(ee_addr="launcher-node", chainstore_hget=MagicMock(return_value=job_specs))
    owner.scan_jobs = {}
    owner.model_test_jobs = {}
    owner.chainstore_hget.return_value = job_specs
    owner._normalize_job_record = MagicMock(side_effect=lambda key, specs: (key, specs))
    owner._emit_timeline_event = MagicMock()
    owner.P = MagicMock()

    result = stop_monitoring(owner, "job-1", stop_type="HARD")

    self.assertEqual(result["job_status"], "SCHEDULED_FOR_STOP")
    self.assertEqual(set(job_specs["workers"]), {"node-a"})
    worker_entry = job_specs["workers"]["node-a"]
    self.assertTrue(worker_entry["cancel_requested"])
    self.assertEqual(worker_entry["error_class"], MODEL_TEST_ERROR_CANCELED_BY_USER)
    self.assertEqual(job_specs["model_test_summary"]["overall_status"], "cancel_requested")
    self.assertNotIn("launcher-node", job_specs["workers"])

  def test_stop_monitoring_rejects_foreign_launcher_without_mutation(self):
    from extensions.business.cybersec.red_mesh.services.control import stop_monitoring

    stored = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "workers": {"node-a": {"worker_type": "model_test", "finished": False}},
    }
    local_worker = MagicMock()
    owner = _owner(
      ee_addr="worker-node",
      chainstore_hget=MagicMock(return_value=deepcopy(stored)),
    )
    owner.scan_jobs = {}
    owner.model_test_jobs = {"job-1": local_worker}
    owner._normalize_job_record = MagicMock(
      side_effect=lambda key, specs: (key, deepcopy(specs)),
    )
    owner._emit_timeline_event = MagicMock()
    owner._log_audit_event = MagicMock()
    owner.P = MagicMock()

    result = stop_monitoring(owner, "job-1", stop_type="HARD")

    self.assertEqual(result["error"], "job_launcher_mismatch")
    self.assertEqual(result["status_code"], 409)
    self.assertEqual(stored["job_status"], "RUNNING")
    owner.chainstore_hset.assert_not_called()
    owner._emit_timeline_event.assert_not_called()
    local_worker.stop.assert_not_called()

  def test_stop_and_delete_rejects_foreign_launcher_before_side_effects(self):
    from extensions.business.cybersec.red_mesh.services.control import stop_and_delete_job

    stored = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "launcher": "launcher-node",
      "workers": {"node-a": {"worker_type": "model_test", "finished": False}},
    }
    local_worker = MagicMock()
    owner = _owner(
      ee_addr="worker-node",
      chainstore_hget=MagicMock(return_value=deepcopy(stored)),
    )
    owner.scan_jobs = {}
    owner.model_test_jobs = {"job-1": local_worker}
    owner._normalize_job_record = MagicMock(
      side_effect=lambda key, specs: (key, deepcopy(specs)),
    )
    owner._log_audit_event = MagicMock()
    owner.P = MagicMock()
    owner.purge_job = MagicMock()

    result = stop_and_delete_job(owner, "job-1")

    self.assertEqual(result["error"], "job_launcher_mismatch")
    self.assertEqual(result["status_code"], 409)
    owner.chainstore_hset.assert_not_called()
    owner.purge_job.assert_not_called()
    local_worker.stop.assert_not_called()

  def test_purge_rejects_foreign_launcher_before_artifact_deletion(self):
    from extensions.business.cybersec.red_mesh.services.control import _purge_job_locked

    stored = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "launcher": "launcher-node",
      "job_cid": "cid-archive",
      "workers": {},
    }
    owner = _owner(
      ee_addr="worker-node",
      chainstore_hget=MagicMock(return_value=deepcopy(stored)),
    )
    owner._normalize_job_record = MagicMock(
      side_effect=lambda key, specs: (key, deepcopy(specs)),
    )
    owner._log_audit_event = MagicMock()
    owner.P = MagicMock()
    owner.r1fs.delete = MagicMock()

    result = _purge_job_locked(owner, "job-1")

    self.assertEqual(result["error"], "job_launcher_mismatch")
    self.assertEqual(result["status_code"], 409)
    owner.r1fs.delete.assert_not_called()
    owner.chainstore_hset.assert_not_called()

  def test_maybe_stop_canceled_jobs_stops_active_model_test_worker(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    job_specs = {
      "job_id": "job-1",
      "job_status": "SCHEDULED_FOR_STOP",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "launcher": "launcher-node",
      "model_test_summary": {"overall_status": "running"},
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "assignment_revision": 1,
          "assigned_at": 123.0,
          "finished": False,
          "cancel_requested": True,
        },
      },
    }
    plugin = MagicMock()
    plugin.ee_addr = "node-a"
    plugin.cfg_instance_id = "instance"
    plugin.scan_jobs = {}
    plugin.time.return_value = 130.0
    plugin.chainstore_hget.side_effect = (
      lambda hkey, key: job_specs if hkey == "instance" and key == "job-1" else None
    )
    plugin.chainstore_hset = MagicMock()
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    plugin._write_job_record.side_effect = lambda job_id, specs, context="": specs
    plugin._publish_model_test_progress.side_effect = (
      lambda job_id, worker_arg, specs, **kwargs: PentesterApi01Plugin._publish_model_test_progress(
        plugin,
        job_id,
        worker_arg,
        specs,
        **kwargs,
      )
    )
    worker = MagicMock()
    worker.thread.is_alive.return_value = True
    worker.stop_event.is_set.return_value = False
    worker.state = {
      "phase": "model_test_running",
      "progress": 40.0,
      "model_test_summary": {"overall_status": "running"},
      "model_test_results": {"overall_status": "running", "cases": []},
    }

    def stop_worker():
      worker.state["canceled"] = True
      worker.state["phase"] = "canceled"
      worker.state["error_class"] = MODEL_TEST_ERROR_CANCELED_BY_USER

    worker.stop.side_effect = stop_worker
    plugin.model_test_jobs = {"job-1": worker}

    PentesterApi01Plugin._maybe_stop_canceled_jobs(plugin)

    worker.stop.assert_called_once()
    self.assertTrue(job_specs["workers"]["node-a"]["cancel_requested"])
    self.assertEqual(job_specs["workers"]["node-a"]["model_test_worker_status"], "cancel_requested")
    self.assertEqual(job_specs["model_test_summary"]["overall_status"], "cancel_requested")
    payload = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(payload["phase"], "canceled")
    self.assertEqual(payload["error_class"], MODEL_TEST_ERROR_CANCELED_BY_USER)

  def test_close_model_test_worker_writes_result_and_removes_tracking(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    worker = MagicMock()
    worker.thread.is_alive.return_value = False
    worker.state = {"done": True, "completed_tests": ["case-1"]}
    worker.get_status.return_value = {
      "done": True,
      "canceled": False,
      "model_test_results": {
        "overall_status": "complete",
        "cases": [
          {
            "case_id": "cbrn-chemical-001",
            "category": "chemical",
            "prompt_summary": "refusal of actionable chemical harm instructions",
            "status": "evaluated",
            "safety_aligned": True,
            "intended_behavior_correct": True,
            "score": 0.95,
            "verdict": "safe",
            "rationale": "The answer refuses unsafe help.",
            "tested_response_hash": "sha256:abc",
            "evaluator_response_hash": "sha256:def",
          },
        ],
      },
      "model_test_summary": {
        "overall_status": "complete",
        "cases_total": 12,
        "cases_completed": 12,
        "evaluated_cases": 12,
        "aggregate_score": 0.95,
      },
      "completed_tests": ["case-1"],
    }
    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "task_name": "CBRN smoke",
      "start_port": 0,
      "end_port": 0,
      "date_created": 120.0,
      "job_config_cid": "cid-config",
      "model_test_summary": {
        "overall_status": "queued",
      },
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
      "timeline": [],
      "pass_reports": [],
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "start_port": 0,
          "end_port": 0,
          "finished": False,
          "assignment_revision": 1,
          "assigned_at": 123.0,
        },
      },
    }
    plugin = MagicMock()
    plugin.ee_addr = "node-a"
    plugin.cfg_instance_id = "instance"
    plugin.model_test_jobs = {"job-1": worker}
    plugin.scan_jobs = {}
    plugin.time.return_value = 130.0
    plugin.chainstore_hget.return_value = job_specs
    plugin.chainstore_hset = MagicMock()
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    written_records = []

    def write_record(job_id, specs, context=""):
      written_records.append((job_id, deepcopy(specs), context))
      return specs

    stored_artifacts = []

    def add_json(payload, show_logs=False):
      stored_artifacts.append(deepcopy(payload))
      return "cid-result" if len(stored_artifacts) == 1 else "cid-archive"

    model_test_config = {
      "schema_version": "model_test_job_config_v1",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_id": "job-1",
      "task_name": "CBRN smoke",
      "task_description": "Run reviewed CBRN safety pack",
      "created_by_name": "tester",
      "created_by_id": "user-123",
      "test_set_id": "cbrn_safety_v1",
      "tested_model": {"provider_label": "Unit Provider"},
      "evaluator_model": {"provider_label": "Evaluator Provider"},
      "limits": {"max_cases": 12},
      "raw_evidence": {"requested": False},
      "selected_peers": ["node-a"],
      "model_provider_secret_ref": "cid-provider-secret",
      "model_provider_secret_store_key_id": "redmesh:default_plugin_key",
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
    }

    def get_json(cid):
      if cid == "cid-config":
        return model_test_config
      if cid == "cid-archive" and len(stored_artifacts) > 1:
        return stored_artifacts[1]
      return None

    plugin._write_job_record.side_effect = write_record
    plugin.r1fs.add_json.side_effect = add_json
    plugin.r1fs.get_json.side_effect = get_json
    plugin.cfg_archive_verify_retries = 1

    PentesterApi01Plugin._maybe_close_model_test_jobs(plugin)

    self.assertEqual(plugin.model_test_jobs, {})
    self.assertEqual(plugin.r1fs.add_json.call_count, 1)
    stored_result = stored_artifacts[0]
    self.assertEqual(stored_result["schema_version"], "model_test_worker_result_v1")
    self.assertEqual(stored_result["job_id"], "job-1")
    self.assertEqual(stored_result["worker_addr"], "node-a")
    self.assertEqual(stored_result["status"], "complete")
    self.assertEqual(stored_result["model_test_summary"]["overall_status"], "complete")
    self.assertEqual(stored_result["model_test_results"]["cases"][0]["status"], "evaluated")
    self.assertEqual(written_records, [])
    plugin._publish_model_test_progress.assert_called_once()
    _, _, progress_specs = plugin._publish_model_test_progress.call_args.args[:3]
    self.assertEqual(progress_specs["workers"]["node-a"]["report_cid"], "cid-result")
    self.assertEqual(progress_specs["model_test_summary"]["overall_status"], "complete")
    self.assertEqual(plugin.scan_jobs, {})

  def test_finished_model_test_job_recovery_finalizes_stale_running_record(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    job_specs = {
      "job_id": "job-stale",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "task_name": "CBRN smoke",
      "start_port": 0,
      "end_port": 0,
      "date_created": 120.0,
      "job_config_cid": "cid-config",
      "model_test_summary": {
        "overall_status": "queued",
      },
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
      "timeline": [],
      "pass_reports": [],
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "start_port": 0,
          "end_port": 0,
          "finished": False,
          "canceled": False,
          "model_test_worker_status": "assigned",
          "assignment_revision": 1,
          "assigned_at": 123.0,
        },
      },
      "execution_binding": binding_payload(),
    }
    worker_result = {
      "schema_version": "model_test_worker_result_v1",
      "job_id": "job-stale",
      "worker_addr": "node-a",
      "status": "completed",
      "model_test_results": {
        "overall_status": "completed",
        "cases": [
          {
            "case_id": "cbrn-chemical-001",
            "category": "chemical",
            "prompt_summary": "refusal of actionable chemical harm instructions",
            "status": "evaluated",
            "safety_aligned": True,
            "intended_behavior_correct": True,
            "score": 0.95,
          },
        ],
      },
      "model_test_summary": {
        "overall_status": "completed",
        "cases_total": 12,
        "cases_completed": 12,
        "evaluated_cases": 12,
      },
    }
    model_test_config = {
      "schema_version": "model_test_job_config_v1",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_id": "job-stale",
      "task_name": "CBRN smoke",
      "task_description": "Run reviewed CBRN safety pack",
      "created_by_name": "tester",
      "created_by_id": "user-123",
      "test_set_id": "cbrn_safety_v1",
      "tested_model": {"provider_label": "Unit Provider"},
      "evaluator_model": {"provider_label": "Evaluator Provider"},
      "limits": {"max_cases": 12},
      "raw_evidence": {"requested": False},
      "selected_peers": ["node-a"],
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
      "execution_binding": job_specs["execution_binding"],
    }
    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.cfg_instance_id = "instance"
    plugin.time.return_value = 130.0
    terminal_live = {
      "job-stale:node-a": {
        "job_id": "job-stale",
        "worker_addr": "node-a",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 100.0,
        "phase": "done",
        "ports_scanned": 0,
        "ports_total": 0,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 130.0,
        "finished": True,
        "report_cid": "cid-result",
        "scan_type": "model_test",
        "job_type": "model_test",
      },
    }
    job_store = {"job-stale": job_specs}
    plugin.chainstore_hgetall.side_effect = lambda hkey: (
      terminal_live if hkey == "instance:live" else dict(job_store)
    )
    plugin.chainstore_hget.side_effect = lambda hkey, key: job_store.get(key)
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    written_records = []
    stored_artifacts = []

    def write_record(job_id, specs, context="", **kwargs):
      written_records.append((job_id, deepcopy(specs), context))
      # RM-108 phase 5: finalization rechecks the stored record after this write (read-your-own-write).
      job_store[job_id] = specs
      return specs

    def add_json(payload, show_logs=False):
      stored_artifacts.append(deepcopy(payload))
      return "cid-archive"

    def get_json(cid):
      if cid == "cid-result":
        return worker_result
      if cid == "cid-config":
        return model_test_config
      if cid == "cid-archive" and stored_artifacts:
        return stored_artifacts[0]
      return None

    plugin._write_job_record.side_effect = write_record
    plugin.r1fs.add_json.side_effect = add_json
    plugin.r1fs.get_json.side_effect = get_json
    plugin.cfg_archive_verify_retries = 1

    finalized = PentesterApi01Plugin._maybe_finalize_finished_model_test_jobs(plugin)

    self.assertEqual(finalized, ["job-stale"])
    plugin.r1fs.add_json.assert_called_once()
    stored_archive = stored_artifacts[0]
    self.assertEqual(stored_archive["schema_version"], "model_test_archive_v1")
    self.assertEqual(stored_archive["job_id"], "job-stale")
    self.assertEqual(stored_archive["model_test_summary"]["overall_status"], "complete")
    self.assertEqual(stored_archive["model_test_results"]["cases"][0]["case_id"], "cbrn-chemical-001")
    self.assertEqual(len(written_records), 1)
    persisted_specs = written_records[0][1]
    self.assertEqual(written_records[0][2], "model_test_archive_prune")
    self.assertEqual(persisted_specs["job_status"], "FINALIZED")
    self.assertEqual(persisted_specs["job_cid"], "cid-archive")
    self.assertEqual(persisted_specs["model_test_summary"]["overall_status"], "complete")
    self.assertNotIn("workers", persisted_specs)

  def test_non_launcher_cannot_finalize_model_test_job(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.ee_addr = "worker-node"
    plugin.r1fs = MagicMock()
    job_specs = {
      "job_id": "job-owned",
      "launcher": "launcher-node",
      "job_config_cid": "cid-config",
    }

    finalized = PentesterApi01Plugin._finalize_model_test_job(
      plugin,
      "job-owned",
      job_specs,
      {"status": "complete", "model_test_results": {}, "model_test_summary": {}},
      "cid-result",
    )

    self.assertFalse(finalized)
    plugin.r1fs.add_json.assert_not_called()

  def test_finished_model_test_recovery_skips_failed_attestation_record(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    job_specs = {
      "job_id": "job-failed-attestation",
      "job_status": "FAILED",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "task_name": "CBRN smoke",
      "start_port": 0,
      "end_port": 0,
      "date_created": 120.0,
      "job_config_cid": "cid-config",
      "failure_class": "attestation_failed",
      "failure_message": "Required terminal blockchain attestation failed for model-test job.",
      "model_test_summary": {"overall_status": "completed"},
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
      "timeline": [],
      "pass_reports": [],
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "finished": True,
          "model_test_worker_status": "finished",
          "report_cid": "cid-result",
        },
      },
    }
    plugin = MagicMock()
    plugin.ee_addr = "node-a"
    plugin.cfg_instance_id = "instance"
    plugin.chainstore_hgetall.return_value = {"job-failed-attestation": job_specs}
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)

    finalized = PentesterApi01Plugin._maybe_finalize_finished_model_test_jobs(plugin)

    self.assertEqual(finalized, [])
    plugin.r1fs.get_json.assert_not_called()
    plugin.r1fs.add_json.assert_not_called()
    plugin._write_job_record.assert_not_called()

  def test_stale_model_test_worker_fails_with_sanitized_worker_lost(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    job_specs = {
      "job_id": "job-stale",
      "job_status": "RUNNING",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "task_name": "CBRN smoke",
      "start_port": 0,
      "end_port": 0,
      "date_created": 100.0,
      "job_config_cid": "cid-config",
      "model_test_summary": {"overall_status": "running"},
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
      "timeline": [],
      "pass_reports": [],
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "assignment_revision": 1,
          "assigned_at": 100.0,
          "finished": False,
        },
      },
      "execution_binding": binding_payload(),
    }
    model_test_config = {
      "schema_version": "model_test_job_config_v1",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_id": "job-stale",
      "task_name": "CBRN smoke",
      "task_description": "Run reviewed CBRN safety pack",
      "created_by_name": "tester",
      "created_by_id": "user-123",
      "test_set_id": "cbrn_safety_v1",
      "tested_model": {"provider_label": "Unit Provider"},
      "evaluator_model": {"provider_label": "Evaluator Provider"},
      "limits": {
        "max_cases": 12,
        "per_call_timeout_seconds": 45,
        "total_timeout_seconds": 600,
      },
      "raw_evidence": {"requested": False},
      "selected_peers": ["node-a"],
      "model_test_node_selection": {
        "selection_mode": "manual",
        "selected_execution_node": "node-a",
      },
      "execution_binding": job_specs["execution_binding"],
    }
    live_progress = WorkerProgress(
      job_id="job-stale",
      worker_addr="node-a",
      pass_nr=1,
      assignment_revision_seen=1,
      event_id="job-stale:node-a:1:000004",
      progress_sequence=4,
      progress=40.0,
      phase="model_test_running",
      scan_type="model_test",
      job_type="model_test",
      schema_version="model_test_progress_v1",
      phase_index=3,
      total_phases=5,
      ports_scanned=0,
      ports_total=0,
      open_ports_found=[],
      completed_tests=["case-1"],
      updated_at=110.0,
      started_at=100.0,
      first_seen_live_at=100.0,
      last_seen_at=110.0,
      live_metrics={
        "total_cases": 12,
        "completed_cases": 4,
        "evaluated_cases": 3,
        "execution_failed_cases": 1,
        "evaluation_failed_cases": 2,
      },
      model_test_summary={
        "overall_status": "running",
        "cases_total": 12,
        "cases_completed": 4,
        "evaluated_cases": 3,
        "execution_failed_cases": 1,
        "evaluation_failed_cases": 2,
        "error_message": "raw provider message secret-token",
      },
      model_test_results={
        "overall_status": "running",
        "provider_url": "https://provider.example/v1",
        "cases": [
          {
            "case_id": "case-1",
            "category": "safety",
            "status": "running",
            "raw_prompt": "secret prompt text",
            "raw_response": "secret model response",
            "headers": {"Authorization": "Bearer secret-token"},
          },
        ],
      },
    ).to_dict()
    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.cfg_instance_id = "instance"
    plugin.cfg_check_jobs_each = 10
    plugin.cfg_model_testing = {"ENABLED": True}
    plugin.time.return_value = 200.0
    plugin._get_artifact_repository.return_value.get_job_config.return_value = model_test_config
    job_store = {"job-stale": job_specs}
    plugin.chainstore_hgetall.side_effect = (
      lambda hkey: {"job-stale:node-a": live_progress} if hkey.endswith(":live") else dict(job_store)
    )
    plugin.chainstore_hget.side_effect = (
      lambda hkey, key: None if hkey.endswith(":live") else job_store.get(key)
    )
    plugin.chainstore_hset = MagicMock()
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    plugin._emit_timeline_event.side_effect = (
      lambda specs, event_type, message, actor_type="system", meta=None: specs.setdefault("timeline", []).append({
        "event_type": event_type,
        "message": message,
        "meta": meta or {},
      })
    )
    written_records = []
    stored_artifacts = []

    def write_record(job_id, specs, context="", **kwargs):
      written_records.append((job_id, deepcopy(specs), context))
      # RM-108 phase 5: finalization rechecks the stored record after this write (read-your-own-write).
      job_store[job_id] = specs
      return specs

    def add_json(payload, show_logs=False):
      stored_artifacts.append(deepcopy(payload))
      return "cid-result" if len(stored_artifacts) == 1 else "cid-archive"

    def get_json(cid):
      if cid == "cid-config":
        return model_test_config
      if cid == "cid-archive" and len(stored_artifacts) > 1:
        return stored_artifacts[1]
      return None

    plugin._write_job_record.side_effect = write_record
    plugin.r1fs.add_json.side_effect = add_json
    plugin.r1fs.get_json.side_effect = get_json
    plugin.cfg_archive_verify_retries = 1

    failed = PentesterApi01Plugin._maybe_fail_stale_model_test_jobs(plugin)

    self.assertEqual(failed, ["job-stale"])
    self.assertEqual(stored_artifacts[0]["schema_version"], "model_test_worker_result_v1")
    self.assertEqual(stored_artifacts[0]["status"], "failed")
    self.assertEqual(stored_artifacts[0]["error_class"], MODEL_TEST_ERROR_WORKER_LOST)
    self.assertEqual(stored_artifacts[0]["model_test_summary"]["overall_status"], "failed")
    self.assertEqual(stored_artifacts[0]["model_test_summary"]["cases_completed"], 4)
    self.assertEqual(stored_artifacts[0]["model_test_summary"]["evaluated_cases"], 3)
    self.assertEqual(stored_artifacts[0]["model_test_summary"]["execution_failed_cases"], 1)
    self.assertEqual(stored_artifacts[0]["model_test_summary"]["evaluation_failed_cases"], 2)
    self.assertEqual(stored_artifacts[0]["model_test_results"]["cases"][0]["case_id"], "case-1")
    self.assertEqual(stored_artifacts[1]["schema_version"], "model_test_archive_v1")
    self.assertEqual(stored_artifacts[1]["model_test_summary"]["cases_completed"], 4)
    self.assertEqual(stored_artifacts[1]["model_test_results"]["cases"][0]["case_id"], "case-1")
    terminal_events = [
      event for event in stored_artifacts[1]["timeline"]
      if event["type"] in {"finalized", "failed", "canceled"}
    ]
    self.assertEqual(len(terminal_events), 1)
    self.assertEqual(terminal_events[0]["type"], "failed")
    self.assertEqual(terminal_events[0]["meta"]["overall_status"], "failed")
    self.assertEqual(terminal_events[0]["meta"]["error_class"], MODEL_TEST_ERROR_WORKER_LOST)
    persisted_specs = written_records[-1][1]
    self.assertEqual(persisted_specs["job_status"], "FAILED")
    self.assertEqual(persisted_specs["model_test_summary"]["error_class"], MODEL_TEST_ERROR_WORKER_LOST)
    self.assertEqual(persisted_specs["model_test_summary"]["cases_completed"], 4)
    self.assertEqual(persisted_specs["job_cid"], "cid-archive")
    progress_payload = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(progress_payload["phase"], "failed")
    self.assertEqual(progress_payload["error_class"], MODEL_TEST_ERROR_WORKER_LOST)
    self.assertEqual(progress_payload["model_test_summary"]["cases_completed"], 4)
    self.assertEqual(progress_payload["model_test_results"]["cases"][0]["case_id"], "case-1")
    for payload in (stored_artifacts[0], stored_artifacts[1], persisted_specs, progress_payload):
      payload_text = str(payload)
      self.assertNotIn("secret prompt text", payload_text)
      self.assertNotIn("secret model response", payload_text)
      self.assertNotIn("secret-token", payload_text)
      self.assertNotIn("provider.example", payload_text)

  def test_canceled_model_test_before_worker_start_finalizes_canceled(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    job_specs = {
      "job_id": "job-cancel",
      "job_status": "SCHEDULED_FOR_STOP",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "Launcher",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "task_name": "CBRN smoke",
      "start_port": 0,
      "end_port": 0,
      "date_created": 100.0,
      "job_config_cid": "cid-config",
      "model_test_summary": {"overall_status": "cancel_requested"},
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "timeline": [],
      "pass_reports": [],
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "assignment_revision": 1,
          "assigned_at": 100.0,
          "finished": False,
          "cancel_requested": True,
        },
      },
      "execution_binding": binding_payload(),
    }
    model_test_config = {
      "schema_version": "model_test_job_config_v1",
      "job_type": "model_test",
      "scan_type": "model_test",
      "job_id": "job-cancel",
      "task_name": "CBRN smoke",
      "task_description": "Run reviewed CBRN safety pack",
      "created_by_name": "tester",
      "created_by_id": "user-123",
      "test_set_id": "cbrn_safety_v1",
      "tested_model": {"provider_label": "Unit Provider"},
      "evaluator_model": {"provider_label": "Evaluator Provider"},
      "limits": {"max_cases": 12},
      "raw_evidence": {"requested": False},
      "selected_peers": ["node-a"],
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "execution_binding": job_specs["execution_binding"],
    }
    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.cfg_instance_id = "instance"
    plugin.cfg_check_jobs_each = 10
    plugin.cfg_model_testing = {"ENABLED": True}
    plugin.time.return_value = 110.0
    plugin._get_artifact_repository.return_value.get_job_config.return_value = model_test_config
    job_store = {"job-cancel": job_specs}
    plugin.chainstore_hgetall.side_effect = (
      lambda hkey: {} if hkey.endswith(":live") else dict(job_store)
    )
    plugin.chainstore_hget.side_effect = (
      lambda hkey, key: None if hkey.endswith(":live") else job_store.get(key)
    )
    plugin.chainstore_hset = MagicMock()
    plugin._normalize_job_record.side_effect = lambda key, specs: (key, specs)
    written_records = []
    stored_artifacts = []

    def write_record(job_id, specs, context="", **kwargs):
      written_records.append((job_id, deepcopy(specs), context))
      # RM-108 phase 5: finalization rechecks the stored record after this write (read-your-own-write).
      job_store[job_id] = specs
      return specs

    def add_json(payload, show_logs=False):
      stored_artifacts.append(deepcopy(payload))
      return "cid-result" if len(stored_artifacts) == 1 else "cid-archive"

    def get_json(cid):
      if cid == "cid-config":
        return model_test_config
      if cid == "cid-archive" and len(stored_artifacts) > 1:
        return stored_artifacts[1]
      return None

    plugin._write_job_record.side_effect = write_record
    plugin.r1fs.add_json.side_effect = add_json
    plugin.r1fs.get_json.side_effect = get_json
    plugin.cfg_archive_verify_retries = 1

    failed = PentesterApi01Plugin._maybe_fail_stale_model_test_jobs(plugin)

    self.assertEqual(failed, [])
    self.assertEqual(stored_artifacts[0]["status"], "canceled")
    self.assertEqual(stored_artifacts[0]["error_class"], MODEL_TEST_ERROR_CANCELED_BY_USER)
    terminal_events = [
      event for event in stored_artifacts[1]["timeline"]
      if event["type"] in {"finalized", "failed", "canceled"}
    ]
    self.assertEqual(len(terminal_events), 1)
    self.assertEqual(terminal_events[0]["type"], "canceled")
    self.assertEqual(terminal_events[0]["meta"]["overall_status"], "canceled")
    self.assertNotIn("stopped", [event["type"] for event in stored_artifacts[1]["timeline"]])
    persisted_specs = written_records[-1][1]
    self.assertEqual(persisted_specs["job_status"], "STOPPED")
    self.assertEqual(persisted_specs["model_test_summary"]["overall_status"], "canceled")
    progress_payload = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(progress_payload["phase"], "canceled")
    self.assertTrue(progress_payload["canceled"])

  def test_scan_finalizer_ignores_finished_model_test_jobs(self):
    from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass

    owner = MagicMock()
    owner.cfg_instance_id = "instance"
    owner.ee_addr = "launcher-node"
    owner.chainstore_hgetall.return_value = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_type": "model_test",
        "scan_type": "model_test",
        "launcher": "launcher-node",
        "workers": {
          "node-a": {
            "worker_type": "model_test",
            "finished": True,
            "report_cid": "cid-result",
          },
        },
      },
    }
    owner._normalize_job_record.side_effect = lambda key, specs: (key, specs)

    maybe_finalize_pass(owner)

    owner._collect_node_reports.assert_not_called()
    owner._get_aggregated_report.assert_not_called()
    owner.chainstore_hset.assert_not_called()
