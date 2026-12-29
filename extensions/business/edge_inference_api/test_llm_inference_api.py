import re
import unittest
from copy import deepcopy
from inspect import signature
from pathlib import Path
from unittest.mock import patch

from extensions.business.edge_inference_api.test_base_inference_api_balancing import BaseInferenceApiPlugin


ROOT = Path(__file__).resolve().parents[3]


class _FakeBasePlugin:
  CONFIG = {
    "VALIDATION_RULES": {},
    "AI_ENGINE": "llama_cpp_small",
  }
  STATUS_PENDING = "pending"
  STATUS_COMPLETED = "completed"
  _is_private_inference = BaseInferenceApiPlugin._is_private_inference
  _private_inference_setting = BaseInferenceApiPlugin._private_inference_setting

  @staticmethod
  def endpoint(method="get", require_token=False, streaming_type=None, chunk_size=1024 * 1024):  # pylint: disable=unused-argument
    def decorator(func):
      return func
    return decorator

  @staticmethod
  def balanced_endpoint(func):
    return func

  def Pd(self, *args, **kwargs):  # pylint: disable=unused-argument
    return None

  def get_instance_id(self):
    return "ordinary-instance"

  def P(self, *args, **kwargs):  # pylint: disable=unused-argument
    return None

  def predict(self, authorization=None, **kwargs):
    return {"authorization": authorization, **kwargs}

  def predict_async(self, authorization=None, request_id=None, **kwargs):
    return {"authorization": authorization, "request_id": request_id, **kwargs}

  @staticmethod
  def shorten_str(value):
    return str(value)

  @staticmethod
  def _materialize_per_node_config(instance_config):
    return deepcopy(instance_config)

  def _setup_semaphore_env(self):
    self.semaphore_set_env("API_HOST", "127.0.0.1")

  def semaphore_set_env(self, key, value):
    self.semaphore_env[key] = value


class _FakeLlmCT:
  REQUEST_ID = "REQUEST_ID"
  REQUEST_TYPE = "REQUEST_TYPE"
  MESSAGES = "MESSAGES"
  TEMPERATURE = "TEMPERATURE"
  TOP_P = "TOP_P"
  MAX_TOKENS = "MAX_TOKENS"
  RESPONSE_FORMAT = "RESPONSE_FORMAT"
  ADDITIONAL = "ADDITIONAL"
  TEXT = "text"
  FULL_OUTPUT = "FULL_OUTPUT"


def _load_plugin_class():
  source_path = ROOT / "extensions" / "business" / "edge_inference_api" / "llm_inference_api.py"
  source = source_path.read_text(encoding="utf-8")
  source = source.replace(
    "from extensions.business.edge_inference_api.base_inference_api import BaseInferenceApiPlugin as BasePlugin\n",
    "",
  )
  source = source.replace(
    "from extensions.serving.mixins_llm.llm_utils import LlmCT\n",
    "",
  )
  namespace = {
    "BasePlugin": _FakeBasePlugin,
    "LlmCT": _FakeLlmCT,
    "__name__": "loaded_llm_inference_api",
  }
  exec(compile(source, str(source_path), "exec"), namespace)  # noqa: S102
  return namespace["LLMInferenceApiPlugin"]


LLMInferenceApiPlugin = _load_plugin_class()


class LLMInferenceApiPluginTests(unittest.TestCase):
  @staticmethod
  def _make_plugin(**overrides):
    plugin = LLMInferenceApiPlugin()
    plugin.cfg_ai_engine = overrides.get("AI_ENGINE", "llama_cpp_small")
    plugin.cfg_private_inference = overrides.get("PRIVATE_INFERENCE", False)
    plugin.cfg_served_models = overrides.get("SERVED_MODELS", [])
    plugin.cfg_startup_ai_engine_params = overrides.get("STARTUP_AI_ENGINE_PARAMS", {})
    plugin.cfg_temperature_min = 0.0
    plugin.cfg_temperature_max = 1.5
    plugin.cfg_min_completion_tokens = 16
    plugin.cfg_max_completion_tokens = 4096
    serving_processes = {"llama_cpp_small": "llama_cpp_llama_1b", "llama_cpp_medium": "llama_cpp_llama_3b"}

    def _serving_for(handle):
      if isinstance(handle, tuple):
        engine, instance_id = handle
        return serving_processes.get(engine, engine), instance_id
      return serving_processes.get(handle, handle)

    plugin.get_serving_process_given_ai_engine = _serving_for
    return plugin

  def test_private_worker_forces_private_serving_log_policy_on_flat_params(self):
    plugin = self._make_plugin()
    source = {
      "INSTANCE_ID": "local-model-api",
      "PRIVATE_INFERENCE": True,
      "AI_ENGINE": "llama_cpp_gguf",
      "STARTUP_AI_ENGINE_PARAMS": {
        "MODEL_NAME": "private-model",
        "REDACT_CONTENT_LOGS": False,
        "VERBOSE_MODEL_LOGS": True,
      },
    }
    original = deepcopy(source)

    effective = plugin._materialize_per_node_config(source)  # pylint: disable=protected-access

    self.assertEqual(source, original)
    self.assertIsNot(effective, source)
    self.assertEqual(effective["STARTUP_AI_ENGINE_PARAMS"]["MODEL_NAME"], "private-model")
    self.assertIs(effective["STARTUP_AI_ENGINE_PARAMS"]["REDACT_CONTENT_LOGS"], True)
    self.assertIs(effective["STARTUP_AI_ENGINE_PARAMS"]["VERBOSE_MODEL_LOGS"], False)

  def test_private_worker_forces_private_serving_log_policy_on_engine_keyed_params(self):
    plugin = self._make_plugin()
    source = {
      "INSTANCE_ID": "local-model-api",
      "PRIVATE_INFERENCE": True,
      "AI_ENGINE": ["llama_cpp_gguf"],
      "STARTUP_AI_ENGINE_PARAMS": {
        "llama_cpp_gguf": {"MODEL_NAME": "private-model"},
      },
    }

    effective = plugin._materialize_per_node_config(source)  # pylint: disable=protected-access
    params = effective["STARTUP_AI_ENGINE_PARAMS"]["llama_cpp_gguf"]

    self.assertNotIn("REDACT_CONTENT_LOGS", source["STARTUP_AI_ENGINE_PARAMS"]["llama_cpp_gguf"])
    self.assertIs(params["REDACT_CONTENT_LOGS"], True)
    self.assertIs(params["VERBOSE_MODEL_LOGS"], False)

  def test_private_log_policy_does_not_change_other_instances_or_engine_sets(self):
    plugin = self._make_plugin()
    candidates = (
      {
        "INSTANCE_ID": "local-model-api",
        "AI_ENGINE": "llama_cpp_gguf",
        "STARTUP_AI_ENGINE_PARAMS": {},
      },
      {
        "INSTANCE_ID": "local-model-api",
        "PRIVATE_INFERENCE": False,
        "AI_ENGINE": "llama_cpp_gguf",
        "STARTUP_AI_ENGINE_PARAMS": {},
      },
      {
        "INSTANCE_ID": "local-model-api",
        "PRIVATE_INFERENCE": True,
        "AI_ENGINE": "llama_cpp_small",
        "STARTUP_AI_ENGINE_PARAMS": {},
      },
      {
        "INSTANCE_ID": "local-model-api",
        "PRIVATE_INFERENCE": True,
        "AI_ENGINE": ["llama_cpp_gguf", "llama_cpp_small"],
        "STARTUP_AI_ENGINE_PARAMS": {
          "llama_cpp_gguf": {},
          "llama_cpp_small": {},
        },
      },
    )

    for candidate in candidates:
      with self.subTest(candidate=candidate):
        self.assertEqual(
          plugin._materialize_per_node_config(candidate),  # pylint: disable=protected-access
          candidate,
        )

  def test_private_log_policy_does_not_repair_malformed_startup_params(self):
    plugin = self._make_plugin()
    candidates = (
      {
        "INSTANCE_ID": "local-model-api",
        "PRIVATE_INFERENCE": True,
        "AI_ENGINE": "llama_cpp_gguf",
        "STARTUP_AI_ENGINE_PARAMS": [],
      },
      {
        "INSTANCE_ID": "local-model-api",
        "PRIVATE_INFERENCE": True,
        "AI_ENGINE": ["llama_cpp_gguf"],
        "STARTUP_AI_ENGINE_PARAMS": {"llama_cpp_gguf": "invalid"},
      },
      {
        "INSTANCE_ID": "local-model-api",
        "PRIVATE_INFERENCE": True,
        "AI_ENGINE": ["llama_cpp_gguf"],
        "STARTUP_AI_ENGINE_PARAMS": {"MODEL_NAME": "flat-is-not-effective-for-list-engines"},
      },
    )

    for candidate in candidates:
      with self.subTest(candidate=candidate):
        with self.assertRaisesRegex(ValueError, "private-serving log policy"):
          plugin._materialize_per_node_config(candidate)  # pylint: disable=protected-access

  def test_private_selector_removal_checks_the_complete_declared_mode(self):
    plugin = self._make_plugin(PRIVATE_INFERENCE=True)
    installed = {"PER_NODE_CONFIG": {"default": {"PRIVATE_INFERENCE": True}}}
    plugin.get_upstream_config = lambda: installed
    plugin._default_config = {"PRIVATE_INFERENCE": False}
    plugin._environment_variables = None
    # Core's accumulated live merge still has the redundant root selector from an older declaration.
    plugin._instance_config_unmaterialized = {**installed, "PRIVATE_INFERENCE": True}
    proposed = {"PER_NODE_CONFIG": {"default": {}}}

    def merge(_instance, default_config=None, delta_config=None):
      return deepcopy({**default_config, **delta_config})

    def materialize(_instance, candidate):
      return {**candidate, **candidate["PER_NODE_CONFIG"]["default"]}

    with (patch.object(_FakeBasePlugin, "_merge_prepare_config", merge, create=True),
          patch.object(_FakeBasePlugin, "_materialize_per_node_config", materialize),
          patch.object(_FakeBasePlugin, "maybe_update_instance_config", create=True) as update):
      plugin.maybe_update_instance_config(proposed)
      self.assertTrue(plugin._private_inference_update_blocked)
      update.assert_not_called()
      # An accompanying command still follows Core's command-only update branch.
      command = {**proposed, "INSTANCE_COMMAND": "RELOAD"}
      plugin.maybe_update_instance_config(command)
      self.assertTrue(plugin._private_inference_update_blocked)
      update.assert_called_once_with(command, None, None, None)
      plugin.maybe_update_instance_config(installed)
      self.assertFalse(plugin._private_inference_update_blocked)

  def test_semaphore_publishes_the_context_window_from_the_startup_params(self):
    cases = (
      ("unset", "cybersec_qwen_4b", {}, "4096"),
      ("larger window", "cybersec_qwen_4b", {"MODEL_N_CTX": 8192}, "8192"),
      ("below the minimum", "cybersec_qwen_4b", {"MODEL_N_CTX": 100}, "512"),
      ("not a number", "cybersec_qwen_4b", {"MODEL_N_CTX": "8192"}, "4096"),
      ("float", "cybersec_qwen_4b", {"MODEL_N_CTX": 8192.7}, "8192"),
      ("overflowing float", "cybersec_qwen_4b", {"MODEL_N_CTX": 1e309}, "4096"),
      ("negative infinity", "cybersec_qwen_4b", {"MODEL_N_CTX": float("-inf")}, "4096"),
      ("nan", "cybersec_qwen_4b", {"MODEL_N_CTX": float("nan")}, "4096"),
      ("boolean", "cybersec_qwen_4b", {"MODEL_N_CTX": True}, "512"),
      ("lowercase key", "cybersec_qwen_4b", {"model_n_ctx": 8192}, "8192"),
      ("params keyed by engine", ["cybersec_qwen_4b"], {"cybersec_qwen_4b": {"MODEL_N_CTX": 8192}}, "8192"),
      (
        "smallest of several engines",
        ["llama_cpp_small", "llama_cpp_medium"],
        {"llama_cpp_small": {"MODEL_N_CTX": 8192}, "llama_cpp_medium": {"MODEL_N_CTX": 2048}},
        "2048",
      ),
      ("no engine", [], {}, "4096"),
    )
    for name, ai_engine, params, expected in cases:
      with self.subTest(name):
        plugin = self._make_plugin(AI_ENGINE=ai_engine, STARTUP_AI_ENGINE_PARAMS=params)
        # Variables of an earlier configuration survive a cleared semaphore.
        plugin.semaphore_env = {"MODEL_N_CTX": "16384"}

        plugin._setup_semaphore_env()  # pylint: disable=protected-access

        self.assertEqual(plugin.semaphore_env, {"API_HOST": "127.0.0.1", "MODEL_N_CTX": expected})

  def test_context_window_limits_match_the_engine_source(self):
    engine_path = ROOT / "extensions" / "serving" / "default_inference" / "nlp" / "llama_cpp_base.py"
    engine_limits = dict(re.findall(
      r"^(MODEL_N_CTX_(?:MIN|DEFAULT)_VALUE) = (\d+)$", engine_path.read_text(encoding="utf-8"), re.MULTILINE,
    ))
    plugin_globals = LLMInferenceApiPlugin._get_model_n_ctx.__globals__  # pylint: disable=protected-access

    self.assertEqual(engine_limits, {
      name: str(plugin_globals[name]) for name in ("MODEL_N_CTX_MIN_VALUE", "MODEL_N_CTX_DEFAULT_VALUE")
    })

  def test_top_k_and_seed_validation_is_bounded_and_rejects_booleans(self):
    plugin = self._make_plugin()

    self.assertFalse(plugin.check_generation_params(0.7, 512, top_k=20, seed=42))
    for top_k in (True, 0, 201, 1.5):
      with self.subTest(top_k=top_k):
        self.assertEqual(
          plugin.check_generation_params(0.7, 512, top_k=top_k),
          "top_k must be an integer between 1 and 200.",
        )
    for seed in (True, -1, 2_147_483_648, 1.5):
      with self.subTest(seed=seed):
        self.assertEqual(
          plugin.check_generation_params(0.7, 512, seed=seed),
          "seed must be an integer between 0 and 2147483647.",
        )

  def test_model_capability_uses_explicit_aliases_and_effective_ai_config(self):
    plugin = self._make_plugin(
      AI_ENGINE="llama_cpp_medium",
      SERVED_MODELS=["friendly-model-b"],
      STARTUP_AI_ENGINE_PARAMS={"MODEL_NAME": "org/model-b"},
    )

    capabilities = plugin._get_balancing_capabilities()  # pylint: disable=protected-access

    self.assertEqual(
      capabilities["models"],
      ["friendly-model-b", "llama_cpp_medium", "org/model-b"],
    )

  def test_model_matching_requires_requested_model_locally_and_remotely(self):
    plugin = self._make_plugin(SERVED_MODELS=["model-a"])
    request_data = {"parameters": {"model": "model-b"}}

    self.assertFalse(plugin._can_execute_request(request_data))  # pylint: disable=protected-access
    self.assertFalse(  # pylint: disable=protected-access
      plugin._capacity_record_can_execute_request(
        {"capabilities": {"models": ["model-a"]}},
        request_data,
      )
    )
    self.assertTrue(  # pylint: disable=protected-access
      plugin._capacity_record_can_execute_request(
        {"capabilities": {"models": ["model-b"]}},
        request_data,
      )
    )

  def test_unspecified_model_preserves_local_first_compatibility(self):
    plugin = self._make_plugin(SERVED_MODELS=["model-a"])

    self.assertTrue(plugin._can_execute_request({"parameters": {}}))  # pylint: disable=protected-access
    self.assertTrue(  # pylint: disable=protected-access
      plugin._capacity_record_can_execute_request({}, {"parameters": {}})
    )

  def test_legacy_positional_endpoint_calls_preserve_parameter_order(self):
    plugin = self._make_plugin()
    messages = [{"role": "user", "content": "hello"}]

    for endpoint_name in (
      "predict",
      "predict_async",
      "create_chat_completion",
      "create_chat_completion_async",
    ):
      with self.subTest(endpoint=endpoint_name):
        result = getattr(plugin, endpoint_name)(messages, 0.2, 128)
        self.assertEqual(result["messages"], messages)
        self.assertEqual(result["temperature"], 0.2)
        self.assertEqual(result["max_tokens"], 128)
        self.assertIsNone(result["model"])

    keyword_model = plugin.predict(messages, 0.2, 128, model="model-b")
    self.assertEqual(keyword_model["model"], "model-b")

    self.assertEqual(
      list(signature(plugin.check_predict_params).parameters)[:3],
      ["messages", "temperature", "max_tokens"],
    )
    processed = plugin.process_predict_params(messages, 0.2, 128)
    self.assertEqual(processed["temperature"], 0.2)
    self.assertEqual(processed["max_tokens"], 128)
    self.assertNotIn("model", processed)

  def test_payload_uses_llm_serving_uppercase_contract(self):
    plugin = self._make_plugin()

    payload = plugin.compute_payload_kwargs_from_predict_params(
      request_id="req-1",
      request_data={
        "parameters": {
          "messages": [{"role": "user", "content": "hello"}],
          "temperature": 0.1,
          "max_tokens": 64,
          "top_p": 0.9,
          "top_k": 20,
          "repeat_penalty": 1.1,
          "response_format": {"type": "json_object"},
          "seed": 123,
          "frequency_penalty": 0.2,
          "model": "llama_cpp_small",
        }
      },
    )

    self.assertIn("JEEVES_CONTENT", payload)
    self.assertEqual(payload["JEEVES_CONTENT"]["REQUEST_ID"], "req-1")
    self.assertEqual(payload["JEEVES_CONTENT"]["REQUEST_TYPE"], "LLM")
    self.assertEqual(payload["JEEVES_CONTENT"]["MESSAGES"][0]["content"], "hello")
    self.assertEqual(payload["JEEVES_CONTENT"]["MAX_TOKENS"], 64)
    self.assertEqual(payload["JEEVES_CONTENT"]["RESPONSE_FORMAT"], {"type": "json_object"})
    self.assertEqual(payload["JEEVES_CONTENT"]["REPETITION_PENALTY"], 1.1)
    self.assertEqual(payload["JEEVES_CONTENT"]["SEED"], 123)
    self.assertEqual(payload["JEEVES_CONTENT"]["TOP_K"], 20)
    self.assertEqual(payload["JEEVES_CONTENT"]["FREQUENCY_PENALTY"], 0.2)
    self.assertNotIn("MODEL", payload["JEEVES_CONTENT"])
    self.assertNotIn("REPEAT_PENALTY", payload["JEEVES_CONTENT"])
    self.assertEqual(payload["JEEVES_CONTENT"]["TARGET_SERVING_NAME"], "LLAMA_CPP_LLAMA_1B")
    self.assertNotIn("TARGET_MODEL_KEY", payload["JEEVES_CONTENT"])

  def test_compute_payload_kwargs_without_model_has_no_target_key(self):
    plugin = LLMInferenceApiPlugin()
    payload = plugin.compute_payload_kwargs_from_predict_params(
      request_id="req-nm",
      request_data={
        "parameters": {
          "messages": [{"role": "user", "content": "hello"}],
          "max_tokens": 16,
        }
      },
    )
    self.assertNotIn("TARGET_SERVING_NAME", payload["JEEVES_CONTENT"])

  def test_alias_and_startup_ids_route_to_the_serving_name(self):
    plugin = self._make_plugin(
      AI_ENGINE="llama_cpp_medium",
      SERVED_MODELS=["public-alias"],
      STARTUP_AI_ENGINE_PARAMS={"MODEL_NAME": "org/private-model", "MODEL_INSTANCE_ID": "worker-a"},
    )

    for requested in ("public-alias", "org/private-model", "worker-a", "llama_cpp_medium"):
      with self.subTest(requested=requested):
        self.assertTrue(plugin._can_execute_request({"parameters": {"model": requested}}))  # pylint: disable=protected-access
        payload = plugin.compute_payload_kwargs_from_predict_params(
          request_id="req-route",
          request_data={"parameters": {"messages": [], "model": requested}},
        )
        self.assertEqual(payload["JEEVES_CONTENT"]["TARGET_SERVING_NAME"], "LLAMA_CPP_LLAMA_3B_WORKER-A")

  def test_private_requests_only_target_the_checked_worker(self):
    plugin = self._make_plugin(AI_ENGINE="llama_cpp_gguf", SERVED_MODELS=["alias"], PRIVATE_INFERENCE=True)
    plugin._private_inference_target = lambda: "LLAMA_CPP_GGUF_WORKER-A"
    for params in ({}, {"target_serving_name": "OTHER", "private_inference": False},
                   {"model": "alias", "TARGET_SERVING_NAME": "OTHER"}):
      with self.subTest(params=params):
        record = {"parameters": params}
        self.assertTrue(plugin._can_execute_request(record))
        payload = plugin.compute_payload_kwargs_from_predict_params("req", record)
        self.assertEqual(payload["JEEVES_CONTENT"]["TARGET_SERVING_NAME"], "LLAMA_CPP_GGUF_WORKER-A")
      self.assertIs(payload["PRIVATE_INFERENCE"], True)
      self.assertNotIn("PRIVATE_INFERENCE", payload["JEEVES_CONTENT"])

    self.assertFalse(plugin._can_execute_request({"parameters": {"model": "unknown"}}))
    plugin._private_inference_target = lambda: None
    self.assertIsNone(plugin.compute_payload_kwargs_from_predict_params(
      "req", {"parameters": {"target_serving_name": "OTHER"}},
    ))

  def test_request_kwargs_preserve_ordinary_routing_and_reserve_private_policy(self):
    cases = (
      (False, None, "CALLER-TARGET"),
      (False, "alias", "LLAMA_CPP_GGUF"),
      (True, None, "VERIFIED-PRIVATE-WORKER"),
      (True, "alias", "VERIFIED-PRIVATE-WORKER"),
    )
    for private, model, expected_target in cases:
      with self.subTest(private=private, model=model):
        plugin = self._make_plugin(AI_ENGINE="llama_cpp_gguf", SERVED_MODELS=["alias"], PRIVATE_INFERENCE=private)
        plugin._private_inference_target = lambda: "VERIFIED-PRIVATE-WORKER"
        params = plugin.process_predict_params(
          messages=[{"role": "user", "content": "synthetic request"}], temperature=0.7, max_tokens=16,
          model=model, pRiVaTe_InFeReNcE=not private, target_serving_name="CALLER-TARGET",
        )
        payload = plugin.compute_payload_kwargs_from_predict_params("req", {"parameters": params})
        self.assertEqual(payload["JEEVES_CONTENT"]["TARGET_SERVING_NAME"], expected_target)
        self.assertNotIn("PRIVATE_INFERENCE", payload["JEEVES_CONTENT"])
        if private:
          self.assertIs(payload["PRIVATE_INFERENCE"], True)
        else:
          self.assertNotIn("PRIVATE_INFERENCE", payload)

  def test_private_validation_rejects_malformed_roles_without_echoing_them(self):
    plugin = self._make_plugin(PRIVATE_INFERENCE=True)
    marker = "PRIVATE_ROLE_SENTINEL"
    for role in (marker, [marker], {"value": marker}):
      with self.subTest(role=role):
        error = plugin.check_predict_params([{"role": role, "content": "test"}], 0.2, 32)
        self.assertIn("invalid role", error)
        self.assertNotIn(marker, error)

  def test_model_matching_is_exact_on_local_and_peer_paths(self):
    plugin = self._make_plugin(AI_ENGINE="llama_cpp_medium", SERVED_MODELS=["model-b"])
    peer = {"capabilities": {"models": ["model-b"]}}

    for requested, expected in (("model-b", True), ("MODEL-B", False)):
      with self.subTest(requested=requested):
        request_data = {"parameters": {"model": requested}}
        self.assertEqual(plugin._can_execute_request(request_data), expected)  # pylint: disable=protected-access
        self.assertEqual(plugin._capacity_record_can_execute_request(peer, request_data), expected)  # pylint: disable=protected-access

  def test_multi_engine_instance_routes_aliases_declared_per_engine(self):
    plugin = self._make_plugin(
      AI_ENGINE=["llama_cpp_small", "llama_cpp_medium"],
      SERVED_MODELS={"llama_cpp_small": ["fast-alias"], "LLAMA_CPP_MEDIUM": ["quality-alias", "second-alias"]},
    )

    self.assertEqual(
      plugin._get_local_model_ids(),  # pylint: disable=protected-access
      ["fast-alias", "llama_cpp_medium", "llama_cpp_small", "quality-alias", "second-alias"],
    )
    self.assertEqual(plugin._resolve_target_serving_name("fast-alias"), "LLAMA_CPP_LLAMA_1B")  # pylint: disable=protected-access
    self.assertEqual(plugin._resolve_target_serving_name("second-alias"), "LLAMA_CPP_LLAMA_3B")  # pylint: disable=protected-access
    self.assertTrue(plugin._can_execute_request({"parameters": {"model": "quality-alias"}}))  # pylint: disable=protected-access

  def test_alias_mapping_works_on_single_engine_and_warns_on_unknown_engine(self):
    plugin = self._make_plugin(
      AI_ENGINE="llama_cpp_medium",
      SERVED_MODELS={"llama_cpp_medium": ["public-alias"], "llama_cpp_large": ["orphan-alias"]},
    )
    warnings = []
    plugin.P = lambda message, *args, **kwargs: warnings.append(str(message))

    self.assertEqual(plugin._resolve_target_serving_name("public-alias"), "LLAMA_CPP_LLAMA_3B")  # pylint: disable=protected-access
    self.assertIsNone(plugin._resolve_target_serving_name("orphan-alias"))  # pylint: disable=protected-access
    plugin._get_local_model_ids()  # pylint: disable=protected-access
    self.assertEqual(len([m for m in warnings if "llama_cpp_large" in m]), 1)

  def test_duplicate_model_ids_resolve_to_first_engine_and_warn(self):
    plugin = self._make_plugin(
      AI_ENGINE=["llama_cpp_small", "llama_cpp_medium"],
      STARTUP_AI_ENGINE_PARAMS={
        "llama_cpp_small": {"MODEL_NAME": "org/shared"},
        "llama_cpp_medium": {"MODEL_NAME": "org/shared"},
      },
    )
    warnings = []
    plugin.P = lambda message, *args, **kwargs: warnings.append(str(message))

    first = plugin._resolve_target_serving_name("org/shared")  # pylint: disable=protected-access
    second = plugin._resolve_target_serving_name("org/shared")  # pylint: disable=protected-access

    self.assertEqual(first, "LLAMA_CPP_LLAMA_1B")
    self.assertEqual(second, first)
    ambiguous = [message for message in warnings if "org/shared" in message]
    self.assertEqual(len(ambiguous), 1)
    self.assertIn("first configured engine", ambiguous[0])

  def test_routing_tag_matches_orchestrator_naming_for_flat_params_on_list_engine(self):
    plugin = self._make_plugin(
      AI_ENGINE=["llama_cpp_medium"],
      STARTUP_AI_ENGINE_PARAMS={"MODEL_INSTANCE_ID": "worker-a", "MODEL_NAME": "org/private"},
    )

    # a flat block under a list AI_ENGINE is not the engine's block, so no instance suffix
    self.assertEqual(plugin._resolve_target_serving_name("llama_cpp_medium"), "LLAMA_CPP_LLAMA_3B")  # pylint: disable=protected-access
    self.assertIsNone(plugin._resolve_target_serving_name("worker-a"))  # pylint: disable=protected-access

  def test_unroutable_model_is_neither_advertised_nor_executable(self):
    plugin = self._make_plugin(AI_ENGINE="llama_cpp_medium", SERVED_MODELS=["public-alias"])

    self.assertFalse(plugin._can_execute_request({"parameters": {"model": "unknown-model"}}))  # pylint: disable=protected-access
    self.assertNotIn("unknown-model", plugin._get_local_model_ids())  # pylint: disable=protected-access

  def test_multi_engine_instance_routes_per_engine_and_drops_ambiguous_aliases(self):
    plugin = self._make_plugin(
      AI_ENGINE=["llama_cpp_small", "llama_cpp_medium"],
      SERVED_MODELS=["ambiguous-alias"],
      STARTUP_AI_ENGINE_PARAMS={
        "llama_cpp_small": {"MODEL_INSTANCE_ID": "small-a"},
        "llama_cpp_medium": {"MODEL_NAME": "org/medium"},
      },
    )

    self.assertEqual(
      plugin._get_local_model_ids(),  # pylint: disable=protected-access
      ["llama_cpp_medium", "llama_cpp_small", "org/medium", "small-a"],
    )
    self.assertEqual(plugin._resolve_target_serving_name("small-a"), "LLAMA_CPP_LLAMA_1B_SMALL-A")  # pylint: disable=protected-access
    self.assertEqual(plugin._resolve_target_serving_name("org/medium"), "LLAMA_CPP_LLAMA_3B")  # pylint: disable=protected-access
    self.assertIsNone(plugin._resolve_target_serving_name("ambiguous-alias"))  # pylint: disable=protected-access
    self.assertFalse(plugin._can_execute_request({"parameters": {"model": "ambiguous-alias"}}))  # pylint: disable=protected-access

  def test_plain_alias_list_on_multi_engine_instance_warns_with_mapping_hint(self):
    plugin = self._make_plugin(AI_ENGINE=["llama_cpp_small", "llama_cpp_medium"], SERVED_MODELS=["ambiguous-alias"])
    warnings = []
    plugin.P = lambda message, *args, **kwargs: warnings.append(str(message))

    plugin._get_local_model_ids()  # pylint: disable=protected-access
    plugin._get_local_model_ids()  # pylint: disable=protected-access

    hints = [m for m in warnings if "{engine_name: [aliases]}" in m]
    self.assertEqual(len(hints), 1)

  def test_filter_valid_inference_accepts_lowercase_request_id(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-2": {"status": "pending"}}  # pylint: disable=protected-access
    inference = {
      "request_id": "req-2",
      "text": "{}",
      "IS_VALID": True,
    }

    self.assertTrue(plugin.filter_valid_inference(inference))
    self.assertEqual(inference["REQUEST_ID"], "req-2")

  def test_filter_valid_inference_accepts_nested_additional_request_id(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-3": {"status": "pending"}}  # pylint: disable=protected-access
    inference = {
      "ADDITIONAL": {"REQUEST_ID": "req-3"},
      "text": "{}",
      "IS_VALID": True,
    }

    self.assertTrue(plugin.filter_valid_inference(inference))
    self.assertEqual(inference["REQUEST_ID"], "req-3")

  def test_generic_filter_maps_missing_id_to_single_pending_request(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-4": {"status": "pending"}}  # pylint: disable=protected-access
    inference = {
      "text": "{}",
      "IS_VALID": True,
    }

    self.assertTrue(plugin.filter_valid_inference(inference))
    self.assertEqual(inference["REQUEST_ID"], "req-4")

  def test_filter_valid_inference_rejects_missing_id_when_ambiguous(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {  # pylint: disable=protected-access
      "req-5": {"status": "pending"},
      "req-6": {"status": "pending"},
    }
    inference = {
      "text": "{}",
      "IS_VALID": True,
    }

    self.assertFalse(plugin.filter_valid_inference(inference))
    self.assertNotIn("REQUEST_ID", inference)

  def test_generic_filter_maps_unknown_id_to_single_pending_request(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-7": {"status": "pending"}}  # pylint: disable=protected-access
    inference = {
      "REQUEST_ID": "stale-or-backend-id",
      "text": "{}",
      "IS_VALID": True,
    }

    self.assertTrue(plugin.filter_valid_inference(inference))
    self.assertEqual(inference["REQUEST_ID"], "req-7")

  def test_private_result_cannot_match_an_ordinary_request_after_replacement(self):
    plugin = self._make_plugin(PRIVATE_INFERENCE=False)
    plugin._requests = {"ordinary-pending": {"status": "pending"}}
    marked = {"text": "synthetic private result", "PRIVATE_INFERENCE": True}
    for result in (marked, {**marked, "REQUEST_ID": "stale-private-id"},
                   {**marked, "REQUEST_ID": "ordinary-pending"}):
      self.assertFalse(plugin.filter_valid_inference(result))
    ordinary = {"REQUEST_ID": "unknown-ordinary-id", "text": "ordinary result"}
    self.assertTrue(plugin.filter_valid_inference(ordinary))
    self.assertEqual(ordinary["REQUEST_ID"], "ordinary-pending")

  def test_generic_filter_maps_invalid_text_without_id_when_unambiguous(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-8": {"status": "pending"}}  # pylint: disable=protected-access
    inference = {
      "text": "{\"ok\": true}",
      "IS_VALID": False,
    }

    self.assertTrue(plugin.filter_valid_inference(inference))
    self.assertEqual(inference["REQUEST_ID"], "req-8")

  def test_private_filter_requires_exact_pending_request_id(self):
    plugin = self._make_plugin(PRIVATE_INFERENCE=True)
    plugin._requests = {  # pylint: disable=protected-access
      "req-pending": {"status": "pending"},
      "req-finished": {"status": "completed"},
    }

    rejected = (
      {"text": "{}", "IS_VALID": True},
      {"REQUEST_ID": "unknown", "text": "{}", "IS_VALID": True},
      {"REQUEST_ID": "req-finished", "text": "{}", "IS_VALID": True},
    )
    for inference in rejected:
      with self.subTest(inference=inference):
        self.assertFalse(plugin.filter_valid_inference(inference))

    inference = {"REQUEST_ID": "req-pending", "text": "{}", "IS_VALID": True}
    self.assertTrue(plugin.filter_valid_inference(inference))
    self.assertEqual(inference["REQUEST_ID"], "req-pending")

  def test_filter_valid_inference_fails_single_pending_on_invalid_empty_output(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-9": {"status": "pending"}}  # pylint: disable=protected-access
    failed = {}
    logged = []
    plugin.P = lambda *args, **kwargs: logged.append((args, kwargs))
    plugin._fail_request = lambda request_id, error_message: failed.update({  # pylint: disable=protected-access
      "request_id": request_id,
      "error_message": error_message,
    }) or True
    inference = {
      "REQUEST_ID": "req-9",
      "text": "",
      "raw_model_output": "SENTINEL_MODEL_CONTENT_MUST_NOT_BE_LOGGED",
      "IS_VALID": False,
    }

    self.assertFalse(plugin.filter_valid_inference(inference))
    self.assertEqual(failed["request_id"], "req-9")
    self.assertEqual(failed["error_message"], "Local LLM returned an invalid empty response.")
    self.assertIn("Rejected invalid LLM inference without text output.", repr(logged))
    self.assertNotIn("SENTINEL_MODEL_CONTENT_MUST_NOT_BE_LOGGED", repr(logged))

  def test_filter_valid_inference_ignores_request_id_less_empty_placeholder(self):
    plugin = LLMInferenceApiPlugin()
    plugin._requests = {"req-live": {"status": "pending"}}  # pylint: disable=protected-access
    plugin._fail_request = lambda *_args, **_kwargs: self.fail("placeholder must not fail pending request")
    inference = {
      "text": "",
      "IS_VALID": False,
    }

    self.assertFalse(plugin.filter_valid_inference(inference))
    self.assertEqual(plugin._requests["req-live"]["status"], "pending")  # pylint: disable=protected-access

  def test_filter_valid_inference_ignores_all_empty_full_output_placeholders(self):
    for placeholder in ({}, [], "", "irrelevant-placeholder"):
      with self.subTest(placeholder=placeholder):
        plugin = LLMInferenceApiPlugin()
        plugin._requests = {"req-live": {"status": "pending"}}  # pylint: disable=protected-access
        plugin._fail_request = lambda *_args, **_kwargs: self.fail("placeholder must not fail pending request")
        inference = {
          "text": "",
          "FULL_OUTPUT": placeholder,
          "IS_VALID": False,
        }

        self.assertFalse(plugin.filter_valid_inference(inference))
        self.assertEqual(plugin._requests["req-live"]["status"], "pending")  # pylint: disable=protected-access

  def test_filter_valid_inference_ignores_whitespace_only_content(self):
    for inference in (
      {"text": "   ", "IS_VALID": False},
      {
        "text": "",
        "FULL_OUTPUT": {"choices": [{"message": {"content": "\n\t"}}]},
        "IS_VALID": False,
      },
    ):
      with self.subTest(inference=inference):
        plugin = LLMInferenceApiPlugin()
        plugin._requests = {"req-live": {"status": "pending"}}  # pylint: disable=protected-access
        plugin._fail_request = lambda *_args, **_kwargs: self.fail("placeholder must not fail pending request")

        self.assertFalse(plugin.filter_valid_inference(inference))
        self.assertEqual(plugin._requests["req-live"]["status"], "pending")  # pylint: disable=protected-access

  def test_handle_inference_preserves_requested_model_when_backend_omits_model_name(self):
    plugin = self._make_plugin()
    plugin._requests = {  # pylint: disable=protected-access
      "req-9": {
        "status": plugin.STATUS_PENDING,
        "parameters": {"model": "public-model-alias"},
        "metadata": {},
      },
    }
    plugin._metrics = {"requests_completed": 0}  # pylint: disable=protected-access
    plugin.time = lambda: 10.0
    plugin._decrement_active_requests = lambda: None  # pylint: disable=protected-access
    plugin._annotate_result_with_node_roles = lambda result_payload, request_data: result_payload  # pylint: disable=protected-access

    plugin.handle_single_inference(
      {
        "REQUEST_ID": "req-9",
        "text": "done",
        "FULL_OUTPUT": None,
      },
      model_name=None,
    )

    self.assertEqual(plugin._requests["req-9"]["result"]["MODEL_NAME"], "public-model-alias")


if __name__ == "__main__":
  unittest.main()
