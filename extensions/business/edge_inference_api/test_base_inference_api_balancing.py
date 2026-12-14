import json
import hashlib
import unittest

from collections import deque
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[3]
_SELECTOR_ABSENT = object()


class _FakeRandomModule:
  @staticmethod
  def randint(high):
    return 0


class _FakeNumpyModule:
  random = _FakeRandomModule()


class _FakeBasePlugin:
  CONFIG = {"VALIDATION_RULES": {}}

  def __init__(self, **kwargs):
    self.cfg_ai_engine = kwargs.get("AI_ENGINE", "fake-engine")
    self.cfg_private_inference = kwargs.get("PRIVATE_INFERENCE", False)
    self.cfg_startup_ai_engine_params = kwargs.get("STARTUP_AI_ENGINE_PARAMS", {})
    self.cfg_request_timeout = kwargs.get("REQUEST_TIMEOUT", 600)
    self.cfg_request_ttl_seconds = kwargs.get("REQUEST_TTL_SECONDS", 7200)
    self.cfg_persistence_enabled = kwargs.get("PERSISTENCE_ENABLED", True)
    self.cfg_public_request_tracking_enabled = kwargs.get("PUBLIC_REQUEST_TRACKING_ENABLED", True)
    self.cfg_predefined_auth_token_sha256 = kwargs.get("PREDEFINED_AUTH_TOKEN_SHA256", [])
    self.cfg_local_auth_required = kwargs.get("LOCAL_AUTH_REQUIRED", False)
    self.cfg_allow_anonymous_access = kwargs.get("ALLOW_ANONYMOUS_ACCESS", True)
    self.cfg_auth_token_env = kwargs.get("AUTH_TOKEN_ENV", "INFERENCE_API_TOKEN")
    self.cfg_predefined_auth_tokens = kwargs.get("PREDEFINED_AUTH_TOKENS", [])
    self.cfg_debug_logging_enabled = kwargs.get("DEBUG_LOGGING_ENABLED", True)
    self.cfg_response_format = kwargs.get("RESPONSE_FORMAT", "JSON")
    self.cfg_rate_limit_per_minute = kwargs.get("RATE_LIMIT_PER_MINUTE", 5)
    self.cfg_log_requests_status_every_seconds = kwargs.get("LOG_REQUESTS_STATUS_EVERY_SECONDS", 5)
    self.cfg_request_balancing_enabled = kwargs.get("REQUEST_BALANCING_ENABLED", True)
    self.cfg_request_balancing_group = kwargs.get("REQUEST_BALANCING_GROUP", "test-group")
    self.cfg_request_balancing_capacity = kwargs.get("REQUEST_BALANCING_CAPACITY", 1)
    self.cfg_request_balancing_pending_limit = kwargs.get("REQUEST_BALANCING_PENDING_LIMIT", 8)
    self.cfg_request_balancing_announce_period = kwargs.get("REQUEST_BALANCING_ANNOUNCE_PERIOD", 60)
    self.cfg_request_balancing_capacity_refresh_period = kwargs.get(
      "REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD", 300
    )
    self.cfg_request_balancing_capacity_refresh_jitter_seconds = kwargs.get(
      "REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS", 120
    )
    self.cfg_request_balancing_capacity_debounce_seconds = kwargs.get(
      "REQUEST_BALANCING_CAPACITY_DEBOUNCE_SECONDS", 10
    )
    self.cfg_request_balancing_peer_stale_seconds = kwargs.get("REQUEST_BALANCING_PEER_STALE_SECONDS", 600)
    self.cfg_request_balancing_mailbox_poll_period = kwargs.get("REQUEST_BALANCING_MAILBOX_POLL_PERIOD", 1)
    self.cfg_request_balancing_capacity_cstore_timeout = kwargs.get(
      "REQUEST_BALANCING_CAPACITY_CSTORE_TIMEOUT", 2
    )
    self.cfg_request_balancing_capacity_cstore_max_retries = kwargs.get(
      "REQUEST_BALANCING_CAPACITY_CSTORE_MAX_RETRIES", 0
    )
    self.cfg_request_balancing_capacity_warn_period = kwargs.get(
      "REQUEST_BALANCING_CAPACITY_WARN_PERIOD", 60
    )
    self.cfg_request_balancing_max_cstore_bytes = kwargs.get("REQUEST_BALANCING_MAX_CSTORE_BYTES", 512 * 1024)
    self.cfg_request_balancing_request_ttl_seconds = kwargs.get("REQUEST_BALANCING_REQUEST_TTL_SECONDS", None)
    self.cfg_request_balancing_result_ttl_seconds = kwargs.get("REQUEST_BALANCING_RESULT_TTL_SECONDS", None)
    self.cfg_tunnel_engine_enabled = False
    self.cfg_is_loopback_plugin = True
    self.cfg_api_summary = "test"
    self._stream_id = kwargs.get("STREAM_ID", "stream-a")
    self._signature = kwargs.get("SIGNATURE", "BASE_INFERENCE_API")
    self._instance_id = kwargs.get("INSTANCE_ID", "inst-a")
    self._eeid = kwargs.get("EE_ID", "node-alias-a")
    self.ee_addr = kwargs.get("EE_ADDR", "node-a")
    self.bc = SimpleNamespace(
      eth_address=kwargs.get("ETH_ADDRESS", "0xeth-a"),
      get_evm_network=lambda: kwargs.get("EVM_NETWORK", "devnet"),
    )
    self._endpoints = {}
    self._now = kwargs.get("NOW", 1000.0)
    self._uuid_counter = 0
    self.chainstore_hset_calls = []
    self.chainstore_hset_result = kwargs.get("CHAINSTORE_HSET_RESULT", True)
    self.chainstore_hgetall_values = {}
    self.payloads = []
    self.logs = []
    self.log = SimpleNamespace(
      compress_text=self._compress_text,
      decompress_text=self._decompress_text,
    )
    self.os_environ = {}

  @staticmethod
  def endpoint(method="get", require_token=False, streaming_type=None, chunk_size=1024 * 1024):  # pylint: disable=unused-argument
    def decorator(func):
      return func
    return decorator

  def on_init(self):
    return

  def P(self, *args, **kwargs):
    self.logs.append((args, kwargs))
    return

  def Pd(self, *_args, **_kwargs):
    return

  def uuid(self):
    self._uuid_counter += 1
    return f"req-{self._uuid_counter}"

  def time(self):
    return self._now

  def json_dumps(self, data, indent=None, **kwargs):
    return json.dumps(data, indent=indent, **kwargs)

  def json_loads(self, data):
    return json.loads(data)

  @staticmethod
  def get_hash(str_data, length=None, algorithm='md5'):
    import hashlib
    if algorithm == 'sha256':
      value = hashlib.sha256(str_data.encode("utf-8")).hexdigest()
    elif algorithm == 'md5':
      value = hashlib.md5(str_data.encode("utf-8")).hexdigest()
    else:
      raise NotImplementedError(f"Unsupported hash algorithm in test fake: {algorithm}")
    return value[:length] if length is not None else value

  @property
  def np(self):
    return _FakeNumpyModule()

  @property
  def deque(self):
    return deque

  def get_signature(self):
    return self._signature

  def get_stream_id(self):
    return self._stream_id

  def get_instance_id(self):
    return self._instance_id

  @property
  def eeid(self):
    return self._eeid

  def get_status(self):
    return "ok"

  def get_alive_time(self):
    return 1.0

  def load_persistence_data(self):
    return

  def cacheapi_load_pickle(self, *args, **kwargs):  # pylint: disable=unused-argument
    return None

  def cacheapi_save_pickle(self, *args, **kwargs):  # pylint: disable=unused-argument
    return None

  def maybe_refresh_metrics(self):
    return

  def cleanup_expired_requests(self):
    return

  def maybe_save_persistence_data(self):
    return

  def dataapi_struct_datas(self, *args, **kwargs):  # pylint: disable=unused-argument
    return []

  def dataapi_struct_data_inferences(self):
    return []

  def dataapi_struct_datas_inferences(self):
    return {}

  def create_postponed_request(self, solver_method=None, method_kwargs=None):
    return {
      "postponed": True,
      "solver_method": solver_method,
      "method_kwargs": method_kwargs or {},
    }

  def authorize_request(self, _authorization):
    return "anonymous"

  def enforce_rate_limit(self, _subject):
    return

  def add_payload_by_fields(self, **kwargs):
    self.payloads.append(kwargs)
    return

  def chainstore_hset(self, **kwargs):
    self.chainstore_hset_calls.append(kwargs)
    hkey = kwargs["hkey"]
    key = kwargs["key"]
    value = kwargs["value"]
    self.chainstore_hgetall_values.setdefault(hkey, {})
    self.chainstore_hgetall_values[hkey][key] = value
    return self.chainstore_hset_result

  def chainstore_hgetall(self, hkey, **kwargs):  # pylint: disable=unused-argument
    return self.chainstore_hgetall_values.get(hkey, {})

  @staticmethod
  def _compress_text(text):
    import base64
    import zlib
    return base64.b64encode(zlib.compress(text.encode("utf-8"), level=9)).decode("utf-8")

  @staticmethod
  def _decompress_text(text):
    import base64
    import zlib
    return zlib.decompress(base64.b64decode(text.encode("utf-8"))).decode("utf-8")


class _FakeBaseAgentMixin:
  def filter_valid_inference(self, inference):  # pylint: disable=unused-argument
    return True


class _FakeNumpyScalar:
  def __init__(self, value):
    self._value = value

  def item(self):
    return self._value


def _load_plugin_class():
  source_path = ROOT / "extensions" / "business" / "edge_inference_api" / "base_inference_api.py"
  source = source_path.read_text(encoding="utf-8")
  source = source.replace(
    "from naeural_core.business.default.web_app.fast_api_web_app import FastApiWebAppPlugin as BasePlugin\n",
    "",
  )
  source = source.replace(
    "from extensions.business.mixins.base_agent_mixin import _BaseAgentMixin, BASE_AGENT_MIXIN_CONFIG\n",
    "",
  )
  namespace = {
    "BasePlugin": _FakeBasePlugin,
    "_BaseAgentMixin": _FakeBaseAgentMixin,
    "BASE_AGENT_MIXIN_CONFIG": {},
    "__name__": "loaded_base_inference_api",
  }
  exec(compile(source, str(source_path), "exec"), namespace)  # noqa: S102
  return namespace["BaseInferenceApiPlugin"]


BaseInferenceApiPlugin = _load_plugin_class()
INTERNAL_DELEGATION = BaseInferenceApiPlugin._poll_delegated_requests.__globals__["_INTERNAL_DELEGATION"]


class BaseInferenceApiBalancingTests(unittest.TestCase):
  def test_generic_defaults_preserve_legacy_access_persistence_and_tracking(self):
    plugin = self._make_plugin()

    self.assertTrue(plugin.check_allow_all_requests())
    self.assertEqual(plugin.authorize_request(None), "anonymous")
    self.assertTrue(plugin.cfg_persistence_enabled)
    self.assertTrue(plugin.cfg_public_request_tracking_enabled)

    plugin.cfg_tunnel_engine_enabled = True
    plugin.cfg_predefined_auth_tokens = ["legacy-token"]
    self.assertEqual(plugin.authorize_request("Bearer legacy-token"), "legacy-token")

  def _make_private_plugin(self, instance_id="local-model-api", private_inference=True):
    token = "private-test-token"
    plugin = self._make_plugin(
      AI_ENGINE="llama_cpp_gguf",
      INSTANCE_ID=instance_id,
      LOCAL_AUTH_REQUIRED=True,
      ALLOW_ANONYMOUS_ACCESS=False,
      AUTH_TOKEN_ENV=None,
      PREDEFINED_AUTH_TOKENS=[],
      PREDEFINED_AUTH_TOKEN_SHA256=[hashlib.sha256(token.encode("utf-8")).hexdigest()],
      PUBLIC_REQUEST_TRACKING_ENABLED=False,
      PERSISTENCE_ENABLED=False,
      DEBUG_LOGGING_ENABLED=False,
      REQUEST_BALANCING_ENABLED=False,
      REQUEST_TIMEOUT=90,
      REQUEST_TTL_SECONDS=30,
      RATE_LIMIT_PER_MINUTE=5,
      RESPONSE_FORMAT="RAW",
      STARTUP_AI_ENGINE_PARAMS={
        "REDACT_CONTENT_LOGS": True,
        "VERBOSE_MODEL_LOGS": False,
      },
      **({"PRIVATE_INFERENCE": private_inference} if private_inference is not _SELECTOR_ABSENT else {}),
    )
    plugin.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True
    plugin.PRIVATE_INFERENCE_EXACT_RESULT_IDS = True
    plugin.get_serving_process_given_ai_engine = lambda handle: handle
    plugin.global_shmem = {
      "serving_manager": SimpleNamespace(
        is_covered_by=lambda handle: None,
        get_server_config=lambda handle, local: dict(plugin.cfg_startup_ai_engine_params) if local else None,
        get_server_capability=lambda _handle, capability: (
          1 if capability == "PRIVATE_SERVING_FAILURE_REDACTION" else None
        ),
      ),
    }
    plugin._serving_ready = lambda: True  # pylint: disable=protected-access
    return plugin

  def test_private_profile_requires_every_fail_closed_control_and_core_marker(self):
    plugin = self._make_private_plugin()
    token = "private-test-token"
    self.assertTrue(plugin._private_inference_target())  # pylint: disable=protected-access
    self.assertEqual(plugin.health(), {
      "serving_ready": True,
      "private_inference_profile": 1,
    })
    self.assertEqual(
      plugin.authorize_request(f"Bearer {token}"),
      f"token:{hashlib.sha256(token.encode('utf-8')).hexdigest()[:16]}",
    )
    with self.assertRaises(PermissionError):
      plugin.authorize_request("Bearer wrong-token")
    self.assertEqual(plugin.status(), {"error": "Not found.", "status_code": 404})
    self.assertEqual(plugin.metrics(), {"error": "Not found.", "status_code": 404})
    self.assertEqual(plugin.request_status("req-secret"), {"error": "Not found.", "status_code": 404})

    plugin.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = False
    self.assertFalse(plugin._private_inference_target())  # pylint: disable=protected-access
    self.assertEqual(plugin.health()["private_inference_profile"], 0)
    plugin.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True
    plugin.global_shmem["serving_manager"].get_server_capability = lambda *_args: None
    self.assertFalse(plugin._private_inference_target())  # pylint: disable=protected-access
    plugin.global_shmem["serving_manager"].get_server_capability = lambda *_args: 0
    self.assertFalse(plugin._private_inference_target())  # pylint: disable=protected-access
    plugin.global_shmem["serving_manager"].get_server_capability = lambda *_args: 2
    self.assertFalse(plugin._private_inference_target())  # pylint: disable=protected-access
    plugin.cfg_startup_ai_engine_params = {
      "REDACT_CONTENT_LOGS": False,
      "VERBOSE_MODEL_LOGS": False,
    }
    self.assertFalse(plugin._private_inference_target())  # pylint: disable=protected-access

  def test_generic_private_health_and_admission_require_strict_opt_in_and_new_core(self):
    for instance_id in ("local-model-api", "second-model-api"):
      for selection in (_SELECTOR_ABSENT, False, True, 0, 1, None, "true", {"enabled": True}):
        with self.subTest(instance_id=instance_id, selection=selection):
          plugin = self._make_private_plugin(instance_id, selection)
          private = selection is not _SELECTOR_ABSENT and selection is not False
          self.assertIs(plugin._is_private_inference(), private)
          if not private:
            self.assertEqual(plugin.health()["instance_id"], instance_id)
            self.assertNotIn("private_inference_profile", plugin.health())
            continue
          del plugin.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS  # Older Core lacks the generic capability.
          self.assertEqual(plugin.health(), {"serving_ready": True, "private_inference_profile": 0})
          self.assertEqual(plugin.predict(authorization="Bearer private-test-token")["status_code"], 503)
          for capability in (False, 1, True):
            plugin.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = capability
            ready = capability is True and selection is True
            health = plugin.health()
            self.assertEqual(health, {"serving_ready": True, "private_inference_profile": int(ready)})
            self.assertIs(type(health["private_inference_profile"]), int)
            if not ready:
              response = plugin.predict(authorization="Bearer private-test-token")
              self.assertEqual(response["status_code"], 503)
              self.assertFalse(plugin._requests)
              self.assertFalse(plugin.payloads)

  def test_private_data_controls_survive_an_unsafe_configuration_edit(self):
    plugin = self._make_private_plugin("local-model-api", True)
    plugin.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True
    plugin.cfg_persistence_enabled = True
    plugin.cfg_public_request_tracking_enabled = True
    plugin.cfg_request_balancing_enabled = True
    plugin.cfg_request_ttl_seconds = 600
    plugin.cacheapi_save_pickle = lambda *_args, **_kwargs: self.fail("private history must not be persisted")
    plugin._requests["retained"] = {"finished_at": plugin.time() - 31, "result": "synthetic-private-content"}

    self.assertFalse(plugin._is_balancing_enabled())
    self.assertEqual(plugin.predict()["status_code"], 503)
    self.assertEqual(plugin.status()["status_code"], 404)
    self.assertEqual(plugin.metrics()["status_code"], 404)
    self.assertEqual(plugin.request_status("retained")["status_code"], 404)
    plugin.maybe_save_persistence_data(force=True)
    plugin.cleanup_expired_requests()
    self.assertFalse(plugin._requests)

  def test_private_admission_requires_safe_effective_settings_and_a_resolved_worker(self):
    plugin = self._make_private_plugin()
    manager = plugin.global_shmem["serving_manager"]
    for settings in (None, {}, {"REDACT_CONTENT_LOGS": True},
                     {"REDACT_CONTENT_LOGS": False, "VERBOSE_MODEL_LOGS": False},
                     {"REDACT_CONTENT_LOGS": True, "VERBOSE_MODEL_LOGS": True}):
      with self.subTest(settings=settings):
        manager.get_server_config = lambda *args, **kwargs: settings
        self.assertEqual(plugin.health()["private_inference_profile"], 0)
        self.assertEqual(plugin.predict(authorization="Bearer private-test-token")["status_code"], 503)
    self.assertFalse(plugin._requests)
    self.assertFalse(plugin.payloads)
    manager.get_server_config = lambda *args, **kwargs: plugin.cfg_startup_ai_engine_params
    for handle in (None, "", ("model", None), ("model", " ")):
      with self.subTest(handle=handle):
        plugin.get_serving_process_given_ai_engine = lambda _: handle
        self.assertEqual(plugin.health()["private_inference_profile"], 0)

  def test_private_dispatch_rechecks_the_exact_worker_after_admission(self):
    from extensions.business.edge_inference_api.test_llm_inference_api import LLMInferenceApiPlugin

    for swapped, covered_by in ((False, None), (True, None), (False, "PHYSICAL_WORKER")):
      with self.subTest(swapped=swapped, covered_by=covered_by):
        plugin = self._make_private_plugin()
        plugin.cfg_startup_ai_engine_params["MODEL_INSTANCE_ID"] = "worker"
        build = LLMInferenceApiPlugin.compute_payload_kwargs_from_predict_params
        plugin.compute_payload_kwargs_from_predict_params = build.__get__(plugin)
        reads = []

        def config(handle, local=False):
          reads.append((handle, local))
          return {} if swapped and len(reads) > 1 else plugin.cfg_startup_ai_engine_params

        manager = plugin.global_shmem["serving_manager"]
        manager.is_covered_by = lambda handle: covered_by
        manager.get_server_config = config
        result = plugin.predict(authorization="Bearer private-test-token", TARGET_SERVING_NAME="OTHER")
        self.assertEqual(reads, [(covered_by or ("llama_cpp_gguf", "worker"), True)] * 2)
        if swapped:
          self.assertEqual(result["status"], plugin.STATUS_FAILED)
          self.assertEqual(plugin._metrics["requests_active"], 0)
          self.assertFalse(plugin.payloads)
        else:
          target = plugin.payloads[0]["JEEVES_CONTENT"]["TARGET_SERVING_NAME"]
          self.assertEqual(target, covered_by or "LLAMA_CPP_GGUF_WORKER")

  def test_private_validation_errors_do_not_echo_submitted_values(self):
    marker = "PRIVATE_VALIDATION_SENTINEL"
    for private in (True, False):
      plugin = self._make_private_plugin(private_inference=private)
      plugin.check_predict_params = lambda **kwargs: marker
      response = plugin.predict(authorization="Bearer private-test-token")
      self.assertEqual(marker in response["error"], not private)
      self.assertNotIn(marker, repr(plugin.logs))
      self.assertFalse(plugin._requests)

    def malformed(**kwargs):
      raise TypeError(marker)

    plugin = self._make_private_plugin()
    plugin.check_predict_params = malformed
    self.assertNotIn(marker, repr(plugin.predict(authorization="Bearer private-test-token")))
    self.assertFalse(plugin._requests)

  def test_private_deadline_precedes_first_late_batch_and_bounds_retention(self):
    from extensions.business.edge_inference_api.test_llm_inference_api import LLMInferenceApiPlugin

    for override, age in ((-1, 91), (99999, 121), ("invalid", 91), (1, 89), (0, 95)):
      with self.subTest(override=override, age=age):
        plugin = self._make_private_plugin()
        plugin.maybe_refresh_metrics = lambda: None
        result = plugin.predict(authorization="Bearer private-test-token", timeout=override, TIMEOUT=override)
        rid = result["method_kwargs"]["request_id"]
        row = plugin._requests[rid]
        self.assertEqual(row["timeout"], 90)
        self.assertFalse({"timeout", "TIMEOUT"} & row["parameters"].keys())
        plugin.build_completion_response = LLMInferenceApiPlugin.build_completion_response.__get__(plugin)
        plugin.handle_inferences = lambda **kwargs: LLMInferenceApiPlugin.handle_single_inference(
          plugin, {"REQUEST_ID": rid, "text": "test"},
        )
        plugin.dataapi_struct_datas_inferences = lambda: {} if override == 0 else {"model": [{"REQUEST_ID": rid}]}
        plugin._now += age
        plugin.process()
        self.assertEqual(row["status"], plugin.STATUS_COMPLETED if age < 90 else plugin.STATUS_TIMEOUT)
        self.assertEqual(plugin._metrics["requests_timeout"], int(age > 90))
        self.assertEqual(rid in plugin._requests, age < 120)
        plugin._now += 31
        plugin.process()
        self.assertNotIn(rid, plugin._requests)
        self.assertNotIn(rid, plugin._request_last_log_time)
    generic = self._make_plugin()
    self.assertEqual(generic.register_request("test", {}, timeout=17)[1]["timeout"], 17)

  def test_private_deadline_includes_preparing_the_stored_completion(self):
    from extensions.business.edge_inference_api.test_llm_inference_api import LLMInferenceApiPlugin

    for private in (True, False):
      with self.subTest(private=private):
        plugin = self._make_private_plugin() if private else self._make_plugin(
          REQUEST_TIMEOUT=90, PERSISTENCE_ENABLED=False, REQUEST_BALANCING_ENABLED=False,
        )
        first_id, first = plugin.register_request("test", {})
        second_id, second = plugin.register_request("test", {})
        deadline = first["created_at"] + 90
        # Keep a third request pending to detect an extra active-count decrement.
        plugin._now += 1
        plugin.register_request("test", {})
        plugin.maybe_refresh_metrics = lambda: None
        plugin.build_completion_response = LLMInferenceApiPlugin.build_completion_response.__get__(plugin)
        annotate = plugin._annotate_result_with_node_roles

        def annotate_with_delay(result_payload, request_data):
          # Simulate work on the final wire payload, after the chat response builder.
          if "TEXT_RESPONSE" in result_payload and "object" not in result_payload:
            plugin._now += 0.125
          return annotate(result_payload=result_payload, request_data=request_data)

        def handle(inferences, data):
          # Drive the LLM handler through the Base API's batch loop.
          for inference in inferences:
            LLMInferenceApiPlugin.handle_single_inference(plugin, inference)

        plugin._annotate_result_with_node_roles = annotate_with_delay
        plugin.handle_inferences = handle
        plugin.dataapi_struct_datas_inferences = lambda: {"model": [
          {"REQUEST_ID": first_id, "text": "first"},
          {"REQUEST_ID": second_id, "text": "second"},
        ]}
        plugin._now = deadline - 0.125
        plugin.process()

        self.assertEqual(first["status"], plugin.STATUS_COMPLETED)
        self.assertEqual(first["result"]["TEXT_RESPONSE"], "first")
        self.assertEqual(second["status"], plugin.STATUS_TIMEOUT if private else plugin.STATUS_COMPLETED)
        second_result = plugin.solve_postponed_request(second_id)
        if private:
          self.assertEqual(first["finished_at"], deadline)
          self.assertEqual(second["finished_at"], deadline)
          self.assertEqual(second_result["error"], "Request timed out after 90 seconds.")
          self.assertEqual(second_result["timeout"], 90)
          self.assertNotIn("TEXT_RESPONSE", second_result)
          self.assertNotIn("FULL_OUTPUT", second_result)
        else:
          self.assertEqual(second_result["TEXT_RESPONSE"], "second")

        # Both repeated deliveries must leave their terminal results and counters intact.
        plugin.dataapi_struct_datas_inferences = lambda: {"model": [
          {"REQUEST_ID": first_id, "text": "replacement"},
          {"REQUEST_ID": second_id, "text": "replacement"},
        ]}
        plugin.process()
        self.assertEqual(plugin.solve_postponed_request(first_id)["TEXT_RESPONSE"], "first")
        self.assertIs(plugin.solve_postponed_request(second_id), second_result)
        self.assertEqual(plugin._metrics["requests_completed"], 1 if private else 2)
        self.assertEqual(plugin._metrics["requests_timeout"], int(private))
        self.assertEqual(plugin._metrics["requests_failed"], 0)
        self.assertEqual(plugin._metrics["requests_active"], 1)

  def test_private_deadline_precedes_invalid_empty_result_failure(self):
    from extensions.business.edge_inference_api.test_llm_inference_api import LLMInferenceApiPlugin

    for private, age in ((True, 90), (True, 90.125), (False, 90.125)):
      with self.subTest(private=private, age=age):
        plugin = self._make_private_plugin() if private else self._make_plugin(REQUEST_TIMEOUT=90)
        request_id, request = plugin.register_request("test", {})
        plugin._extract_request_id_from_inference = LLMInferenceApiPlugin._extract_request_id_from_inference.__get__(plugin)
        handle_invalid = LLMInferenceApiPlugin._fail_invalid_empty_inference.__get__(plugin)
        plugin._now += age
        # The result can age past the limit after the batch-level timeout sweep.
        handle_invalid({"REQUEST_ID": request_id, "text": "", "IS_VALID": False})
        timed_out = private and age > 90
        self.assertEqual(request["status"], plugin.STATUS_TIMEOUT if timed_out else plugin.STATUS_FAILED)
        result = plugin.solve_postponed_request(request_id)
        self.assertEqual(result["error"], (
          "Request timed out after 90 seconds."
          if timed_out else "Local LLM returned an invalid empty response."
        ))
        handle_invalid({"REQUEST_ID": request_id, "text": "", "IS_VALID": False})
        self.assertIs(plugin.solve_postponed_request(request_id), result)
        self.assertEqual(plugin._metrics["requests_timeout"], int(timed_out))
        self.assertEqual(plugin._metrics["requests_failed"], int(not timed_out))
        self.assertEqual(plugin._metrics["requests_active"], 0)

  def test_private_profile_reads_the_effective_single_engine_serving_block(self):
    token_hash = hashlib.sha256(b"private-test-token").hexdigest()
    common = {
      "INSTANCE_ID": "local-model-api",
      "PRIVATE_INFERENCE": True,
      "LOCAL_AUTH_REQUIRED": True,
      "ALLOW_ANONYMOUS_ACCESS": False,
      "AUTH_TOKEN_ENV": None,
      "PREDEFINED_AUTH_TOKENS": [],
      "PREDEFINED_AUTH_TOKEN_SHA256": [token_hash],
      "PUBLIC_REQUEST_TRACKING_ENABLED": False,
      "PERSISTENCE_ENABLED": False,
      "DEBUG_LOGGING_ENABLED": False,
      "REQUEST_BALANCING_ENABLED": False,
      "REQUEST_TIMEOUT": 90,
      "REQUEST_TTL_SECONDS": 30,
      "RATE_LIMIT_PER_MINUTE": 5,
      "RESPONSE_FORMAT": "RAW",
    }
    keyed = self._make_plugin(
      **common,
      AI_ENGINE="LLAMA_CPP_GGUF",
      STARTUP_AI_ENGINE_PARAMS={
        "llama_cpp_gguf": {
          "REDACT_CONTENT_LOGS": True,
          "VERBOSE_MODEL_LOGS": False,
        },
      },
    )
    keyed.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True
    keyed.PRIVATE_INFERENCE_EXACT_RESULT_IDS = True
    keyed._private_serving_target = lambda: "LLAMA_CPP_GGUF"  # pylint: disable=protected-access
    self.assertTrue(keyed._private_inference_target())  # pylint: disable=protected-access

    multiple = self._make_plugin(
      **common,
      AI_ENGINE=["llama_cpp_gguf", "llama_cpp_small"],
      STARTUP_AI_ENGINE_PARAMS={
        "llama_cpp_gguf": {
          "REDACT_CONTENT_LOGS": True,
          "VERBOSE_MODEL_LOGS": False,
        },
        "llama_cpp_small": {
          "REDACT_CONTENT_LOGS": True,
          "VERBOSE_MODEL_LOGS": False,
        },
      },
    )
    multiple.PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True
    multiple.PRIVATE_INFERENCE_EXACT_RESULT_IDS = True
    multiple._private_serving_target = lambda: "LLAMA_CPP_GGUF"  # pylint: disable=protected-access
    self.assertFalse(multiple._private_inference_target())  # pylint: disable=protected-access

  def test_external_requests_reject_reserved_routing_arguments(self):
    for private in (False, True):
      plugin = self._make_private_plugin(private_inference=private)
      for reserved in ("_force_local_execution", "_delegated_execution", "_delegation_context"):
        with self.subTest(private=private, reserved=reserved):
          response = plugin._predict_entrypoint(  # pylint: disable=protected-access
            authorization=None,
            async_request=False,
            **{reserved: True},
          )
          self.assertEqual(response, {"error": "Reserved request parameters.", "status_code": 400})

  def test_private_async_endpoint_is_hidden_before_request_id_admission(self):
    plugin = self._make_private_plugin()
    sentinel = "PRIVATE-REQUEST-ID-SENTINEL"

    response = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=f"Bearer {sentinel}",
      async_request=True,
      request_id=sentinel,
    )

    self.assertEqual(response, {"error": "Not found.", "status_code": 404})
    self.assertEqual(plugin._requests, {})  # pylint: disable=protected-access
    self.assertNotIn(sentinel, repr(plugin.logs))

  def test_persistence_off_never_reads_or_writes_cache(self):
    plugin = BaseInferenceApiPlugin(PERSISTENCE_ENABLED=False)
    plugin.cacheapi_load_pickle = lambda: self.fail("persistence read must stay disabled")
    plugin.cacheapi_save_pickle = lambda *_args, **_kwargs: self.fail("persistence write must stay disabled")

    plugin.on_init()
    self.assertIsNone(plugin.maybe_save_persistence_data(force=True))

  def test_private_process_never_persists_request_content(self):
    plugin = self._make_private_plugin()
    sentinel = "PRIVATE-CONTENT-MUST-NOT-BE-PERSISTED"
    plugin._requests = {"req-private": {"parameters": {"messages": [sentinel]}}}  # pylint: disable=protected-access
    plugin.cacheapi_save_pickle = lambda *_args, **_kwargs: self.fail("private content persistence is forbidden")
    plugin.maybe_refresh_metrics = lambda: None
    plugin.dataapi_struct_datas = lambda: []
    plugin.dataapi_struct_datas_inferences = lambda: {}
    plugin._handle_structured_inference_batch = lambda **_kwargs: None  # pylint: disable=protected-access
    plugin._publish_capacity_record = lambda: None  # pylint: disable=protected-access
    plugin._reconcile_requests = lambda: None  # pylint: disable=protected-access
    plugin._publish_executor_results = lambda: None  # pylint: disable=protected-access
    plugin._cleanup_balancing_state = lambda: None  # pylint: disable=protected-access
    plugin.cleanup_expired_requests = lambda: None

    plugin.process()

    self.assertIn(sentinel, repr(plugin._requests))  # pylint: disable=protected-access

  def test_private_failure_log_redacts_error_while_generic_log_is_unchanged(self):
    sentinel = "PRIVATE_PROMPT_SENTINEL"
    for private in (True, False):
      with self.subTest(private=private):
        plugin = self._make_private_plugin(private_inference=private)
        request_data = {
          "status": plugin.STATUS_PENDING,
          "error": sentinel,
        }

        self.assertTrue(plugin.maybe_mark_request_failed("request-a", request_data))
        self.assertEqual(sentinel in repr(plugin.logs), not private)
        self.assertEqual(request_data["finished_at"], plugin.time())

  def test_private_dispatch_log_excludes_payload_while_generic_log_is_unchanged(self):
    sentinel = "PRIVATE_MESSAGE_SENTINEL"
    for private in (True, False):
      with self.subTest(private=private):
        plugin = self._make_private_plugin(private_inference=private)
        plugin.Pd = lambda *args, **kwargs: plugin.logs.append((args, kwargs))
        request_data = {
          "parameters": {"messages": [{"content": sentinel}]},
          "metadata": {},
        }

        self.assertTrue(plugin._dispatch_local_request("request-a", request_data))  # pylint: disable=protected-access
        self.assertEqual(sentinel in repr(plugin.logs), not private)
        self.assertIn(sentinel, repr(plugin.payloads))

  def test_serving_ready_requires_every_configured_model_process(self):
    plugin = self._make_plugin()
    plugin.get_serving_processes = lambda: ["model-a", "model-b"]
    manager = SimpleNamespace(is_avail=lambda process: process == "model-a")
    plugin.global_shmem = {"serving_manager": manager}

    self.assertFalse(plugin._serving_ready())

    manager.is_avail = lambda _process: True
    self.assertTrue(plugin._serving_ready())

  def test_serving_ready_uses_instance_handle_when_startup_params_name_one(self):
    plugin = self._make_plugin()
    plugin.cfg_ai_engine = "llama_cpp_gguf"
    plugin.cfg_startup_ai_engine_params = {"MODEL_INSTANCE_ID": "worker-a", "MODEL_NAME": "org/private"}
    plugin.get_serving_process_given_ai_engine = (
      lambda handle: (handle[0], handle[1]) if isinstance(handle, tuple) else handle
    )
    seen = []
    plugin.global_shmem = {"serving_manager": SimpleNamespace(is_avail=lambda handle: seen.append(handle) or True)}

    self.assertTrue(plugin._serving_ready())
    self.assertEqual(seen, [("llama_cpp_gguf", "worker-a")])

  def test_serving_handles_follow_orchestrator_rules(self):
    plugin = self._make_plugin()
    plugin.get_serving_process_given_ai_engine = lambda handle: handle
    cases = [
      # list AI_ENGINE with a flat block: the orchestrator does not flatten, so no instance id
      (["llama_cpp_gguf"], {"MODEL_INSTANCE_ID": "private-model"}, ["llama_cpp_gguf"]),
      # string AI_ENGINE with the block keyed in upper case: exact lowercase key required, so flat
      ("llama_cpp_gguf", {"LLAMA_CPP_GGUF": {"MODEL_INSTANCE_ID": "private-model"}}, ["llama_cpp_gguf"]),
      # instance id is used verbatim, trailing space included
      ("LLAMA_CPP_GGUF", {"MODEL_INSTANCE_ID": "private-model "}, [("llama_cpp_gguf", "private-model ")]),
      # list AI_ENGINE keyed per engine
      (["llama_cpp_gguf", "cybersec_qwen_4b"], {"llama_cpp_gguf": {"MODEL_INSTANCE_ID": "a"}},
       [("llama_cpp_gguf", "a"), "cybersec_qwen_4b"]),
    ]
    for ai_engine, startup_params, expected in cases:
      with self.subTest(ai_engine=ai_engine, startup_params=startup_params):
        plugin.cfg_ai_engine = ai_engine
        plugin.cfg_startup_ai_engine_params = startup_params
        self.assertEqual(plugin._serving_handles(), expected)

  def _make_plugin(self, **kwargs):
    plugin = BaseInferenceApiPlugin(**kwargs)
    plugin.on_init()
    plugin._endpoints = {
      "predict": SimpleNamespace(__balanced_endpoint__=True),
      "predict_async": SimpleNamespace(__balanced_endpoint__=True),
    }
    return plugin

  def test_process_dispatches_structured_inferences_via_handle_structured_inference_batch(self):
    plugin = self._make_plugin()
    data = {
      0: {"slot": "startup-placeholder"},
      1: {"slot": "completed-request"},
    }
    inferences_by_model = {
      "fake-engine": [
        {"IS_VALID": False, "text": ""},
        {"IS_VALID": True, "REQUEST_ID": "req-live", "text": "MATCH (n) RETURN n"},
      ],
    }
    plugin.dataapi_struct_datas = lambda: data
    plugin.dataapi_struct_datas_inferences = lambda: inferences_by_model
    plugin.maybe_refresh_metrics = lambda: None
    plugin._publish_capacity_record = lambda: None
    plugin._poll_delegated_results = lambda: None
    plugin._poll_delegated_requests = lambda: None
    plugin._schedule_pending_requests = lambda: None
    plugin._retry_same_peer_delegations = lambda: None
    plugin._reconcile_requests = lambda: None
    plugin._publish_executor_results = lambda: None
    plugin._cleanup_balancing_state = lambda: None
    plugin.cleanup_expired_requests = lambda: None
    plugin.maybe_save_persistence_data = lambda: None
    calls = []
    plugin._handle_structured_inference_batch = (  # pylint: disable=protected-access
      lambda inferences_by_model, data=None: calls.append((inferences_by_model, data))
    )

    plugin.process()

    self.assertEqual(calls, [(inferences_by_model, data)])

  def test_capacity_publish_uses_soft_state_cstore_options(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY_CSTORE_TIMEOUT=3,
      REQUEST_BALANCING_CAPACITY_CSTORE_MAX_RETRIES=0,
    )

    capacity_call = plugin.chainstore_hset_calls[0]

    self.assertEqual(capacity_call["hkey"], plugin._capacity_hkey())  # pylint: disable=protected-access
    self.assertEqual(capacity_call["timeout"], 3.0)
    self.assertEqual(capacity_call["max_retries"], 0)
    self.assertNotIn("extra_peers", capacity_call)

  def test_capacity_publish_failure_is_non_fatal_and_rate_limited(self):
    plugin = self._make_plugin(
      CHAINSTORE_HSET_RESULT=False,
      REQUEST_BALANCING_ANNOUNCE_PERIOD=0,
      REQUEST_BALANCING_CAPACITY_WARN_PERIOD=60,
      NOW=100.0,
    )

    self.assertTrue(plugin.logs)
    first_log_count = len(plugin.logs)
    self.assertEqual(plugin._last_capacity_announce, 100.0)  # pylint: disable=protected-access

    plugin._now = 101.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.logs), first_log_count)
    self.assertEqual(plugin._last_capacity_announce, 101.0)  # pylint: disable=protected-access

  def test_capacity_publish_skips_unchanged_record_until_refresh_period(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=900,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=0,
      NOW=100.0,
    )

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)

    plugin._now = 500.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)

    plugin._now = 1000.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["updated_at"], 1000.0)

  def test_failed_unchanged_capacity_refresh_retries_after_announce_period(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_ANNOUNCE_PERIOD=60,
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=300,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=0,
      REQUEST_BALANCING_CAPACITY_WARN_PERIOD=0,
      NOW=100.0,
    )

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)

    plugin.chainstore_hset_result = False
    plugin._now = 400.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)
    self.assertFalse(plugin._last_capacity_publish_ok)  # pylint: disable=protected-access

    plugin._now = 459.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)

    plugin.chainstore_hset_result = True
    plugin._now = 460.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 3)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["updated_at"], 460.0)
    self.assertTrue(plugin._last_capacity_publish_ok)  # pylint: disable=protected-access

  def test_capacity_publish_can_disable_unchanged_refresh(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=0,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=120,
      NOW=100.0,
    )

    plugin._now = 10_000.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)

  def test_capacity_publish_debounces_changed_capacity_snapshot(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY=2,
      REQUEST_BALANCING_CAPACITY_DEBOUNCE_SECONDS=10,
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=900,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=0,
      NOW=100.0,
    )

    plugin._active_execution_slots.add("req-1")  # pylint: disable=protected-access
    plugin._now = 105.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)

    plugin._now = 110.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["capacity_used"], 1)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["capacity_free"], 1)

  def test_full_capacity_transition_publishes_immediately_without_debounce(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY=1,
      REQUEST_BALANCING_CAPACITY_DEBOUNCE_SECONDS=10,
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=900,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=0,
      NOW=100.0,
    )

    plugin._now = 101.0  # pylint: disable=protected-access
    self.assertTrue(plugin._reserve_execution_slot("req-1"))  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["capacity_free"], 0)
    self.assertFalse(plugin.chainstore_hset_calls[-1]["value"]["accepting_requests"])

  def test_failed_first_available_publish_allows_immediate_full_capacity_publish(self):
    plugin = self._make_plugin(
      CHAINSTORE_HSET_RESULT=False,
      REQUEST_BALANCING_CAPACITY=1,
      REQUEST_BALANCING_ANNOUNCE_PERIOD=60,
      REQUEST_BALANCING_CAPACITY_DEBOUNCE_SECONDS=10,
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=900,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=0,
      NOW=100.0,
    )

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)
    self.assertIsNone(plugin._last_capacity_publish_snapshot)  # pylint: disable=protected-access
    self.assertEqual(
      plugin._last_capacity_publish_attempt_snapshot["capacity_free"],  # pylint: disable=protected-access
      1,
    )

    plugin._now = 101.0  # pylint: disable=protected-access
    self.assertTrue(plugin._reserve_execution_slot("req-1"))  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["updated_at"], 101.0)
    self.assertEqual(plugin.chainstore_hset_calls[-1]["value"]["capacity_free"], 0)
    self.assertFalse(plugin.chainstore_hset_calls[-1]["value"]["accepting_requests"])

    plugin._now = 102.0  # pylint: disable=protected-access
    plugin._publish_capacity_record()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 2)

  def test_reserve_release_burst_does_not_republish_non_urgent_capacity(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY=2,
      REQUEST_BALANCING_CAPACITY_DEBOUNCE_SECONDS=10,
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=900,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=0,
      NOW=100.0,
    )

    plugin._now = 101.0  # pylint: disable=protected-access
    self.assertTrue(plugin._reserve_execution_slot("req-1"))  # pylint: disable=protected-access
    plugin._now = 102.0  # pylint: disable=protected-access
    plugin._release_execution_slot("req-1")  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 1)

  def test_capacity_refresh_jitter_is_stable_per_instance(self):
    plugin = self._make_plugin(
      REQUEST_BALANCING_CAPACITY_REFRESH_PERIOD=300,
      REQUEST_BALANCING_CAPACITY_REFRESH_JITTER_SECONDS=120,
    )

    due_seconds = plugin._get_capacity_refresh_due_seconds()  # pylint: disable=protected-access

    self.assertGreaterEqual(due_seconds, 300.0)
    self.assertLessEqual(due_seconds, 420.0)
    self.assertEqual(due_seconds, plugin._get_capacity_refresh_due_seconds())  # pylint: disable=protected-access

  def test_capacity_record_advertises_instance_capabilities(self):
    plugin = self._make_plugin()
    plugin._get_balancing_capabilities = lambda: {"models": ["model-a"]}  # pylint: disable=protected-access

    record = plugin._build_capacity_record_snapshot()  # pylint: disable=protected-access

    self.assertEqual(record["capabilities"], {"models": ["model-a"]})

  def test_select_execution_peer_prefers_highest_capacity_free_and_ignores_stale(self):
    plugin = self._make_plugin()
    plugin.chainstore_hgetall_values[plugin._capacity_hkey()] = {
      "stale-peer": {
        "ee_addr": "peer-stale",
        "balancer_group": plugin._normalize_balancing_group(),
        "signature": plugin.get_signature(),
        "capacity_total": 2,
        "capacity_used": 0,
        "capacity_free": 2,
        "updated_at": plugin.time() - 9999,
      },
      "peer-one": {
        "ee_addr": "peer-one",
        "instance_id": "one",
        "balancer_group": plugin._normalize_balancing_group(),
        "signature": plugin.get_signature(),
        "capacity_total": 2,
        "capacity_used": 1,
        "capacity_free": 1,
        "updated_at": plugin.time(),
      },
      "peer-two": {
        "ee_addr": "peer-two",
        "instance_id": "two",
        "balancer_group": plugin._normalize_balancing_group(),
        "signature": plugin.get_signature(),
        "capacity_total": 3,
        "capacity_used": 1,
        "capacity_free": 2,
        "updated_at": plugin.time(),
      },
    }

    selected = plugin._select_execution_peer()  # pylint: disable=protected-access

    self.assertEqual(selected["ee_addr"], "peer-two")

  def test_select_execution_peer_allows_same_node_different_instance(self):
    plugin = self._make_plugin(INSTANCE_ID="inst-a")
    plugin.chainstore_hgetall_values[plugin._capacity_hkey()] = {
      "same-instance": {
        "ee_addr": plugin.ee_addr,
        "pipeline": plugin.get_stream_id(),
        "signature": plugin.get_signature(),
        "instance_id": plugin.get_instance_id(),
        "balancer_group": plugin._normalize_balancing_group(),
        "capacity_free": 5,
        "updated_at": plugin.time(),
      },
      "same-node-other-instance": {
        "ee_addr": plugin.ee_addr,
        "pipeline": plugin.get_stream_id(),
        "signature": plugin.get_signature(),
        "instance_id": "inst-b",
        "balancer_group": plugin._normalize_balancing_group(),
        "capacity_free": 1,
        "updated_at": plugin.time(),
      },
    }

    selected = plugin._select_execution_peer()  # pylint: disable=protected-access

    self.assertEqual(selected["instance_id"], "inst-b")

  def test_requested_capability_skips_local_and_filters_remote_peers(self):
    plugin = self._make_plugin()
    plugin._can_execute_request = (  # pylint: disable=protected-access
      lambda request_data: request_data["parameters"].get("model") == "model-local"
    )
    plugin._capacity_record_can_execute_request = (  # pylint: disable=protected-access
      lambda record, request_data: request_data["parameters"].get("model")
      in (record.get("capabilities") or {}).get("models", [])
    )
    plugin.chainstore_hgetall_values[plugin._capacity_hkey()] = {
      "wrong-model": {
        "ee_addr": "peer-wrong",
        "instance_id": "wrong",
        "balancer_group": plugin._normalize_balancing_group(),
        "signature": plugin.get_signature(),
        "capacity_free": 5,
        "capabilities": {"models": ["model-other"]},
        "updated_at": plugin.time(),
      },
      "requested-model": {
        "ee_addr": "peer-model-b",
        "instance_id": "model-b",
        "balancer_group": plugin._normalize_balancing_group(),
        "signature": plugin.get_signature(),
        "capacity_free": 1,
        "capabilities": {"models": ["model-b"]},
        "updated_at": plugin.time(),
      },
    }
    request_id, request_data = plugin.register_request(
      subject="anonymous",
      parameters={"model": "model-b"},
    )

    scheduled = plugin._attempt_schedule_request(  # pylint: disable=protected-access
      request_id=request_id,
      request_data=request_data,
      endpoint_name="predict",
    )

    self.assertTrue(scheduled)
    self.assertEqual(request_data["execution_mode"], "delegated")
    self.assertEqual(request_data["delegation_target_addr"], "peer-model-b")

  def test_write_delegated_request_targets_only_executor(self):
    plugin = self._make_plugin()
    request_id, request_data = plugin.register_request(
      subject="anonymous",
      parameters={"timeout": 30},
      metadata={"source": "test"},
    )

    delegation_id, err = plugin._write_delegated_request(  # pylint: disable=protected-access
      request_id=request_id,
      request_data=request_data,
      target_record={
        "ee_addr": "peer-b",
        "instance_id": "inst-b",
      },
      endpoint_name="predict",
    )

    self.assertIsNone(err)
    self.assertEqual(request_data["delegation_id"], delegation_id)
    write_call = plugin.chainstore_hset_calls[-1]
    self.assertEqual(write_call["hkey"], plugin._request_hkey())  # pylint: disable=protected-access
    self.assertEqual(write_call["extra_peers"], ["peer-b"])
    self.assertFalse(write_call["include_default_peers"])
    self.assertFalse(write_call["include_configured_peers"])
    self.assertEqual(write_call["timeout"], 2.0)
    self.assertEqual(write_call["max_retries"], 0)

  def test_write_delegated_request_rejects_unserializable_parameters_cleanly(self):
    plugin = self._make_plugin()
    request_id, request_data = plugin.register_request(
      subject="anonymous",
      parameters={"bad": object()},
      metadata={},
    )

    delegation_id, err = plugin._write_delegated_request(  # pylint: disable=protected-access
      request_id=request_id,
      request_data=request_data,
      target_record={
        "ee_addr": "peer-b",
        "instance_id": "inst-b",
      },
      endpoint_name="predict",
    )

    self.assertIsNone(delegation_id)
    self.assertIn("could not encode delegated request envelope", err)

  def test_predict_entrypoint_queues_when_full_and_no_peer(self):
    plugin = self._make_plugin()
    plugin._active_execution_slots.add("busy")  # pylint: disable=protected-access

    result = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      metadata={"source": "test"},
    )

    self.assertEqual(result["status"], plugin.STATUS_PENDING)
    self.assertEqual(len(plugin._pending_request_ids), 1)  # pylint: disable=protected-access
    request_id = result["request_id"]
    self.assertEqual(plugin._requests[request_id]["queue_state"], "queued")  # pylint: disable=protected-access

  def test_predict_entrypoint_accepts_caller_request_id(self):
    plugin = self._make_plugin()

    result = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      request_id="client-req_1.2:3",
      metadata={"source": "test"},
    )

    self.assertEqual(result["request_id"], "client-req_1.2:3")
    self.assertIn("client-req_1.2:3", plugin._requests)  # pylint: disable=protected-access
    self.assertEqual(plugin.payloads[-1]["REQUEST_ID"], "client-req_1.2:3")
    self.assertNotIn("request_id", plugin._requests["client-req_1.2:3"]["parameters"])  # pylint: disable=protected-access

  def test_predict_async_without_request_id_keeps_generated_id_behavior(self):
    plugin = self._make_plugin()

    result = plugin.predict_async(authorization=None, request_id=None)

    self.assertEqual(result["request_id"], "req-1")
    self.assertIn("req-1", plugin._requests)  # pylint: disable=protected-access

  def test_sync_predict_does_not_treat_request_id_as_tracking_override(self):
    plugin = self._make_plugin()

    plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=False,
      request_id="client-sync-id",
      REQUEST_ID="client-sync-id-upper",
    )

    self.assertIn("req-1", plugin._requests)  # pylint: disable=protected-access
    self.assertNotIn("client-sync-id", plugin._requests)  # pylint: disable=protected-access
    self.assertNotIn("request_id", plugin._requests["req-1"]["parameters"])  # pylint: disable=protected-access
    self.assertNotIn("REQUEST_ID", plugin._requests["req-1"]["parameters"])  # pylint: disable=protected-access
    self.assertEqual(plugin.payloads[-1]["REQUEST_ID"], "req-1")

  def test_predict_entrypoint_accepts_uppercase_request_id_alias(self):
    plugin = self._make_plugin()

    result = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      REQUEST_ID="client-req-2",
    )

    self.assertEqual(result["request_id"], "client-req-2")
    self.assertIn("client-req-2", plugin._requests)  # pylint: disable=protected-access

  def test_predict_entrypoint_rejects_duplicate_caller_request_id(self):
    plugin = self._make_plugin()

    first = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      request_id="client-req-dup",
    )
    second = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      request_id="client-req-dup",
    )

    self.assertEqual(first["request_id"], "client-req-dup")
    self.assertEqual(second["status"], "error")
    self.assertIn("already exists", second["error"])

  def test_predict_entrypoint_rejects_invalid_caller_request_id(self):
    plugin = self._make_plugin()

    result = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      request_id="../bad",
    )

    self.assertEqual(result["status"], "error")
    self.assertIn("unsupported characters", result["error"])
    self.assertNotIn("../bad", plugin._requests)  # pylint: disable=protected-access

  def test_predict_entrypoint_fails_cleanly_when_delegated_request_cannot_encode(self):
    plugin = self._make_plugin()
    plugin._active_execution_slots.add("busy")  # pylint: disable=protected-access
    plugin.chainstore_hgetall_values[plugin._capacity_hkey()] = {
      "peer-b": {
        "ee_addr": "peer-b",
        "pipeline": plugin.get_stream_id(),
        "signature": plugin.get_signature(),
        "instance_id": "inst-b",
        "balancer_group": plugin._normalize_balancing_group(),
        "capacity_free": 1,
        "updated_at": plugin.time(),
      },
    }

    result = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=None,
      async_request=True,
      bad=object(),
    )

    self.assertEqual(result["status"], plugin.STATUS_FAILED)
    self.assertIn("could not encode delegated request envelope", result["error"])
    self.assertEqual(len(plugin._pending_request_ids), 0)  # pylint: disable=protected-access

  def test_delegated_executor_uses_delegation_id_and_returns_tracked_request(self):
    plugin = self._make_plugin(EE_ADDR="peer-b", INSTANCE_ID="inst-b")

    result = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=INTERNAL_DELEGATION,
      async_request=False,
      _force_local_execution=True,
      _delegated_execution=True,
      _delegation_context={
        "delegation_id": "deleg-1",
        "origin_request_id": "origin-1",
        "origin_addr": "peer-a",
        "origin_alias": "alias-a",
        "origin_instance_id": "inst-a",
      },
      metadata={"source": "delegated"},
    )

    self.assertIs(result, plugin._requests["deleg-1"])  # pylint: disable=protected-access
    self.assertNotIn("postponed", result)
    self.assertEqual(result["origin_request_id"], "origin-1")
    self.assertEqual(plugin.payloads[-1]["REQUEST_ID"], "deleg-1")

  def test_poll_delegated_results_updates_origin_request_and_cleans_mailbox(self):
    plugin = self._make_plugin()
    request_id, request_data = plugin.register_request(
      subject="anonymous",
      parameters={},
      metadata={},
    )
    request_data["delegation_id"] = "deleg-1"
    request_data["execution_mode"] = "delegated"
    request_data["delegated_at"] = plugin.time() + 2
    request_data["slot_reserved_at"] = plugin.time() + 5
    result_body = {
      "status": plugin.STATUS_COMPLETED,
      "request_id": request_id,
      "prediction": {"label": "ok"},
      "EXECUTOR_NODE_ADDR": "peer-b",
      "EXECUTOR_NODE_ALIAS": "alias-b",
      "INFERENCE_ELAPSED_TIME": 3.5,
    }
    envelope, _ = plugin._build_transport_envelope(  # pylint: disable=protected-access
      result_body,
      kind="result",
      delegation_id="deleg-1",
      origin_request_id=request_id,
      status=plugin.STATUS_COMPLETED,
      origin_addr=plugin.ee_addr,
      origin_instance_id=plugin.get_instance_id(),
      target_addr="peer-b",
      target_instance_id="inst-b",
      created_at=plugin.time(),
      updated_at=plugin.time(),
      expires_at=plugin.time() + 10,
    )
    plugin.chainstore_hgetall_values[plugin._result_hkey()] = {"deleg-1": envelope}  # pylint: disable=protected-access

    plugin._poll_delegated_results()  # pylint: disable=protected-access

    self.assertEqual(request_data["status"], plugin.STATUS_COMPLETED)
    self.assertEqual(request_data["result"]["prediction"], {"label": "ok"})
    self.assertEqual(request_data["result"]["EXECUTOR_NODE_ADDR"], "peer-b")
    self.assertEqual(request_data["result"]["EXECUTOR_NODE_ALIAS"], "alias-b")
    self.assertEqual(request_data["result"]["DELEGATOR_NODE_ADDR"], "node-a")
    self.assertEqual(request_data["result"]["DELEGATOR_NODE_ALIAS"], "node-alias-a")
    self.assertEqual(request_data["result"]["INFERENCE_ELAPSED_TIME"], 3.5)
    self.assertEqual(request_data["result"]["BALANCING_ELAPSED_TIME"], 5.0)
    self.assertNotIn("EXECUTOR_NODE_NETWORK", request_data["result"])
    cleanup_call = plugin.chainstore_hset_calls[-1]
    self.assertEqual(cleanup_call["hkey"], plugin._result_hkey())  # pylint: disable=protected-access
    self.assertEqual(cleanup_call["key"], "deleg-1")
    self.assertIsNone(cleanup_call["value"])
    self.assertEqual(cleanup_call["extra_peers"], ["peer-b"])

  def test_publish_executor_results_writes_result_and_request_cleanup(self):
    plugin = self._make_plugin(EE_ADDR="peer-b", INSTANCE_ID="inst-b")
    request_id, request_data = plugin.register_request(
      subject="delegated:peer-a",
      parameters={},
      metadata={},
      request_id="origin-1",
    )
    request_data["status"] = plugin.STATUS_COMPLETED
    request_data["result"] = {
      "status": plugin.STATUS_COMPLETED,
      "request_id": "origin-1",
      "prediction": {"value": 1},
    }
    request_data["delegated_execution"] = True
    request_data["delegation_id"] = "deleg-1"
    request_data["origin_request_id"] = "origin-1"
    request_data["origin_addr"] = "peer-a"
    request_data["origin_alias"] = "alias-a"
    request_data["origin_instance_id"] = "inst-a"
    plugin._executor_request_map["peer-a:origin-1"] = request_id  # pylint: disable=protected-access

    plugin._publish_executor_results()  # pylint: disable=protected-access

    self.assertEqual(len(plugin.chainstore_hset_calls), 3)  # capacity + result + cleanup
    result_call = plugin.chainstore_hset_calls[-2]
    cleanup_call = plugin.chainstore_hset_calls[-1]
    self.assertEqual(result_call["hkey"], plugin._result_hkey())  # pylint: disable=protected-access
    self.assertEqual(result_call["extra_peers"], ["peer-a"])
    result_body = plugin._decode_transport_envelope_body(result_call["value"])  # pylint: disable=protected-access
    self.assertEqual(result_body["EXECUTOR_NODE_ADDR"], "peer-b")
    self.assertEqual(result_body["EXECUTOR_NODE_ALIAS"], "node-alias-a")
    self.assertEqual(result_body["DELEGATOR_NODE_ADDR"], "peer-a")
    self.assertEqual(result_body["DELEGATOR_NODE_ALIAS"], "alias-a")
    self.assertEqual(result_body["request_id"], "origin-1")
    self.assertNotIn("EXECUTOR_NODE_NETWORK", result_body)
    self.assertNotIn("peer-a:origin-1", plugin._executor_request_map)  # pylint: disable=protected-access
    self.assertEqual(cleanup_call["hkey"], plugin._request_hkey())  # pylint: disable=protected-access
    self.assertEqual(cleanup_call["extra_peers"], ["peer-a"])

  def test_delegated_executor_replay_does_not_overwrite_existing_request(self):
    plugin = self._make_plugin(EE_ADDR="peer-b", INSTANCE_ID="inst-b")
    first = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=INTERNAL_DELEGATION,
      async_request=False,
      _force_local_execution=True,
      _delegated_execution=True,
      _delegation_context={
        "delegation_id": "deleg-1",
        "origin_request_id": "origin-1",
        "origin_addr": "peer-a",
      },
      metadata={"attempt": 1},
    )
    first["marker"] = "original"

    replay = plugin._predict_entrypoint(  # pylint: disable=protected-access
      authorization=INTERNAL_DELEGATION,
      async_request=False,
      _force_local_execution=True,
      _delegated_execution=True,
      _delegation_context={
        "delegation_id": "deleg-1",
        "origin_request_id": "origin-1",
        "origin_addr": "peer-a",
      },
      metadata={"attempt": 2},
    )

    self.assertIs(replay, first)
    self.assertEqual(plugin._requests["deleg-1"]["marker"], "original")  # pylint: disable=protected-access

  def test_publish_executor_results_marks_oversized_result_failed_locally(self):
    plugin = self._make_plugin(EE_ADDR="peer-b", INSTANCE_ID="inst-b", REQUEST_BALANCING_MAX_CSTORE_BYTES=4096)
    request_id, request_data = plugin.register_request(
      subject="delegated:peer-a",
      parameters={},
      metadata={},
      request_id="deleg-1",
    )
    request_data["status"] = plugin.STATUS_COMPLETED
    request_data["result"] = {
      "status": plugin.STATUS_COMPLETED,
      "request_id": "deleg-1",
      "blob": [f"value-{idx}" for idx in range(3000)],
    }
    request_data["delegated_execution"] = True
    request_data["delegation_id"] = "deleg-1"
    request_data["origin_request_id"] = "origin-1"
    request_data["origin_addr"] = "peer-a"
    plugin._metrics["requests_completed"] = 1  # pylint: disable=protected-access

    plugin._publish_executor_results()  # pylint: disable=protected-access

    self.assertEqual(request_data["status"], plugin.STATUS_FAILED)
    self.assertEqual(plugin._metrics["requests_completed"], 0)  # pylint: disable=protected-access
    self.assertEqual(plugin._metrics["requests_failed"], 1)  # pylint: disable=protected-access
    result_body = plugin._decode_transport_envelope_body(  # pylint: disable=protected-access
      plugin.chainstore_hset_calls[-2]["value"]
    )
    self.assertEqual(result_body["request_id"], "origin-1")
    self.assertIn("transport limit", result_body["error"])

  def test_cleanup_balancing_state_uses_retention_deadline(self):
    plugin = self._make_plugin(NOW=100.0)
    plugin._seen_delegation_ids = {  # pylint: disable=protected-access
      "expired": 99.0,
      "retained": 101.0,
    }

    plugin._cleanup_balancing_state()  # pylint: disable=protected-access

    self.assertNotIn("expired", plugin._seen_delegation_ids)  # pylint: disable=protected-access
    self.assertIn("retained", plugin._seen_delegation_ids)  # pylint: disable=protected-access

  def test_fail_request_adds_executor_and_delegator_identity_inside_result(self):
    plugin = self._make_plugin(EE_ADDR="node-x", EE_ID="alias-x", ETH_ADDRESS="0xeth-x")
    request_id, _request_data = plugin.register_request(
      subject="anonymous",
      parameters={},
      metadata={},
    )

    plugin._fail_request(request_id=request_id, error_message="boom")  # pylint: disable=protected-access

    result = plugin._requests[request_id]["result"]
    self.assertEqual(result["EXECUTOR_NODE_ADDR"], "node-x")
    self.assertEqual(result["EXECUTOR_NODE_ALIAS"], "alias-x")
    self.assertEqual(result["DELEGATOR_NODE_ADDR"], "node-x")
    self.assertEqual(result["DELEGATOR_NODE_ALIAS"], "alias-x")
    self.assertNotIn("EXECUTOR_NODE_NETWORK", result)

  def test_annotate_result_adds_balancing_and_inference_elapsed(self):
    plugin = self._make_plugin(NOW=100.0)
    request_id, request_data = plugin.register_request(
      subject="anonymous",
      parameters={},
      metadata={},
    )
    request_data["slot_reserved_at"] = 104.0
    request_data["finished_at"] = 111.5

    result = plugin._annotate_result_with_node_roles(  # pylint: disable=protected-access
      result_payload={"status": plugin.STATUS_COMPLETED, "request_id": request_id},
      request_data=request_data,
    )

    self.assertEqual(result["BALANCING_ELAPSED_TIME"], 4.0)
    self.assertEqual(result["INFERENCE_ELAPSED_TIME"], 7.5)

  def test_annotate_result_makes_numpy_like_scalars_json_safe(self):
    plugin = self._make_plugin()
    request_id, request_data = plugin.register_request(
      subject="anonymous",
      parameters={},
      metadata={},
    )
    request_data["finished_at"] = plugin.time()

    result = plugin._annotate_result_with_node_roles(  # pylint: disable=protected-access
      result_payload={
        "status": plugin.STATUS_COMPLETED,
        "request_id": request_id,
        "score": _FakeNumpyScalar(0.97),
        "nested": [{"value": _FakeNumpyScalar(1.25)}],
      },
      request_data=request_data,
    )

    self.assertEqual(result["score"], 0.97)
    self.assertEqual(result["nested"][0]["value"], 1.25)

  def test_build_owned_payloads_by_request_id_filters_mixed_payloads(self):
    plugin = self._make_plugin()
    owned_request_id, _request_data = plugin.register_request(
      subject="anonymous",
      parameters={},
      metadata={},
      request_id="owned-1",
    )

    payloads = [
      {"request_id": owned_request_id, "metadata": {"source": "owned"}},
      {"request_id": "foreign-1", "metadata": {"source": "foreign"}},
      {"REQUEST_ID": "owned-2", "metadata": {"source": "missing-local-request"}},
      {"metadata": {"source": "missing-id"}},
    ]

    owned_payloads = plugin._build_owned_payloads_by_request_id(payloads)  # pylint: disable=protected-access

    self.assertEqual(
      owned_payloads,
      {
        owned_request_id: {"request_id": owned_request_id, "metadata": {"source": "owned"}},
      },
    )

  def test_build_owned_payloads_by_request_id_accepts_dict_input(self):
    plugin = self._make_plugin()
    owned_request_id, _request_data = plugin.register_request(
      subject="anonymous",
      parameters={},
      metadata={},
      request_id="owned-1",
    )

    payloads = {
      0: {"request_id": "foreign-1"},
      1: {"request_id": owned_request_id, "metadata": {"source": "owned"}},
    }

    owned_payloads = plugin._build_owned_payloads_by_request_id(payloads)  # pylint: disable=protected-access

    self.assertEqual(
      owned_payloads,
      {
        owned_request_id: {"request_id": owned_request_id, "metadata": {"source": "owned"}},
      },
    )

  def test_structured_inference_batch_keeps_owned_result_after_irrelevant_input(self):
    plugin = self._make_plugin()
    handled = []
    plugin.handle_inferences = lambda inferences, data: handled.append((inferences, data))
    inputs = [{"kind": "unrelated"}, {"request_id": "owned-1"}]
    inferences = {
      "fake-engine": [
        {"IS_VALID": False, "text": ""},
        {"IS_VALID": True, "REQUEST_ID": "owned-1", "text": "done"},
      ],
    }

    plugin._handle_structured_inference_batch(inferences, data=inputs)  # pylint: disable=protected-access

    self.assertEqual(handled, [(inferences["fake-engine"], inputs)])


if __name__ == "__main__":
  unittest.main()
