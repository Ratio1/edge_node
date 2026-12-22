import os
import unittest
from copy import deepcopy
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

# Load the real Docker SDK before the runner test fixture installs optional stand-ins.
import docker.errors
import docker.types
from huggingface_hub.utils import build_hf_headers
from naeural_core.business.business_manager import BusinessManager
from naeural_core.config.runtime_dauth_credentials import DAUTH_CREDENTIALS_KEY, RuntimeDauthCredentials
from naeural_core.serving.serving_manager import ServingManager

from extensions.business.container_apps.tests.support import make_lifecycle_runner, read_config_like_a_node
from extensions.business.cybersec.edgeguard.edgeguard_api import EdgeguardApiPlugin
from extensions.business.cybersec.red_mesh.services.secrets import R1fsSecretStore
from extensions.business.edge_inference_api.test_base_inference_api_balancing import BaseInferenceApiPlugin
from extensions.business.nlp.vllm_agent import VllmAgentPlugin
from extensions.business.nlp.vllm_launch_credentials import register_vllm_launch, unregister_vllm_launch
from extensions.business.telegram.telegram_conversational_bot_01 import TelegramConversationalBot01Plugin
from extensions.serving.default_inference.nlp.openai_server import OpenaiServing
from extensions.serving.default_inference.nlp.th_hf_model_base import ThHfModelBase
from extensions.utils.hf_credentials import resolve_hf_token


class PrivateStartupConsumersTests(unittest.TestCase):
  def setUp(self):
    self.values = {
      'HF_TOKEN': 'synthetic-hugging-face',
      'INFERENCE_API_TOKEN': 'synthetic-inference-a, synthetic-inference-b',
      'EE_OPENAI': 'synthetic-telegram-provider',
      'EE_OPENAI_API_KEY': 'synthetic-openai-serving',
      'REDMESH_SECRET_STORE_KEY': 'synthetic-store-key',
    }
    self.holder = RuntimeDauthCredentials(private_startup=True, dotenv=self.values)
    self.shmem = {DAUTH_CREDENTIALS_KEY: self.holder}
    self.assertTrue(self.values.keys().isdisjoint(os.environ))

  def test_inference_uses_private_default_and_only_ordinary_aliases(self):
    plugin = BaseInferenceApiPlugin(ALLOW_ANONYMOUS_ACCESS=False)
    plugin.cfg_tunnel_engine_enabled = True  # Preserve the legacy bearer flow while private inference uses pins.
    plugin.global_shmem = self.shmem
    self.assertEqual(plugin.authorize_request("Bearer synthetic-inference-b"), "synthetic-inference-b")
    self.holder.accept({'EE_SUPERVISOR': False})  # A signed role change leaves the local API account in place.
    self.assertEqual(plugin.authorize_request("Bearer synthetic-inference-a"), "synthetic-inference-a")
    for rejected in ("EE_OPENAI", "ee_openai", "EE_MQTT_JWT_KEY"):
      plugin.cfg_auth_token_env = rejected
      plugin.os_environ[rejected] = "synthetic-incorrect"
      self.assertEqual(plugin.env_allowed_tokens(), [])
    plugin.cfg_auth_token_env = "SITE_INFERENCE_AUTH"
    plugin.os_environ["SITE_INFERENCE_AUTH"] = "synthetic-custom"
    self.assertEqual(plugin.authorize_request("Bearer synthetic-custom"), "synthetic-custom")

  def test_telegram_and_redmesh_use_only_their_local_service_values(self):
    owner = SimpleNamespace(
      cfg_api_token='$EE_OPENAI', global_shmem=self.shmem, cfg_redmesh_secret_store_key="synthetic-fallback",
    )
    self.assertEqual(TelegramConversationalBot01Plugin.get_api_token(owner), self.values['EE_OPENAI'])
    with patch.dict(os.environ, REDMESH_SECRET_STORE_KEY_ID="local-test", REDMESH_SECRET_STORE_KEY_VERSION="v7"):
      key, metadata = R1fsSecretStore(owner).resolve_secret_store_key()
    self.assertEqual(key, self.values['REDMESH_SECRET_STORE_KEY'])
    self.assertEqual((metadata["key_id"], metadata["key_version"]), ("local-test", "v7"))
    self.assertIsNone(EdgeguardApiPlugin._resolve_secret(owner, None, "EE_OPENAI_API_KEY"))

  def test_serving_consumers_receive_distinct_credentials(self):
    manager = SimpleNamespace(_startup_credential_reader=self.holder.get_local, cfg_serving_environment={})
    for _ in range(2):
      kwargs = ServingManager._startup_credential_args(manager, ThHfModelBase)
      worker = ThHfModelBase.__new__(ThHfModelBase)
      worker._startup_local_credentials = kwargs['startup_local_credentials']
      worker.cfg_hf_token = None
      self.assertEqual(worker.hf_token, self.values['HF_TOKEN'])
      self.assertIsNone(worker.get_node_local_credential('EE_OPENAI_API_KEY'))
      self.assertEqual(build_hf_headers(token=worker.hf_token)["authorization"], f"Bearer {self.values['HF_TOKEN']}")
      worker.cfg_hf_token = "synthetic-configured"
      self.assertEqual(worker.hf_token, "synthetic-configured")
      worker.cfg_hf_token = '$HF_TOKEN'
      self.assertEqual(worker.hf_token, self.values['HF_TOKEN'])

      kwargs = ServingManager._startup_credential_args(manager, OpenaiServing)
      openai = OpenaiServing.__new__(OpenaiServing)
      openai._startup_local_credentials = kwargs['startup_local_credentials']
      openai.cfg_openai_api_key = '$EE_OPENAI_API_KEY'
      openai.P = Mock()
      with patch('extensions.serving.default_inference.nlp.openai_server.OpenAI') as client:
        openai._startup()
      client.assert_called_once_with(api_key=self.values['EE_OPENAI_API_KEY'])
      self.assertIsNone(openai.get_node_local_credential('HF_TOKEN'))

    self.assertTrue(self.values.keys().isdisjoint(os.environ))

  def test_implicit_hugging_face_auth_and_empty_values(self):
    with patch('huggingface_hub.constants.HF_HUB_DISABLE_IMPLICIT_TOKEN', True):
      self.assertIsNone(resolve_hf_token(None, self.values.get))
      self.assertIs(resolve_hf_token(False, self.values.get), False)
      self.assertEqual(resolve_hf_token(True, self.values.get), self.values['HF_TOKEN'])
    self.assertEqual(resolve_hf_token(None, {**self.values, 'EE_HF_TOKEN': ''}.get), '')

  def test_only_the_matching_live_vllm_runner_receives_token_at_docker_launch(self):
    agent = VllmAgentPlugin.__new__(VllmAgentPlugin)
    agent._BasePluginExecutor__global_shmem = self.shmem
    agent._BasePluginExecutor__plugins_shmem = {}
    agent._BasePluginExecutor__stream_id = 'synthetic-vllm'
    agent._BasePluginExecutor__signature = 'VLLM_AGENT'
    agent.cfg_instance_id = 'one'
    agent.cfg_use_gpu = False
    agent.cfg_huggingface_api_token = None
    agent.cfg_allocated_memory = 12
    agent.cfg_cpu_cores = 2
    agent.cfg_gpu_memory_utilization = 0.75
    agent.cfg_model_name = 'synthetic/example'
    agent.container_port = 17123
    pipeline = agent.compute_vllm_container_pipeline_config()
    manager = SimpleNamespace(_dct_config_streams={pipeline["NAME"]: pipeline})
    _, _, _, _, _, stream, signature, instance_id, upstream = BusinessManager.get_current_jobs(manager)[0]
    self.assertEqual(instance_id, 'one')

    runner, client, container = make_lifecycle_runner()
    runner._stream_id = stream
    runner._signature = signature
    runner.cfg_instance_id = instance_id
    runner.get_stream_id = lambda: stream
    runner.get_instance_id = lambda: instance_id
    runner.plugins_shmem = agent.plugins_shmem
    runner.get_upstream_config = Mock(return_value={**upstream, 'INSTANCE_COMMAND_LAST': {}})
    read_config_like_a_node(runner, **upstream)
    runner.ct = SimpleNamespace(NON_ACTIONABLE_INSTANCE_CONFIG_KEYS=['INSTANCE_COMMAND_LAST'])
    runner._start_command = upstream['CONTAINER_START_COMMAND']
    runner._build_commands = []
    runner._entrypoint = None
    self.assertNotIn('HUGGING_FACE_HUB_TOKEN', upstream['ENV'])
    self.assertIsNone(runner.start_container())  # A persisted child discovered first waits for the live agent.
    client.containers.run.assert_not_called()
    register_vllm_launch(agent, pipeline)
    altered = deepcopy(upstream)
    altered['ENV']['DELIVERY_OVERRIDE'] = 'ordinary'
    runner.get_upstream_config.return_value = altered
    self.assertIsNone(runner.start_container())
    client.containers.run.assert_not_called()

    runner.get_upstream_config.return_value = upstream
    self.assertIs(runner.start_container(), container)
    self.assertEqual(client.containers.run.call_args.kwargs['environment']['HUGGING_FACE_HUB_TOKEN'],
                     self.values['HF_TOKEN'])
    token = self.values['HF_TOKEN']
    runner._stream_logs(iter([token[:10].encode(), token[10:].encode() + b' ready\n']), Event())
    self.assertEqual(''.join(runner.container_logs), '[REDACTED] ready\n')
    self.assertNotIn('HUGGING_FACE_HUB_TOKEN', runner.env)

    unregister_vllm_launch(agent, pipeline["NAME"])
    self.assertIsNone(runner.start_container())
    register_vllm_launch(agent, pipeline)
    self.assertIs(runner.start_container(), container)
