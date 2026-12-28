import os
import unittest
from collections import defaultdict
from copy import deepcopy
from functools import partial
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

# Load the real Docker SDK before the runner test fixture installs optional stand-ins.
import docker.errors
import docker.types
from huggingface_hub.utils import build_hf_headers
from naeural_core import constants as ct
from naeural_core.business.base import BasePluginExecutor
from naeural_core.business.base.base_plugin_biz_loop import _BasePluginLoopMixin
from naeural_core.business.business_manager import BusinessManager
from naeural_core.config.runtime_dauth_credentials import DAUTH_CREDENTIALS_KEY, RuntimeDauthCredentials
from naeural_core.serving.serving_manager import ServingManager

from extensions.business.container_apps.runner_security import RUNNER_SECURITY_VERSION
from extensions.business.container_apps.tests.support import make_lifecycle_runner, read_config_like_a_node
from extensions.business.cybersec.edgeguard.edgeguard_api import EdgeguardApiPlugin
from extensions.business.cybersec.red_mesh.services.secrets import R1fsSecretStore
from extensions.business.edge_inference_api.test_base_inference_api_balancing import BaseInferenceApiPlugin
from extensions.business.nlp.vllm_agent import VLLM_LAUNCH_ID, VllmAgentPlugin
from extensions.business.nlp.vllm_launch_credentials import register_vllm_launch, unregister_vllm_launch, vllm_launch_token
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

  def _vllm_agent(self):
    """Build the minimal initialized agent configuration for a local runner.

    Parameters
    ----------
    None

    Returns
    -------
    VllmAgentPlugin
      Agent using the test holder and a fixed initial port.

    Examples
    --------
    >>> fixture._vllm_agent()  # doctest: +SKIP
    """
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
    return agent

  def test_repeated_replacements_revoke_old_vllm_launches(self):
    """Replace the same pipeline after a model change and a token-only change.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> fixture.test_repeated_replacements_revoke_old_vllm_launches()  # doctest: +SKIP
    """
    agent = self._vllm_agent()
    agent.in_cleanup = defaultdict(bool)
    agent.pipeline_name_to_cleanup = agent.launched_container_pipeline_name = agent.launched_container_config = None
    agent._hf_token_hash = hash(agent.get_hugging_face_api_token())
    agent.check_vllm_container_running = Mock(return_value=False)
    agent.cmdapi_start_pipeline = Mock()
    agent.cmdapi_stop_pipeline = Mock()
    agent.persistence_save = agent.P = agent.Pd = Mock()
    agent.time = Mock(return_value=1000)
    visible = []
    with patch.object(VllmAgentPlugin, "node_pipelines", visible):
      agent.maybe_start_vllm_container()
      name = agent.launched_container_pipeline_name
      visible.append({"NAME": name})  # Core has published the launch.
      for ordinal, (field, value) in enumerate((
        ("cfg_model_name", "synthetic/replacement"),
        ("cfg_huggingface_api_token", "synthetic-replacement-token"),
      )):
        saved = deepcopy(agent.launched_container_config)
        upstream = saved["PLUGINS"][0]["INSTANCES"][0]
        stale = SimpleNamespace(
          ct=ct, _signature="CONTAINER_APP_RUNNER", plugins_shmem=agent.plugins_shmem,
          get_stream_id=lambda: name, get_instance_id=lambda: "one", get_upstream_config=lambda: upstream,
          cfg_image=upstream["IMAGE"], _entrypoint=None, _build_commands=[],
          _start_command=upstream["CONTAINER_START_COMMAND"], _normalize_container_command=lambda command, **_: command,
        )
        self.assertIsNotNone(vllm_launch_token(stale))  # The current generation can restart.
        setattr(agent, field, value)
        agent.on_config()
        self.assertIsNone(vllm_launch_token(stale))
        for _ in range(15):
          agent._process()
        self.assertEqual(agent.cmdapi_stop_pipeline.call_count, ordinal + 1)
        self.assertEqual(agent.cmdapi_start_pipeline.call_count, ordinal + 1)  # Hold while the old name is present.
        visible.clear()
        agent._process()
        agent.container_port = 17123  # Force an exact port reuse even for the token-only change.
        agent.maybe_start_vllm_container()
        current = agent.launched_container_config["PLUGINS"][0]["INSTANCES"][0]
        self.assertNotEqual(current[VLLM_LAUNCH_ID], upstream[VLLM_LAUNCH_ID])
        self.assertIsNone(vllm_launch_token(stale))
        self.assertFalse(agent.in_cleanup[name])
        self.assertNotIn("synthetic-replacement-token", repr(agent.launched_container_config))
        visible.append({"NAME": name})

  def test_restored_vllm_agent_resumes_pending_cleanup(self):
    """Keep an interrupted token-only replacement pending across agent startup.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> fixture.test_restored_vllm_agent_resumes_pending_cleanup()  # doctest: +SKIP
    """
    agent = self._vllm_agent()
    old = agent.compute_vllm_container_pipeline_config()  # A legacy saved launch has no generation marker.
    name = old["NAME"]
    agent.cacheapi_load_pickle = Mock(return_value={
      "container_port": agent.container_port,
      "launched_container_config": old,
      "launched_container_pipeline_name": name,
      "pipeline_name_to_cleanup": name,
    })
    agent.cacheapi_save_pickle = agent.P = agent.Pd = Mock()
    agent.cfg_huggingface_api_token = "synthetic-rotated-token"
    agent.check_vllm_container_running = Mock(return_value=False)
    agent.cmdapi_start_pipeline = Mock()
    agent.cmdapi_stop_pipeline = Mock()
    agent.time = Mock(return_value=1000)
    with patch.object(BasePluginExecutor, "on_init"):
      agent.on_init()  # The same model and port cannot override saved cleanup intent.
    self.addCleanup(agent._executor.shutdown)
    self.assertFalse(agent.plugins_shmem)  # No authorization was restored for the old config.
    visible = [{"NAME": name}]
    with patch.object(VllmAgentPlugin, "node_pipelines", visible):
      for _ in range(8):
        agent._process()
      agent.cmdapi_stop_pipeline.assert_called_once_with(node_address=None, name=name)
      visible.clear()
      for _ in range(5):  # Wait for the queued deletion cooldown and observe the empty pipeline view.
        agent._process()
        if agent.pipeline_name_to_cleanup is None:
          break
      self.assertIsNone(agent.pipeline_name_to_cleanup)
    self.assertIsNone(agent.cacheapi_save_pickle.call_args.kwargs["obj"]["pipeline_name_to_cleanup"])

  @patch('extensions.business.container_apps.container_app_runner.ensure_restricted_network', return_value='fixture-restricted-bridge')
  def test_only_the_matching_live_vllm_runner_receives_token_at_docker_launch(self, ensure_network):
    """Verify launch credential authorization through Docker request creation.

    Parameters
    ----------
    ensure_network : Mock
      Stand-in for creating and verifying the private bridge on the real daemon.

    Returns
    -------
    None

    Examples
    --------
    >>> case.test_only_the_matching_live_vllm_runner_receives_token_at_docker_launch()  # doctest: +SKIP
    """
    agent = self._vllm_agent()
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
    runner._upstream_config = {**upstream, 'INSTANCE_COMMAND_LAST': {}}
    runner.get_upstream_config = partial(BasePluginExecutor.get_upstream_config, runner)
    read_config_like_a_node(runner, INSTANCE_COMMAND={}, **upstream)
    runner.ct = ct
    runner.P = Mock()
    runner._start_command = upstream['CONTAINER_START_COMMAND']
    runner._build_commands = []
    runner._entrypoint = None
    self.assertNotIn('HUGGING_FACE_HUB_TOKEN', upstream['ENV'])
    self.assertIsNone(runner.start_container())  # A persisted child discovered first waits for the live agent.
    client.containers.run.assert_not_called()
    register_vllm_launch(agent, pipeline)
    altered = deepcopy(upstream)
    altered['ENV']['DELIVERY_OVERRIDE'] = 'ordinary'
    runner._upstream_config = altered
    self.assertIsNone(runner.start_container())
    runner._upstream_config = {**upstream, 'INSTANCE_COMMAND': 'STOP'}
    self.assertIsNone(runner.start_container())  # A nonempty command in the upstream config still fails the binding.
    client.containers.run.assert_not_called()
    self.assertEqual(sum("vLLM container start refused" in call.args[0] for call in runner.P.call_args_list), 1)

    runner._upstream_config = deepcopy(upstream)
    self.assertIs(runner.start_container(), container)
    launch_options = client.containers.run.call_args.kwargs  # Verify the runner options selected before the mocked Docker call.
    if RUNNER_SECURITY_VERSION == 2:
      ensure_network.assert_called_once_with(client)  # The combined policy requires the verified private bridge.
      self.assertEqual(launch_options['network'], 'fixture-restricted-bridge')
      self.assertIs(launch_options['read_only'], True)
      self.assertEqual(launch_options['cap_drop'], ['ALL'])
      self.assertEqual(launch_options['security_opt'], ['no-new-privileges'])
      self.assertEqual(launch_options['mounts'], [docker.types.Mount(target='/root/.cache', source='', type='volume')])  # Keep a disk-backed cache local to the read-only workload.
    else:
      ensure_network.assert_not_called()  # The earlier standalone policy gives markerless apps their existing network.
      self.assertNotIn('mounts', launch_options)  # A writable root already has room for the default cache.
    self.assertEqual(launch_options['environment']['HUGGING_FACE_HUB_TOKEN'],
                     self.values['HF_TOKEN'])
    token = self.values['HF_TOKEN']
    runner._stream_logs(iter([token[:10].encode(), token[10:].encode() + b' ready\n']), Event())
    self.assertEqual(''.join(runner.container_logs), '[REDACTED] ready\n')
    self.assertNotIn('HUGGING_FACE_HUB_TOKEN', runner.env)

    # Drive the normal Core admission and consumption of an operator RESTART, keeping Docker mocked.
    runner._loop_wakeup = Event()
    runner.global_shmem = {ct.CALLBACKS.INSTANCE_CONFIG_SAVER_CALLBACK: Mock()}
    runner._BasePluginExecutor__save_config = partial(BasePluginExecutor._BasePluginExecutor__save_config, runner)
    runner.save_config_keys = partial(BasePluginExecutor.save_config_keys, runner)
    runner.archive_config_keys = partial(BasePluginExecutor.archive_config_keys, runner)
    runner._BasePluginLoopMixin__on_command = runner.on_command
    BasePluginExecutor.maybe_update_instance_config(runner, {**upstream, 'INSTANCE_COMMAND': 'RESTART'})
    self.assertEqual(runner.cfg_instance_command, 'RESTART')
    self.assertEqual(runner.get_upstream_config()['INSTANCE_COMMAND'], {})
    with patch('extensions.business.container_apps.container_app_runner.docker.from_env', return_value=client):
      self.assertTrue(_BasePluginLoopMixin._BasePluginLoopMixin__maybe_trigger_instance_command(runner))
    self.assertEqual(runner.get_upstream_config()['INSTANCE_COMMAND_LAST'], 'RESTART')
    self.assertIs(runner.container, container)
    self.assertEqual(client.containers.run.call_count, 2)
    container.remove.assert_called_with(v=True)  # The normal restart removes the previous launch's anonymous volumes.
    self.assertEqual(client.containers.run.call_args.kwargs['environment']['HUGGING_FACE_HUB_TOKEN'],
                     self.values['HF_TOKEN'])

    runner._start_command += ' --delivery-override'
    self.assertIsNone(runner.start_container())  # Empty command metadata grants no exception for the launch command.
    self.assertEqual(client.containers.run.call_count, 2)
    runner._start_command = upstream['CONTAINER_START_COMMAND']

    unregister_vllm_launch(agent, pipeline["NAME"])
    self.assertIsNone(runner.start_container())
    self.assertIsNone(runner.start_container())
    self.assertEqual(sum("vLLM container start refused" in call.args[0] for call in runner.P.call_args_list), 2)
    register_vllm_launch(agent, pipeline)
    self.assertIs(runner.start_container(), container)
    runner.volumes = {'fixture-cache': {'bind': '/root/.cache/huggingface', 'mode': 'rw'}}  # Keep an explicit cache mount in control of that path.
    self.assertIs(runner.start_container(), container)
    self.assertNotIn('mounts', client.containers.run.call_args.kwargs)
    self.assertEqual(client.containers.run.call_args.kwargs['volumes'], runner.volumes)
    runner.volumes = {}  # An ordinary runner has no agent-managed cache or credential.
    runner.config_data.pop('VLLM_AGENT_LOCAL')
    self.assertIs(runner.start_container(), container)
    self.assertNotIn('mounts', client.containers.run.call_args.kwargs)
    self.assertNotIn('HUGGING_FACE_HUB_TOKEN', client.containers.run.call_args.kwargs['environment'])
