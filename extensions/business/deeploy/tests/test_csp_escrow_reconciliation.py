import copy
import unittest
from collections import defaultdict
from unittest.mock import Mock, patch

from extensions.business.container_apps.container_utils import CSTORE_AUTH_ENV_KEYS
from extensions.business.container_apps.runner_security import edge_networking_enabled
from extensions.business.deeploy import deeploy_mixin
from extensions.business.deeploy.deeploy_const import DEEPLOY_KEYS
from extensions.business.deeploy.tests.support import InputsStub, make_deeploy_plugin


class DeeployCspEscrowReconciliationTests(unittest.TestCase):
  """
  Unit tests for CSP escrow owner reconciliation helpers.
  """

  def setUp(self):
    self.plugin = make_deeploy_plugin()
    self.plugin.NestedDotDict = InputsStub
    self.plugin.defaultdict = defaultdict
    self.plugin.time = lambda: 1_000.0
    self.persisted = []
    self.staged = []
    self.committed = []
    self.rolled_back = []
    self.deleted = []
    self.deploy_calls = []
    self.events = []

    def persist_job_pipeline_metadata(pipeline, job_id, previous_cid=None, delete_previous=False):
      self.persisted.append({
        "pipeline": pipeline,
        "job_id": job_id,
        "previous_cid": previous_cid,
        "delete_previous": delete_previous,
      })
      return True

    def delete_pipeline_from_nodes(**kwargs):
      self.events.append("delete")
      self.deleted.append(kwargs)
      return kwargs.get("discovered_instances", [])

    def check_and_deploy_pipelines(**kwargs):
      self.events.append("deploy")
      self.deploy_calls.append(kwargs)
      pipeline = copy.deepcopy(kwargs["inputs"]["_source_pipeline"])
      pipeline["OWNER"] = kwargs["owner"]
      return {}, "pending", {}, pipeline

    self.plugin.persist_job_pipeline_metadata = persist_job_pipeline_metadata
    self.plugin._load_dauth_job_secret_bundle = lambda job_id: {
      "job_id": str(job_id),
      "job_secrets": {},
      "pipeline_cid": "cid-10",
    }

    def stage_job_pipeline_and_secrets(pipeline, job_id, secret_bundle):
      self.events.append("stage")
      state = {
        "pipeline": copy.deepcopy(pipeline),
        "job_id": str(job_id),
        "secret_bundle": copy.deepcopy(secret_bundle),
      }
      self.staged.append(state)
      return state

    def commit_staged_job_pipeline_and_secrets(state):
      self.committed.append(state)
      return True

    def rollback_staged_job_pipeline_and_secrets(state):
      self.rolled_back.append(state)
      return True

    self.plugin.stage_job_pipeline_and_secrets = stage_job_pipeline_and_secrets
    self.plugin.commit_staged_job_pipeline_and_secrets = commit_staged_job_pipeline_and_secrets
    self.plugin.rollback_staged_job_pipeline_and_secrets = rollback_staged_job_pipeline_and_secrets
    self.plugin._reset_chainstore_response_keys = lambda *args, **kwargs: True
    self.plugin.delete_pipeline_from_nodes = delete_pipeline_from_nodes
    self.plugin.check_and_deploy_pipelines = check_and_deploy_pipelines

  def _pipeline(self, owner="0xOld"):
    """
    Build a persisted pipeline payload for reconciliation tests.
    """
    return {
      "NAME": "app1",
      "APP_ALIAS": "App One",
      "TYPE": "void",
      "OWNER": owner,
      "DEEPLOY_SPECS": {
        "job_id": 10,
        "current_target_nodes": ["node1"],
        "date_created": 900,
        "date_updated": 900,
        "job_tags": [],
        "spare_nodes": [],
        "allow_replication_in_the_wild": False,
        "chainstore_response_keys": {"node1": ["resp1"]},
      },
      "PLUGINS": [
        {
          "SIGNATURE": "CONTAINER_APP_RUNNER",
          "INSTANCES": [
            {
              "INSTANCE_ID": "inst1",
              "IMAGE": "repo/app:latest",
              "CONTAINER_RESOURCES": {"cpu": 1, "memory": "512m"},
              "CHAINSTORE_RESPONSE_KEY": "resp1",
            }
          ],
        }
      ],
    }

  def _install_pipeline(self, pipeline):
    """
    Configure CStore/R1FS stubs for a stored job pipeline.
    """
    self.plugin._get_pipeline_from_cstore = lambda job_id: "cid-10"
    self.plugin.get_pipeline_from_r1fs = lambda *args, **kwargs: pipeline

  def test_reconcile_updates_persisted_pipeline_and_restarts_stale_node_owner(self):
    """
    Reconciliation rewrites metadata and restarts stale live nodes with the new owner.
    """
    self._install_pipeline(self._pipeline(owner="0xOld"))
    online_calls = []

    def get_online_apps(job_id=None, owner=None, target_nodes=None, project_id=None):
      online_calls.append({"job_id": job_id, "owner": owner, "target_nodes": target_nodes})
      return {"node1": {"app1": {"owner": "0xOld", "deeploy_specs": {"job_id": 10}}}}

    def discover_plugin_instances(app_id=None, job_id=None, target_nodes=None, owner=None, **kwargs):
      self.assertIsNone(owner)
      return [{
        "app_id": "app1",
        "instance_id": "inst1",
        "plugin_signature": "CONTAINER_APP_RUNNER",
        "plugin_instance": {"instance_conf": {"IMAGE": "repo/app:latest"}},
        "NODE": "node1",
        "CHAINSTORE_RESPONSE_KEY": "resp1",
      }]

    original_build_inputs = self.plugin._build_csp_reconcile_inputs

    def build_inputs(*args, **kwargs):
      inputs = original_build_inputs(*args, **kwargs)
      inputs["_source_pipeline"] = kwargs["pipeline"]
      return inputs

    self.plugin._get_online_apps = get_online_apps
    self.plugin._discover_plugin_instances = discover_plugin_instances
    self.plugin._build_csp_reconcile_inputs = build_inputs

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "node_update_delivered")
    self.assertEqual(self.deploy_calls[0]["owner"], "0xNew")
    self.assertEqual(self.staged[0]["pipeline"]["OWNER"], "0xNew")
    self.assertEqual(self.staged[0]["secret_bundle"]["job_id"], "10")
    self.assertEqual(self.committed, self.staged)
    self.assertEqual(self.persisted, [])
    self.assertEqual(self.deleted[0]["owner"], None)
    self.assertLess(self.events.index("stage"), self.events.index("delete"))
    self.assertLess(self.events.index("stage"), self.events.index("deploy"))
    self.assertTrue(any(call["owner"] is None for call in online_calls))

  def test_csp_replay_keeps_current_cstore_grant_and_preserves_exact_auth_presence(self):
    auth_key = "R1EN_CSTORE_AUTH_SECRET"
    synthetic = "synthetic-saved-value"
    self.plugin._get_online_apps = lambda **kwargs: {"node1": {"app1": {"owner": "0xOld"}}}
    deploy = Mock(return_value=({}, "pending", {}, None))
    self.plugin.check_and_deploy_pipelines = deploy
    for existing in ({}, {auth_key: synthetic}):
      with self.subTest(saved_binding=bool(existing)):
        pipeline = self._pipeline()
        saved = pipeline["PLUGINS"][0]["INSTANCES"][0]
        # A current policy already exposed CStore with precisely these auth fields.
        saved.update(RUNNER_SECURITY_V=2, RUNNER_SECURITY_GRANTS={"CSTORE_ENABLED": True}, ENV=existing)
        self._install_pipeline(pipeline)
        self.plugin._discover_plugin_instances = lambda **kwargs: [{
          "app_id": "app1", "instance_id": "inst1", "plugin_signature": "CONTAINER_APP_RUNNER",
          "plugin_instance": {"instance_conf": copy.deepcopy(saved)}, "NODE": "node1",
        }]
        with patch.object(deeploy_mixin, "token_urlsafe", return_value="synthetic-fresh-value") as generate:
          result = self.plugin._reconcile_csp_escrow_job_owner(10, "0xOld", "0xNew")

        self.assertEqual(result[DEEPLOY_KEYS.STATUS], "node_update_delivered")
        generate.assert_not_called()  # An owner transfer is a replay of saved permissions.
        staged = self.staged[-1]
        public = staged["pipeline"]["PLUGINS"][0]["INSTANCES"][0]
        delivered = deploy.call_args.kwargs["prepared_pipeline_configs"]["node1"]["PLUGINS"][0]["INSTANCES"][0]
        self.assertIs(public["CSTORE_ENABLED"], True)
        self.assertTrue(edge_networking_enabled(public))
        self.assertEqual(set(public.get("ENV", {})).intersection(CSTORE_AUTH_ENV_KEYS), set(existing))
        self.assertEqual(delivered, public)
        self.assertIs(self.committed[-1], staged)
        if existing:
          self.assertEqual(public["ENV"][auth_key], deeploy_mixin.DEEPLOY_DAUTH_SECRET_PLACEHOLDER)
          grant = staged["secret_bundle"]["job_secrets"]["PLUGINS"][0]["INSTANCES"][0]["ENV"]
          self.assertEqual(grant, existing)
        else:
          self.assertEqual(staged["secret_bundle"]["job_secrets"], {})

  def test_reconcile_is_idempotent_when_pipeline_and_live_owner_are_current(self):
    """
    Repeated reconciliation returns already_current and does not persist again.
    """
    self._install_pipeline(self._pipeline(owner="0xNew"))
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xNew", "deeploy_specs": {"job_id": 10}}}
    }

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "already_current")
    self.assertEqual(self.persisted, [])
    self.assertEqual(self.staged, [])
    self.assertEqual(self.deploy_calls, [])

  def test_reconcile_rolls_back_when_staged_metadata_cannot_commit(self):
    self._install_pipeline(self._pipeline(owner="0xOld"))
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xNew", "deeploy_specs": {"job_id": 10}}}
    }
    self.plugin.commit_staged_job_pipeline_and_secrets = lambda state: False

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "failed")
    self.assertIn("commit", result[DEEPLOY_KEYS.ERROR])
    self.assertEqual(self.rolled_back, self.staged)

  def test_reconcile_rejects_redacted_pipeline_without_secret_bundle(self):
    pipeline = self._pipeline(owner="0xOld")
    pipeline["PLUGINS"][0]["INSTANCES"][0]["ENV"] = {
      "CF_TUNNEL_TOKEN": "__R1_DAUTH_SECRET__",
    }
    self._install_pipeline(pipeline)
    self.plugin._load_dauth_job_secret_bundle = lambda job_id: None
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xNew", "deeploy_specs": {"job_id": 10}}}
    }

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "failed")
    self.assertIn("without its dAuth secret bundle", result[DEEPLOY_KEYS.ERROR])
    self.assertEqual(self.staged, [])

  def test_reconcile_returns_pipeline_missing_for_active_job_without_r1fs_payload(self):
    """
    Active escrow jobs without stored Deeploy metadata are reported per job.
    """
    self.plugin._get_pipeline_from_cstore = lambda job_id: None

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "pipeline_missing")

  def test_reconcile_fails_when_stale_live_app_has_no_discoverable_instances(self):
    """
    Stale live apps must not be reported as migrated if node instances cannot be found.
    """
    self._install_pipeline(self._pipeline(owner="0xOld"))
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xOld", "deeploy_specs": {"job_id": 10}}}
    }
    self.plugin._discover_plugin_instances = lambda **kwargs: []

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "failed")
    self.assertEqual(self.persisted, [])
    self.assertEqual(self.staged, [])
    self.assertEqual(self.deploy_calls, [])

  def test_reconcile_validates_restart_payload_before_stopping_pipeline(self):
    """
    Invalid reconstructed configs fail before any stop command is sent.
    """
    pipeline = self._pipeline(owner="0xOld")
    del pipeline["PLUGINS"][0]["INSTANCES"][0]["IMAGE"]
    self._install_pipeline(pipeline)
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xOld", "deeploy_specs": {"job_id": 10}}}
    }
    self.plugin._discover_plugin_instances = lambda **kwargs: [{
      "app_id": "app1",
      "instance_id": "inst1",
      "plugin_signature": "CONTAINER_APP_RUNNER",
      "plugin_instance": {"instance_conf": {"CONTAINER_RESOURCES": {"cpu": 1, "memory": "512m"}}},
      "NODE": "node1",
      "CHAINSTORE_RESPONSE_KEY": "resp1",
    }]

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "failed")
    self.assertIn("invalid", result[DEEPLOY_KEYS.ERROR])
    self.assertEqual(self.deleted, [])
    self.assertEqual(self.deploy_calls, [])

  def test_reconcile_rejects_per_node_cockroachdb_credentials_before_stopping_pipeline(self):
    """
    Reconstructed CockroachDB configs keep the normal pre-stop admission guard.
    """
    pipeline = self._pipeline(owner="0xOld")
    pipeline["DEEPLOY_SPECS"]["job_app_type"] = "service"
    pipeline["DEEPLOY_SPECS"]["current_target_nodes"] = ["node1", "node2", "node3"]
    pipeline["PLUGINS"][0]["INSTANCES"][0].update({
      "IMAGE": "ghcr.io/ratio1/r1db@sha256:" + ("a" * 64),
      "ENV": {
        "CRDB_DATABASE": "appdb",
        "CRDB_USER": "app_user",
        "CRDB_PASSWORD": "secret-password",
      },
      "PER_NODE_CONFIG": {
        "byNode": {
          "node1": {"ENV": {"CRDB_USER": "root"}},
        },
      },
    })
    self._install_pipeline(pipeline)
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xOld", "deeploy_specs": {"job_id": 10}}}
    }
    self.plugin._discover_plugin_instances = lambda **kwargs: [{
      "app_id": "app1",
      "instance_id": "inst1",
      "plugin_signature": "CONTAINER_APP_RUNNER",
      "plugin_instance": {
        "instance_conf": copy.deepcopy(pipeline["PLUGINS"][0]["INSTANCES"][0]),
      },
      "NODE": "node1",
      "CHAINSTORE_RESPONSE_KEY": "resp1",
    }]

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "failed")
    self.assertIn("per-node ENV", result[DEEPLOY_KEYS.ERROR])
    self.assertEqual(self.deleted, [])
    self.assertEqual(self.deploy_calls, [])

  def test_reconcile_passes_legacy_cockroachdb_compat_context_to_redeploy(self):
    """
    Stale-node reconciliation preserves recognized legacy reserved-user jobs.
    """
    pipeline = self._pipeline(owner="0xOld")
    pipeline["DEEPLOY_SPECS"]["job_app_type"] = "service"
    pipeline["DEEPLOY_SPECS"]["current_target_nodes"] = ["node1", "node2", "node3"]
    pipeline["PLUGINS"][0]["INSTANCES"][0].update({
      "IMAGE": "ghcr.io/ratio1/deeploy-cockroachdb-service:main",
      "ENV": {
        "CRDB_DATABASE": "appdb",
        "CRDB_USER": "admin",
        "CRDB_PASSWORD": "legacy-password",
      },
    })
    self._install_pipeline(pipeline)
    self.plugin._get_online_apps = lambda **kwargs: {
      "node1": {"app1": {"owner": "0xOld", "deeploy_specs": {"job_id": 10}}}
    }
    self.plugin._discover_plugin_instances = lambda **kwargs: [{
      "app_id": "app1",
      "instance_id": "inst1",
      "plugin_signature": "CONTAINER_APP_RUNNER",
      "plugin_instance": {
        "instance_conf": copy.deepcopy(pipeline["PLUGINS"][0]["INSTANCES"][0]),
      },
      "NODE": "node1",
      "CHAINSTORE_RESPONSE_KEY": "resp1",
    }]
    original_build_inputs = self.plugin._build_csp_reconcile_inputs

    def build_inputs(*args, **kwargs):
      inputs = original_build_inputs(*args, **kwargs)
      inputs["_source_pipeline"] = kwargs["pipeline"]
      return inputs

    self.plugin._build_csp_reconcile_inputs = build_inputs
    prepare_calls = []
    original_prepare_plan = self.plugin._prepare_create_pipeline_deploy_plan

    def prepare_plan(**kwargs):
      prepare_calls.append(kwargs)
      return original_prepare_plan(**kwargs)

    self.plugin._prepare_create_pipeline_deploy_plan = prepare_plan

    result = self.plugin._reconcile_csp_escrow_job_owner(
      job_id=10,
      old_owner="0xOld",
      new_owner="0xNew",
    )

    self.assertEqual(result[DEEPLOY_KEYS.STATUS], "node_update_delivered")
    self.assertTrue(prepare_calls[0]["cockroachdb_legacy_compat_contexts"])


if __name__ == "__main__":
  unittest.main()
