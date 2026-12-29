"""Lifecycle preparation and finalization through real SDK and Core wrapper APIs."""
import base64
import copy
# Store encrypted files by their checksum in the offline transport.
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from ratio1.bc.base import BaseBlockEngine
from ratio1.const.base import dAuth
from ratio1.ipfs.r1fs import R1FSEngine
from naeural_core.config.runtime_secret_resolution import build_runtime_pipeline_config
# The error type of a secret record the chain store refused for its size.
from extensions.business.dauth.deployment_secrets import DeploymentSecretRecordTooLarge
from extensions.business.dauth.dauth_mixin import DauthRefused
from extensions.business.deeploy.deployment_operations import (
  BLOCKED_OPERATION_ENDED, DeploymentCustodyError, NODE_OPERATIONS_HKEY, OPERATIONS_HKEY, STATELESS_REPLACEMENT, STOP_GRACE_SECONDS,
  deployment_operation_phase, outstanding_handoffs,
)
from extensions.business.deeploy.tests.lifecycle_custody_support import (
  Coordinator, Custodian, Engine, State, pipeline, connect, report,
)


def ciphertext_transport(folder):
  """Keep the SDK encryption and replace only its IPFS command boundary.

  Parameters
  ----------
  folder : str
    Private SDK download root for this test.

  Returns
  -------
  tuple[R1FSEngine, dict]
    The SDK engine and the immutable bytes captured from uploads.

  Examples
  --------
  >>> sdk, blobs = ciphertext_transport(folder)  # doctest: +SKIP
  """
  # Skip daemon startup and configure only the fields used by these file operations.
  sdk = object.__new__(R1FSEngine)
  # Preserve each synthetic CID even when the application stops pinning it.
  blobs = {}
  # No external relay, storage daemon or network configuration is needed.
  sdk._R1FSEngine__ipfs_started = True
  sdk._R1FSEngine__downloads_dir = folder
  sdk._R1FSEngine__downloaded_files = {}
  sdk._R1FSEngine__uploaded_files = {}
  sdk._R1FSEngine__relay_publication_status = {}
  sdk._R1FSEngine__DEFAULT_SECRET = "ratio1"
  # Record execution without side effects from the logger, relay or in-memory upload bookkeeping.
  sdk.P = sdk.Pd = Mock()
  sdk._R1FSEngine__set_upload_status = Mock()
  sdk._R1FSEngine__publish_cid_to_relay = Mock()
  sdk._R1FSEngine__relay_in_background = Mock()
  sdk.delete_file = Mock(return_value=True)

  def run(command, **kwargs):
    """Save and restore the SDK's real ciphertext at the IPFS command boundary.

    Parameters
    ----------
    command : list
      Command passed by the SDK to IPFS.
    **kwargs : dict
      SDK command options.

    Returns
    -------
    str
      A synthetic CID or the expected command result.

    Examples
    --------
    >>> run(["ipfs", "pin", "add", "FixtureCid"])
    'ok'
    """
    if command[1] == "add":
      # Capture actual SDK AES-GCM output before its temporary file is cleaned up.
      contents = Path(command[-1]).read_bytes()
      # Pick a valid bare CID in the SDK's input contract.
      cid = hashlib.sha256(contents).hexdigest()
      # Retain old ciphertext to test whether it remains decryptable after rewrite.
      blobs[cid] = contents
      return cid
    if command[1] == "get":
      # Replicate the wrapped one-file directory created by Kubo.
      output = Path(command[-1])
      # The SDK has removed any older downloads of this CID.
      output.mkdir()
      # Restore the same bytes that were uploaded.
      (output / "ciphertext").write_bytes(blobs[command[2]])
    return "ok"

  # Record exactly how many network-bound commands a request would have executed.
  sdk._R1FSEngine__run_command = Mock(side_effect=run)
  return sdk, blobs


class LifecycleDauthCustodyTests(unittest.TestCase):
  def setUp(self):
    self.state = State()
    self.coordinator = Coordinator(self.state)
    self.dauth = Custodian(self.state)
    self.dauth.chainstore_hsync = Mock(side_effect=AssertionError('Custody requests must not synchronize namespaces.'))
    self.addCleanup(self.dauth.chainstore_hsync.assert_not_called)
    self.http = connect(self, self.state, self.dauth)
    self.coordinator.netmon.request_capacity_observation = lambda node: None

  def legacy(self, secret=dAuth.DAUTH_SECRET_PLACEHOLDER, with_bundle=True):
    canonical = pipeline(secret)
    cid = self.state.blobs.add_json(canonical)
    self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'] = cid
    if with_bundle:
      self.state.secrets['DAUTH_JOB_SECRETS', '7'] = dict(
        job_id='7', pipeline_cid=cid,
        job_secrets={'PLUGINS': [{'INSTANCES': [{'ENV': {'CF_TUNNEL_TOKEN': 'old-token'}}]}]},
      )
    self.coordinator.known = {'A': [canonical]}
    return canonical, cid

  def admit(self, previous=None, secret='fresh-token'):
    return self.coordinator._admit_prepared_deployment(
      request={'job_id': 7, 'request_id': 'request', 'expected_revision': 0},
      auth_result={'escrow_owner': 'owner'}, app_id='app', configs={'A': pipeline(secret)},
      prior_pipeline=previous, is_create=previous is None,
    )

  def test_cstore_opt_in_and_toggles_preserve_dauth_binding_through_unrelated_edits(self):
    self.coordinator.sanitize_name = str  # The fixture instance ID already has safe characters.
    canonical = pipeline()
    canonical["PLUGINS"][0]["SIGNATURE"] = "WORKER_APP_RUNNER"
    initial = canonical["PLUGINS"][0]["INSTANCES"][0]
    initial["R1FS_ENABLED"] = True
    initial["ENV"]["R1EN_CSTORE_AUTH_HKEY"] = "owner-auth-namespace"
    initial["ENV"]["R1EN_CSTORE_AUTH_TOKEN"] = "unrelated-app-env"
    expected_secret = None
    previous = None
    for index, setting in enumerate((None, True, None, False, None, True)):
      desired = copy.deepcopy(canonical)
      instance = desired["PLUGINS"][0]["INSTANCES"][0]
      if previous:
        instance.pop("R1FS_ENABLED")  # An older client can omit flags and managed credentials.
        instance["ENV"].pop("R1EN_CSTORE_AUTH_HKEY")
      if setting is not None:
        instance["CSTORE_ENABLED"] = setting
      accepted = self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": f"storage-{index}",
                 "expected_revision": (previous or canonical)["DEEPLOY_SPECS"]["revision"]},
        auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": desired},
        prior_pipeline=previous, is_create=previous is None,
      )
      operation = self.operation(accepted["operation_id"])
      plan = self.coordinator._load_operation_plan(operation)
      if previous:
        restored = plan["previous_configs"]["A"]["PLUGINS"][0]["INSTANCES"][0]
        self.assertEqual(restored.get("CSTORE_ENABLED"), previous["PLUGINS"][0]["INSTANCES"][0].get("CSTORE_ENABLED"))
      self.finalize(operation)
      previous = self.active()
      saved = previous["PLUGINS"][0]["INSTANCES"][0]
      self.assertIs(saved["R1FS_ENABLED"], True)
      self.assertEqual(saved.get("CSTORE_ENABLED"), (None, True, True, False, False, True)[index])
      self.assertEqual(saved["ENV"]["R1EN_CSTORE_AUTH_HKEY"], "owner-auth-namespace")
      self.assertEqual(saved["ENV"]["R1EN_CSTORE_AUTH_TOKEN"], "unrelated-app-env")
      managed_secret = "R1EN_CSTORE_AUTH_SECRET"
      if index == 0:
        self.assertNotIn(managed_secret, saved["ENV"])
      else:
        self.assertEqual(saved["ENV"][managed_secret], dAuth.DAUTH_SECRET_PLACEHOLDER)
        bundle = self.state.secrets["DAUTH_JOB_SECRETS", "7"]
        actual = bundle["job_secrets"]["PLUGINS"][0]["INSTANCES"][0]["ENV"][managed_secret]
        if expected_secret is None:
          expected_secret = actual
        self.assertTrue(actual == expected_secret)  # A failure never prints generated auth material.

    # Scale-up gives the new worker a distinct instance ID, which a later canonical edit must retain.
    accepted = self.coordinator._admit_scale_up_operation(
      {"job_id": 7, "request_id": "storage-scale", "expected_revision": previous["DEEPLOY_SPECS"]["revision"]},
      {"escrow_owner": "owner"}, ["B"],
    )
    scaled = self.operation(accepted["operation_id"])
    self.finalize(scaled)
    previous = self.active()
    desired = copy.deepcopy(canonical)
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = ["A", "B"]
    instance = desired["PLUGINS"][0]["INSTANCES"][0]
    instance["ENV"].pop("R1EN_CSTORE_AUTH_HKEY")
    accepted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "storage-after-scale",
               "expected_revision": previous["DEEPLOY_SPECS"]["revision"]},
      auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": desired, "B": desired},
      prior_pipeline=previous, is_create=False,
    )
    edited = self.operation(accepted["operation_id"])
    self.assertEqual(edited["instances"], scaled["instances"])
    self.finalize(edited)
    bundle = self.state.secrets["DAUTH_JOB_SECRETS", "7"]
    self.assertTrue(bundle["job_secrets"]["PLUGINS"][0]["INSTANCES"][0]["ENV"][managed_secret] == expected_secret)

  def test_per_node_cstore_enable_keeps_fallback_out_of_never_enabled_replica(self):
    self.coordinator.sanitize_name = str
    placement = ["A", "B"]
    initial = pipeline()
    initial["DEEPLOY_SPECS"]["current_target_nodes"] = placement
    group = initial["PLUGINS"][0]
    group["SIGNATURE"] = "CONTAINER_APP_RUNNER"
    instance = group["INSTANCES"][0]
    instance.update(CSTORE_ENABLED=False, PER_NODE_TARGET_NODES=placement,
                    PER_NODE_CONFIG={"byNode": {"B": {"CSTORE_ENABLED": True}}})
    accepted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "mixed-storage-create"},
      auth_result={"escrow_owner": "owner"}, app_id="app", configs={node: initial for node in placement},
      prior_pipeline=None, is_create=True,
    )
    operation = self.operation(accepted["operation_id"])
    configs = self.coordinator._load_operation_plan(operation)["configs"]
    key = "R1EN_CSTORE_AUTH_SECRET"
    self.assertNotIn(key, configs["A"]["PLUGINS"][0]["INSTANCES"][0]["ENV"])
    self.assertEqual(configs["B"]["PLUGINS"][0]["INSTANCES"][0]["ENV"][key], dAuth.DAUTH_SECRET_PLACEHOLDER)
    self.finalize(operation)
    bundle = self.state.secrets["DAUTH_JOB_SECRETS", "7"]
    expected = bundle["job_secrets"]["PLUGINS"][0]["INSTANCES"][0]["ENV"][key]
    self.assertFalse(expected in str(configs))  # Keep generated secrets out of assertion output.

    previous = self.active()
    instance["CSTORE_ENABLED"] = True  # Activate the first worker without asking dAuth to rotate the second.
    accepted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "mixed-storage-update", "expected_revision": 1},
      auth_result={"escrow_owner": "owner"}, app_id="app", configs={node: initial for node in placement},
      prior_pipeline=previous, is_create=False,
    )
    self.finalize(self.operation(accepted["operation_id"]))
    bundle = self.state.secrets["DAUTH_JOB_SECRETS", "7"]
    self.assertTrue(bundle["job_secrets"]["PLUGINS"][0]["INSTANCES"][0]["ENV"][key] == expected)

  def test_cstore_override_aliases_and_omission_preserve_only_owned_settings(self):
    self.coordinator.sanitize_name = str
    initial = pipeline()
    initial["PLUGINS"][0]["SIGNATURE"] = "WORKER_APP_RUNNER"
    key = "R1EN_CSTORE_AUTH_SECRET"
    owned = "synthetic-explicit-node-secret" + "0" * 24
    modes = [
      {"byIndex": {"1": {"CSTORE_ENABLED": True, "ENV": {key: owned, "NODE_APP_ONLY": "old"}}}},
      {"BY_INDEX": {"01": {"CSTORE_ENABLED": True, "env": {}}}},  # Same selector, different custody spelling.
      None,  # Old client omits the entire override map while changing placement order.
      {},  # Explicitly removing the selector disables B.
    ]
    previous = None
    for index, overrides in enumerate(modes):
      placement = ["A", "B"] if index < 2 else ["B", "A"]
      desired = copy.deepcopy(initial)
      desired["DEEPLOY_SPECS"]["current_target_nodes"] = placement
      instance = desired["PLUGINS"][0]["INSTANCES"][0]
      instance.update(CSTORE_ENABLED=False, PER_NODE_TARGET_NODES=placement)
      # On create the owner selected the old index value; the editor omits the hidden field afterward.
      instance["SECRET_PATHS"] = [["PER_NODE_CONFIG", "byIndex", "1", "ENV", key]] if not index else []
      if overrides is not None:
        instance["PER_NODE_CONFIG"] = overrides
      accepted = self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": f"storage-overlay-{index}", "expected_revision": index},
        auth_result={"escrow_owner": "owner"}, app_id="app", configs={node: desired for node in placement},
        prior_pipeline=previous, is_create=previous is None,
      )
      operation = self.operation(accepted["operation_id"])
      self.finalize(operation)
      self.assertEqual(operation["outcome"], "succeeded")
      previous = self.active()
      for node in placement:
        saved = self.coordinator.known[node][0]
        self.assertFalse(owned in str(saved))  # Keep the fixture value out of failure output.
        bundle = self.dauth._load_revision_runner_secret_bundle(
          "7", saved["DEEPLOY_SPECS"]["secret_revision"], node,
        )
        runtime = build_runtime_pipeline_config(saved, secret_plugins=bundle["job_secrets"]["PLUGINS"])
        materialized = self.coordinator._materialize_plugins_for_node(runtime["PLUGINS"], node, placement.index(node))
        effective = materialized[0]["INSTANCES"][0]
        opted_in = node == "B" and index < 3
        # A reordered omitted overlay must stay selected under its new address and resolve to its old index value.
        storage_path = ["byIndex", "1"] if index < 2 else ["byNode", "B"]
        expected = [["PER_NODE_CONFIG", *storage_path, "ENV", key]] if index < 3 else []
        self.assertEqual(saved["PLUGINS"][0]["INSTANCES"][0]["SECRET_PATHS"], expected)
        self.assertIs(effective["CSTORE_ENABLED"], opted_in)
        if opted_in:
          self.assertTrue(effective["ENV"].get(key) == owned)
        elif node == "A" or index == 3:
          self.assertNotIn(key, effective["ENV"])
        if index:
          self.assertNotIn("NODE_APP_ONLY", effective["ENV"])

  def test_cstore_node_address_aliases_reuse_only_the_same_target_binding(self):
    self.coordinator.sanitize_name = str
    initial = pipeline()
    initial["PLUGINS"][0]["SIGNATURE"] = "WORKER_APP_RUNNER"
    placement = ["0xai_A", "0xai_B"]
    initial["DEEPLOY_SPECS"]["current_target_nodes"] = placement
    key = "R1EN_CSTORE_AUTH_SECRET"
    owned = "synthetic-explicit-node-secret" + "0" * 24
    alternate = "synthetic-compact-node-secret" + "1" * 24
    selectors = [
      {"0xai_B": {"CSTORE_ENABLED": True, "ENV": {key: owned}}},
      {"B": {}},  # The same target can be identified without the address prefix.
      {"0xai_B": {}},  # The fully qualified spelling must also find the compact binding.
      {"B": {"CSTORE_ENABLED": True, "ENV": {key: alternate}}, "0xai_B": {}},
      {"B": {}, "0xai_B": {}},  # Keep both exact authored bindings and the runner's full-address precedence.
      # Removing the full selector exposes the retained compact one. A must provision its own binding.
      {"B": {}, "A": {"CSTORE_ENABLED": True}},
    ]
    previous = None
    for index, by_node in enumerate(selectors):
      desired = copy.deepcopy(initial)
      instance = desired["PLUGINS"][0]["INSTANCES"][0]
      instance.update(CSTORE_ENABLED=False, PER_NODE_TARGET_NODES=placement,
                      PER_NODE_CONFIG={"byNode": by_node})
      accepted = self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": f"storage-address-{index}", "expected_revision": index},
        auth_result={"escrow_owner": "owner"}, app_id="app", configs={node: desired for node in placement},
        prior_pipeline=previous, is_create=previous is None,
      )
      operation = self.operation(accepted["operation_id"])
      self.finalize(operation)
      self.assertEqual(operation["outcome"], "succeeded")
      previous = self.active()
      for node in placement:
        saved = self.coordinator.known[node][0]
        bundle = self.dauth._load_revision_runner_secret_bundle(
          "7", saved["DEEPLOY_SPECS"]["secret_revision"], node,
        )
        runtime = build_runtime_pipeline_config(saved, secret_plugins=bundle["job_secrets"]["PLUGINS"])
        materialized = self.coordinator._materialize_plugins_for_node(runtime["PLUGINS"], node, placement.index(node))
        effective = materialized[0]["INSTANCES"][0]
        actual = effective["ENV"].get(key)
        if node == "0xai_B":
          self.assertIs(effective["CSTORE_ENABLED"], True)
          self.assertTrue(actual == (alternate if index == 5 else owned))
          if index in (3, 4):
            explicit = runtime["PLUGINS"][0]["INSTANCES"][0]["PER_NODE_CONFIG"]["byNode"]["B"]
            self.assertTrue(explicit["ENV"][key] == alternate)
        elif index == 5:
          self.assertIs(effective["CSTORE_ENABLED"], True)
          self.assertTrue(actual is not None and actual not in (owned, alternate))
        else:
          self.assertIs(effective["CSTORE_ENABLED"], False)
          self.assertTrue(actual is None)  # Keep credential material out of failed assertions.

  def assert_reordered_index_preserves_managed_selection(self, *, explicit, authored_value=None):
    self.coordinator.sanitize_name = str
    initial = pipeline()
    initial["PLUGINS"][0]["SIGNATURE"] = "WORKER_APP_RUNNER"
    key = "R1EN_CSTORE_AUTH_SECRET"
    credentials = {"A": "synthetic-binding-for-A", "B": "synthetic-binding-for-B"}
    placement = ["A", "B"]
    path = ["PER_NODE_CONFIG", "byIndex", "0", "ENV"]
    initial["DEEPLOY_SPECS"]["current_target_nodes"] = placement
    instance = initial["PLUGINS"][0]["INSTANCES"][0]
    instance["ENV"]["BASE_ORDINARY"] = "synthetic-base-selection"
    instance.update(CSTORE_ENABLED=True, PER_NODE_TARGET_NODES=placement, PER_NODE_CONFIG={"byIndex": {
      "0": {"ENV": {key: credentials["A"], "ORDINARY": "synthetic-selected"}},
      "1": {"ENV": {key: credentials["B"]}},
    }}, SECRET_PATHS=[["ENV", "BASE_ORDINARY"], [*path, key], [*path, "ORDINARY"]])
    auth = {"escrow_owner": "owner"}
    created = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "selected-index-create"}, auth_result=auth,
      app_id="app", configs=dict.fromkeys(placement, initial), prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation(created["operation_id"]))
    previous = self.active()
    desired = copy.deepcopy(initial)
    reordered = ["B", "A"]
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = reordered
    edited = desired["PLUGINS"][0]["INSTANCES"][0]
    edited.update(PER_NODE_TARGET_NODES=reordered, PER_NODE_CONFIG={"BY_INDEX": {"00": {"env": {}}, "01": {"env": {}}}})
    if explicit:
      edited["SECRET_PATHS"] = []
      edited["ENV"].pop("BASE_ORDINARY")
    else:
      edited.pop("SECRET_PATHS")
      edited["ENV"]["BASE_ORDINARY"] = dAuth.DAUTH_SECRET_PLACEHOLDER
      if authored_value is not None:
        # A legacy edit can echo the unselected target's mask and echo or replace the selected target's value.
        index_overlays = edited["PER_NODE_CONFIG"]["BY_INDEX"]
        index_overlays["00"]["env"][key] = dAuth.DAUTH_SECRET_PLACEHOLDER
        index_overlays["01"]["env"][key] = authored_value
        if authored_value != dAuth.DAUTH_SECRET_PLACEHOLDER:
          credentials["A"] = authored_value

    def admit(case, config):
      return self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": case, "expected_revision": 1}, auth_result=auth,
        app_id="app", configs=dict.fromkeys(reordered, config), prior_pipeline=previous, is_create=False,
      )

    if explicit:
      # Refuse authored masks at both the old textual slot and its new physical target.
      for index, name in (("00", "ORDINARY"), ("00", key), ("01", key)):
        with self.subTest(index=index, supplied_mask=name):
          authored = copy.deepcopy(desired)
          overlay = authored["PLUGINS"][0]["INSTANCES"][0]["PER_NODE_CONFIG"]["BY_INDEX"][index]
          overlay["env"] = {name: dAuth.DAUTH_SECRET_PLACEHOLDER}
          with self.assertRaisesRegex(ValueError, "Removing a secret selection requires replacement plaintext"):
            admit("unselected-caller-mask", authored)

    edited_operation = self.operation(admit("selected-index-swap", desired)["operation_id"])
    self.finalize(edited_operation)
    self.assertEqual(edited_operation["outcome"], "succeeded")
    for node in reordered:
      saved = self.coordinator.known[node][0]
      saved_row = saved["PLUGINS"][0]["INSTANCES"][0]
      expected = [["PER_NODE_CONFIG", "byIndex", "1", "ENV", key]]
      if not explicit:
        expected.append(["ENV", "BASE_ORDINARY"])
      self.assertCountEqual(saved_row["SECRET_PATHS"], expected)
      self.assertFalse(any(value in str(saved) for value in credentials.values()))
      bundle = self.dauth._load_revision_runner_secret_bundle("7", saved["DEEPLOY_SPECS"]["secret_revision"], node)
      runtime = build_runtime_pipeline_config(saved, secret_plugins=bundle["job_secrets"]["PLUGINS"])
      materialized = self.coordinator._materialize_plugins_for_node(runtime["PLUGINS"], node, reordered.index(node))
      self.assertTrue(materialized[0]["INSTANCES"][0]["ENV"][key] == credentials[node])

  def test_reordered_index_selects_only_the_previously_selected_cstore_binding(self):
    self.assert_reordered_index_preserves_managed_selection(explicit=True)

  def test_reordered_index_inherits_managed_and_ordinary_selections_on_omission(self):
    self.assert_reordered_index_preserves_managed_selection(explicit=False)

  def test_reordered_index_keeps_omitted_selection_with_an_echoed_managed_mask(self):
    self.assert_reordered_index_preserves_managed_selection(
      explicit=False, authored_value=dAuth.DAUTH_SECRET_PLACEHOLDER,
    )

  def test_reordered_index_keeps_omitted_selection_with_a_managed_replacement(self):
    self.assert_reordered_index_preserves_managed_selection(explicit=False, authored_value="synthetic-new-binding-for-A")

  def assert_mixed_placement_cstore_selection(self, *, retained, mask=False, selections=None):
    self.coordinator.sanitize_name = str
    initial = pipeline()
    initial["PLUGINS"][0]["SIGNATURE"] = "WORKER_APP_RUNNER"
    key, hkey = "R1EN_CSTORE_AUTH_SECRET", "R1EN_CSTORE_AUTH_HKEY"
    credentials = {"A": "synthetic-binding-A", "B": "synthetic-binding-B", "C": "synthetic-new-binding-C"}
    placement = ["A", "B"]
    old_slot = ["PER_NODE_CONFIG", "byIndex", "1", "ENV"]
    initial["DEEPLOY_SPECS"]["current_target_nodes"] = placement
    instance = initial["PLUGINS"][0]["INSTANCES"][0]
    instance.update(CSTORE_ENABLED=True, PER_NODE_TARGET_NODES=placement, PER_NODE_CONFIG={"byIndex": {
      "0": {"ENV": {key: credentials["A"], hkey: "synthetic-namespace-A"}},
      "1": {"ENV": {key: credentials["B"], hkey: "synthetic-namespace-B", "ORDINARY": "synthetic-original-ordinary"}},
    }}, SECRET_PATHS=[[*old_slot, key], [*old_slot, "ORDINARY"]])
    auth = {"escrow_owner": "owner"}
    created = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "mixed-index-create"}, auth_result=auth,
      app_id="app", configs=dict.fromkeys(placement, initial), prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation(created["operation_id"]))
    previous = self.active()
    desired = copy.deepcopy(initial)
    reordered = [retained, "C"]
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = reordered
    edited = desired["PLUGINS"][0]["INSTANCES"][0]
    edited.pop("SECRET_PATHS")  # The legacy client leaves selection handling to the coordinator.
    if selections is not None:
      edited["SECRET_PATHS"] = selections  # Exercise clients that explicitly select or deselect the incoming mask.
    edited.update(PER_NODE_TARGET_NODES=reordered, PER_NODE_CONFIG={"BY_INDEX": {
      "00": {"env": {}},  # The retained worker can reuse its own binding.
      "01": {"env": {
        key: dAuth.DAUTH_SECRET_PLACEHOLDER if mask else credentials["C"], hkey: "synthetic-namespace-C",
        "ORDINARY": "synthetic-replacement-ordinary",
      }},
    }})
    command_count = len(self.coordinator.commands)

    def admit():
      return self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": "mixed-index-edit", "expected_revision": 1}, auth_result=auth,
        app_id="app", configs=dict.fromkeys(reordered, desired), prior_pipeline=previous, is_create=False,
      )

    if mask:
      # Validation runs before custody can stage a revision or a worker can get a command.
      custody_requests = self.http.call_count
      with self.assertRaisesRegex(ValueError, "no saved value for this target") as error:
        admit()
      self.assertFalse(any(value in str(error.exception) for value in credentials.values()))
      self.assertEqual(self.http.call_count, custody_requests)
      self.assertEqual(self.active(), previous)
      self.assertEqual(len(self.coordinator.commands), command_count)
      return

    operation = self.operation(admit()["operation_id"])
    self.finalize(operation)
    self.assertEqual(operation["outcome"], "succeeded")
    published_row = self.active()["PLUGINS"][0]["INSTANCES"][0]
    new_env = published_row["PER_NODE_CONFIG"]["byIndex"]["1"]["ENV"]
    self.assertEqual(new_env, {
      key: dAuth.DAUTH_SECRET_PLACEHOLDER, hkey: "synthetic-namespace-C", "ORDINARY": dAuth.DAUTH_SECRET_PLACEHOLDER,
    })
    for node in reordered:
      saved = self.coordinator.known[node][0]
      saved_row = saved["PLUGINS"][0]["INSTANCES"][0]
      expected = [[*old_slot, "ORDINARY"]]  # Ordinary legacy selection keeps its existing path semantics.
      if retained == "B":
        expected.append(["PER_NODE_CONFIG", "byIndex", "0", "ENV", key])
      self.assertCountEqual(saved_row["SECRET_PATHS"], expected)
      self.assertFalse(any(value in str(saved) for value in credentials.values()))
      self.assertNotIn("synthetic-replacement-ordinary", str(saved))
      bundle = self.dauth._load_revision_runner_secret_bundle("7", saved["DEEPLOY_SPECS"]["secret_revision"], node)
      runtime = build_runtime_pipeline_config(saved, secret_plugins=bundle["job_secrets"]["PLUGINS"])
      materialized = self.coordinator._materialize_plugins_for_node(runtime["PLUGINS"], node, reordered.index(node))
      effective = materialized[0]["INSTANCES"][0]["ENV"]
      self.assertTrue(effective[key] == credentials[node])
      self.assertEqual(effective[hkey], f"synthetic-namespace-{node}")
      if node == "C":
        self.assertEqual(effective["ORDINARY"], "synthetic-replacement-ordinary")

  def test_removed_slot_does_not_duplicate_a_retained_workers_selection(self):
    self.assert_mixed_placement_cstore_selection(retained="B")

  def test_removed_workers_managed_selection_is_not_inherited_by_the_new_worker(self):
    self.assert_mixed_placement_cstore_selection(retained="A")

  def test_new_target_cannot_echo_a_removed_workers_managed_mask(self):
    self.assert_mixed_placement_cstore_selection(retained="A", mask=True)

  def test_new_target_missing_value_precedes_explicit_selection_validation(self):
    self.assert_mixed_placement_cstore_selection(retained="A", mask=True, selections=[])

  def test_new_target_missing_value_when_mask_is_selected(self):
    self.assert_mixed_placement_cstore_selection(retained="A", mask=True, selections=[
      ["PER_NODE_CONFIG", "byIndex", "1", "ENV", "R1EN_CSTORE_AUTH_SECRET"],
    ])

  def test_lifecycle_resolves_exact_replica_before_an_authorized_alias(self):
    key = "R1EN_CSTORE_AUTH_SECRET"
    initial = pipeline()
    group = initial["PLUGINS"][0]
    group["SIGNATURE"] = "WORKER_APP_RUNNER"
    source = group["INSTANCES"][0]
    source.update(CSTORE_ENABLED=False, ENV={key: "synthetic-source-binding"})
    replica = {
      "INSTANCE_ID": "physical-replica", "CSTORE_ENABLED": False,
      "ENV": {key: "synthetic-exact-binding", "OPAQUE": "synthetic-exact-ordinary"},
      "SECRET_PATHS": [["ENV", key], ["ENV", "OPAQUE"]],
    }
    group["INSTANCES"].append(replica)
    auth = {"escrow_owner": "owner"}
    created = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "exact-replica-create"}, auth_result=auth,
      app_id="app", configs={"A": initial}, prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation(created["operation_id"]))
    previous = self.active()
    desired = copy.deepcopy(initial)
    # Reorder positions to make an alias lookup return a different saved value from the exact row.
    desired["PLUGINS"][0]["INSTANCES"] = [{
      "INSTANCE_ID": "physical-replica", "CSTORE_ENABLED": False,
      "ENV": {"OPAQUE": dAuth.DAUTH_SECRET_PLACEHOLDER},
    }]
    aliases = {("WORKER_APP_RUNNER", "physical-replica"): ("WORKER_APP_RUNNER", "worker")}
    admitted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "exact-replica-edit", "expected_revision": 1}, auth_result=auth,
      app_id="app", configs={"A": desired}, prior_pipeline=previous, is_create=False, identity_aliases=aliases,
    )
    operation = self.operation(admitted["operation_id"])
    self.finalize(operation)
    saved = self.active()
    self.assertEqual(saved["PLUGINS"][0]["INSTANCES"][0]["SECRET_PATHS"], replica["SECRET_PATHS"])
    bundle = self.dauth._load_revision_runner_secret_bundle("7", saved["DEEPLOY_SPECS"]["secret_revision"], "A")
    runtime = build_runtime_pipeline_config(saved, secret_plugins=bundle["job_secrets"]["PLUGINS"])
    self.assertTrue(runtime["PLUGINS"][0]["INSTANCES"][0]["ENV"] == replica["ENV"])

  def test_lifecycle_keeps_optional_identifier_selection_with_winning_overlay(self):
    hkey, username = "R1EN_CSTORE_AUTH_HKEY", "REDMESH_BOOTSTRAP_ADMIN_USERNAME"
    original_user = "synthetic-selected-admin"
    public_namespace = "synthetic-public-namespace"
    placement = ["A", "B"]
    initial = pipeline()
    initial["DEEPLOY_SPECS"]["current_target_nodes"] = placement
    group = initial["PLUGINS"][0]
    group["SIGNATURE"] = "WORKER_APP_RUNNER"
    group["INSTANCES"][0].update(
      CSTORE_ENABLED=False, PER_NODE_TARGET_NODES=placement,
      PER_NODE_CONFIG={
        "byIndex": {"1": {"ENV": {hkey: "synthetic-overridden-namespace", username: original_user}}},
        "byNode": {"B": {"ENV": {hkey: public_namespace}}},
      },
      SECRET_PATHS=[["PER_NODE_CONFIG", "byIndex", "1", "ENV", key] for key in (hkey, username)],
    )
    auth = {"escrow_owner": "owner"}
    created = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "selected-identifiers-create"}, auth_result=auth,
      app_id="app", configs=dict.fromkeys(placement, initial), prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation(created["operation_id"]))
    previous = self.active()
    reordered = ["B", "A"]
    desired = copy.deepcopy(initial)
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = reordered
    edited = desired["PLUGINS"][0]["INSTANCES"][0]
    edited.pop("PER_NODE_CONFIG")
    edited.update(PER_NODE_TARGET_NODES=reordered, SECRET_PATHS=[])
    admitted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "selected-identifiers-edit", "expected_revision": 1}, auth_result=auth,
      app_id="app", configs=dict.fromkeys(reordered, desired), prior_pipeline=previous, is_create=False,
    )
    self.finalize(self.operation(admitted["operation_id"]))
    saved = self.coordinator.known["B"][0]
    row = saved["PLUGINS"][0]["INSTANCES"][0]
    self.assertEqual(row["SECRET_PATHS"], [["PER_NODE_CONFIG", "byNode", "B", "ENV", username]])
    self.assertEqual(row["PER_NODE_CONFIG"]["byNode"]["B"]["ENV"], {
      hkey: public_namespace, username: dAuth.DAUTH_SECRET_PLACEHOLDER,
    })
    bundle = self.dauth._load_revision_runner_secret_bundle("7", saved["DEEPLOY_SPECS"]["secret_revision"], "B")
    runtime = build_runtime_pipeline_config(saved, secret_plugins=bundle["job_secrets"]["PLUGINS"])
    materialized = self.coordinator._materialize_plugins_for_node(runtime["PLUGINS"], "B", 0)
    actual = materialized[0]["INSTANCES"][0]["ENV"]
    self.assertTrue(actual[hkey] == public_namespace and actual[username] == original_user)

  def test_scaled_storage_redistribution_accepts_signed_logical_survivor(self):
    self.coordinator.sanitize_name = str
    unique = iter(range(10))
    self.coordinator.uuid = lambda size: f"replica-{next(unique)}".ljust(size, "x")
    initial = pipeline()
    initial["DEEPLOY_SPECS"].update(job_app_type="stack", node_res_req={"cpu": 1, "memory": "1g"})
    group = initial["PLUGINS"][0]
    group["SIGNATURE"] = "WORKER_APP_RUNNER"
    group["INSTANCES"][0].update(
      CSTORE_ENABLED=True, CONTAINER_RESOURCES={"cpu": ".25", "memory": "256m", "storage": "0g"},
    )
    second = copy.deepcopy(group["INSTANCES"][0])
    second["INSTANCE_ID"] = "second"
    group["INSTANCES"].append(second)
    created = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "storage-redistribution-create"},
      auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": initial},
      prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation(created["operation_id"]))
    accepted = self.coordinator._admit_scale_up_operation(
      {"job_id": 7, "request_id": "storage-redistribution-scale", "expected_revision": 1},
      {"escrow_owner": "owner"}, ["B"],
    )
    scaled = self.operation(accepted["operation_id"])
    self.finalize(scaled)
    previous = self.active()
    desired = copy.deepcopy(previous)
    survivor = desired["PLUGINS"][0]["INSTANCES"].pop()
    survivor.update(CONTAINER_RESOURCES={"cpu": ".5", "memory": "512m", "storage": "0g"}, ENV={})
    desired["PLUGINS"][0]["INSTANCES"] = [survivor]
    accepted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "storage-redistribution-edit", "expected_revision": 2,
               "plugins": [{"instance_id": "second"}]},
      auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": desired, "B": desired},
      prior_pipeline=previous, is_create=False, resource_tier={"cpu": 1, "memory": "1g"},
    )
    edited = self.operation(accepted["operation_id"])
    self.assertEqual(edited["mutation"], "resource_redistribution_v1")
    self.assertEqual(edited["instances"], {node: [identities[1]] for node, identities in scaled["instances"].items()})

  def operation(self, operation_id=None):
    """Reload a persisted operation from the fixture coordinator.

    Select a specific operation for jobs with more than one revision.

    Parameters
    ----------
    operation_id : str, optional
      Signed operation identifier. A fixture with one operation may omit it.

    Returns
    -------
    dict
      An independent copy of the stored coordinator snapshot.

    Examples
    --------
    >>> snapshot = self.operation()  # doctest: +SKIP
    """
    # Select the requested snapshot when an earlier published operation belongs to the same job.
    return copy.deepcopy(next(iter(self.coordinator._operation_records(operation_id=operation_id).values())))

  def token(self, bundle):
    return bundle['job_secrets']['PLUGINS'][0]['INSTANCES'][0]['ENV']['CF_TUNNEL_TOKEN']

  def finalize(self, operation):
    self.coordinator._advance_deployment_operation(operation)
    if operation['kind'] == 'update':
      report(self.state, operation, 'retire', 'stopped')
      self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.running(operation)

  def running(self, operation, attempt='configs'):
    # NetMon stand-in: each node now reports the config it was sent.
    plan = self.coordinator._load_operation_plan(operation)
    self.coordinator.known = {node: [copy.deepcopy(config)] for node, config in plan[attempt].items()}

  def active(self):
    pointer = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']
    return self.state.blobs.get_json(pointer['pipeline_cid'])

  def _admit_resource_removal(self, storage_mb=0, survivor_memory="1g", publish_previous=False):
    """Admit a balanced two-container Stack edit through the coordinator.

    Move the second container's budget to the survivor using the existing working pipeline.

    Parameters
    ----------
    storage_mb : int, optional
      Starting storage per container in MiB.
    survivor_memory : str, optional
      Memory requested for the surviving container.
    publish_previous : bool, optional
      Publish the source revision through normal custody before editing it. By default use a legacy source.

    Returns
    -------
    dict
      The accepted resource redistribution operation.

    Examples
    --------
    >>> edit = self._admit_resource_removal(publish_previous=True)  # doctest: +SKIP
    """
    # Two same-signature rows, with different protected credentials, occupy the initial placement.
    previous = pipeline()
    previous["DEEPLOY_SPECS"].update(job_app_type="stack", node_res_req={"cpu": 1, "memory": "2g"})
    group = previous["PLUGINS"][0]
    group["SIGNATURE"] = "CONTAINER_APP_RUNNER"
    kept = group["INSTANCES"][0]
    kept.update(CONTAINER_RESOURCES={"cpu": ".4", "memory": "512m", "storage": f"{storage_mb}m"})
    removed = copy.deepcopy(kept)
    removed.update(INSTANCE_ID="removed", ENV={"CF_TUNNEL_TOKEN": "removed-token"})
    group["INSTANCES"].insert(0, removed)
    if publish_previous:
      # Start from a versioned working grant published by the normal custody and lifecycle paths.
      accepted = self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": "initial"}, auth_result={"escrow_owner": "owner"},
        app_id="app", configs={"A": previous}, prior_pipeline=None, is_create=True)
      self.finalize(self.operation(accepted['operation_id']))  # Observe worker readiness before publication.
      previous = self.active()  # A real edit sees the stored, redacted working revision.
    else:
      cid = self.state.blobs.add_json(previous)  # Existing fixtures cover upgrades from legacy jobs.
      self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"] = cid
      self.coordinator.known = {"A": [previous]}
    desired = copy.deepcopy(previous)
    desired["PLUGINS"][0]["INSTANCES"].pop(0)
    survivor = desired["PLUGINS"][0]["INSTANCES"][0]
    survivor.update(CONTAINER_RESOURCES={"cpu": ".8", "memory": survivor_memory, "storage": f"{2 * storage_mb}m"},
                    ENV={"CF_TUNNEL_TOKEN": dAuth.DAUTH_SECRET_PLACEHOLDER})
    accepted = self.coordinator._admit_prepared_deployment(
      request={"job_id": 7, "request_id": "split", "expected_revision": previous["DEEPLOY_SPECS"]["revision"],
               "plugins": [{"instance_id": "worker"}]}, auth_result={"escrow_owner": "owner"},
      app_id="app", configs={"A": desired}, prior_pipeline=previous, is_create=False,
      resource_tier={"cpu": 1, "memory": "2g"}, deferred_capacity=True)
    self.assertEqual(accepted["status_code"], 202)
    return self.operation(accepted['operation_id'])  # A versioned source and its update have separate histories.

  def test_redistribution_stages_by_identity_and_restores_on_capacity_timeout(self):
    from datetime import datetime, timezone
    from naeural_core import constants as ct
    from extensions.business.deeploy.deployment_operations import deployment_operation_phase
    operation = self._admit_resource_removal()
    self.assertEqual(operation["mutation"], "resource_redistribution_v1")
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, "retire", "stopped")
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "waiting_for_capacity")
    # The old packet has ample capacity. Its sender timestamp makes it unusable after a stop.
    sampled = datetime.fromtimestamp(self.state.now - 1, timezone.utc).strftime(ct.HB.TIMESTAMP_FORMAT)
    sample = {"DEPLOYMENT_CAPACITY_OBSERVATION": [self.state.now - 1, self.state.now],
              ct.HB.CURRENT_TIME: sampled, ct.PAYLOAD_DATA.EE_TIMEZONE: "UTC+0",
              ct.HB.CPU_NR_CORES: 4, ct.HB.CPU_USED: 10, ct.HB.AVAILABLE_MEMORY: 16, ct.HB.AVAILABLE_DISK: 3}
    self.coordinator.netmon.network_node_last_heartbeat = lambda node: sample
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "waiting_for_capacity")
    self.assertFalse(any(command[1]["DEEPLOY_OPERATION"]["action"] == "start" for command in self.coordinator.commands))
    self.state.now += 2
    sample[ct.HB.CURRENT_TIME] = datetime.fromtimestamp(self.state.now, timezone.utc).strftime(ct.HB.TIMESTAMP_FORMAT)
    sample["DEPLOYMENT_CAPACITY_OBSERVATION"] = [self.state.now, self.state.now]
    self.assertEqual(self.coordinator._post_retirement_capacity("A", operation["capacity_after"]["A"],
                                                              [".8", "1073741824", "0"]), (self.state.now, True))
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "waiting_for_capacity")  # First post-stop sample is the fence.
    self.state.now += 1
    sample[ct.HB.CURRENT_TIME] = datetime.fromtimestamp(self.state.now, timezone.utc).strftime(ct.HB.TIMESTAMP_FORMAT)
    sample["DEPLOYMENT_CAPACITY_OBSERVATION"] = [self.state.now, self.state.now]
    sample[ct.HB.AVAILABLE_MEMORY] = 0.01
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "waiting_for_capacity")
    self.state.now = operation["deadline"]
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "restoring_previous")
    self.assertEqual(operation["error"]["code"], "POST_RETIRE_CAPACITY_UNCONFIRMED")
    report(self.state, operation, "restore", "ready")
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation["recovery"], "completed")
    self.assertEqual(len(self.active()["PLUGINS"][0]["INSTANCES"]), 2)

  def _end_resource_removal(self):
    """Leave a balanced resource removal waiting for one worker's stop.

    Advance the coordinator through its actual grace deadline and reload the signed record.

    Parameters
    ----------
    None

    Returns
    -------
    dict
      The persisted terminal update before any attempt to release custody.

    Examples
    --------
    >>> operation = self._end_resource_removal()  # doctest: +SKIP
    """
    operation = self._admit_resource_removal(publish_previous=True)  # Stage both attempts over a working grant.
    self.coordinator._advance_deployment_operation(operation)  # Enter retirement without a worker receipt.
    self.assertEqual(operation['phase'], 'resources_v1_retiring_previous')
    self.state.now = operation['deadline'] + 3600  # One hour beyond the missing-stop deadline.
    self.coordinator._advance_deployment_operation(operation)  # Save the failure before contacting custody.
    self.assertEqual(operation['phase'], 'completed')  # Older coordinators also store this unprefixed form.
    return self.operation(operation['operation_id'])  # Reload the durable snapshot of this specific edit.

  def test_ended_redistribution_retries_only_the_deploy_grant_and_repairs_final_status(self):
    """Drain terminal cleanup after a partial custody write and coordinator restart.

    The private restore grant and working pipeline survive. Final signed repair resumes without dispatching work.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_ended_redistribution_retries_only_the_deploy_grant_and_repairs_final_status()  # doctest: +SKIP
    """
    terminal = self._end_resource_removal()  # Establish the accepted balanced edit and the durable stop failure.
    deploy_revision = terminal['operation_id'] + ':deploy'  # Custody derives the revision from the signed operation.
    deploy_key = '7|' + deploy_revision  # The private registry namespaces each revision under its job.
    restore_revision = terminal['operation_id'] + ':restore'  # This grant must remain available for the old workers.
    restore = self.dauth._deployment_secret_record('7', restore_revision)  # Read through the custody accessor.
    self.assertTrue(restore['job_secrets'])  # An empty record would make the preservation check vacuous.
    pointer = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']  # The job continues to point to its last working revision.
    working = self.dauth._deployment_secret_record('7', terminal['previous_secret_revision'])  # Published grant.
    self.assertTrue(working['job_secrets'])  # Verify there are distinct working credentials at risk.
    self.assertTrue(self.dauth._deployment_secret_record('7', deploy_revision))  # There is a staged grant to erase.
    self.coordinator = Coordinator(self.state)  # Start a new coordinator instance from the shared persisted state.
    self.state.fail_write = lambda bucket, field: 'before' if field == deploy_key else None  # Interrupt erasure only.
    self.coordinator._reconcile_coordinator_operations()  # The revocation marker can succeed before erasure does.
    marker = dict(job_id='7', revision=deploy_revision)  # This is all the nonsecret identity the marker should retain.
    self.assertEqual(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', deploy_key + '|revoked'], marker)
    self.assertTrue(self.operation(terminal['operation_id'])['abandoned_deploy_revocation_pending'])  # Retry required.
    # Let erasure finish, then interrupt the coordinator's save so that it must replay the completed custody request.
    self.state.fail_write = lambda bucket, field: 'before' if bucket == 'DEEPLOY_OPERATIONS' else None
    self.state.now += 10
    self.coordinator._reconcile_coordinator_operations()  # Repeating the marker write finishes the erasure.
    self.assertEqual(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', deploy_key], dict(marker, revoked=True))
    self.assertTrue(self.operation(terminal['operation_id'])['abandoned_deploy_revocation_pending'])  # Save failed.
    self.state.fail_write = None  # The repeated request must converge even after both private writes already succeeded.
    self.state.now += 20
    self.coordinator._reconcile_coordinator_operations()  # Persist the confirmed terminal result and restart peer repair.
    self.assertEqual(self.dauth._deployment_secret_record('7', restore_revision), restore)  # Still usable via custody.
    self.assertEqual(self.dauth._deployment_secret_record('7', terminal['previous_secret_revision']), working)
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], pointer)  # Existing job still owns its publication.
    final = self.operation(terminal['operation_id'])  # Only the pending cleanup is resolved.
    self.assertNotIn('abandoned_deploy_revocation_pending', final)
    self.assertEqual((final['outcome'], final['recovery'], final['unconfirmed_nodes']), ('failed', 'blocked', ['A']))
    writes = len(self.state.writes)  # Distinguish the following repair from the successful cleanup save.
    self.state.now += 31  # Pass the completed-snapshot resend throttle.
    self.coordinator._reconcile_coordinator_operations()  # Only the existing terminal record is republished.
    slot = final['operation_id'] + '|' + str(final['sequence'] % 8)  # Repair uses the same bounded sequence slot.
    self.assertIn(('oracle', 'DEEPLOY_OPERATIONS', slot), self.state.writes[writes:])  # Peers get the cleared record.
    self.assertTrue(all(bucket == 'DEEPLOY_OPERATIONS' for _, bucket, _ in self.state.writes[writes:]))  # No custody retries.
    self.assertEqual(self.operation(terminal['operation_id']), final)  # Repair retains the same signature and sequence.
    self.assertFalse(self.coordinator.commands)  # The restarted coordinator issued no workload commands.

  def test_queued_redistribution_releases_unused_grants_before_retirement(self):
    operation = self._admit_resource_removal(publish_previous=True)
    pointer = self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]
    prior = self.dauth._deployment_secret_record("7", operation["previous_secret_revision"])
    refs = [operation["operation_id"] + ":" + attempt for attempt in ("deploy", "restore")]
    self.assertTrue(all(self.dauth._deployment_secret_record("7", ref) for ref in refs))
    count = len(self.coordinator.commands)
    # The coordinator's verified history becomes available only after this edit was accepted.
    with patch("extensions.business.deeploy.deployment_operations.outstanding_handoffs", return_value={"B": []}):
      self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation["phase"], operation["outcome"], operation["unconfirmed_nodes"]), ("completed", "failed", []))
    self.assertEqual(len(self.coordinator.commands), count)
    self.assertEqual(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"], pointer)
    restarted = Coordinator(self.state)  # Cleanup uses only the signed queued operation after restart.
    restarted._reconcile_coordinator_operations()
    final = restarted._operation_records()[operation["operation_id"]]
    self.assertNotIn("abandoned_deploy_revocation_pending", final)
    self.assertEqual(self.dauth._deployment_secret_record("7", operation["previous_secret_revision"]), prior)
    for ref in refs:
      with self.assertRaisesRegex(ValueError, "revoked"):
        self.dauth._deployment_secret_record("7", ref)
    self.assertFalse(restarted.commands)

  def test_terminal_redistribution_refuses_incomplete_cleanup_authority(self):
    """Refuse terminal actions without the recorded abandonment and intact custody binding.

    Submit each negative control through the normal SDK with a fresh request signature. The private registry
    must not receive any writes when a request fails.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_terminal_redistribution_refuses_incomplete_cleanup_authority()  # doctest: +SKIP
    """
    terminal = self._end_resource_removal()  # Common correctly signed baseline for each independent refusal.
    for action, changes, active in (
      ('status', {}, None), ('prepare', {}, None), ('commit', {}, None), ('delete', {}, None),
      ('revoke', {}, 'restore'), ('revoke', {'kind': 'create'}, None), ('revoke', {'outcome': 'succeeded'}, None),
      ('revoke', {'abandoned_deploy_revocation_pending': False}, None), ('revoke', {'error': {}}, None),
      ('revoke', {'recovery': 'completed'}, None), ('revoke', {'blocked_phase': 'accepted'}, None),
      ('revoke', {'unconfirmed_nodes': []}, None), ('revoke', {'unconfirmed_nodes': ['other']}, None),
      ('revoke', {'mutation': 'same_host_repair_v1'}, None), ('revoke', {'target_revision': terminal['target_revision'] + 1}, None),
      ('revoke', {'phase': 'resources_v1_completed'}, None), ('revoke', {'sequence': terminal['sequence'] - 1}, None),
    ):
      with self.subTest(action=action, changes=changes, active=active):
        candidate = dict(terminal, **changes)  # Change only the named aspect of the signed record.
        self.coordinator.bc.sign(candidate)  # Exercise the phase, plan and freshness checks after authentication.
        writes = len(self.state.writes)  # No custody change may precede the refusal.
        with self.assertRaises(RuntimeError):  # The SDK reports dAuth refusal at the coordinator boundary.
          # Supply the SDK's required publication envelope so commit/delete reach the dAuth phase guard too.
          self.coordinator._deployment_secret_request(action, candidate, active_attempt=active, pointer={})
        self.assertEqual(len(self.state.writes), writes)

  def test_capacity_expiry_uses_receiver_clock_and_worker_proof_age(self):
    from naeural_core import constants as ct

    for skew in (-300, 300):
      with self.subTest(worker_skew_seconds=skew):
        now = self.state.now
        sampled = now + skew
        proof = dict(layout="layout", checked_at=sampled - 2, fits=True)
        Engine("A").sign(proof)
        frame = {"DEPLOYMENT_CAPACITY_OBSERVATION": [sampled, now - 1], ct.HB.CPU_NR_CORES: 4,
                 ct.HB.CPU_USED: 5, ct.HB.AVAILABLE_MEMORY: 8, "DEPLOYMENT_VOLUME_CAPACITY_V1": {"layout": proof}}
        self.coordinator.netmon.network_node_last_heartbeat = lambda node: frame
        check = self.coordinator._post_retirement_capacity
        self.assertEqual(check("A", sampled - 4, ["1", "100", "1"], "layout"), (sampled, True))
        self.assertEqual(check("A", sampled, ["1", "100", "1"], "layout"), (None, False))
        frame["DEPLOYMENT_CAPACITY_OBSERVATION"][1] = now - 59  # A two-second-old proof was already 61s old here.
        self.assertEqual(check("A", sampled - 4, ["1", "100", "1"], "layout"), (sampled, False))
        frame["DEPLOYMENT_CAPACITY_OBSERVATION"][1] = now - 61
        self.assertEqual(check("A", sampled - 4, ["1", "100", "0"]), (None, False))

  def test_positive_storage_requires_fresh_signed_proof_for_the_exact_desired_layout(self):
    from datetime import datetime, timezone
    from naeural_core import constants as ct
    from extensions.business.container_apps.volume_capacity import layout_key
    from extensions.business.deeploy.deployment_operations import deployment_operation_phase
    op = self._admit_resource_removal(storage_mb=16)
    self.coordinator._advance_deployment_operation(op)
    report(self.state, op, "retire", "stopped")
    self.coordinator._advance_deployment_operation(op)
    sample = {ct.PAYLOAD_DATA.EE_TZ: "UTC", ct.HB.CPU_NR_CORES: 4, ct.HB.CPU_USED: 0,
              ct.HB.AVAILABLE_MEMORY: 2, ct.HB.AVAILABLE_DISK: 10000}
    self.coordinator.netmon.network_node_last_heartbeat = lambda node: sample
    def advance():
      self.state.now += 1
      sample[ct.HB.CURRENT_TIME] = datetime.fromtimestamp(self.state.now, timezone.utc).strftime(ct.HB.TIMESTAMP_FORMAT)
      sample["DEPLOYMENT_CAPACITY_OBSERVATION"] = [self.state.now, self.state.now]
      self.coordinator._advance_deployment_operation(op)
      return deployment_operation_phase(op)
    self.assertEqual(advance(), "waiting_for_capacity")  # Root disk alone cannot release the deployment.
    node, payload = self.coordinator.commands[-1]
    command = payload["DEEPLOY_OPERATION"]
    self.assertEqual(command["action"], "check_volume_capacity_v1")
    self.assertEqual(command["volume_rows"], [["worker", str(32 * 1024 ** 2), {}, [], {}]])
    key = layout_key(node, op["operation_id"], command["volume_rows"])
    for signer, layout, when, enough in (("other", key, self.state.now, True),
                                        (node, "wrong", self.state.now, True),
                                        (node, key, self.state.now - 61, True),
                                        (node, key, self.state.now, False)):
      proof = dict(layout=layout, checked_at=when, fits=enough)
      Engine(signer).sign(proof)
      sample["DEPLOYMENT_VOLUME_CAPACITY_V1"] = {key: proof}
      self.assertEqual(advance(), "waiting_for_capacity")
    proof["fits"] = True  # Altering a worker's negative result invalidates its signature.
    self.assertEqual(advance(), "waiting_for_capacity")
    proof.update(checked_at=self.state.now)
    Engine(node).sign(proof)
    sample[ct.HB.AVAILABLE_DISK] = 0  # The root filesystem cannot veto a positive signed volume result.
    self.assertEqual(advance(), "waiting_for_readiness")

  def test_legacy_native_update_recovers_worker_ceiling_when_both_requests_omit_it(self):
    previous = pipeline()
    previous["DEEPLOY_SPECS"]["job_app_type"] = "native"  # This older client never sent node_res_req.
    group = previous["PLUGINS"][0]
    group["SIGNATURE"] = "CONTAINER_APP_RUNNER"
    group["INSTANCES"] = [{"INSTANCE_ID": iid, "CONTAINER_RESOURCES": {"cpu": 1, "memory": "7g"}}
                          for iid in ("first", "second")]
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"] = self.state.blobs.add_json(previous)
    self.coordinator.known = {"A": [previous]}  # The saved revision and worker report agree.

    def admit_pair(first, second):
      desired = copy.deepcopy(previous)
      rows = desired["PLUGINS"][0]["INSTANCES"]
      for row, memory in zip(rows, (first, second)):
        row["CONTAINER_RESOURCES"]["memory"] = memory
      request_rows = [{"plugin_signature": group["SIGNATURE"], "instance_id": row["INSTANCE_ID"],
                       "CONTAINER_RESOURCES": row["CONTAINER_RESOURCES"]} for row in rows]
      return self.coordinator._admit_prepared_deployment(
        request={"job_id": 7, "request_id": "legacy-" + first, "expected_revision": 0, "plugins": request_rows},
        auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": desired}, prior_pipeline=previous,
        is_create=False, resource_tier={"cpu": 3, "memory": "14g"})

    with self.assertRaisesRegex(ValueError, "worker tier"):
      admit_pair("11g", "3g")  # Balanced total; one row exceeds the historical N-ENTRY usable limit.
    self.assertFalse(self.coordinator._operation_records())
    self.assertEqual(admit_pair("10g", "4g")["status_code"], 202)
    self.assertEqual(self.operation()["mutation"], "resource_redistribution_v1")

  def test_redistribution_publishes_one_survivor_after_two_fresh_worker_samples(self):
    from datetime import datetime, timezone
    from naeural_core import constants as ct
    from extensions.business.deeploy.deployment_operations import deployment_operation_phase
    with self.assertRaisesRegex(ValueError, "minimum 6 MiB"):
      self._admit_resource_removal(survivor_memory="6m")  # Its 90% reservation is below Docker's minimum.
    self.assertFalse(self.coordinator.commands)  # No retirement was issued for that unlaunchable config.
    operation = self._admit_resource_removal(survivor_memory=".0009765625T")
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, "retire", "stopped")
    self.coordinator._advance_deployment_operation(operation)
    def fresh(node):
      return {"DEPLOYMENT_CAPACITY_OBSERVATION": [self.state.now, self.state.now],
              ct.HB.CURRENT_TIME: datetime.fromtimestamp(self.state.now, timezone.utc).strftime(ct.HB.TIMESTAMP_FORMAT),
              ct.PAYLOAD_DATA.EE_TZ: "UTC", ct.HB.CPU_NR_CORES: 2, ct.HB.CPU_USED: 30,
              ct.HB.AVAILABLE_MEMORY: 1, ct.HB.AVAILABLE_DISK: 0}
    self.coordinator.netmon.network_node_last_heartbeat = fresh
    self.state.now += 1
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "waiting_for_capacity")
    operation = self.operation()  # A coordinator restart reloads the first heartbeat fence.
    self.state.now += 1
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(deployment_operation_phase(operation), "waiting_for_readiness")
    self.coordinator._advance_deployment_operation(operation)
    _, command = self.coordinator.commands[-1]
    self.assertEqual(command["PLUGINS"][0]["INSTANCES"][0]["CONTAINER_RESOURCES"]["memory"], "1024m")
    report(self.state, operation, "deploy", "ready")
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation["outcome"], "succeeded")
    self.assertEqual([i["INSTANCE_ID"] for i in self.active()["PLUGINS"][0]["INSTANCES"]], ["worker"])
    self.assertEqual(self.token(self.state.secrets["DAUTH_JOB_SECRETS", "7"]), "fresh-token")

  def test_ordinary_deploy_and_restore_translate_saved_terabyte_memory(self):
    from extensions.business.deeploy.tests.test_deployment_operations import Coordinator as CommandRecorder
    for raw, wire in ((".00048828125TB", "512m"), ("0.001t", "1048.57599925994873046875m"), ("512m", "512m")):
      with self.subTest(raw=raw):
        recorder = CommandRecorder()
        operation = recorder.operation("update")  # An ordinary edit can load a previously saved terabyte spelling.
        config = pipeline()
        group = config["PLUGINS"][0]
        group["SIGNATURE"] = "CONTAINER_APP_RUNNER"
        resources = group["INSTANCES"][0]["CONTAINER_RESOURCES"] = {"memory": raw}
        for attempt in ("deploy", "restore"):
          recorder._send_operation_commands(operation, {"A": config}, attempt, "start", {})
          sent = recorder.commands[-1][1]["PLUGINS"][0]["INSTANCES"][0]["CONTAINER_RESOURCES"]
          self.assertEqual(sent["memory"], wire)  # Both starts must work on a pre-terabyte runner.
        self.assertEqual(resources["memory"], raw)  # Keep the original plan intact for reloads and retries.

  def test_irrepresentable_terabyte_limit_refused_before_saving_or_stopping(self):
    previous = pipeline()
    previous["PLUGINS"][0]["SIGNATURE"] = "CONTAINER_APP_RUNNER"
    desired = copy.deepcopy(previous)
    self.coordinator.netmon.network_node_last_heartbeat = lambda node: {"VERSION": "2.10.843 | 7.7.364 | sdk"}
    for config in (desired, previous):
      with self.subTest(saved=config is previous):
        config["PLUGINS"][0]["INSTANCES"][0]["CONTAINER_RESOURCES"] = {"memory": "8192.000000000001T"}
        self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"] = self.state.blobs.add_json(previous)
        self.coordinator.known = {"A": [previous]}
        with self.assertRaisesRegex(ValueError, "exact.*memory|memory.*exact"):
          self.coordinator._admit_prepared_deployment(
            request={"job_id": 7, "request_id": "unrepresentable-ram", "expected_revision": 0},
            auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": desired},
            prior_pipeline=previous, is_create=False,
          )
        self.assertFalse(self.coordinator.commands)  # Neither the rejected edit nor its restore retired the job.
        self.assertFalse(self.coordinator._operation_records(job_id=7))
        config["PLUGINS"][0]["INSTANCES"][0].pop("CONTAINER_RESOURCES")

  def test_current_worker_keeps_unrounded_large_historical_cap(self):
    config = pipeline()
    group = config["PLUGINS"][0]
    group["SIGNATURE"] = "CONTAINER_APP_RUNNER"
    raw = "8192.000000000001T"  # One byte beyond the exact-integer boundary of older Docker's float parser.
    group["INSTANCES"][0]["CONTAINER_RESOURCES"] = {"memory": raw}
    self.coordinator.netmon.network_node_supports_exact_container_memory = lambda node: node == "A"
    self.assertEqual(self.coordinator._worker_memory_overrides(config, "A"), [])
    with self.assertRaisesRegex(ValueError, "exact"):
      self.coordinator._worker_memory_overrides(config, "B")  # Each target needs its own observation.
    self.coordinator.netmon.network_node_supports_exact_container_memory = lambda node: False
    self.assertEqual(self.coordinator._worker_memory_overrides(config), [])  # An accepted restore can outlive that check.
    self.assertEqual(group["INSTANCES"][0]["CONTAINER_RESOURCES"]["memory"], raw)

  def test_create_stages_only_on_dauth_and_publishes_after_readiness(self):
    self.assertEqual(self.admit()['status_code'], 202)
    operation = self.operation()
    self.assertNotIn(('DEEPLOY_DEPLOYED_JOBS', '7'), self.state.public)
    self.assertEqual(operation['phase'], 'accepted')
    self.assertNotIn('fresh-token', str(self.state.blobs.data) + str(self.state.public))
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'fresh-token')
    self.assertEqual(self.state.secrets['DAUTH_JOB_SECRETS', '7']['EE_SENDER'], 'dauth')
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']['EE_SENDER'], 'oracle')

  def test_legacy_reordered_workers_reject_before_custody(self):
    # Synthetic job 31 shape: both identities changed; the same two workers report
    # reversed commands, peers and placement. The original NetMon snapshots were not retained.
    stored = pipeline()
    stored['DEEPLOY_SPECS'] = {'job_id': 31, 'current_target_nodes': ['old-A', 'old-B']}
    plugin = stored['PLUGINS'][0]
    plugin['SIGNATURE'] = 'WORKER_APP_RUNNER'
    plugin['INSTANCES'][0].update(BUILD_AND_RUN_COMMANDS=['build', 'install'], CHAINSTORE_PEERS=['P', 'Q'])
    pointer_key = ('DEEPLOY_DEPLOYED_JOBS', '31')
    cid = self.state.public[pointer_key] = self.state.blobs.add_json(stored)
    running = copy.deepcopy(stored)
    running['DEEPLOY_SPECS']['current_target_nodes'].reverse()
    instance = running['PLUGINS'][0]['INSTANCES'][0]
    instance['BUILD_AND_RUN_COMMANDS'].reverse()
    instance['CHAINSTORE_PEERS'].reverse()
    reports = {node: [running] for node in ('new-A', 'new-B')}
    # The submitted configuration names the current identities; it is distinct from rollback content.
    desired = copy.deepcopy(running)
    desired['DEEPLOY_SPECS']['current_target_nodes'] = list(reports)
    for later_reports in (reports, {}):
      with self.subTest(later_observation_empty=not later_reports):
        self.coordinator.netmon.network_known_pipelines = Mock(side_effect=[reports, later_reports])
        with self.assertRaisesRegex(ValueError, 'repair the stored job first'):
          self.coordinator._admit_prepared_deployment(
            request={'job_id': 31, 'expected_revision': 0, 'request_id': 'legacy-update'},
            auth_result={'escrow_owner': 'owner'}, app_id=stored['NAME'],
            configs={node: copy.deepcopy(desired) for node in reports}, prior_pipeline=stored, is_create=False,
          )
        # A rejected update must leave the old job running and its canonical pointer intact.
        self.assertEqual(self.state.public, {pointer_key: cid})
        self.assertEqual(self.state.writes, [])
        self.assertEqual(self.coordinator.commands, [])
        self.http.assert_not_called()

  def test_waiting_create_and_update_publish_secrets_and_allow_job_commands_and_delete(self):
    previous = None
    operations = []
    for revision in (1, 2):
      cfg = pipeline(secret='token-' + str(revision))
      cfg['PLUGINS'][0]['SIGNATURE'] = 'WORKER_APP_RUNNER'
      accepted = self.coordinator._admit_prepared_deployment(
        request={'request_id': 'source-' + str(revision), 'job_id': 7, 'expected_revision': revision - 1},
        auth_result={'escrow_owner': 'owner'}, app_id='app', configs={'A': cfg},
        prior_pipeline=previous, is_create=previous is None)
      operation = self.coordinator._operation_records()[accepted['operation_id']]
      self.coordinator._advance_deployment_operation(operation)
      if previous:
        report(self.state, operation, 'retire', 'stopped')
        self.coordinator._advance_deployment_operation(operation)
      report(self.state, operation, 'deploy', 'failed', mode='following', error='WORKLOAD_START_FAILED')
      self.coordinator._advance_deployment_operation(operation)
      self.coordinator._advance_deployment_operation(operation)
      previous = self.active()
      self.assertEqual((operation['outcome'], operation['recovery']), ('waiting_for_source', None))
      self.assertEqual(previous['DEEPLOY_SPECS']['revision'], revision)
      self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'token-' + str(revision))
      self.coordinator._assert_no_active_deployment(job_id=7, app_id='app')  # Same guard as restart.
      self.running(operation)
      operations.append(operation)
    ref = '7|' + operations[0]['operation_id'] + ':deploy'
    self.assertIn('revoked', self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', ref])
    self.assertNotIn('stop', [cmd['DEEPLOY_OPERATION']['action'] for _, cmd in self.coordinator.commands])
    deleted = self.coordinator._admit_delete_operation(
      {'request_id': 'delete', 'job_id': 7, 'expected_revision': 2}, {'escrow_owner': 'owner'})
    self.assertEqual(deleted['status_code'], 202)

  def test_custody_reads_do_not_pin_so_their_timeout_bounds_them(self):
    previous, _ = self.legacy()
    self.dauth.r1fs = Mock(wraps=self.state.blobs)
    self.admit(previous)
    self.finalize(self.operation())
    reads = self.dauth.r1fs.get_json.call_args_list
    self.assertGreaterEqual(len(reads), 3)
    self.assertTrue(all(read.kwargs.get('pin') is False and read.kwargs.get('timeout') == 10 for read in reads))

  def test_failed_first_update_restores_old_secrets_with_new_generation(self):
    previous, cid = self.legacy()
    self.admit(previous)
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], cid)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'old-token')
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'retire', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'failed')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'restore', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['outcome'], operation['recovery']), ('failed', 'completed'))
    pointer = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']
    self.assertEqual(pointer['revision'], 1)
    restored = self.state.blobs.get_json(pointer['pipeline_cid'])
    self.assertEqual(restored['DEEPLOY_SPECS']['revision'], 0)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'old-token')
    self.assertTrue(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', '7|' + operation['operation_id'] + ':deploy']['revoked'])
    # Simulate an older peer answering operation repair after restore commit.
    self.state.public = {key: value for key, value in self.state.public.items() if key[0] != 'DEEPLOY_OPERATIONS'}
    stale = dict(operation, phase='finalizing')
    self.coordinator.bc.sign(stale)
    writes = len(self.state.writes)
    logs = []
    self.coordinator.engine.P = lambda message, color=None, **kwargs: logs.append((message, color))
    with self.assertRaises(RuntimeError):
      self.coordinator._deployment_secret_request('revoke', stale, active_attempt='deploy')
    # The SDK names the dAuth server that refused, by the alias its signed answer carries.
    self.assertEqual(logs, [('dAuth server dauth refused secret reconciliation (revoke).', 'r')])
    self.assertEqual(len(self.state.writes), writes)
    restored_ref = '7|' + operation['operation_id'] + ':restore'
    self.assertNotIn('revoked', self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', restored_ref])

  def test_blocked_update_ends_without_restoring_and_revokes_only_the_deploy_revision(self):
    """Verify a failed rollout across the real SDK and dAuth custody boundary.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> LifecycleDauthCustodyTests('test_blocked_update_ends_without_restoring_and_revokes_only_the_deploy_revision').run()
    """
    # Prepare two scoped revisions over the signed custody endpoint.
    previous, cid = self.legacy()
    self.admit(previous)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'retire', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'failed')
    self.coordinator._advance_deployment_operation(operation)
    # No signed stop arrives after failure. The operation is still open one second before grace expires.
    readiness = self.coordinator.cfg_deployment_readiness_timeout
    self.state.now = operation['recovery_started_at'] + readiness + 3600 - 1
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['phase'], operation['recovery']), ('stopping_failed_rollout', 'blocked'))
    # At the deadline execution ends independently of secret-store availability.
    self.state.now += 1
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['phase'], operation['outcome'], operation['unconfirmed_nodes']), ('completed', 'failed', ['A']))
    key = '7|' + operation['operation_id']
    deploy = key + ':deploy'
    restore = key + ':restore'
    self.state.fail_write = lambda namespace, field: 'before' if field == deploy + '|revoked' else None
    self.coordinator._reconcile_coordinator_operations()
    self.assertTrue(self.operation()['abandoned_deploy_revocation_pending'])
    # The next successful custody call revokes the attempted revision and keeps the previous plan available.
    self.state.fail_write = None
    self.state.now += 10
    self.coordinator._reconcile_coordinator_operations()
    self.assertTrue(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', deploy]['revoked'])
    self.assertNotIn('revoked', self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', restore])
    self.assertNotIn('abandoned_deploy_revocation_pending', self.operation())
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], cid)
    self.assertNotIn('restore', [cmd['DEEPLOY_OPERATION']['attempt'] for _, cmd in self.coordinator.commands])

  def test_late_signed_create_stops_unlock_paid_retry_only_after_custody_release(self):
    """Verify that late receipts can complete cleanup without resuming execution.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> LifecycleDauthCustodyTests('test_late_signed_create_stops_unlock_paid_retry_only_after_custody_release').run()
    """
    # Admit a paid create whose worker misses both readiness and cleanup deadlines.
    self.admit()
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    self.state.now = operation['deadline']
    self.coordinator._advance_deployment_operation(operation)
    self.state.now += self.coordinator.cfg_deployment_readiness_timeout + 3600
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['phase'], operation['outcome'], operation['recovery']), ('completed', 'failed', 'blocked'))
    commands = len(self.coordinator.commands)
    # A signed stop by itself does not release the retry if custody cannot yet revoke the abandoned revision.
    report(self.state, operation, 'deploy', 'stopped')
    deploy = '7|' + operation['operation_id'] + ':deploy'
    self.state.fail_write = lambda namespace, field: 'before' if field == deploy + '|revoked' else None
    self.coordinator._reconcile_coordinator_operations()
    self.assertEqual(self.operation()['recovery'], 'blocked')
    request = {'job_id': 7, 'request_id': 'retry', 'expected_revision': 0}
    with self.assertRaisesRegex(ValueError, 'unconfirmed cleanup'):
      self.coordinator._find_request_operation(request, 'owner', 'create')
    # A valid signature for the wrong revision cannot prove this attempt stopped.
    receipt = self.state.public['DEEPLOY_NODE_OPERATIONS', 'A|deploy']
    exact = copy.deepcopy(receipt)
    receipt['revision'] += 1
    Engine('A').sign(receipt)
    self.state.fail_write = None
    self.state.now += 10
    self.coordinator._reconcile_coordinator_operations()
    self.assertTrue(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', deploy]['revoked'])
    self.assertEqual(self.operation()['recovery'], 'blocked')
    # A fresh matching aggregate with an individually running instance also leaves the retry locked.
    partial = copy.deepcopy(exact)
    partial['instances'][0]['status'] = 'stopping'
    Engine('A').sign(partial)
    self.state.public['DEEPLOY_NODE_OPERATIONS', 'A|deploy'] = partial
    self.state.now += 60
    self.coordinator._reconcile_coordinator_operations()
    self.assertEqual(self.operation()['recovery'], 'blocked')
    # Matching signed evidence completes cleanup without changing the terminal outcome, or sending any command.
    self.state.now += 60
    report(self.state, operation, 'deploy', 'stopped')
    self.coordinator._reconcile_coordinator_operations()
    ended = self.operation()
    self.assertEqual((ended['phase'], ended['outcome'], ended['recovery']), ('completed', 'failed', 'completed'))
    self.assertEqual(ended['error']['code'], 'BLOCKED_OPERATION_ENDED')
    self.assertEqual(ended['unconfirmed_nodes'], ['A'])
    self.assertEqual(len(self.coordinator.commands), commands)
    self.assertIsNone(self.coordinator._find_request_operation(request, 'owner', 'create'))

    # Reuse the paid job with a fresh request and prove its new revision completes normally.
    accepted = self.coordinator._admit_prepared_deployment(
      request=request, auth_result={'escrow_owner': 'owner'}, app_id='app', configs={'A': pipeline('retry-token')},
      prior_pipeline=None, is_create=True,
    )
    self.assertEqual(accepted['status_code'], 202)
    retry = self.coordinator._operation_records()[accepted['operation_id']]
    self.assertNotEqual(retry['operation_id'], operation['operation_id'])
    self.finalize(retry)
    self.assertEqual((retry['job_id'], retry['outcome']), (operation['job_id'], 'succeeded'))

  def test_first_update_without_bundle_preserves_plaintext_values(self):
    previous, cid = self.legacy('old-token', with_bundle=False)
    self.admit(previous, secret=dAuth.DAUTH_SECRET_PLACEHOLDER)
    operation = self.operation()
    self.assertNotIn(('DAUTH_JOB_SECRETS', '7'), self.state.secrets)
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], cid)
    self.assertNotIn('old-token', str(self.state.public))
    self.finalize(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'old-token')

  def test_first_successful_edit_publishes_protected_bytes_and_owner_notice(self):
    """Keep historical ciphertext readable but publish an oracle-only copy on first edit.

    Returns
    -------
    None

    Examples
    --------
    >>> LifecycleDauthCustodyTests("test_first_successful_edit_publishes_protected_bytes_and_owner_notice").run()
    """
    # Give the coordinator and custodian the same synthetic ciphertext transport.
    with TemporaryDirectory() as folder:
      # Run both writers and readers through the real SDK encryption code.
      sdk, blobs = ciphertext_transport(folder)
      # Replace the plaintext fixture store at both sides of custody.
      self.state.blobs = self.coordinator.r1fs = self.dauth.r1fs = sdk
      # The old copy and its selected credentials were stored before this switch.
      prior, old_cid = self.legacy()
      # A reader with only the default key can still read the old bytes.
      self.assertEqual(sdk.get_json(old_cid, pin=False, show_logs=False), prior)
      # Activate the new default against a synthetic locally provisioned secret.
      secret = "synthetic-shared-oracle-passphrase-only"
      with patch.object(BaseBlockEngine, "oracle_secret", return_value=secret), \
           patch("extensions.business.deeploy.r1fs_documents.ORACLE_R1FS_WRITES", True):
        # Admission publishes the new operation plan without claiming the canonical rewrite happened.
        self.admit(prior)
        # The status snapshot before readiness carries no credential notice.
        operation = self.operation()
        self.assertNotIn("credential_rotation_required", operation)
        # The custodian will read the plan with the local key, while a default reader cannot.
        self.assertIsNone(sdk.get_json(operation["plan_cid"], pin=False, show_logs=False))
        # Process the signed worker confirmations and commit the protected pointer through dAuth.
        self.finalize(operation)
        # The successful completion is bound to the replacement ciphertext, not the old pointer.
        current = self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]
        # This stable signed marker supports notice recovery after an interrupted finalization.
        self.assertEqual(current["r1fs_encryption"], "oracle_rewrote_legacy")
        # The user is notified only after custody confirmed the rewrite.
        self.assertIs(operation["credential_rotation_required"], True)
        # The replacement and its plan each use a different random 96-bit nonce.
        ids = (old_cid, operation["plan_cid"], current["pipeline_cid"])
        # Use exact captured ciphertext headers to exclude fixed or reused nonces.
        self.assertEqual(len({blobs[cid][:12] for cid in ids}), 3)
        # A default reader cannot decrypt the new canonical copy.
        self.assertIsNone(sdk.get_json(current["pipeline_cid"], pin=False, show_logs=False))
        # A reader with the correct key can decrypt it using the unchanged public file format.
        protected = sdk.get_json(current["pipeline_cid"], secret=secret, pin=False, show_logs=False)
        # The protected copy contains the new deployment revision.
        self.assertEqual(protected["DEEPLOY_SPECS"]["revision"], 1)
        # Edit the protected revision. A new upload is required but no legacy migration remains.
        self.coordinator._admit_prepared_deployment(
          request={"job_id": 7, "request_id": "second-request", "expected_revision": 1},
          auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": pipeline("new-synthetic-value")},
          prior_pipeline=protected, is_create=False,
        )
        # Identify the new operation by request ID so older completion snapshots can remain visible.
        second = next(record for record in self.coordinator._operation_records().values()
                      if record["request_id"] == "second-request")
        # Drive it through real custody again.
        self.finalize(second)
        # The next signed pointer remains protected without a repeated migration notice.
        self.assertEqual(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]["r1fs_encryption"], "oracle")
        self.assertNotIn("credential_rotation_required", second)
        # Whole-job delete uses the third protected writer, for the plan holding the previous configuration.
        accepted = self.coordinator._admit_delete_operation(
          {"job_id": 7, "request_id": "delete", "expected_revision": 2}, {"escrow_owner": "owner"},
        )
        # The scope preflight can use the current protected publication without its raw predecessor.
        delete_cid = self.operation(accepted["operation_id"])["plan_cid"]
        # The default passphrase cannot open the delete plan either.
        self.assertIsNone(sdk.get_json(delete_cid, pin=False, show_logs=False))
        # The oracle can restore the exact previous placement it needs for retirement.
        delete_plan = sdk.get_json(delete_cid, secret=secret, pin=False, show_logs=False)
        # The signed plan keeps the prior revision intact.
        self.assertEqual(delete_plan["previous_configs"]["A"]["DEEPLOY_SPECS"]["revision"], 2)
        # All three writer paths used independent nonces across the captured uploads.
        self.assertEqual(len({contents[:12] for contents in blobs.values()}), len(blobs))
      # The old record remains readable if it was previously retained elsewhere.
      self.assertEqual(sdk.get_json(old_cid, pin=False, show_logs=False), prior)

  def test_failed_first_update_without_bundle_restores_plaintext_values(self):
    previous, _ = self.legacy('old-token', with_bundle=False)
    self.admit(previous)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'retire', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'failed')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'restore', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['outcome'], operation['recovery']), ('failed', 'completed'))
    self.assertEqual(self.active()['DEEPLOY_SPECS']['revision'], 0)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'old-token')

  def test_first_update_with_missing_required_bundle_fails_before_staging(self):
    previous, _ = self.legacy(with_bundle=False)
    with self.assertRaises(RuntimeError):
      self.admit(previous)
    self.assertFalse(any(namespace == 'DAUTH_JOB_SECRET_REVISIONS' for namespace, _ in self.state.secrets))

  def test_plaintext_previous_pipeline_does_not_bypass_existing_bundle_guards(self):
    previous, cid = self.legacy('old-token')
    for changed in ({'pipeline_cid': 'other'}, {'revoked': True}, {'deleted': True},
                    {'revision': 'other'}, {'deployment_revision': 1}, {'operation_id': 'other'}):
      with self.subTest(changed=changed):
        self.state.secrets['DAUTH_JOB_SECRETS', '7'] = dict(job_id='7', pipeline_cid=cid)
        self.state.secrets['DAUTH_JOB_SECRETS', '7'].update(changed)
        with self.assertRaises(RuntimeError):
          self.admit(previous)
        self.assertFalse(any(namespace == 'DAUTH_JOB_SECRET_REVISIONS' for namespace, _ in self.state.secrets))

  def test_first_update_without_bundle_rejects_changed_pipeline_generation(self):
    previous, _ = self.legacy('old-token', with_bundle=False)
    original = self.dauth._load_dauth_job_secret_bundle
    def load(job_id):
      self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'] = 'changed-cid'
      return original(job_id)
    self.dauth._load_dauth_job_secret_bundle = load
    with self.assertRaises(RuntimeError):
      self.admit(previous)
    self.assertFalse(any(namespace == 'DAUTH_JOB_SECRET_REVISIONS' for namespace, _ in self.state.secrets))

  def test_lost_fresh_values_leave_partial_preparation_until_deadline_then_cleanup(self):
    previous, cid = self.legacy()
    self.state.fail_write = lambda namespace, key: 'before' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' and key.endswith(':deploy') else None
    with self.assertRaises(RuntimeError):
      self.admit(previous)
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['phase'], 'preparing')
    self.state.now = operation['preparation_deadline'] + 1
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['phase'], operation['outcome']), ('completed', 'failed'))
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], cid)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'old-token')
    self.assertEqual(self.coordinator.commands, [])

  def test_worker_waits_after_dauth_refuses_a_cleanup_and_the_sdk_names_the_server(self):
    # Worker passes against a signed dAuth refusal: the refused cleanup waits 10 s instead of calling dAuth every 2 s.
    previous, cid = self.legacy()
    self.state.fail_write = lambda namespace, key: 'before' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' and key.endswith(':deploy') else None
    with self.assertRaises(RuntimeError):
      self.admit(previous)
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    # Wraps the test engine's own P, so the SDK's refusal line also goes through its real signature.
    self.coordinator.engine.P = Mock(wraps=self.coordinator.engine.P)
    lines = []
    self.coordinator.P = lambda message, color=None, **kwargs: lines.append((message, color))
    self.state.now = self.operation()['preparation_deadline']
    serve = self.dauth.process_dauth_reconcile_secrets_request
    self.dauth.process_dauth_reconcile_secrets_request = Mock(side_effect=RuntimeError('custody store unavailable'))
    calls = self.http.call_count
    for _ in range(2):
      self.coordinator._reconcile_coordinator_operations()
      self.state.now += 2
    # Expired at its deadline, its cleanup was refused once; the pass 2 s later did not call dAuth again.
    self.assertEqual(self.http.call_count, calls + 1)
    self.coordinator.engine.P.assert_called_once_with('dAuth server dauth refused secret reconciliation (revoke).', color='r')
    red = [message for message, color in lines if color == 'r']
    self.assertEqual(len(red), 1)
    self.assertTrue(red[0].endswith('(custody failure 1, next try in 10 s)'))
    self.dauth.process_dauth_reconcile_secrets_request = serve
    self.state.now += 6
    self.coordinator._reconcile_coordinator_operations()
    # 10 s after the refusal dAuth is called again, cleans up, and the wait ends.
    self.assertEqual(self.http.call_count, calls + 2)
    self.assertEqual((self.operation()['phase'], self.operation()['outcome']), ('completed', 'failed'))
    self.assertEqual(self.coordinator._custody_retry, {})
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], cid)

  def test_uncertain_complete_preparation_recovers_without_credentials_in_coordinator(self):
    self.state.fail_write = lambda namespace, key: 'after' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' else None
    with self.assertRaises(RuntimeError):
      self.admit()
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['phase'], 'accepted')
    self.assertEqual(self.coordinator.commands, [])

  def test_immutable_preparation_cannot_be_replaced_with_different_values(self):
    self.state.fail_write = lambda namespace, key: 'after' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' else None
    with self.assertRaises(RuntimeError):
      self.admit()
    self.state.fail_write = None
    operation = self.operation()
    with self.assertRaises(RuntimeError):
      self.coordinator._deployment_secret_request('prepare', operation, new_secrets={
        'PLUGINS': [{'INSTANCES': [{'ENV': {'CF_TUNNEL_TOKEN': 'different-token'}}]}],
      })
    reference = '7|' + operation['operation_id'] + ':deploy'
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', reference]), 'fresh-token')

  def check_missing_placement_worker(self, mode, lost_restore=False):
    from extensions.business.deeploy.deployment_operations import outstanding_handoffs
    from extensions.business.deeploy.tests.test_update_requests import DeeployUpdateRequestPreparationTests
    self.admit()
    created = self.operation()
    self.finalize(created)
    c = self.coordinator
    if mode == "scale_up":
      endpoint, _ = DeeployUpdateRequestPreparationTests()._make_process_update_plugin([], nodes=["B"])
      endpoint._find_request_operation = c._find_request_operation
      endpoint.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner"}
      endpoint._admit_scale_up_operation = c._admit_scale_up_operation
      endpoint.chainstore_hget = c.chainstore_hget
      endpoint._published_placement_writer = c._published_placement_writer
      endpoint.bc = c.bc
      envelope = dict(job_id=7, request_id="grow", expected_revision=1, target_nodes=["B"])
      result = endpoint.scale_up_job_workers(envelope)
      self.assertEqual(result.get("status_code"), 202, result)
      move = self.operation(result["operation_id"])
      self.assertEqual((move["previous_nodes"], move["nodes"]), (["A"], ["A", "B"]))
    else:
      from extensions.business.deeploy.deployment_mutations import NODE_RELINKS_SHMEM_KEY
      c.known = {"B": [self.active()]}  # The verified new address reports the earlier workload's identity.
      c.plugins_shmem = {NODE_RELINKS_SHMEM_KEY: {7: ("A", "B")}}
      c.netmon.network_node_is_online = lambda peer: peer == c.bc.address
      c._maybe_admit_node_relinks()
      move, = [op for op in c._operation_records().values() if op.get("mutation") == "node_relink"]
      self.assertEqual((move["previous_nodes"], move["nodes"]), (["B"], ["B"]))
    self.assertEqual(move["mutation"], mode)
    c._advance_deployment_operation(move)
    report(self.state, move, "retire", "stopped")
    c._advance_deployment_operation(move)
    c._advance_deployment_operation(move)
    self.assertTrue(any(node == "B" and data["DEEPLOY_OPERATION"]["action"] == "start" for node, data in c.commands))
    report(self.state, move, "deploy", "failed")
    c._advance_deployment_operation(move)
    c._advance_deployment_operation(move)
    report(self.state, move, "deploy", "stopped")
    if lost_restore:
      c._advance_deployment_operation(move)
      c._advance_deployment_operation(move)
      self.assertEqual(move["phase"], "restoring_previous")
      missing = move["previous_nodes"][0]
      attempt, revision = "restore", move["previous_revision"]
      self.state.now = move["restore_deadline"] + 24 * c.cfg_deployment_readiness_timeout
      phase = "restoring_previous"
    else:
      missing, attempt, revision = "B", "deploy", move["target_revision"]
      del self.state.public["DEEPLOY_NODE_OPERATIONS", "B|deploy"]
      self.state.now = move["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3600
      phase = "stopping_failed_rollout"
    c._advance_deployment_operation(move)
    self.assertEqual((move["outcome"], move["blocked_phase"], move["unconfirmed_nodes"]), ("failed", phase, [missing]))
    c._reconcile_coordinator_operations()
    self.assertIn(missing, outstanding_handoffs(c._operation_records().values()))
    self.assertEqual(self.state.secrets["DAUTH_JOB_SECRET_REVISIONS", "7|handoff_scope"][move["operation_id"]], c.bc.address)
    if mode == "scale_up" and not lost_restore:
      other = pipeline()
      other["NAME"] = "independent"
      other["DEEPLOY_SPECS"]["job_id"] = 8
      accepted = c._admit_prepared_deployment(
        request={"job_id": 8, "request_id": "unrelated"}, auth_result={"escrow_owner": "owner"}, app_id="independent",
        configs={"A": other}, prior_pipeline=None, is_create=True)
      unrelated = self.operation(accepted["operation_id"])
      self.finalize(unrelated)
      self.assertEqual(unrelated["outcome"], "succeeded")
      self.assertNotIn(("DAUTH_JOB_SECRET_REVISIONS", "8|handoff_scope"), self.state.secrets)
    # Older signed relinks carry folded worker lists and neither a separate custody scope marker nor original-node field.
    self.state.secrets.pop(("DAUTH_JOB_SECRET_REVISIONS", "7|handoff_scope"))
    for key, row in self.state.public.items():
      if key[0] == "DEEPLOY_OPERATIONS" and row.get("operation_id") == move["operation_id"]:
        row.pop("published_previous_nodes", None)
        row.pop("require_handoff_scope", None)
        c.bc.sign(row)
    from extensions.business.deeploy.job_repair import _JobRepairMixin
    from types import SimpleNamespace
    c.netmon.epoch_manager = SimpleNamespace(get_current_epoch=lambda: 10)
    c.bc.get_job_details = lambda job_id: dict(escrowOwner="owner", numberOfNodesRequested=2, lastExecutionEpoch=20)
    c.get_pipeline_from_r1fs = self.state.blobs.get_json
    proposal, _ = _JobRepairMixin._stateless_replacement_proposal(c, 7, "owner")
    self.assertEqual(set(proposal["previous_nodes"]), {"A", missing})
    c.known.clear()
    response = c._admit_delete_operation({"job_id": 7, "request_id": "delete", "expected_revision": 1}, {"escrow_owner": "owner"})
    deletion = self.operation(response["operation_id"])
    self.assertEqual(set(deletion["previous_nodes"]), {"A", missing})
    self.assertEqual(deletion["handoff_sources"][missing], [dict(source_operation_id=move["operation_id"],
                     expected_operation_id=move["operation_id"], revision=revision)])
    sent = []
    c.cmdapi_start_pipeline = lambda config, node_address: sent.append((node_address, config["DEEPLOY_OPERATION"]))
    c._advance_delete_operation(deletion)
    self.assertTrue(any(node == missing and cmd["operation_id"] == move["operation_id"] and cmd["attempt"] == attempt
                        and cmd["action"] == "stop" and cmd["revision"] == revision for node, cmd in sent))
    report(self.state, deletion, "retire", "stopped")
    c._advance_delete_operation(deletion)
    self.assertFalse(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]["deleted"])
    report(self.state, move, attempt, "stopped")
    proof = self.state.public["DEEPLOY_NODE_OPERATIONS", missing + "|retire"]
    proof["revision"] = revision
    Engine(missing).sign(proof)
    c._advance_delete_operation(deletion)
    self.assertTrue(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]["deleted"])

  def test_placement_history_follows_worker_sets_and_the_reviewed_contract(self):
    from extensions.business.deeploy.deployment_operations import tracks_placement_handoff
    for mutation in (None, "owner_transfer", "resource_redistribution_v1", "scale_up"):
      with self.subTest(mutation=mutation):
        self.assertFalse(tracks_placement_handoff(dict(kind="update", mutation=mutation, nodes=["A"], previous_nodes=["A"])))
        self.assertTrue(tracks_placement_handoff(dict(kind="update", mutation=mutation, nodes=["B"], previous_nodes=["A"])))
    for mutation in ("same_host_repair_v1", "stateless_replacement_v1"):
      self.assertTrue(tracks_placement_handoff(dict(kind="update", mutation=mutation, nodes=["A"], previous_nodes=["A"])))
    self.assertFalse(tracks_placement_handoff(dict(kind="create", mutation="failed_create_replacement_v1", nodes=["B"])))
    self.assertTrue(tracks_placement_handoff(dict(kind="update", mutation="node_relink", nodes=["B"], previous_nodes=["B"])))
    self.assertTrue(tracks_placement_handoff(dict(kind="update", nodes=["B"], previous_nodes=["B"], published_previous_nodes=["A"])))

  def test_public_scale_up_lost_destination_remains_in_whole_job_scope(self):
    self.check_missing_placement_worker("scale_up")

  def test_automatic_relink_lost_destination_remains_in_whole_job_scope(self):
    self.check_missing_placement_worker("node_relink")

  def test_scale_up_lost_restoration_retires_the_previous_revision(self):
    self.check_missing_placement_worker("scale_up", lost_restore=True)

  def test_relink_lost_restoration_retires_the_remapped_previous_revision(self):
    self.check_missing_placement_worker("node_relink", lost_restore=True)

  def test_scale_up_reuses_hidden_values_for_generated_identity_on_dauth(self):
    self.admit()
    original = self.operation()
    self.finalize(original)
    accepted = self.coordinator._admit_scale_up_operation(
      {'job_id': 7, 'request_id': 'scale', 'expected_revision': 1},
      {'escrow_owner': 'owner'}, ['B'],
    )
    operation = self.coordinator._operation_records()[accepted['operation_id']]
    self.assertEqual(operation['nodes'], ['A', 'B'])
    plan = self.coordinator._load_operation_plan(operation)
    new_identity = plan['configs']['B']['PLUGINS'][0]['INSTANCES'][0]['INSTANCE_ID']
    self.assertNotEqual(new_identity, 'worker')
    self.assertNotIn('fresh-token', str(self.state.public) + str(self.state.blobs.data))
    self.finalize(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    bundle = self.state.secrets['DAUTH_JOB_SECRETS', '7']
    self.assertEqual(self.token(bundle), 'fresh-token')
    requested = self.dauth._load_revision_runner_secret_bundle('7', operation['operation_id'] + ':deploy', 'B')
    self.assertEqual(self.token(requested), 'fresh-token')
    aliases = next(call.kwargs['json']['body']['identity_aliases'] for call in self.http.call_args_list
                   if call.kwargs['json']['body'].get('action') == 'prepare'
                   and call.kwargs['json']['body']['operation']['operation_id'] == operation['operation_id'])
    self.assertTrue(any(pair[0][1] == new_identity and pair[1][1] == 'worker' for pair in aliases))
    self.assertTrue(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', '7|' + original['operation_id'] + ':deploy']['revoked'])

  def test_legacy_delete_uses_recorded_placement_without_known_handoffs(self):
    for persistent in (False, True):
      with self.subTest(persistent=persistent):
        original, _ = self.legacy()
        if persistent:
          original["PLUGINS"][0]["INSTANCES"][0]["VOLUMES"] = {"saved": "/data"}
        # Exercise the unchanged legacy retirement for both stateless and persistent configurations.
        original["DEEPLOY_SPECS"]["job_type"] = 50
        cid = self.state.blobs.add_json(original)
        self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"] = cid
        self.coordinator.known = {"A": [original]}
        accepted = self.coordinator._admit_delete_operation(
          {"job_id": 7, "request_id": "cold", "expected_revision": 0}, {"escrow_owner": "owner"},
        )
        deletion = self.operation(accepted["operation_id"])
        self.assertEqual(deletion["previous_nodes"], ["A"])
        self.assertNotIn("handoff_sources", deletion)
        self.coordinator._advance_delete_operation(deletion)
        self.assertEqual(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"], cid)
        report(self.state, deletion, "retire", "stopped")
        self.coordinator._advance_delete_operation(deletion)
        self.assertEqual(deletion["outcome"], "succeeded")
        self.assertTrue(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]["deleted"])
        # Each subtest starts from a separate raw job replica with no previous request ID.
        self.state.public.clear()
        self.state.secrets.clear()
        self.coordinator.commands.clear()

  def test_settings_publication_on_another_ingress_keeps_the_placement_writer(self):
    self.admit()
    created = self.operation()
    self.finalize(created)
    saved = self.active()
    other = Coordinator(self.state)
    other.configure(self.state, "other")
    self.dauth.engine.web3_get_oracles = lambda: ["0xoracle", "0xother"]
    other.engine.web3_get_oracles = self.dauth.engine.web3_get_oracles
    other.known = self.coordinator.known
    self.coordinator = other
    request = {"job_id": 7, "request_id": "settings-at-another-ingress", "expected_revision": 1}
    accepted = other._admit_prepared_deployment(
      request=request,
      auth_result={"escrow_owner": "owner"}, app_id="app", configs={"A": pipeline()},
      prior_pipeline=saved, is_create=False)
    edit = self.operation(accepted["operation_id"])
    self.assertNotIn("require_handoff_scope", edit)
    with patch.object(other, "_with_stateless_fallback_sources", side_effect=RuntimeError("history unavailable")):
      # An exact wallet retry can use the admitted signed copy before any historical reads.
      retried = other._find_request_operation(request, "owner", "update", check_current_placement=True)
      self.assertEqual(retried["operation_id"], edit["operation_id"])
    self.finalize(edit)
    pointer = self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]
    self.assertEqual((edit["outcome"], pointer["coordinator"], other._published_placement_writer(7, pointer)),
                     ("succeeded", "other", "oracle"))
    self.assertNotIn(("DAUTH_JOB_SECRET_REVISIONS", "7|handoff_scope"), self.state.secrets)

    # The original writer now leaves the registry. A third coordinator moves the job through real dAuth.
    third = Coordinator(self.state)
    third.configure(self.state, "third")
    self.dauth.engine.web3_get_oracles = third.engine.web3_get_oracles = lambda: ["0xother", "0xthird"]
    third.known = other.known
    self.coordinator = third
    moved = self.move(["B"], "move-after-rotation")
    self.assertEqual(moved["coordinator"], "third")
    self.assertEqual(moved["predecessor_pointer_signature"], pointer["EE_SIGN"])
    self.assertEqual(moved["previous_nodes"], ["A"])
    self.assertEqual(third.commands, [])  # Custody preparation alone cannot send worker commands.
    self.finalize(moved)
    pointer = self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]
    self.assertEqual((moved["outcome"], pointer["coordinator"], third._published_placement_writer(7, pointer)),
                     ("succeeded", "third", "third"))
    reference = self.active()["DEEPLOY_SPECS"]["secret_revision"]
    with self.assertRaisesRegex(DauthRefused, "not authorized"):
      self.dauth._load_revision_runner_secret_bundle("7", reference, "A")
    self.assertIsNotNone(self.dauth._load_revision_runner_secret_bundle("7", reference, "B"))

    # The ordinary scale endpoint still authenticates its own wallet domain and admits on its receiving oracle.
    from extensions.business.deeploy.tests.test_update_requests import DeeployUpdateRequestPreparationTests
    endpoint, _ = DeeployUpdateRequestPreparationTests()._make_process_update_plugin([], nodes=["C"])
    other.engine.web3_get_oracles = self.dauth.engine.web3_get_oracles
    other.known = third.known
    self.coordinator = other
    endpoint._find_request_operation = other._find_request_operation
    endpoint._accepted_operation_response = other._accepted_operation_response  # Use the same signer for initial admission and retry.
    endpoint.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner"}
    endpoint._admit_scale_up_operation = other._admit_scale_up_operation
    scale_request = dict(job_id=7, request_id="scale-at-other-oracle", expected_revision=3, target_nodes=["C"])
    result = endpoint.scale_up_job_workers(scale_request)
    self.assertEqual(result["status_code"], 202, result)
    scaled = self.operation(result["operation_id"])
    self.assertEqual((scaled["coordinator"], scaled["previous_nodes"], scaled["nodes"]), ("other", ["B"], ["B", "C"]))
    with patch.object(other, "_with_stateless_fallback_sources", side_effect=RuntimeError("history unavailable")):
      retried = endpoint.scale_up_job_workers(scale_request)
      self.assertEqual(retried.get("operation_id"), scaled["operation_id"], retried)
    self.finalize(scaled)
    self.assertEqual(scaled["outcome"], "succeeded")

  def test_foreign_move_requires_the_exact_prior_publication_until_retirement(self):
    self.admit()
    self.finalize(self.operation())
    pointer_key = ("DEEPLOY_DEPLOYED_JOBS", "7")
    pointer = self.state.public[pointer_key]
    original = self.coordinator
    other = Coordinator(self.state)
    other.configure(self.state, "other")
    self.dauth.engine.web3_get_oracles = other.engine.web3_get_oracles = lambda: ["0xother"]
    other.known = original.known
    self.coordinator = other
    moved = self.move(["B"], "move-on-another-oracle")
    # Another valid signature and generation may still reference the same saved configuration CID.
    newer_pointer = dict(pointer, revision=pointer["revision"] + 1)
    original.bc.sign(newer_pointer)
    self.state.public[pointer_key] = newer_pointer
    other._advance_deployment_operation(moved)
    self.assertEqual(moved["outcome"], "failed")
    self.assertEqual(other.commands, [])
    self.assertEqual(self.state.public[pointer_key], newer_pointer)

  def test_foreign_move_defers_to_a_known_settings_edit_or_delete(self):
    for kind in ("update", "delete"):
      for at_custody in (True, False):
        with self.subTest(kind=kind, at_custody=at_custody):
          self.setUp()  # Each scenario starts from a separate published revision and custody store.
          self.admit()
          original = self.coordinator
          self.finalize(self.operation())
          other = Coordinator(self.state)
          other.configure(self.state, "other")
          self.dauth.engine.web3_get_oracles = other.engine.web3_get_oracles = lambda: ["0xoracle", "0xother"]
          other.known = original.known
          self.coordinator = other
          pointer = self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]
          row = dict(job_id="7", app_id="app", owner="owner", network="test", coordinator="oracle",
                     operation_id=hashlib.sha256(b"oracle").hexdigest()[:16] + "-competing",
                     kind=kind, phase="retiring_previous", sequence=1, request_id="earlier",
                     previous_pipeline_cid=pointer["pipeline_cid"], nodes=["A"] if kind == "update" else [],
                     previous_nodes=["A"])
          original.bc.sign(row)  # Neither settings-only updates nor plain deletes have a handoff marker.
          if at_custody:
            self.state.public[OPERATIONS_HKEY, row["operation_id"] + "|1"] = row
            previous = copy.deepcopy(self.state.secrets)
            with patch.object(other, "_operation_records", return_value={}):
              # Only the custodian sees the earlier signed operation while the new coordinator lags.
              with self.assertRaises(DeploymentCustodyError):
                self.move(["B"], "stale-at-custody")
            self.assertEqual(self.state.secrets, previous)  # No scope or grants were staged for the stale move.
          else:
            moved = self.move(["B"], "conflict-before-first-stop")
            self.state.public[OPERATIONS_HKEY, row["operation_id"] + "|1"] = row
            other._advance_deployment_operation(moved)
            self.assertEqual((moved["outcome"], moved["retirement_dispatched_nodes"], moved["unconfirmed_nodes"]),
                             ("failed", [], []))  # There was no competing STOP or unconfirmed worker obligation.
          self.assertEqual(other.commands, [])
          self.assertEqual(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"], pointer)

  def test_foreign_move_retries_a_missing_pointer_after_exact_retirement(self):
    for expires in (False, True):
      with self.subTest(expires=expires):
        self.setUp()
        self.admit()
        self.finalize(self.operation())
        original = self.coordinator
        other = Coordinator(self.state)
        other.configure(self.state, "other")
        self.dauth.engine.web3_get_oracles = other.engine.web3_get_oracles = lambda: ["0xother"]
        other.known = original.known
        self.coordinator = other
        moved = self.move(["B"], "pointer-retry")
        other._advance_deployment_operation(moved)  # Persist and dispatch the original retirement.
        report(self.state, moved, "retire", "stopped")
        pointer_key = "DEEPLOY_DEPLOYED_JOBS", "7"
        pointer = self.state.public.pop(pointer_key)
        other._advance_deployment_operation(moved)
        self.assertEqual(deployment_operation_phase(moved), "retiring_previous")
        self.assertEqual(len(other.commands), 1)
        if expires:
          self.state.now = moved["deadline"] + STOP_GRACE_SECONDS
        self.state.public[pointer_key] = pointer
        # A restarted coordinator reloads the attempt and exact signed stop from storage.
        restarted = Coordinator(self.state)
        restarted.configure(self.state, "other")
        restarted.engine.web3_get_oracles = other.engine.web3_get_oracles
        self.coordinator = restarted
        moved = self.operation(moved["operation_id"])
        restarted._advance_deployment_operation(moved)
        self.assertEqual(deployment_operation_phase(moved), "waiting_for_readiness")
        newer = dict(pointer, revision=pointer["revision"] + 2)
        original.bc.sign(newer)  # A newer, different publication with the same CID cannot authorize a START.
        tombstone = dict(newer, deleted=True, pipeline_cid=None)
        original.bc.sign(tombstone)
        for replaced in (None, newer, tombstone, dict(pointer, EE_SIGN="invalid")):
          with patch.dict(self.state.public):
            if replaced is None:
              del self.state.public[pointer_key]  # The pointer can disappear again after the retirement phase.
            else:
              self.state.public[pointer_key] = replaced
            restarted._advance_deployment_operation(moved)
            self.assertEqual(restarted.commands, [])
        restarted._advance_deployment_operation(moved)
        self.assertEqual([target for target, _ in restarted.commands], ["B"])

  def test_denied_foreign_preparation_cannot_cancel_dispatched_retirement(self):
    self.admit()
    self.finalize(self.operation())
    original = self.coordinator
    primary, stale = Coordinator(self.state), Coordinator(self.state)
    for oracle, address in ((primary, "primary"), (stale, "stale")):
      oracle.configure(self.state, address)
      oracle.known = original.known
      oracle.engine.web3_get_oracles = lambda: ["0xprimary", "0xstale"]
    self.dauth.engine.web3_get_oracles = primary.engine.web3_get_oracles
    self.coordinator = primary
    move = self.move(["B"], "primary-move")
    primary._advance_deployment_operation(move)
    self.assertEqual(move["retirement_dispatched_nodes"], ["A"])

    self.coordinator = stale
    prior = copy.deepcopy(self.state.secrets)
    with patch.object(stale, "_operation_records", return_value={}):
      # Only the custodian sees the primary's dispatched retirement.
      with self.assertRaises(DeploymentCustodyError):
        self.move(["C"], "stale-edit")
    self.assertEqual(self.state.secrets, prior)
    refused = next(row for row in stale._operation_records().values() if row["request_id"] == "stale-edit")
    self.assertEqual(deployment_operation_phase(refused), "preparing")
    self.assertEqual(stale.commands, [])

    self.coordinator = primary
    report(self.state, move, "retire", "stopped")
    primary._advance_deployment_operation(move)
    self.assertEqual(deployment_operation_phase(move), "waiting_for_readiness")
    primary._advance_deployment_operation(move)
    self.assertEqual([node for node, _ in primary.commands], ["A", "B"])

  def test_recovery_restores_after_own_bundle_write_without_pointer(self):
    self.test_recovery_restores_after_own_publication_reaches_replica(bundle_only=True)

  def test_same_oracle_settings_and_move_supersede_a_bundle_only_write(self):
    """Restore ordinary same-oracle edits under the real two generation checks.

    The deployed bundle reaches custody while its pointer stays at the predecessor.
    Test both unchanged and moved placement through the ordinary update path.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Both rollback pointers replace the failed attempt at a higher generation.

    Examples
    --------
    >>> case.test_same_oracle_settings_and_move_supersede_a_bundle_only_write()  # doctest: +SKIP
    """
    for destination in ("A", "B"):
      with self.subTest(destination=destination):
        self.setUp()  # Keep signed custody records independent between scenarios.
        self.test_recovery_restores_after_own_publication_reaches_replica(bundle_only=True, own_target=destination)

  def test_followups_advance_past_a_rollback_bundle_with_no_pointer(self):
    """Keep Force and deletion above the lost rollback publication's generation.

    The private restore bundle can commit before the public pointer. Once the
    restore expires, a new signed publication must pass both storage rules.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Both follow-ups publish above the rollback generation.

    Examples
    --------
    >>> case.test_followups_advance_past_a_rollback_bundle_with_no_pointer()  # doctest: +SKIP
    """
    for action in ("delete", "force"):
      with self.subTest(action=action):
        self.setUp()  # Each successor starts with the same interrupted predecessor.
        self.test_recovery_restores_after_own_publication_reaches_replica(
          bundle_only=True, own_target="A", after_expired_restore=action,
        )

  def _enforce_job_generations(self):
    """Apply Core's actual generation check to both persisted job namespaces.

    Use fixture signature and registry services while preserving the Core
    decision at each write boundary and the fixture's independent failures.

    Parameters
    ----------
    None

    Returns
    -------
    unittest.mock._patch
      Context replacing only the custodian storage write.

    Examples
    --------
    >>> with case._enforce_job_generations():  # doctest: +SKIP
    ...   case.finalize(operation)
    """
    from naeural_core.business.default.admin.chain_store_base import ChainStoreBasePlugin

    write = self.dauth.chainstore_hset
    prefix = "signed-job|"
    policy = SimpleNamespace(
      CS_VALUE=ChainStoreBasePlugin.CS_VALUE, bc=self.dauth.bc, base64_to_str=lambda key, **_: base64.urlsafe_b64decode(key).decode(),
      _ChainStoreBasePlugin__hset_index=lambda _: prefix,
      _ChainStoreBasePlugin__registry_member=lambda principal, dauth_only=False, memo=None: (
        principal == self.dauth.address if dauth_only else "0x" + principal in self.dauth.engine.web3_get_oracles()),
    )

    def checked_write(hkey, key, value, **kwargs):
      """Enforce the Core rule before the in-memory transport stores a record.

      Parameters
      ----------
      hkey, key : str
        Target namespace and job field.
      value : object
        The proposed record.
      kwargs : dict
        Options forwarded to the isolated fixture store.

      Returns
      -------
      bool
        Whether the fixture confirms the requested write.

      Examples
      --------
      >>> checked_write("DEEPLOY_DEPLOYED_JOBS", "7", pointer)  # doctest: +SKIP
      True
      """
      if hkey in ("DEEPLOY_DEPLOYED_JOBS", "DAUTH_JOB_SECRETS"):
        encoded = prefix + base64.urlsafe_b64encode(str(key).encode()).decode()
        held = self.dauth.chainstore_hget(hkey, key)
        policy._ChainStoreBasePlugin__chain_storage = {encoded: {policy.CS_VALUE: held}}
        if not ChainStoreBasePlugin._ChainStoreBasePlugin__versioned_job_record(policy, encoded, value, hkey):
          return False  # The fixture cannot acknowledge changed contents at an equal generation.
      return write(hkey, key, value, **kwargs)

    return patch.object(self.dauth, "chainstore_hset", side_effect=checked_write)

  def test_recovery_restores_after_own_publication_reaches_replica(
      self, bundle_only=False, own_target=None, after_expired_restore=None,
  ):
    self.admit()
    self.finalize(self.operation())
    original = self.coordinator
    primary = original if own_target else Coordinator(self.state)
    primary.configure(self.state, "oracle" if own_target else "primary")
    primary.known = original.known
    # Keep the canonical writer and the independent writer valid under the Core store rule.
    self.dauth.engine.web3_get_oracles = primary.engine.web3_get_oracles = lambda: ["0xoracle", "0xprimary"]
    self.coordinator = primary
    key = "DEEPLOY_DEPLOYED_JOBS", "7"
    predecessor = self.state.public[key]
    self.running(self.operation())
    move = self.move([own_target or "B"], "move-with-lost-publication-reply")
    if own_target:
      self.assertNotIn("predecessor_pointer_signature", move)
      self.assertNotIn("current_placement_edit", move)  # Keep the ordinary own-oracle admission path.
    gate = self._enforce_job_generations()
    gate.start()
    self.addCleanup(gate.stop)
    primary._advance_deployment_operation(move)
    report(self.state, move, "retire", "stopped")
    primary._advance_deployment_operation(move)
    primary._advance_deployment_operation(move)
    report(self.state, move, "deploy", "ready")
    primary._advance_deployment_operation(move)
    request = primary._deployment_secret_request

    def lose_reply(action, operation, **kwargs):
      request(action, operation, **kwargs)  # dAuth publishes before the transport drops the authenticated reply.
      raise DeploymentCustodyError("fixture lost reply")

    with patch.object(primary, "_deployment_secret_request", side_effect=lose_reply) if not bundle_only else patch.object(
        self.dauth, "_write_job_pipeline_cid", return_value=False):
      with self.assertRaises(DeploymentCustodyError):
        primary._advance_deployment_operation(move)
    deployed = move["deploy_publication"]
    stale_move = copy.deepcopy(move)  # Keep the older deploy request for replay after the restore.
    bundle_key = "DAUTH_JOB_SECRETS", "7"
    deployed_custody = self.state.secrets[bundle_key]
    self.assertEqual(deployed_custody["pipeline_cid"], deployed["pipeline_cid"])
    self.assertEqual(self.state.public[key], predecessor if bundle_only else deployed)

    # A restarted coordinator must load the exact issued publication from the durable operation.
    restarted = Coordinator(self.state)
    restarted.configure(self.state, primary.bc.address)
    restarted.engine.web3_get_oracles = primary.engine.web3_get_oracles
    primary = self.coordinator = restarted
    move = self.operation(move["operation_id"])

    # The coordinator sees the predecessor while the failed worker is being stopped.
    store = primary.chainstore_hget
    with patch.object(primary, "chainstore_hget", side_effect=lambda *args, **kw: (
        predecessor if args == key else store(*args, **kw))):
      report(self.state, move, "deploy", "failed")
      primary._advance_deployment_operation(move)
    self.assertEqual(deployment_operation_phase(move), "stopping_failed_rollout")
    report(self.state, move, "deploy", "stopped")
    primary._advance_deployment_operation(move)
    self.assertEqual(deployment_operation_phase(move), "restoring_previous")

    # The replica catches up only after recovery has committed to restoring the saved worker.
    for altered in (dict(deployed, EE_SIGN="invalid"), dict(deployed, deleted=True),
                    dict(deployed, pipeline_cid="another-cid"), dict(deployed, revision=12)):
      if altered["EE_SIGN"] != "invalid":
        primary.bc.sign(altered)  # Even an authentic pointer must match the exact earlier publication.
      with patch.dict(self.state.public, {key: altered}):
        primary._advance_deployment_operation(move)
        self.assertFalse(any(cmd["DEEPLOY_OPERATION"]["attempt"] == "restore" for _, cmd in primary.commands))
    primary._advance_deployment_operation(move)
    self.assertEqual([(node, cmd["DEEPLOY_OPERATION"]["attempt"]) for node, cmd in primary.commands][-1], ("A", "restore"))
    report(self.state, move, "restore", "ready")
    primary._advance_deployment_operation(move)
    superseding = dict(deployed, pipeline_cid="another-cid")
    primary.bc.sign(superseding)
    with patch.dict(self.state.public, {key: superseding}):
      with self.assertRaises(DeploymentCustodyError):
        primary._advance_deployment_operation(move)
      self.assertEqual(self.state.public[key], superseding)
    if bundle_only:
      for invalid in (dict(deployed_custody, EE_SIGN="invalid"),
                      dict(deployed_custody, pipeline_cid="another-cid"),
                      dict(deployed_custody, coordinator="other"),
                      dict(deployed_custody, operation_id="another-operation")):
        if invalid["EE_SIGN"] != "invalid":
          self.dauth.bc.sign(invalid)  # Authentic custody metadata still needs the exact intent.
        with patch.dict(self.state.secrets, {bundle_key: invalid}):
          with self.assertRaises(DeploymentCustodyError):
            primary._advance_deployment_operation(move)
          self.assertEqual(self.state.public[key], predecessor)
      saved_restore = move["restore_publication"]
      uploads = self.state.blobs.uploads
    if after_expired_restore:
      with patch.object(self.dauth, "_write_job_pipeline_cid", return_value=False):
        with self.assertRaises(DeploymentCustodyError):
          primary._advance_deployment_operation(move)
      rollback = copy.deepcopy(self.state.secrets[bundle_key])
      self.assertEqual(self.state.public[key], predecessor)
      self.assertEqual(rollback["deployment_revision"], deployed["revision"] + 1)
      self.state.now = move["restore_grace_deadline"]
      report(self.state, move, "restore", "failed")  # The same-worker rollback lost readiness before the pointer write.
      primary._advance_deployment_operation(move)
      self.assertEqual((move["phase"], move["recovery"]), ("completed", "blocked"))
      self._commit_after_failed_restore(after_expired_restore, predecessor, saved_restore, rollback)
      return
    with patch.object(primary, "_deployment_secret_request", side_effect=lose_reply):
      with self.assertRaises(DeploymentCustodyError):
        primary._advance_deployment_operation(move)  # The exact restore pointer can arrive before the restored bundle replica.
    restored_pointer = self.state.public[key]
    self.state.secrets[bundle_key] = deployed_custody
    primary._advance_deployment_operation(move)
    self.assertEqual((move["outcome"], move["recovery"]), ("failed", "completed"))
    self.assertEqual(self.state.public[key], restored_pointer)
    self.assertEqual(self.state.secrets[bundle_key]["pipeline_cid"], restored_pointer["pipeline_cid"])
    self.assertEqual(restored_pointer["revision"], deployed["revision"] + 1)
    self.assertEqual(self.state.secrets[bundle_key]["deployment_revision"], restored_pointer["revision"])
    if bundle_only:
      self.assertEqual((restored_pointer["pipeline_cid"], self.state.blobs.uploads), (saved_restore["pipeline_cid"], uploads))
    self.assertEqual(self.active()["DEEPLOY_SPECS"]["current_target_nodes"], ["A"])
    with patch.dict(self.state.public):
      for slot in tuple(self.state.public):
        if slot[0] == OPERATIONS_HKEY and self.state.public[slot]["operation_id"] == move["operation_id"]:
          del self.state.public[slot]  # The newer signed restore publication must also fence stale requests by itself.
      with self.assertRaises(DeploymentCustodyError):
        primary._deployment_secret_request("commit", stale_move, pointer=deployed)
    self.assertEqual(self.state.public[key], restored_pointer)  # A late deploy request cannot overwrite the restoration.
    self.assertEqual(self.state.secrets[bundle_key]["pipeline_cid"], restored_pointer["pipeline_cid"])
    self.running(move, "previous_configs")
    successor = self.move(["B"], "after-restore-publication")
    self.assertGreater(successor["target_revision"], restored_pointer["revision"])  # Future edits allocate from the visible pointer.

  def _commit_after_failed_restore(self, action, predecessor, rollback_pointer, rollback_bundle):
    """Publish a later mutation while only the aborted restore bundle is visible.

    Parameters
    ----------
    action : str
      Follow-up mutation, either delete or Force.
    predecessor, rollback_pointer, rollback_bundle : dict
      Original publication and the exact records from the rolled-back operation.

    Returns
    -------
    None
      Both namespaces contain the successor and refuse both late rollback records.

    Examples
    --------
    >>> case._commit_after_failed_restore("delete", initial, rollback, bundle)  # doctest: +SKIP
    """
    primary = self.coordinator
    request = dict(job_id=7, expected_revision=predecessor["revision"], request_id=f"{action}-after-failed-restore")
    auth = {"escrow_owner": "owner"}
    if action == "delete":
      accepted = primary._admit_delete_operation(request, auth)
      deletion = self.operation(accepted["operation_id"])
      self.assertGreater(deletion["target_revision"], rollback_pointer["revision"])
      report(self.state, deletion, "retire", "stopped")
      primary._advance_delete_operation(deletion)
    else:
      # Use the normal reviewed replacement allocator and dAuth finalization with local paid-placement checks.
      desired = pipeline()
      desired["DEEPLOY_SPECS"]["current_target_nodes"] = ["B"]
      replacement = dict(
        proposal=dict(mode="force_edit_v1", pipeline_cid=predecessor["pipeline_cid"], previous_nodes=["A"],
                      parent=None, coordinator=primary.address),
        preferred_coordinator=primary.address, stateless_fallback=True,
        unconfirmed_previous_nodes=["A"], licenses={"B": [71, "license-owner"]},
      )
      primary._stateless_replacement_proposal = lambda *args, **kw: (replacement["proposal"], self.active())
      primary._matches_stateless_replacement_review = lambda current, signed: current == signed
      for actor in (self.dauth, primary):
        actor.engine.web3_get_job_details = lambda job_id: dict(escrowOwner="owner", numberOfNodesRequested=1, lastExecutionEpoch=20)
        actor.netmon.epoch_manager = SimpleNamespace(get_current_epoch=lambda: 10)
        actor.bc.get_node_license_info = lambda node_address_eth, **kw: dict(
          isValid=True, licenseId=71, nodeAddress=node_address_eth, owner="license-owner",
        )
      folder = TemporaryDirectory()
      self.addCleanup(folder.cleanup)
      primary.log = SimpleNamespace(get_data_folder=lambda: folder.name)  # Keep the refusal journal disposable.
      accepted = primary._admit_prepared_deployment(
        request, auth, "app", {"B": desired}, self.active(), False, mutation=STATELESS_REPLACEMENT, replacement=replacement,
      )
      force = self.operation(accepted["operation_id"])
      self.assertGreater(force["target_revision"], rollback_pointer["revision"])
      primary._advance_deployment_operation(force)
      primary._advance_deployment_operation(force)
      report(self.state, force, "deploy", "ready")
      primary._advance_deployment_operation(force)
      primary._advance_deployment_operation(force)
      self.assertEqual(force["outcome"], "succeeded")
    public = self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"]
    protected = self.state.secrets["DAUTH_JOB_SECRETS", "7"]
    for namespace, restored, winner, version in (
      ("DEEPLOY_DEPLOYED_JOBS", rollback_pointer, public, "revision"),
      ("DAUTH_JOB_SECRETS", rollback_bundle, protected, "deployment_revision"),
    ):
      self.assertEqual(winner[version], restored[version] + 1)
      self.assertFalse(self.dauth.chainstore_hset(namespace, "7", restored))
      changed = dict(winner, pipeline_cid="different-cid") if not winner["deleted"] else dict(winner, deleted=False, pipeline_cid="different-cid")
      Engine(winner["EE_SENDER"]).sign(changed)
      self.assertFalse(self.dauth.chainstore_hset(namespace, "7", changed))  # Different content at equal generation also loses.
      self.assertEqual(self.dauth.chainstore_hget(namespace, "7"), winner)

  def test_upgraded_finalization_recovers_legacy_restore_without_reupload(self):
    self.test_upgraded_finalization_recovers_legacy_publication_without_reupload(restoring=True)

  def test_upgraded_finalization_recovers_legacy_publication_without_reupload(self, restoring=False):
    self.admit()
    self.finalize(self.operation())
    original = self.coordinator
    primary = Coordinator(self.state)
    primary.configure(self.state, "primary")
    primary.known = original.known
    self.dauth.engine.web3_get_oracles = primary.engine.web3_get_oracles = lambda: ["0xprimary"]
    self.coordinator = primary
    move = self.move(["B"], "upgrade-during-publication")
    primary._advance_deployment_operation(move)
    report(self.state, move, "retire", "stopped")
    primary._advance_deployment_operation(move)
    if restoring:
      primary._advance_deployment_operation(move)
      report(self.state, move, "deploy", "failed")
      primary._advance_deployment_operation(move)
      report(self.state, move, "deploy", "stopped")
      primary._advance_deployment_operation(move)
      primary._advance_deployment_operation(move)
      report(self.state, move, "restore", "ready")
      primary._advance_deployment_operation(move)
      config = primary._load_operation_plan(move)["previous_configs"]["A"]
      intent = "restore_publication"
    else:
      report(self.state, move, "deploy", "ready")
      primary._advance_deployment_operation(move)
      config = primary._load_operation_plan(move)["configs"]["B"]
      intent = "deploy_publication"
    canonical = primary._recursively_sort_pipeline_data(primary.extract_invariable_data_from_pipeline(config))
    pointer = dict(job_id="7", revision=move["target_revision"], operation_id=move["operation_id"],
                   coordinator="primary", deleted=False, plan_cid=move["plan_cid"],
                   pipeline_cid=primary._save_pipeline_to_r1fs(canonical))
    primary.bc.sign(pointer)  # Simulate the older coordinator publishing without saving its pointer in the operation.
    primary._deployment_secret_request("commit", move, pointer=pointer)
    uploads = self.state.blobs.uploads
    self.assertNotIn(intent, move)  # Released writers had no saved publication intent.
    primary._advance_deployment_operation(move)
    self.assertEqual(move["outcome"], "failed" if restoring else "succeeded")
    if restoring:
      self.assertEqual(move["recovery"], "completed")
    self.assertEqual(move[intent], pointer)
    self.assertEqual(self.state.blobs.uploads, uploads)

  def test_missing_unpublished_copy_can_be_reuploaded_after_restart(self):
    self.admit()
    self.finalize(self.operation())
    original = self.coordinator
    primary = Coordinator(self.state)
    primary.configure(self.state, "primary")
    primary.known = original.known
    self.dauth.engine.web3_get_oracles = primary.engine.web3_get_oracles = lambda: ["0xprimary"]
    self.coordinator = primary
    pointer_key = "DEEPLOY_DEPLOYED_JOBS", "7"
    predecessor = self.state.public[pointer_key]
    move = self.move(["B"], "lost-unpublished-deploy-artifact")
    primary._advance_deployment_operation(move)
    report(self.state, move, "retire", "stopped")
    primary._advance_deployment_operation(move)
    primary._advance_deployment_operation(move)
    report(self.state, move, "deploy", "ready")
    primary._advance_deployment_operation(move)

    with patch.object(primary, "_deployment_secret_request", side_effect=DeploymentCustodyError("fixture transport timeout")):
      with self.assertRaises(DeploymentCustodyError):
        primary._advance_deployment_operation(move)  # The exact intent already exists when transport fails.
    original_intent = move["deploy_publication"]
    del self.state.blobs.data[original_intent["pipeline_cid"]]  # Simulate loss before dAuth reads the artifact.
    uploads = self.state.blobs.uploads
    self.assertEqual(self.state.public[pointer_key], predecessor)

    restarted = Coordinator(self.state)
    restarted.configure(self.state, "primary")
    restarted.engine.web3_get_oracles = primary.engine.web3_get_oracles
    self.coordinator = restarted
    move = self.operation(move["operation_id"])
    self.assertEqual(move["deploy_publication"], original_intent)
    with self.assertRaises(DeploymentCustodyError):
      restarted._advance_deployment_operation(move)  # dAuth reports pre-write read failure and the new intent is persisted.
    recovered_intent = move["deploy_publication"]
    self.assertNotEqual(recovered_intent, original_intent)
    self.assertEqual(self.state.blobs.uploads, uploads + 1)
    self.assertEqual(self.state.public[pointer_key], predecessor)

    replacement = self.state.blobs.data.pop(recovered_intent["pipeline_cid"])
    with self.assertRaises(DeploymentCustodyError):
      restarted._advance_deployment_operation(move)  # A second failure inside the persisted window does not upload again.
    self.assertEqual(self.state.blobs.uploads, uploads + 1)
    self.assertEqual(move["deploy_publication"], recovered_intent)
    self.state.blobs.data[recovered_intent["pipeline_cid"]] = replacement
    restarted._advance_deployment_operation(move)
    self.assertEqual(self.state.public[pointer_key], recovered_intent)
    self.assertEqual(move["outcome"], "succeeded")

  def test_restore_clears_terminal_competing_retirement_without_target_intent(self):
    self.test_restore_clears_expired_competing_reservation_without_target_intent(terminal=True)

  def test_overlapping_failed_settings_restore_the_predecessor_once(self):
    """Restore a shared predecessor after each exact failed settings attempt stops.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Checks signed dispatch, restoration publication and a subsequent edit.

    Examples
    --------
    >>> case.test_overlapping_failed_settings_restore_the_predecessor_once()  # doctest: +SKIP
    """
    self.admit()
    self.finalize(self.operation())  # Publish the live one-worker job through custody.
    primary = self.coordinator
    contender = Coordinator(self.state)
    contender.configure(self.state, "contender")
    contender.known = primary.known
    self.dauth.engine.web3_get_oracles = primary.engine.web3_get_oracles = contender.engine.web3_get_oracles = (
      lambda: ["0xoracle", "0xcontender"]
    )
    edits = []
    for oracle, request_id in ((primary, "primary-settings"), (contender, "contender-settings")):
      self.coordinator = oracle
      # Each ingress admits and executes against the original publication before the other edit replicates.
      read = oracle._operation_records
      hidden = {edit["operation_id"] for edit in edits}
      with patch.object(oracle, "_operation_records", side_effect=lambda **scope: {
        key: row for key, row in read(**scope).items() if key not in hidden
      }):
        edit = self.move(["A"], request_id)
        oracle._advance_deployment_operation(edit)
        report(self.state, edit, "retire", "stopped")
        oracle._advance_deployment_operation(edit)
        oracle._advance_deployment_operation(edit)  # Dispatch the settings revision.
      report(self.state, edit, "deploy", "failed")
      oracle._advance_deployment_operation(edit)
      report(self.state, edit, "deploy", "stopped")
      oracle._advance_deployment_operation(edit)  # The exact failed deployment is now stopped.
      self.assertEqual(deployment_operation_phase(edit), "restoring_previous")
      edits.append(edit)
      self.state.now += 1  # Rank the earlier restore first when both snapshots become visible.

    winner, loser = edits
    contender_commands = len(contender.commands)
    contender._advance_deployment_operation(loser)
    self.assertEqual(len(contender.commands), contender_commands)
    with patch.dict(self.state.public):
      # Signed worker evidence of a live competing restoration overrides a lagging coordinator's snapshot.
      report(self.state, loser, "restore", "ready")
      primary_commands = len(primary.commands)
      primary._advance_deployment_operation(winner)
      self.assertEqual(len(primary.commands), primary_commands)

    primary._advance_deployment_operation(winner)
    self.assertEqual(len(primary.commands), primary_commands + 1)
    self.assertEqual(primary.commands[-1][1]["DEEPLOY_OPERATION"]["attempt"], "restore")
    contender._advance_deployment_operation(loser)
    self.assertEqual(len(contender.commands), contender_commands)
    report(self.state, winner, "restore", "ready")
    primary._advance_deployment_operation(winner)
    primary._advance_deployment_operation(winner)  # The signed custody publication is the settlement authority.
    self.assertEqual((winner["outcome"], winner["recovery"]), ("failed", "completed"))
    self.assertEqual(self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"], winner["restore_publication"])

    self.coordinator = primary
    self.running(winner, "previous_configs")
    # Admission and publication can proceed while the losing coordinator is still offline.
    self.assertIsNone(primary._find_request_operation(dict(job_id=7, request_id="settings-after-restore"), "owner", "update"))
    after = self.move(["A"], "settings-after-restore")
    self.finalize(after)
    self.assertEqual(after["outcome"], "succeeded")
    contender._advance_deployment_operation(loser)
    self.assertEqual((loser["phase"], loser["unconfirmed_nodes"]), ("completed", []))
    self.assertEqual(len(contender.commands), contender_commands)

  def test_same_oracle_restore_can_pass_expired_scale_up_and_no_start_cleanup(self):
    """Clear exact pre-START competitors during same-oracle rollback.

    The scale-up may end in retirement or after issuing cleanup STOPs. A
    ready receipt still overrides a lagging coordinator's empty dispatch list.

    Parameters
    ----------
    None

    Returns
    -------
    None
      The old job restores under both coordinator and dAuth checks.

    Examples
    --------
    >>> case.test_same_oracle_restore_can_pass_expired_scale_up_and_no_start_cleanup()  # doctest: +SKIP
    """
    for terminal in ("retiring_previous", "stopping_failed_rollout"):
      with self.subTest(phase=terminal):
        self.setUp()  # Each phase needs an independent signed operation history.
        self.test_restore_clears_expired_competing_reservation_without_target_intent(terminal, own_oracle=True)

  def test_restore_clears_expired_competing_reservation_without_target_intent(self, terminal=False, own_oracle=False):
    self.admit()
    self.finalize(self.operation())
    original = self.coordinator
    primary, contender = Coordinator(self.state), Coordinator(self.state)
    for oracle, signer in ((primary, "oracle" if own_oracle else "primary"), (contender, "contender")):
      oracle.configure(self.state, signer)
      oracle.engine.web3_get_oracles = lambda: ["0xoracle", "0xprimary", "0xcontender"]
      oracle.known = original.known
    self.dauth.engine.web3_get_oracles = primary.engine.web3_get_oracles
    self.coordinator = primary
    move = self.move(["B"], "failed-primary-move")
    hidden = {key: row for key, row in self.state.public.items() if key[0] == OPERATIONS_HKEY
              and row["operation_id"] == move["operation_id"]}
    for key in hidden:
      del self.state.public[key]  # The contender and dAuth lag the first acceptance.
    scope_key = "DAUTH_JOB_SECRET_REVISIONS", "7|handoff_scope"
    del self.state.secrets[scope_key][move["operation_id"]]
    self.coordinator = contender
    stalled = (self.move(["A", "C"], "offline-scale-up", mutation="scale_up") if own_oracle
               else self.move(["C"], "offline-contender"))
    self.state.public.update(hidden)
    self.state.secrets[scope_key][move["operation_id"]] = move["coordinator"]
    self.coordinator = primary
    records = primary._operation_records
    with patch.object(primary, "_operation_records", side_effect=lambda **kw: {
        key: row for key, row in records(**kw).items() if key != stalled["operation_id"]}):
      primary._advance_deployment_operation(move)
      report(self.state, move, "retire", "stopped")
      primary._advance_deployment_operation(move)
      primary._advance_deployment_operation(move)  # Replication has yet to expose the contender to the primary.
    report(self.state, move, "deploy", "failed")
    primary._advance_deployment_operation(move)
    report(self.state, move, "deploy", "stopped")
    primary._advance_deployment_operation(move)
    self.state.now = stalled["deadline"] + 5
    self.assertEqual(deployment_operation_phase(move), "restoring_previous")
    if terminal:
      stalled["target_revision"] = move["target_revision"] + 1  # Losing START authority cannot depend on generation ordering.
      phase = terminal if own_oracle else "retiring_previous"
      contender._save_operation(stalled, phase)
      contender._end_blocked_operation(stalled, ["C" if phase == "stopping_failed_rollout" else "A"])
      self.assertEqual(stalled["blocked_phase"], phase)

    with patch.dict(self.state.public):
      report(self.state, stalled, "deploy", "ready")  # The worker can report before the dispatch snapshot reaches the oracle.
      primary._advance_deployment_operation(move)
      self.assertEqual(primary.commands[-1][1]["DEEPLOY_OPERATION"]["attempt"], "deploy")
    if terminal == "stopping_failed_rollout":
      report(self.state, stalled, "deploy", "stopped")
      for node in stalled["nodes"]:
        receipt = self.state.public[NODE_OPERATIONS_HKEY, f"{node}|deploy"]
        receipt.update(stop_disposition="never_started", instances=[], job_id=7)
        Engine(node).sign(receipt)  # A signed unseen-attempt STOP is consistent with the empty START intent list.
    primary._advance_deployment_operation(move)
    self.assertEqual(primary.commands[-1][1]["DEEPLOY_OPERATION"]["attempt"], "restore")
    report(self.state, move, "restore", "ready")
    primary._advance_deployment_operation(move)
    primary._advance_deployment_operation(move)
    self.assertEqual((move["outcome"], move["recovery"]), ("failed", "completed"))

    # A later edit can publish while the losing coordinator is still offline.
    self.running(move, "previous_configs")
    reedit = self.move(["B"], "after-restore")
    self.finalize(reedit)
    self.assertEqual(reedit["outcome"], "succeeded")
    request = dict(job_id=7, expected_revision=reedit["target_revision"], request_id="delete-after-restore")
    self.assertIsNone(primary._find_request_operation(request, "owner", "delete"))
    contender._advance_deployment_operation(stalled)
    self.assertEqual(stalled["phase"], "completed")
    self.assertEqual(contender.commands, [])

  def test_settings_on_signed_legacy_publication_keep_the_baseline_delete_writer(self):
    saved, cid = self.legacy()
    original = self.coordinator
    pointer = dict(job_id="7", operation_id=hashlib.sha256(b"oracle").hexdigest()[:16] + "-legacy",
                   coordinator="oracle", revision=1, deleted=False, pipeline_cid=cid)
    original.bc.sign(pointer)  # A signed historical pointer predates immutable deployment plans.
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "7"] = pointer
    other = Coordinator(self.state)
    other.configure(self.state, "other")
    self.dauth.engine.web3_get_oracles = other.engine.web3_get_oracles = lambda: ["0xother"]
    other.known = original.known
    self.coordinator = other
    auth = {"escrow_owner": "owner"}
    accepted = other._admit_prepared_deployment(
      {"job_id": 7, "request_id": "legacy-settings", "expected_revision": 0}, auth, "app", {"A": pipeline()}, saved, False,
    )
    edit = self.operation(accepted["operation_id"])
    self.assertNotIn("placement_coordinator", other._load_operation_plan(edit))
    self.finalize(edit)
    revision = self.active()["DEEPLOY_SPECS"]["revision"]
    result = other._admit_delete_operation({"job_id": 7, "request_id": "legacy-delete", "expected_revision": revision}, auth)
    deletion = self.operation(result["operation_id"])
    self.assertEqual(deletion["coordinator"], "other")  # The removed signer cannot pin the legacy job's deletion.

  def test_settings_save_without_known_handoffs_does_not_require_the_original_cid_for_delete(self):
    previous, cid = self.legacy()
    self.admit(previous=previous)
    update = self.operation()
    self.finalize(update)
    self.assertNotIn("require_handoff_scope", update)
    self.assertNotIn(("DAUTH_JOB_SECRET_REVISIONS", "7|handoff_scope"), self.state.secrets)
    self.assertEqual(update["outcome"], "succeeded")
    self.state.blobs.data.pop(cid, None)  # An ordinary update released the original publication.
    accepted = self.coordinator._admit_delete_operation(
      {"job_id": 7, "request_id": "cold", "expected_revision": 1}, {"escrow_owner": "owner"},
    )
    deletion = self.operation(accepted["operation_id"])
    self.assertEqual(deletion["previous_nodes"], ["A"])
    self.coordinator._advance_delete_operation(deletion)
    report(self.state, deletion, "retire", "stopped")
    self.coordinator._advance_delete_operation(deletion)
    self.assertEqual(deletion["outcome"], "succeeded")

  def test_delete_retains_secrets_until_stop_then_dauth_publishes_tombstone(self):
    self.admit()
    original = self.operation()
    self.finalize(original)
    cid = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']['pipeline_cid']
    accepted = self.coordinator._admit_delete_operation(
      {'job_id': 7, 'request_id': 'delete', 'expected_revision': 1}, {'escrow_owner': 'owner'},
    )
    operation = self.coordinator._operation_records()[accepted['operation_id']]
    self.coordinator._advance_delete_operation(operation)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'fresh-token')
    self.assertNotIn(cid, self.state.blobs.deleted)
    report(self.state, operation, 'retire', 'stopped')
    self.coordinator._advance_delete_operation(operation)
    pointer = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']
    self.assertTrue(pointer['deleted'])
    self.assertIsNone(pointer['pipeline_cid'])
    self.assertEqual(pointer['revision'], 2)
    self.assertEqual(self.state.secrets['DAUTH_JOB_SECRETS', '7']['job_secrets'], {})
    self.assertIn(cid, self.state.blobs.deleted)
    self.assertTrue(self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', '7|' + original['operation_id'] + ':deploy']['revoked'])

  def test_owner_transfer_recovery_keeps_new_owner_and_old_content_secrets(self):
    self.admit()
    self.finalize(self.operation())
    accepted = self.coordinator._admit_owner_transfer_operation(7, 'owner', 'new-owner', 'tx|0')
    operation = self.coordinator._operation_records()[accepted['operation_id']]
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'retire', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'failed')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'stopped')
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'restore', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['recovery'], 'completed')
    self.assertEqual(self.active()['OWNER'], 'new-owner')
    self.assertEqual(self.active()['DEEPLOY_SPECS']['revision'], 1)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'fresh-token')

  def test_node_relink_moves_job_and_per_node_secret_without_the_old_node(self):
    config = pipeline()
    instance = config['PLUGINS'][0]['INSTANCES'][0]
    instance.update(CHAINSTORE_PEERS=['A'], BUILD_AND_RUN_COMMANDS=['A', 'serve'],
                    SECRET_PATHS=[['PER_NODE_CONFIG', 'byNode', 'A', 'ENV', field] for field in ('A', 'NODE_KEY')],
                    PER_NODE_CONFIG={'byNode': {'A': {'ENV': {'A': 'A', 'NODE_KEY': 'node-secret'}}}})
    instance['APP_SETTINGS'] = {'A': {'CHAINSTORE_PEERS': ['A']}}  # Customer-owned keys can match node addresses.
    self.coordinator._admit_prepared_deployment(
      request={'job_id': 7, 'request_id': 'request', 'expected_revision': 0},
      auth_result={'escrow_owner': 'owner'}, app_id='app', configs={'A': config},
      prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation())
    self.coordinator.known = {}  # New hardware with no observed workload cannot account for the old one.
    writes = len(self.state.writes)
    with self.assertRaisesRegex(ValueError, 'previous target'):
      self.coordinator._admit_node_relink_operation(7, 'A', 'N')
    self.assertEqual(len(self.state.writes), writes)
    self.coordinator.known = {'N': [self.active()]}  # Continue the existing custody test with an observed worker.
    accepted = self.coordinator._admit_node_relink_operation(7, 'A', 'N')
    operation = self.coordinator._operation_records()[accepted['operation_id']]
    self.assertEqual((operation['nodes'], operation['previous_nodes']), (['N'], ['N']))
    self.assertNotIn('node-secret', str(self.state.public) + str(self.state.blobs.data))
    self.finalize(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    active = self.active()['PLUGINS'][0]['INSTANCES'][0]
    self.assertEqual(self.active()['DEEPLOY_SPECS']['current_target_nodes'], ['N'])
    self.assertEqual((active['CHAINSTORE_PEERS'], list(active['PER_NODE_CONFIG']['byNode'])), (['N'], ['N']))
    self.assertEqual(active['BUILD_AND_RUN_COMMANDS'], ['A', 'serve'])
    self.assertEqual(active['APP_SETTINGS'], {'A': {'CHAINSTORE_PEERS': ['A']}})
    self.assertIn(['PER_NODE_CONFIG', 'byNode', 'N', 'ENV', 'A'], active['SECRET_PATHS'])
    self.assertEqual(active['PER_NODE_CONFIG']['byNode']['N']['ENV']['A'], dAuth.DAUTH_SECRET_PLACEHOLDER)
    reference = operation['operation_id'] + ':deploy'
    requested = self.dauth._load_revision_runner_secret_bundle('7', reference, 'N')
    self.assertEqual(self.token(requested), 'fresh-token')
    node_env = requested['job_secrets']['PLUGINS'][0]['INSTANCES'][0]['PER_NODE_CONFIG']['byNode']['N']['ENV']
    self.assertEqual(node_env['A'], 'A')  # The recipient changed; the secret name and plaintext stayed intact.
    self.assertEqual(node_env['NODE_KEY'], 'node-secret')
    with self.assertRaises(ValueError):
      self.dauth._load_revision_runner_secret_bundle('7', reference, 'A')

  def test_update_does_not_need_the_record_of_whoever_deployed_the_running_revision(self):
    self.admit()
    self.finalize(self.operation())
    # The deploying oracle was revoked: its operation records are no longer trusted.
    for key in [key for key in self.state.public if key[0] == 'DEEPLOY_OPERATIONS']:
      del self.state.public[key]
    self.coordinator._deployment_plans.clear()
    accepted = self.coordinator._admit_owner_transfer_operation(7, 'owner', 'new-owner', 'tx|0')
    operation = self.coordinator._operation_records()[accepted['operation_id']]
    self.finalize(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(self.active()['OWNER'], 'new-owner')
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'fresh-token')

  def two_node_job(self):
    configs = {}
    for node in ('A', 'B'):
      configs[node] = pipeline()
      configs[node]['DEEPLOY_SPECS']['current_target_nodes'] = ['A', 'B']
    self.coordinator._admit_prepared_deployment(
      request={'job_id': 7, 'request_id': 'request', 'expected_revision': 0},
      auth_result={'escrow_owner': 'owner'}, app_id='app', configs=configs,
      prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation())

  def move(self, nodes, request_id='move', mutation=None):
    configs = {}
    for node in nodes:
      configs[node] = pipeline()
      configs[node]['DEEPLOY_SPECS']['current_target_nodes'] = list(nodes)
    accepted = self.coordinator._admit_prepared_deployment(
      request={'job_id': 7, 'request_id': request_id, 'expected_revision': self.active()['DEEPLOY_SPECS']['revision']},
      auth_result={'escrow_owner': 'owner'}, app_id='app', configs=configs,
      prior_pipeline=self.active(), is_create=False, mutation=mutation,
    )
    return self.coordinator._operation_records()[accepted['operation_id']]

  def test_nodes_keep_their_own_instance_ids_across_updates(self):
    configs = {}
    for node in ('A', 'B'):  # as after a scale-up: each node has its own instance
      configs[node] = pipeline()
      configs[node]['DEEPLOY_SPECS']['current_target_nodes'] = ['A', 'B']
      configs[node]['PLUGINS'][0]['INSTANCES'][0]['INSTANCE_ID'] = 'worker-' + node
    self.coordinator._admit_prepared_deployment(
      request={'job_id': 7, 'request_id': 'request', 'expected_revision': 0},
      auth_result={'escrow_owner': 'owner'}, app_id='app', configs=configs,
      prior_pipeline=None, is_create=True,
    )
    self.finalize(self.operation())
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']['plan_cid'], self.operation()['plan_cid'])
    for owner, transfer in (('new-owner', 'tx|1'), ('third-owner', 'tx|2')):
      accepted = self.coordinator._admit_owner_transfer_operation(7, self.active()['OWNER'], owner, transfer)
      operation = self.coordinator._operation_records()[accepted['operation_id']]
      plan = self.coordinator._load_operation_plan(operation)
      for key in ('configs', 'previous_configs'):
        self.assertEqual({node: config['PLUGINS'][0]['INSTANCES'][0]['INSTANCE_ID'] for node, config in plan[key].items()},
                         {'A': 'worker-A', 'B': 'worker-B'})
      self.finalize(operation)
      self.assertEqual(operation['outcome'], 'succeeded')

  def test_update_waits_for_a_missing_departing_node_before_stopping_any_node(self):
    self.two_node_job()
    report_a = self.coordinator.known.pop('A')
    writes, commands = len(self.state.writes), len(self.coordinator.commands)
    with self.assertRaisesRegex(ValueError, 'previous target'):
      self.move(['B', 'C'])
    self.assertEqual((len(self.state.writes), len(self.coordinator.commands)), (writes, commands))
    # The same update can proceed with complete retirement and rollback once A reports again.
    self.coordinator.known['A'] = report_a
    operation = self.move(['B', 'C'])
    self.assertEqual(operation['previous_nodes'], ['A', 'B'])
    self.finalize(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(sorted(self.active()['DEEPLOY_SPECS']['current_target_nodes']), ['B', 'C'])
    with self.assertRaises(ValueError):
      self.dauth._load_revision_runner_secret_bundle('7', self.active()['DEEPLOY_SPECS']['secret_revision'], 'A')

  def test_update_baseline_is_the_stored_job_not_what_nodes_report(self):
    self.two_node_job()
    forged = copy.deepcopy(self.coordinator.known['A'][0])
    forged['PLUGINS'][0]['INSTANCES'][0]['IMAGE'] = 'forged-image'
    self.coordinator.known['A'] = [forged]
    operation = self.move(['A', 'C'])
    restore = self.coordinator._load_operation_plan(operation)['previous_configs']
    self.assertEqual(set(restore), {'A', 'B'})
    self.assertNotIn('forged-image', str(restore))

  def test_move_off_only_unobserved_nodes_preserves_the_running_revision(self):
    self.admit()
    self.finalize(self.operation())
    before = self.active()
    self.coordinator.known = {}  # the job's only node is offline
    with self.assertRaisesRegex(ValueError, 'previous target'):
      self.move(['C'])
    self.assertEqual(self.active(), before)
    self.dauth._load_revision_runner_secret_bundle('7', before['DEEPLOY_SPECS']['secret_revision'], 'A')

  def test_unversioned_node_relink_keeps_secrets(self):
    previous, _ = self.legacy()
    self.coordinator.known = {'N': [previous]}
    accepted = self.coordinator._admit_node_relink_operation(7, 'A', 'N')
    operation = self.coordinator._operation_records()[accepted['operation_id']]
    self.finalize(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(self.active()['DEEPLOY_SPECS']['current_target_nodes'], ['N'])
    requested = self.dauth._load_revision_runner_secret_bundle('7', operation['operation_id'] + ':deploy', 'N')
    self.assertEqual(self.token(requested), 'old-token')

  def test_partial_relink_waits_for_the_other_previous_worker(self):
    # Job 31's automatic relink planned one successor and retained the other old address.
    previous = pipeline()
    previous['DEEPLOY_SPECS']['current_target_nodes'] = ['A', 'B']
    pointer_key = ('DEEPLOY_DEPLOYED_JOBS', '7')
    cid = self.state.public[pointer_key] = self.state.blobs.add_json(previous)
    self.coordinator.known = {'N': [previous], 'M': [previous]}  # Both successors report; retained B is unaccounted for.
    with self.assertRaisesRegex(ValueError, 'previous target'):
      self.coordinator._admit_node_relink_operation(7, 'A', 'N')
    self.assertEqual(self.state.public, {pointer_key: cid})
    self.assertEqual(self.state.writes, [])
    self.assertEqual(self.coordinator.commands, [])
    self.http.assert_not_called()

  def test_relink_to_empty_replacement_rejects_before_any_stop_or_custody_write(self):
    previous, cid = self.legacy()
    self.coordinator.known = {'A': [previous], 'N': []}  # The new hardware has no previous workload.
    with self.assertRaisesRegex(ValueError, 'current address'):
      self.coordinator._admit_node_relink_operation(7, 'A', 'N')
    self.assertEqual(self.coordinator._get_pipeline_from_cstore('7'), cid)
    self.assertEqual(self.coordinator.commands, [])
    self.http.assert_not_called()

  def test_partial_publication_replays_before_old_cid_cleanup(self):
    previous, cid = self.legacy()
    self.admit(previous)
    operation = self.operation()
    self.state.fail_write = lambda namespace, key: 'before' if namespace == 'DEEPLOY_DEPLOYED_JOBS' else None
    with self.assertRaises(RuntimeError):
      self.finalize(operation)
    self.assertEqual(operation['phase'], 'finalizing')
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], cid)
    self.assertNotIn(cid, self.state.blobs.deleted)
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(self.state.blobs.deleted.count(cid), 1)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'fresh-token')

  def test_retry_after_pointer_publication_reuses_cid_and_finishes_cleanup(self):
    previous, cid = self.legacy()
    self.admit(previous)
    operation = self.operation()
    self.state.fail_write = lambda namespace, key: 'before' if key.endswith('|revoked') else None
    with self.assertRaises(RuntimeError):
      self.finalize(operation)
    pointer = copy.deepcopy(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'])
    uploads = self.state.blobs.uploads
    self.assertNotEqual(pointer['pipeline_cid'], cid)
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['outcome'], 'succeeded')
    self.assertEqual(self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'], pointer)
    self.assertEqual(self.state.blobs.uploads, uploads)
    self.assertEqual(self.token(self.state.secrets['DAUTH_JOB_SECRETS', '7']), 'fresh-token')

  def test_current_placement_edit_keeps_legacy_stop_and_retries_after_old_cid_removal(self):
    self.admit()
    parent = self.operation()
    self.finalize(parent)
    prior = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']
    # A saved legacy replacement has a normal published grant and a separate former-worker obligation.
    parent.update(kind='update', mutation=STATELESS_REPLACEMENT, previous_revision=0,
                  handoff_previous_nodes=['former'], unconfirmed_previous_nodes=['former'])
    self.coordinator._save_operation(parent)
    failed = dict(parent, operation_id=parent['operation_id'] + '-failed', target_revision=2,
                  outcome='failed', recovery='blocked', blocked_phase='stopping_failed_rollout',
                  unconfirmed_nodes=['unresolved'], error={'code': BLOCKED_OPERATION_ENDED})
    self.coordinator.bc.sign(failed)
    failure_key = (OPERATIONS_HKEY, failed['operation_id'])
    self.state.public[failure_key] = failed
    with self.assertRaisesRegex(ValueError, 'unconfirmed previous workers|Unconfirmed previous workers'):
      self.move(['A'], 'unrelated-failure')
    self.state.public.pop(failure_key)
    with self.assertRaisesRegex(ValueError, 'exact current placement'):
      self.move(['former'], 'changed-placement')

    edit = self.move(['A'], 'ordinary-edit')
    self.assertTrue(edit['current_placement_edit'])
    self.coordinator._advance_deployment_operation(edit)
    report(self.state, edit, 'retire', 'stopped')
    stop = self.state.public[NODE_OPERATIONS_HKEY, 'A|retire']
    stop['instances'] = []  # A signed aggregate stop cannot establish that the current instances stopped.
    Engine('A').sign(stop)
    self.coordinator._advance_deployment_operation(edit)
    self.assertEqual(deployment_operation_phase(edit), 'retiring_previous')
    self.state.now += 1
    report(self.state, edit, 'retire', 'stopped')
    self.coordinator._advance_deployment_operation(edit)
    report(self.state, edit, 'deploy', 'ready')
    self.coordinator._advance_deployment_operation(edit)
    self.state.fail_write = lambda namespace, key: 'before' if key.endswith('|revoked') else None
    with self.assertRaises(RuntimeError):
      self.coordinator._advance_deployment_operation(edit)
    pointer = self.state.public['DEEPLOY_DEPLOYED_JOBS', '7']
    self.assertEqual(pointer['operation_id'], edit['operation_id'])
    self.assertIsNone(self.state.blobs.get_json(prior['pipeline_cid']))
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    edit = self.operation(edit['operation_id'])
    self.coordinator._advance_deployment_operation(edit)
    self.assertEqual(edit['outcome'], 'succeeded')
    self.assertEqual(pointer, self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'])
    pending = outstanding_handoffs(self.coordinator._operation_records(job_id=7).values())
    self.assertEqual({node: [row['operation_id'] for row in rows] for node, rows in pending.items()},
                     {'former': [parent['operation_id']]})

  def test_missing_or_changed_published_content_cannot_publish_or_revoke(self):
    self.admit()
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    plan = self.coordinator._load_operation_plan(operation)
    canonical = copy.deepcopy(plan['configs']['A'])
    canonical.pop('DEEPLOY_OPERATION', None)
    canonical = self.dauth._recursively_sort_pipeline_data(
      self.dauth.extract_invariable_data_from_pipeline(canonical))
    pointer = dict(job_id='7', revision=operation['target_revision'], operation_id=operation['operation_id'],
                   coordinator='oracle', deleted=False, pipeline_cid='published-folder',
                   plan_cid=operation['plan_cid'])
    self.coordinator.bc.sign(pointer)
    for content, error in ((None, RuntimeError), (dict(canonical, unexpected=True), ValueError)):
      with self.subTest(content_missing=content is None):
        self.state.blobs.data['published-folder'] = content
        writes = len(self.state.writes)
        self.state.public.pop(('DEEPLOY_DEPLOYED_JOBS', '7'), None)
        with self.assertRaises(error):
          self.dauth._publish_deployment_secrets('7', operation, plan, pointer)
        self.state.public['DEEPLOY_DEPLOYED_JOBS', '7'] = pointer
        with self.assertRaises(error):
          self.dauth._revoke_deployment_secret_revisions('7', operation, plan, 'deploy')
        self.assertEqual(len(self.state.writes), writes)
        self.assertNotIn(('DAUTH_JOB_SECRETS', '7'), self.state.secrets)

  def test_invalid_target_is_rejected_before_staging_restoration(self):
    previous, _ = self.legacy()
    target = pipeline(dAuth.DAUTH_SECRET_PLACEHOLDER)
    target['PLUGINS'][0]['INSTANCES'][0]['ENV']['CRDB_PASSWORD'] = dAuth.DAUTH_SECRET_PLACEHOLDER
    with self.assertRaises(RuntimeError):
      self.coordinator._admit_prepared_deployment(
        request={'job_id': 7, 'request_id': 'invalid', 'expected_revision': 0},
        auth_result={'escrow_owner': 'owner'}, app_id='app', configs={'A': target},
        prior_pipeline=previous, is_create=False,
      )
    self.assertFalse(any(namespace == 'DAUTH_JOB_SECRET_REVISIONS' for namespace, _ in self.state.secrets))

  def test_invalid_scope_and_phase_cannot_stage_or_publish_secrets(self):
    self.admit()
    operation = self.operation()
    for changed in (dict(operation, job_id=8), dict(operation, app_id='other'),
                    dict(operation, owner='other'), dict(operation, network='other'),
                    dict(operation, nodes=['B']), dict(operation, target_revision=0),
                    dict(operation, coordinator='other')):
      with self.subTest(changed=changed):
        changed['phase'] = 'preparing'
        self.coordinator.bc.sign(changed)
        writes = len(self.state.writes)
        with self.assertRaises(RuntimeError):
          self.coordinator._deployment_secret_request('prepare', changed)
        self.assertEqual(len(self.state.writes), writes)
    writes = len(self.state.writes)
    with self.assertRaises(RuntimeError):
      self.coordinator._deployment_secret_request('commit', operation, pointer={'pipeline_cid': 'wrong'})
    self.assertEqual(len(self.state.writes), writes)

  def test_forged_pointer_and_plan_cid_mismatch_cannot_publish(self):
    self.admit()
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    report(self.state, operation, 'deploy', 'ready')
    self.coordinator._advance_deployment_operation(operation)
    pointer = dict(job_id='7', revision=operation['target_revision'], operation_id=operation['operation_id'],
                   coordinator='oracle', deleted=False, pipeline_cid='wrong-cid',
                   plan_cid=operation['plan_cid'])
    self.coordinator.bc.sign(pointer)
    for value in (dict(pointer, EE_SIGN='forged'), pointer):
      writes = len(self.state.writes)
      with self.assertRaises(RuntimeError):
        self.coordinator._deployment_secret_request('commit', operation, pointer=value)
      self.assertEqual(len(self.state.writes), writes)
      self.assertNotIn(('DAUTH_JOB_SECRETS', '7'), self.state.secrets)

  def test_revocation_marker_wins_over_cached_payload_during_recovery(self):
    self.state.fail_write = lambda namespace, key: 'after' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' else None
    with self.assertRaises(RuntimeError):
      self.admit()
    self.state.fail_write = None
    operation = self.operation()
    reference = operation['operation_id'] + ':deploy'
    self.state.secrets['DAUTH_JOB_SECRET_REVISIONS', '7|' + reference + '|revoked'] = dict(job_id='7', revision=reference)
    writes = len(self.state.writes)
    self.assertFalse(self.coordinator._deployment_secret_request('status', operation)['prepared'])
    self.assertEqual(len(self.state.writes), writes)

  def test_secrets_on_additional_nodes_are_validated_and_retained(self):
    configs = {'A': pipeline(), 'B': pipeline()}
    for config in configs.values():
      config['DEEPLOY_SPECS']['current_target_nodes'] = ['A', 'B']
    configs['B']['PLUGINS'][0]['INSTANCES'][0]['ENV']['CRDB_PASSWORD'] = 'node-secret'
    self.coordinator._admit_prepared_deployment(
      request={'job_id': 7, 'request_id': 'nodes'}, auth_result={'escrow_owner': 'owner'},
      app_id='app', configs=configs, prior_pipeline=None, is_create=True,
    )
    operation = self.operation()
    bundle = self.dauth._load_revision_runner_secret_bundle('7', operation['operation_id'] + ':deploy', 'B')
    self.assertEqual(bundle['job_secrets']['PLUGINS'][0]['INSTANCES'][0]['ENV']['CRDB_PASSWORD'], 'node-secret')
    self.assertNotIn('node-secret', str(self.state.public) + str(self.state.blobs.data))

  def test_stale_preparation_cleanup_cannot_revoke_published_secrets(self):
    self.admit()
    operation = self.operation()
    stale = dict(operation, phase='preparing')
    self.coordinator.bc.sign(stale)
    self.finalize(operation)
    self.state.now = stale['preparation_deadline'] + 1
    self.state.public = {key: value for key, value in self.state.public.items() if key[0] != 'DEEPLOY_OPERATIONS'}
    writes = len(self.state.writes)
    with self.assertRaises(RuntimeError):
      self.coordinator._deployment_secret_request('revoke', stale, active_attempt=None)
    self.assertEqual(len(self.state.writes), writes)

  def test_interrupted_preparation_erasure_resumes_after_revocation_marker(self):
    self.state.fail_write = lambda namespace, key: 'before' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' and key.endswith(':deploy') else None
    with self.assertRaises(RuntimeError):
      self.admit()
    operation = self.operation()
    self.state.now = operation['preparation_deadline'] + 1
    with self.assertRaises(RuntimeError):
      self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['phase'], operation['outcome'], operation['recovery']),
                     ('cleaning_up_preparation', 'failed', 'in_progress'))
    marker = '7|' + operation['operation_id'] + ':deploy|revoked'
    self.assertIn(('DAUTH_JOB_SECRET_REVISIONS', marker), self.state.secrets)
    self.state.fail_write = None
    self.coordinator = Coordinator(self.state)
    operation = self.operation()
    self.coordinator._advance_deployment_operation(operation)
    self.assertEqual((operation['phase'], operation['outcome']), ('completed', 'failed'))
    self.assertEqual(self.coordinator.commands, [])

  def test_preparation_cleanup_rejects_delayed_preparation_and_requires_expiry(self):
    self.state.fail_write = lambda namespace, key: 'before' if namespace == 'DAUTH_JOB_SECRET_REVISIONS' and key.endswith(':deploy') else None
    with self.assertRaises(RuntimeError):
      self.admit()
    stale = self.operation()
    operation = copy.deepcopy(stale)
    self.state.now = operation['preparation_deadline']
    with self.assertRaises(RuntimeError):
      self.coordinator._advance_deployment_operation(operation)
    self.assertEqual(operation['phase'], 'cleaning_up_preparation')
    writes = len(self.state.writes)
    for snapshot in (stale, operation):
      for action in ('prepare', 'status'):
        with self.subTest(phase=snapshot['phase'], action=action):
          with self.assertRaises(RuntimeError):
            self.coordinator._deployment_secret_request(action, snapshot)
    with self.assertRaises(RuntimeError):
      self.coordinator._deployment_secret_request('revoke', operation, active_attempt='deploy')
    self.state.now = operation['preparation_deadline'] - 1
    with self.assertRaises(RuntimeError):
      self.coordinator._deployment_secret_request('revoke', operation, active_attempt=None)
    self.assertEqual(len(self.state.writes), writes)
    self.assertEqual(self.coordinator.commands, [])

  def test_conflicting_values_at_shared_secret_path_fail_before_persistence(self):
    with self.assertRaisesRegex(ValueError, 'conflicting values'):
      self.coordinator._admit_prepared_deployment(
        request={'job_id': 7, 'request_id': 'conflict'}, auth_result={'escrow_owner': 'owner'},
        app_id='app', configs={'A': pipeline('token-A'), 'B': pipeline('token-B')},
        prior_pipeline=None, is_create=True,
      )
    self.assertEqual(self.state.writes, [])
    self.assertEqual(self.state.blobs.data, {})
    self.assertEqual(self.http.call_count, 0)

  def prepare_with_failed_write(self, word, attempt='deploy'):
    """
    Admit a deployment one of whose secret records' write fails as ``word``, on a fresh fixture.

    The target copy is tried with a create; the restoration copy, which only an update has, with an update of a
    job stored before versioned secrets (see ``legacy``).

    Parameters
    ----------
    word : str
      How the write of that copy ends: 'before' or 'after' (see ``Node.chainstore_hset``), or one of the
      chain store's outcome words, such as 'refused_too_large'.
    attempt : str, optional
      The copy whose write fails: 'deploy' (the default), the target copy, or 'restore', the restoration copy.

    Returns
    -------
    list of Exception
      What the dAuth node raised while it served the preparation: one error.

    Examples
    --------
    >>> [type(error).__name__ for error in self.prepare_with_failed_write('after')]
    ['RuntimeError']
    >>> [type(error).__name__ for error in self.prepare_with_failed_write('refused_too_large', 'restore')]
    ['DeploymentSecretRecordTooLarge']
    """
    # A fresh coordinator, dAuth node and stores: the sub-tests of one test must not see each other's operation.
    self.setUp()
    # The job's stored revision for an update, which has a restoration copy; none for a create.
    previous = self.legacy()[0] if attempt == 'restore' else None
    # Only that copy of the secret record fails; every other write is stored and confirmed.
    self.state.fail_write = lambda namespace, key: (
      # The word for the write of the copy named by ``attempt``; None, a stored write, for every other.
      word if namespace == 'DAUTH_JOB_SECRET_REVISIONS' and key.endswith(':' + attempt) else None)
    # The dAuth node's own handler of a custody request, wrapped below.
    serve = self.dauth.process_dauth_reconcile_secrets_request
    # What it raised, in order.
    raised = []

    def recording(body):
      """
      Serve a custody request as the dAuth node does and keep the error it raises.

      Parameters
      ----------
      body : dict
        The signed request body.

      Returns
      -------
      dict
        The dAuth node's result, when it does not raise.

      Examples
      --------
      >>> recording(body)["status"]
      'success'
      """
      try:
        # The real handler.
        return serve(body)
      except Exception as error:
        # Kept for the test.
        raised.append(error)
        # Raised on: the fixture's HTTP side answers every refusal with one fixed text and no reason code.
        raise

    # The fixture's HTTP side looks the handler up on the node at each request.
    self.dauth.process_dauth_reconcile_secrets_request = recording
    # So the coordinator gets the SDK's error of a refusal without a reason, whatever the dAuth node raised;
    # the real endpoint, which names the size refusal, is under test in test_secret_record_size_refusal.py.
    with self.assertRaises(RuntimeError):
      # A create (or an update) of job 7 on node A with one fresh secret value, 'fresh-token'.
      self.admit(previous)
    # The dAuth node's errors.
    return raised

  def test_a_secret_record_refused_for_its_size_ends_in_an_error_that_names_the_cause_and_no_value(self):
    """When the chain store refuses a deployment's secret record for its size, the dAuth node's preparation ends in
    an error of a type of its own (a ValueError) that carries no text, so no job id, node, key or secret value;
    before, it ended in the same "pending" error as a write that was not confirmed."""
    # The chain store's outcome word for a record over its size cap.
    raised = self.prepare_with_failed_write('refused_too_large')
    # One error of the type the dAuth endpoint names to the caller, without a text: the client words it.
    self.assertEqual([(type(error), str(error)) for error in raised], [(DeploymentSecretRecordTooLarge, '')])
    # Final for the request, like every ValueError of the custody code.
    self.assertIsInstance(raised[0], ValueError)
    # The operation the coordinator recorded.
    operation = self.operation()
    # The refused record is not held, and the secret value is in no public store.
    self.assertNotIn(('DAUTH_JOB_SECRET_REVISIONS', '7|' + operation['operation_id'] + ':deploy'), self.state.secrets)
    # Nor in the plan or the operation record.
    self.assertNotIn('fresh-token', str(self.state.public) + str(self.state.blobs.data))

  def test_a_restoration_copy_refused_for_its_size_ends_in_the_same_error(self):
    """The copy of the job's current revision that a failed update restores, refused for its size, ends in the same
    error type as the target copy, and nothing of the update is stored (that copy is written first); refused for
    another reason, it keeps the "pending" error."""
    # An update whose restoration copy the chain store refuses for its size.
    raised = self.prepare_with_failed_write('refused_too_large', 'restore')
    # The size refusal's own type, which the dAuth endpoint names to the caller.
    self.assertEqual([type(error) for error in raised], [DeploymentSecretRecordTooLarge])
    # No secret record of the update is held: the target copy was not written either.
    self.assertEqual([key for namespace, key in self.state.secrets if namespace == 'DAUTH_JOB_SECRET_REVISIONS'], [])
    # The same copy refused for its depth: the retryable error of before.
    self.assertEqual([(type(error), str(error)) for error in self.prepare_with_failed_write('refused_too_deep', 'restore')],
                     [(RuntimeError, 'Deployment secret preparation is pending.')])

  def test_every_other_failed_write_of_a_secret_record_keeps_the_pending_error(self):
    """A secret record's write that fails for any reason but its size still ends in the retryable error
    "Deployment secret preparation is pending.": lost before or after the store took it, refused by another rule
    of the chain store, not confirmed, or a call that raised."""
    # 'before' and 'after' are the fixture's two failures; the others are outcome words of the chain store.
    for word in ('before', 'after', 'unconfirmed', 'refused_by_peers', 'refused_not_member', 'refused_secret_rule',
                 'refused_unencodable', 'refused_too_deep', 'refused_no_peers', 'error'):
      # One sub-test each, on its own fixture.
      with self.subTest(failure=word):
        # What the dAuth node raised.
        raised = self.prepare_with_failed_write(word)
        # Today's type and text, unchanged.
        self.assertEqual([(type(error), str(error)) for error in raised],
                         [(RuntimeError, 'Deployment secret preparation is pending.')])
