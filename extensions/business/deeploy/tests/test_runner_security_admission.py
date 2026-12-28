import copy
import unittest
from unittest.mock import patch

from extensions.business.container_apps.runner_security import (
  DEEPLOY_GENERATED_SEMAPHORE_WAITS,
  RUNNER_SECURITY_FLAGS,
  RUNNER_SECURITY_LEGACY_KEY,
  RUNNER_SECURITY_VERSION_KEY,
  edge_networking_enabled,
  semaphore_network_participants,
)
from extensions.business.deeploy.tests.support import make_deeploy_plugin


CAR = "CONTAINER_APP_RUNNER"
WAR = "WORKER_APP_RUNNER"
NATIVE = "NATIVE_FIXTURE"
NODES = ["0xai_target_a", "0xai_target_b"]


class RunnerSecurityAdmissionTests(unittest.TestCase):
  def setUp(self):
    self.coordinator = make_deeploy_plugin()

  def test_reset_pre_cutover_authored_and_materialized_permissions_without_erasing_env(self):
    """Restore and ordinary edit clear old grants and retain custody and unrelated overlays."""
    prior = {"NAME": "app", "PLUGINS": [{"SIGNATURE": WAR, "INSTANCES": [{
      "INSTANCE_ID": "runner",
      "RUNNER_SECURITY_V": 1,
      "RUNNER_SECURITY_LEGACY": True,
      **dict.fromkeys(RUNNER_SECURITY_FLAGS, True),
      "ENV": {"APP_VALUE": "saved", "R1EN_CSTORE_AUTH_SECRET": "synthetic-retained"},
      "PER_NODE_CONFIG": {"byNode": {NODES[1]: {
        "EDGE_NODE_NETWORKING": False, "FULL_CONTAINER_CAPABILITIES": True,
        "ENV": {"LOCAL_APP": "saved"},
      }}},
      "PER_NODE_TARGET_NODES": NODES,
    }]}]}
    restored = self.coordinator._materialize_saved_runner_security(copy.deepcopy(prior))
    restored_row = restored["PLUGINS"][0]["INSTANCES"][0]
    self.assertEqual(restored_row["RUNNER_SECURITY_V"], 2)
    self.assertTrue(all(restored_row[flag] is False for flag in RUNNER_SECURITY_FLAGS[:-1]))
    self.assertNotIn("EDGE_NODE_NETWORKING", restored_row)
    self.assertEqual(restored_row["ENV"], prior["PLUGINS"][0]["INSTANCES"][0]["ENV"])
    self.assertEqual(restored_row["PER_NODE_CONFIG"]["byNode"][NODES[1]], {"ENV": {"LOCAL_APP": "saved"}})

    elevated = self.prepare([(WAR, {"INSTANCE_ID": "runner", "WRITABLE_ROOT": True})], prior=prior)[NODES[0]]
    row = elevated["PLUGINS"][0]["INSTANCES"][0]
    self.assertEqual(row["RUNNER_SECURITY_GRANTS"], {"WRITABLE_ROOT": True})
    self.assertFalse(row["CSTORE_ENABLED"])
    self.assertNotIn("RUNNER_SECURITY_LEGACY", row)

  def test_signed_flat_choices_require_current_policy_for_base_and_overlays(self):
    """Old submitted flags cannot become permission grants on create or edit."""
    for version in (None, True, 1, 2, "2", 3):
      with self.subTest(version=version):
        overlay = {"r1fs_enabled": True, "ENV": {"APP_VALUE": "fixture"}}
        row = {"plugin_signature": CAR, "WRITABLE_ROOT": True, "perNodeConfig": {"default": overlay}}
        request = {"plugins": [row]}
        if version is not None:
          request["runner_security_policy_version"] = version
        self.coordinator._normalize_signed_runner_security(request)
        allowed = version == 2 and type(version) is int
        self.assertEqual(row.get("WRITABLE_ROOT"), True if allowed else None)
        self.assertEqual(overlay.get("R1FS_ENABLED"), True if allowed else None)
        self.assertEqual(overlay["ENV"], {"APP_VALUE": "fixture"})

    spoofed = {"plugins": [{"plugin_signature": CAR, "RUNNER_SECURITY_GRANTS": {"WRITABLE_ROOT": True}}],
               "runner_security_policy_version": 2}
    with self.assertRaisesRegex(ValueError, "security provenance"):
      self.coordinator._normalize_signed_runner_security(spoofed)

  def test_app_control_intent_and_replay_stay_independent(self):
    def configured(choices, version=None, prior=None):
      plugin = {"plugin_signature": CAR, "INSTANCE_ID": "runner", **choices}
      request = {"plugins": [plugin]}
      if version is not None:
        request["runner_app_controls_version"] = version
      self.coordinator._normalize_signed_runner_security(request)
      return self.prepare([(CAR, plugin)], prior=prior)[NODES[0]]

    def base(pipeline):
      return pipeline["PLUGINS"][0]["INSTANCES"][0]

    enabled = {"ENABLED": True, "CONTROL_VERSION": 1}
    disabled = {"ENABLED": False}
    old = configured({"ENV_OVERRIDES": {"ENABLED": True}, "RESET": enabled}, version=True)
    self.assertEqual(base(old)["ENV_OVERRIDES"], disabled)
    self.assertEqual(base(old)["RESET"], disabled)
    created = configured({"ENV_OVERRIDES": {"ENABLED": True}}, version=1)
    self.assertEqual(base(created)["ENV_OVERRIDES"], enabled)
    self.assertEqual(base(created)["RESET"], disabled)
    self.assertEqual(base(created)["RUNNER_SECURITY_GRANTS"], {})
    old_edit = configured({"ENV_OVERRIDES": disabled, "RESET": enabled}, prior=created)
    self.assertEqual(base(old_edit)["ENV_OVERRIDES"], enabled)
    self.assertEqual(base(old_edit)["RESET"], disabled)
    switched = configured({"RESET": {"ENABLED": True}, "ENV_OVERRIDES": disabled}, version=1, prior=old_edit)
    self.assertEqual(base(switched)["ENV_OVERRIDES"], disabled)
    self.assertEqual(base(switched)["RESET"], enabled)
    replayed = self.coordinator._materialize_saved_runner_security(copy.deepcopy(switched))
    self.assertEqual(base(replayed)["ENV_OVERRIDES"], disabled)
    self.assertEqual(base(replayed)["RESET"], enabled)
    # Older merge paths may update just the old ENABLED leaf. A revoked block has no reusable proof.
    base(replayed)["ENV_OVERRIDES"]["ENABLED"] = True
    self.assertEqual(base(self.coordinator._materialize_saved_runner_security(replayed))["ENV_OVERRIDES"], disabled)

  def test_app_controls_reject_forged_proof_and_per_node_roles(self):
    for settings in ({"RESET": {"ENABLED": "true"}}, {"RESET": {"ENABLED": True, "CONTROL_VERSION": 1}},
                     {"PER_NODE_CONFIG": {"default": {"ENV_OVERRIDES": {"ENABLED": True}}}}):
      request = {"runner_app_controls_version": 1, "plugins": [{"plugin_signature": WAR, **settings}]}
      with self.subTest(settings=settings), self.assertRaises(ValueError):
        self.coordinator._normalize_signed_runner_security(request)
    native = {"plugin_signature": NATIVE, "RESET": {"ENABLED": "native-field"}}
    self.coordinator._normalize_signed_runner_security({"runner_app_controls_version": 1, "plugins": [native]})
    self.assertEqual(native["RESET"], {"ENABLED": "native-field"})

  def test_saved_authority_rejects_malformed_and_base_only_selectors_before_projection(self):
    examples = (
      ([], "must be a dictionary"),
      ({"default": []}, "must be a dictionary"),
      ({"BY_INDEX": []}, "must be a dictionary"),
      ({"fixture": None}, "must be a dictionary"),
      ({"BY_NODE": {"fixture": []}}, "must be a dictionary"),
      ({"byIndex": {"1": None}}, "must be a dictionary"),
      ({"DEFAULT": {"Env_Overrides": {"ENABLED": False}}}, "system-managed"),
      ({"BY_NODE": {"fixture": {"reset": {"ENABLED": False}}}}, "system-managed"),
    )
    for number, (selectors, error) in enumerate(examples):
      with self.subTest(case=number):
        saved = {"INSTANCE_ID": "runner", "WRITABLE_ROOT": True, "PER_NODE_CONFIG": selectors}
        pipeline = {"PLUGINS": [{"SIGNATURE": CAR, "INSTANCES": [saved]}]}
        before = copy.deepcopy(pipeline)
        # Prior-config planning and legacy reconciliation are separate saved-input entry points.
        with self.assertRaisesRegex(ValueError, error):
          self.coordinator._materialize_saved_runner_security(pipeline)
        self.assertEqual(pipeline, before)
        with self.assertRaisesRegex(ValueError, error):
          self.coordinator._pipeline_plugins_to_reconcile_request(pipeline)
        self.assertEqual(pipeline, before)

  def test_saved_projection_preserves_null_sections_empty_overlays_and_raw_paths(self):
    for selectors in (None, {"DEFAULT": None, "BY_NODE": None, "byIndex": None}):
      saved = {"INSTANCE_ID": "runner", "perNodeConfig": selectors}
      self.coordinator._project_runner_security(saved)
      self.assertIs(saved["perNodeConfig"], selectors)

    overlay = {"env": {"FIXTURE_SETTING": "preserved"}, "RUNNER_SECURITY_GRANTS": {"WRITABLE_ROOT": True}}
    empty_default = {}
    saved = {"INSTANCE_ID": "runner", "RUNNER_SECURITY_V": 2, "PER_NODE_CONFIG": {
      "DEFAULT": empty_default, "BY_INDEX": {"01": overlay}, "byNode": None,
    }, "SECRET_PATHS": [["PER_NODE_CONFIG", "BY_INDEX", "01", "env", "FIXTURE_SETTING"]]}
    paths = copy.deepcopy(saved["SECRET_PATHS"])
    self.coordinator._project_runner_security(saved)
    selections = self.coordinator._runner_storage_overlays(saved)
    self.assertIs(selections["default", None][1], empty_default)  # Empty default can retain an earlier grant.
    raw, settings = selections["index", 1]
    self.assertEqual(raw, ("BY_INDEX", "01"))
    self.assertIs(settings, overlay)
    self.assertEqual(saved["SECRET_PATHS"], paths)
    self.assertTrue(settings["WRITABLE_ROOT"])

  def test_null_named_sections_preserve_old_grants_and_clear_only_with_current_intent(self):
    for section, selector in (("byIndex", "1"), ("BY_NODE", NODES[1])):
      prior = self.prepare([(CAR, {"INSTANCE_ID": "runner", "PER_NODE_CONFIG": {
        section: {selector: {"WRITABLE_ROOT": True}},
      }})])[NODES[0]]
      for current in (False, True):
        with self.subTest(section=section, current=current):
          instance = {"plugin_signature": CAR, "INSTANCE_ID": "runner", "PER_NODE_CONFIG": {section: None}}
          request = {"plugins": [instance]}
          if current:
            request["runner_security_policy_version"] = 2
          self.coordinator._normalize_signed_runner_security(request, allow_network_reset=True)
          result = self.prepare([(CAR, instance)], prior=prior, clear=True, grant_edit=current)[NODES[0]]
          effective = self.coordinator._materialize_plugins_for_node(result["PLUGINS"], NODES[1])
          self.assertIs(effective[0]["INSTANCES"][0]["WRITABLE_ROOT"], not current)
          if current:
            self.assertIsNone(result["PLUGINS"][0]["INSTANCES"][0]["PER_NODE_CONFIG"][section])

  def test_markerless_replacement_of_app_overlays_preserves_current_grants(self):
    """A markerless edit cannot grant rights or drop prior target-specific policy."""
    original = {
      "INSTANCE_ID": "runner",
      "PER_NODE_CONFIG": {"byNode": {NODES[1]: {"WRITABLE_ROOT": True}}},
    }
    created = self.prepare([(CAR, original)])[NODES[0]]
    desired = {"NAME": "app", "PLUGINS": [{"SIGNATURE": CAR, "INSTANCES": [{
      "INSTANCE_ID": "runner", "PER_NODE_TARGET_NODES": NODES,
      "WRITABLE_ROOT": True,  # An older edit echoes the old flat profile.
      "PER_NODE_CONFIG": {"byNode": {NODES[0]: {"ENV": {"APP_VALUE": "updated"}}}},
    }]}]}
    edited = self.coordinator._prepare_runner_storage_configs(
      {NODES[0]: desired}, prior_pipeline=created, allow_runner_grant_edit=False,
    )[NODES[0]]["PLUGINS"][0]["INSTANCES"][0]
    self.assertFalse(edited["WRITABLE_ROOT"])
    self.assertEqual(edited["PER_NODE_CONFIG"]["byNode"][NODES[0]], {"ENV": {"APP_VALUE": "updated"}})
    self.assertEqual(edited["PER_NODE_CONFIG"]["byNode"][NODES[1]]["RUNNER_SECURITY_GRANTS"], {"WRITABLE_ROOT": True})

  def test_current_edit_preserves_empty_default_selector_and_respects_removal(self):
    """Signed ordinary edits retain a default-only grant unless the selector is removed or changed."""
    created = self.prepare([(CAR, {
      "INSTANCE_ID": "runner",
      "PER_NODE_CONFIG": {"default": {"WRITABLE_ROOT": True}},
    })])[NODES[0]]
    for label, selection, grant in (
      ("omitted-map", {}, True),
      ("empty-default", {"PER_NODE_CONFIG": {"default": {}}}, True),
      ("empty-default-alias", {"PER_NODE_CONFIG": {"DEFAULT": {}}}, True),
      ("null-default", {"PER_NODE_CONFIG": {"default": None}}, None),
      ("removed-default", {"PER_NODE_CONFIG": {"byIndex": {"0": {}}}}, None),
      ("explicit-denial", {"PER_NODE_CONFIG": {"default": {"WRITABLE_ROOT": False}}}, False),
    ):
      with self.subTest(selector=label):
        desired = {"plugin_signature": CAR, "INSTANCE_ID": "runner", "ENV": {"APP_VALUE": label}, **selection}
        request = {"runner_security_policy_version": 2, "plugins": [desired]}
        self.coordinator._normalize_signed_runner_security(request, allow_network_reset=True)
        edited = self.prepare([(CAR, desired)], prior=created, clear=True)[NODES[0]]
        for node in NODES:
          groups = self.coordinator._materialize_plugins_for_node(edited["PLUGINS"], node_addr=node)
          effective = groups[0]["INSTANCES"][0]
          self.assertIs(effective["WRITABLE_ROOT"], grant is True)
          self.assertIs(effective["RUNNER_SECURITY_GRANTS"].get("WRITABLE_ROOT"), grant)
          self.assertEqual(effective["ENV"]["APP_VALUE"], label)

  def prepare(self, rows, *, job_type="stack", prior=None, clear=False, grant_edit=True):
    # Simulate the planner's canonical inputs on each target, with an isolated saved revision.
    plugins = [
      {"SIGNATURE": signature, "INSTANCES": [{"PER_NODE_TARGET_NODES": NODES, **row}]}
      for signature, row in rows
    ]
    self.coordinator._resolve_deployment_semaphore_wiring(plugins, "app", job_type)
    pipeline = {"NAME": "app", "PLUGINS": plugins}
    return self.coordinator._prepare_runner_storage_configs(
      dict.fromkeys(NODES, pipeline), prior_pipeline=prior, allow_network_reset=clear, allow_runner_grant_edit=grant_edit,
    )

  def effective(self, pipeline, node):
    plugins = self.coordinator._materialize_plugins_for_node(pipeline["PLUGINS"], node_addr=node)
    required = semaphore_network_participants(plugins)
    return {
      row["INSTANCE_ID"]: edge_networking_enabled(
        row, semaphore_required=(group["SIGNATURE"], row["INSTANCE_ID"]) in required,
      )
      for group in plugins if group["SIGNATURE"] in (CAR, WAR)
      for row in group["INSTANCES"]
    }

  def test_target_shmem_controls_both_runners_and_rebuilds_saved_legacy_waits(self):
    producer = {"INSTANCE_ID": "producer", "plugin_name": "producer", "SEMAPHORE": "stale-provider"}
    consumer = {
      "INSTANCE_ID": "consumer", "plugin_name": "consumer",
      "PER_NODE_CONFIG": {"BY_INDEX": {"1": {
        "dynamic_env": {"SOURCE": [{"type": "shmem", "path": ["stale-provider", "CONTAINER_IP"]}]},
      }}},
    }
    unrelated = {"INSTANCE_ID": "unrelated", "plugin_name": "unrelated",
                 "DYNAMIC_ENV": {"HOST": [{"type": "host_ip"}]}}
    configs = self.prepare([(CAR, producer), (WAR, consumer), (CAR, unrelated)])
    first, second = (configs[node] for node in NODES)
    self.assertEqual(self.effective(first, NODES[0]), {"producer": False, "consumer": False, "unrelated": False})
    self.assertEqual(self.effective(second, NODES[1]), {"producer": True, "consumer": True, "unrelated": False})
    for pipeline, expected in ((first, []), (second, ["app__producer"])):
      row = pipeline["PLUGINS"][1]["INSTANCES"][0]
      self.assertEqual(row.get("SEMAPHORED_KEYS", []), expected)
      self.assertEqual(row.get(DEEPLOY_GENERATED_SEMAPHORE_WAITS, []), expected)
      self.assertNotIn("EDGE_NODE_NETWORKING", row)  # Derived values never become owner preferences.
      self.assertEqual(row["PER_NODE_CONFIG"]["BY_INDEX"]["1"]["dynamic_env"]["SOURCE"][0]["path"],
                       ["app__producer", "CONTAINER_IP"])

    # An old snapshot copied the generated waits for every overlay into a single base list.
    legacy = copy.deepcopy(second)
    legacy_consumer = legacy["PLUGINS"][1]["INSTANCES"][0]
    legacy_consumer.pop(DEEPLOY_GENERATED_SEMAPHORE_WAITS)
    migrated = self.coordinator._prepare_runner_storage_configs(dict.fromkeys(NODES, legacy))
    self.assertEqual(self.effective(migrated[NODES[0]], NODES[0]), {"producer": False, "consumer": False, "unrelated": False})
    self.assertEqual(migrated[NODES[0]]["PLUGINS"][1]["INSTANCES"][0].get("SEMAPHORED_KEYS"), [])

  def test_native_in_both_roles_and_authored_waits(self):
    runner = {"INSTANCE_ID": "runner", "plugin_name": "runner"}
    native = {"INSTANCE_ID": "native", "plugin_name": "native"}
    for consumer_signature, producer_signature, consumer, producer in [
      (CAR, NATIVE, runner, native), (NATIVE, WAR, native, runner),
    ]:
      with self.subTest(consumer=consumer_signature):
        consumer = {**consumer, "SEMAPHORED_KEYS": [producer["plugin_name"]], DEEPLOY_GENERATED_SEMAPHORE_WAITS: []}
        configs = self.prepare([(consumer_signature, consumer), (producer_signature, producer)], job_type="native")
        self.assertEqual(self.effective(configs[NODES[0]], NODES[0]), {"runner": True})
        row = configs[NODES[0]]["PLUGINS"][0]["INSTANCES"][0]
        self.assertEqual(row["SEMAPHORED_KEYS"], [f"app__{producer['plugin_name']}"])
        self.assertEqual(row[DEEPLOY_GENERATED_SEMAPHORE_WAITS], [])

    auto = self.prepare([(NATIVE, native), (WAR, runner)], job_type="native")
    row = auto[NODES[0]]["PLUGINS"][1]["INSTANCES"][0]
    self.assertEqual(row[DEEPLOY_GENERATED_SEMAPHORE_WAITS], ["app__native"])
    self.assertEqual(self.effective(auto[NODES[0]], NODES[0]), {"runner": True})

  def test_preference_inheritance_and_update_only_clear(self):
    initial = {"INSTANCE_ID": "runner", "WRITABLE_ROOT": True, "FULL_CONTAINER_CAPABILITIES": True,
               "ALLOW_NEW_PRIVILEGES": True, "EDGE_NODE_NETWORKING": True, "R1FS_ENABLED": True,
               "PER_NODE_CONFIG": {"BY_NODE": {"target_b": {"edge_node_networking": False, "r1fs_enabled": False}}}}
    created = self.prepare([(CAR, initial)])[NODES[0]]
    self.assertEqual(self.effective(created, NODES[1]), {"runner": False})
    edited = self.prepare([(CAR, {"INSTANCE_ID": "runner"})], prior=created)[NODES[0]]
    row = edited["PLUGINS"][0]["INSTANCES"][0]
    self.assertTrue(all(row[key] for key in RUNNER_SECURITY_FLAGS if key != "CSTORE_ENABLED"))
    self.assertEqual(self.effective(edited, NODES[1]), {"runner": False})

    desired = {"INSTANCE_ID": "runner", "EDGE_NODE_NETWORKING": None, "R1FS_ENABLED": False,
               "perNodeConfig": {"byNode": {NODES[1]: {"EDGE_NODE_NETWORKING": None}}}}
    # The signed boundary canonicalizes the spelling before storage inheritance.
    self.coordinator._canonicalize_per_node_config_key(desired)
    with self.assertRaisesRegex(ValueError, "must be a JSON boolean"):
      self.prepare([(CAR, desired)], prior=edited)
    cleared = self.prepare([(CAR, desired)], prior=edited, clear=True)[NODES[0]]
    row = cleared["PLUGINS"][0]["INSTANCES"][0]
    self.assertNotIn("EDGE_NODE_NETWORKING", row)
    self.assertEqual(row["PER_NODE_CONFIG"]["byNode"][NODES[1]],
                     {"EDGE_NODE_NETWORKING": None, "R1FS_ENABLED": False,
                      "RUNNER_SECURITY_GRANTS": {"EDGE_NODE_NETWORKING": None, "R1FS_ENABLED": False}})
    self.assertEqual(self.effective(cleared, NODES[0]), {"runner": False})
    self.assertEqual(self.effective(cleared, NODES[1]), {"runner": False})
    self.assertIs(edited["PLUGINS"][0]["INSTANCES"][0]["EDGE_NODE_NETWORKING"], True)

  def test_conflict_after_per_target_inheritance_precedes_cstore_credentials(self):
    first = ("0xai_target_a", {"CSTORE_ENABLED": True})
    second = ("0xai_target_b", {"R1FS_ENABLED": True, "EDGE_NODE_NETWORKING": False})
    row = {"INSTANCE_ID": "runner", "PER_NODE_CONFIG": {"byNode": dict((first, second))}}
    with patch("extensions.business.deeploy.deeploy_mixin.token_urlsafe") as random_secret:
      with self.assertRaisesRegex(ValueError, "runner on target '0xai_target_b': EDGE_NODE_NETWORKING cannot be false"):
        self.prepare([(CAR, row)])
      random_secret.assert_not_called()

  def test_signed_wire_checks_every_selector_and_reserves_generated_wait_provenance(self):
    for flag in RUNNER_SECURITY_FLAGS:
      request = {"plugins": [{
        "plugin_signature": CAR,
        "PER_NODE_CONFIG": {"default": {flag: "true"}, "byIndex": {"0": {flag: False}}},
      }]}
      with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, rf"plugins\[0\]\.PER_NODE_CONFIG\.default\.{flag}"):
        self.coordinator._normalize_signed_runner_security(request)
    request = {"plugins": [{"plugin_signature": WAR,
                            "SEMAPHORED_KEYS": ["native"],
                            DEEPLOY_GENERATED_SEMAPHORE_WAITS: ["native"]}]}
    self.coordinator._normalize_signed_runner_security(request)
    self.assertEqual(request["plugins"][0][DEEPLOY_GENERATED_SEMAPHORE_WAITS], [])
    for fields in ({"runner_security_v": 1}, {"PER_NODE_CONFIG": {"DEFAULT": {"runner_security_legacy": True}}}):
      with self.assertRaisesRegex(ValueError, "security provenance"):
        self.coordinator._normalize_signed_runner_security({"plugins": [{"plugin_signature": CAR, **fields}]})

  def test_flagless_previous_rows_reset_permissions_and_keep_auth_absence(self):
    prior = {"NAME": "app", "PLUGINS": [
      {"SIGNATURE": CAR, "INSTANCES": [{"INSTANCE_ID": "existing", "ENV": {"APP_VALUE": "fixture"}}]},
      {"SIGNATURE": WAR, "INSTANCES": [{"INSTANCE_ID": "current", "WRITABLE_ROOT": None,
                                      "PER_NODE_CONFIG": {"byIndex": {"1": {"EDGE_NODE_NETWORKING": True}}}}]},
    ]}
    settings = [(CAR, {"INSTANCE_ID": "existing"}), (WAR, {"INSTANCE_ID": "current"}),
                (CAR, {"INSTANCE_ID": "new"})]
    with patch("extensions.business.deeploy.deeploy_mixin.token_urlsafe") as random_secret:
      edited = self.prepare(settings, prior=prior)[NODES[0]]
      replayed = self.coordinator._prepare_runner_storage_configs({NODES[0]: edited}, prior_pipeline=edited)
      random_secret.assert_not_called()
    existing, current, new = (group["INSTANCES"][0] for group in edited["PLUGINS"])
    self.assertNotIn(RUNNER_SECURITY_LEGACY_KEY, existing)
    self.assertTrue(all(existing[key] is False for key in RUNNER_SECURITY_FLAGS[:-1]))
    self.assertNotIn("ENV", existing)  # Resetting permissions issues no CStore credentials.
    self.assertNotIn("ENV", replayed[NODES[0]]["PLUGINS"][0]["INSTANCES"][0])
    self.assertNotIn(RUNNER_SECURITY_LEGACY_KEY, replayed[NODES[0]]["PLUGINS"][0]["INSTANCES"][0])
    self.assertIs(current["WRITABLE_ROOT"], False)
    self.assertTrue(all(row[RUNNER_SECURITY_VERSION_KEY] == 2 for row in (existing, current, new)))
    self.assertNotIn(RUNNER_SECURITY_LEGACY_KEY, current)
    self.assertNotIn(RUNNER_SECURITY_LEGACY_KEY, new)
    self.assertEqual(self.effective(edited, NODES[0]), {"existing": False, "current": False, "new": False})
    self.assertEqual(self.effective(edited, NODES[1]), {"existing": False, "current": False, "new": False})

    transition = {**dict.fromkeys(RUNNER_SECURITY_FLAGS, False), "EDGE_NODE_NETWORKING": None}
    migrated = self.prepare([(CAR, {"INSTANCE_ID": "existing", **transition})], prior=edited, clear=True)[NODES[0]]
    refreshed = self.prepare([(CAR, {"INSTANCE_ID": "existing"})], prior=migrated)[NODES[0]]
    protected = refreshed["PLUGINS"][0]["INSTANCES"][0]
    self.assertNotIn(RUNNER_SECURITY_LEGACY_KEY, protected)
    self.assertNotIn("EDGE_NODE_NETWORKING", protected)
    self.assertFalse(any(protected[key] for key in RUNNER_SECURITY_FLAGS[:-1]))

  def test_target_automatic_overrides_base_manual_networking_and_is_sticky(self):
    initial = {"INSTANCE_ID": "runner", "EDGE_NODE_NETWORKING": True}
    prior = self.prepare([(CAR, initial)])[NODES[0]]
    desired = {"INSTANCE_ID": "runner", "PER_NODE_CONFIG": {"byNode": {NODES[1]: {"EDGE_NODE_NETWORKING": None}}}}
    edited = self.prepare([(CAR, desired)], prior=prior, clear=True)[NODES[0]]
    unchanged = self.prepare([(CAR, {"INSTANCE_ID": "runner"})], prior=edited)[NODES[0]]
    self.assertEqual(self.effective(unchanged, NODES[0]), {"runner": True})
    self.assertEqual(self.effective(unchanged, NODES[1]), {"runner": False})

  def test_paid_recovery_reads_saved_preferences_without_old_cstore_auth(self):
    source = {
      "NAME": "app",
      "PLUGINS": [{"SIGNATURE": WAR, "INSTANCES": [{
        "INSTANCE_ID": "runner", "RUNNER_SECURITY_V": 2,
        "RUNNER_SECURITY_GRANTS": {"CSTORE_ENABLED": True, "WRITABLE_ROOT": True, "EDGE_NODE_NETWORKING": True},
        "ENV": {"R1EN_CSTORE_AUTH_SECRET": "erased-source-value"},
      }]}],
    }
    new = {"NAME": "app", "PLUGINS": [{"SIGNATURE": WAR, "INSTANCES": [{"INSTANCE_ID": "runner"}]}]}
    prepared = self.coordinator._prepare_runner_storage_configs(
      {NODES[1]: new}, prior_pipeline=source, inherit_cstore_auth=False,
    )
    recovered = prepared[NODES[1]]["PLUGINS"][0]["INSTANCES"][0]
    self.assertTrue(recovered["CSTORE_ENABLED"] and recovered["WRITABLE_ROOT"] and recovered["EDGE_NODE_NETWORKING"])
    self.assertNotIn("ENV", recovered)  # An inherited opt-in does not authorize credential issuance.
    new["PLUGINS"][0]["INSTANCES"][0]["CSTORE_ENABLED"] = True
    with patch("extensions.business.deeploy.deeploy_mixin.token_urlsafe", return_value="fresh-synthetic-value"):
      explicit = self.coordinator._prepare_runner_storage_configs(
        {NODES[1]: new}, prior_pipeline=source, inherit_cstore_auth=False,
      )
    self.assertEqual(explicit[NODES[1]]["PLUGINS"][0]["INSTANCES"][0]["ENV"]["R1EN_CSTORE_AUTH_SECRET"],
                     "fresh-synthetic-value")
