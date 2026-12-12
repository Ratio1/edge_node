"""Replay interrupted retirement and its linked, CSP-approved successor using disposable identities."""

import copy
import hashlib
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from extensions.business.deeploy import job_repair
from extensions.business.deeploy.job_repair import _JobRepairMixin, MUTATION, order_fields, worker
from extensions.business.deeploy.deployment_operations import NODE_OPERATIONS_HKEY, DeploymentConflictError
from extensions.business.deeploy.relink_placement import relink_pipeline
from extensions.business.deeploy.repair_relay import _RepairRelayMixin
from extensions.business.deeploy.tests.lifecycle_custody_support import Coordinator, Custodian, Engine, State, connect, report


class RepairCoordinator(_JobRepairMixin, _RepairRelayMixin, Coordinator):
  pass


class RepairTests(unittest.TestCase):
  def setUp(self):
    self.state = State()
    self.c = RepairCoordinator(self.state)
    self.dauth = Custodian(self.state)
    self.http = connect(self, self.state, self.dauth)
    self.job = dict(escrowOwner="owner", numberOfNodesRequested=2, activeNodes=["0xoldA", "0xoldB"],
                    lastExecutionEpoch=20)
    self.epoch = 10
    self.stored = dict(NAME="app", OWNER="owner", TYPE="void",
                       DEEPLOY_SPECS=dict(current_target_nodes=["oldA", "oldB"], job_id=31),
                       PLUGINS=[dict(SIGNATURE="WORKER_APP_RUNNER", INSTANCES=[dict(
                         INSTANCE_ID="worker", BUILD_AND_RUN_COMMANDS=["serve", "setup"],
                         CHAINSTORE_PEERS=["oldA", "oldB"], VCS_DATA=dict(REPO_OWNER="owner", REPO_NAME="repo"),
                         ENV={"CF_TUNNEL_TOKEN": "fixture-credential"})])])
    self.cid = self.state.blobs.add_json(self.stored)
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = self.cid
    self.live = copy.deepcopy(self.stored)
    for values in order_fields(self.live).values():
      values.reverse()  # Both workers originally ran the same order. B's pipeline has already been removed.
    self.configure(self.c)
    self.configure(self.dauth)
    self.c.known = {"newA": [self.live]}
    self.oid = hashlib.sha256(b"oracle").hexdigest()[:16] + "-" + "f"*32
    self.parent = dict(operation_id=self.oid, kind="update", mutation="node_relink", request_id="automatic",
                       request_hash="parent-request", job_id=31, app_id="app", owner="owner", network="test",
                       coordinator="oracle", target_revision=1, previous_revision=0, previous_operation_id=None,
                       previous_secret_revision=None, previous_pipeline_cid=self.cid, plan_cid="parent-plan",
                       nodes=["oldA", "newB"], previous_nodes=["oldA", "newB"], phase="retiring_previous",
                       outcome=None, recovery="blocked", error=dict(code="PREVIOUS_STOP_UNCONFIRMED"),
                       deadline=999, updated_at=999, created_at=900, sequence=3, events=[], sent_at={})
    self.parent["previous_instances"] = self.parent["instances"] = {node: [["WORKER_APP_RUNNER", "worker"]]
                                                                   for node in self.parent["nodes"]}
    self.c._save_operation(self.parent)
    self.receipt(self.parent, "newB", "retire", "stopped", "b"*40)
    self.c.cmdapi_start_pipeline = self.transport
    self.c.requests = Mock()

  def configure(self, plugin):
    plugin.engine.web3_get_job_details = lambda job_id: self.job
    plugin.netmon.epoch_manager = SimpleNamespace(get_current_epoch=lambda: self.epoch)
    plugin.bc.encrypt_str = lambda fingerprint, node: "disposable-ciphertext-" + node
    plugin.engine.web3_is_node_licensed = lambda address, **kw: address.lower() in ("0xnewa", "0xnewb")
    plugin.bc.get_node_license_info = lambda node_address_eth, **kw: dict(
      nodeAddress=node_address_eth, licenseId=1 if node_address_eth.lower().endswith("a") else 2, owner="license-owner",
      isValid="new" in node_address_eth.lower())
    plugin.bc.eth_addr_to_internal_addr = lambda value: value.removeprefix("0x")
    plugin.plugins_shmem = {"CHAIN_DIST_CONFIRMED_RELINKS": {
      "0xoldA": ("0xnewA", 1, "license-owner"), "0xoldB": ("0xnewB", 2, "license-owner")}}
    plugin._verify_repair_source = Mock()  # This test isolates lifecycle/custody from the external Git host.

  def receipt(self, operation, node, attempt, status, commit, **fields):
    value = dict(operation_id=operation["operation_id"], app_id="app", coordinator="oracle", node_addr=node,
                 job_id=31, revision=0, sequence=1, attempt=attempt, status=status, updated_at=self.state.now,
                 instances=[dict(signature="WORKER_APP_RUNNER", instance_id="worker", status=status,
                                 runtime_artifacts=dict(git_commit=commit))], **fields)
    Engine(node).sign(value)
    self.state.public[NODE_OPERATIONS_HKEY, operation["operation_id"] + "|" + attempt + "|" + node] = value
    return value

  def transport(self, config, node_address):
    self.c.commands.append((node_address, copy.deepcopy(config)))
    meta = config["DEEPLOY_OPERATION"]
    if meta["action"] == "inspect_worker_v1":
      if meta.get("confirm_prior_stop"):
        self.receipt(meta, node_address, "inspect", "observed", "b"*40, challenge=meta["challenge"],
                     confirm_prior_stop=True, expires_at=meta["expires_at"])
        return
      lists = list(order_fields(self.live).values())
      digest = hashlib.sha256(json.dumps(lists, separators=(",", ":")).encode()).hexdigest()
      self.receipt(meta, node_address, "inspect", "observed", "a"*40, challenge=meta["challenge"],
                   order_digest=digest, expires_at=meta["expires_at"],
                   config_seal_hash=hashlib.sha256(meta["config_seal"].encode()).hexdigest())
    elif meta["action"] == "retire_worker_v1":
      self.receipt(meta, node_address, "retire", "stopped", "a"*40, challenge=meta["challenge"],
                   order_digest=meta["order_digest"], parent_operation_id=self.oid,
                   config_seal_hash=hashlib.sha256(meta["config_seal"].encode()).hexdigest())

  def admit(self):
    proposal, corrected, *_ = self.c._assess_job_repair(31, "owner")
    self.assertEqual(proposal["orders"], dict(targets=[1, 0], commands=[1, 0], peers=[1, 0]))
    self.assertEqual(self.c.commands, [])
    targets = [row["current"] for row in proposal["placements"]]
    request = dict(request_id="signed-edit", job_id=31, app_id="app", expected_revision=0, target_nodes=targets,
                   repair=dict(proposal=proposal, same_host=True, rotate_main_tunnel=False))
    repair = self.c._prepare_job_repair(request, "owner")
    desired = copy.deepcopy(corrected)
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = targets
    worker(desired).update(BUILD_AND_RUN_COMMANDS=["setup", "serve-updated"], CHAINSTORE_PEERS=targets)
    accepted = self.c._admit_prepared_deployment(request, {"escrow_owner": "owner"}, "app",
                    {node: desired for node in targets}, self.stored, False, mutation=MUTATION, repair=repair)
    records = self.c._operation_records()
    self.assertEqual(records[self.oid]["phase"], "holding_for_repair")
    self.assertEqual(records[accepted["operation_id"]]["phase"], "repair_v1_accepted")
    return records[accepted["operation_id"]]

  def test_same_host_repair_preserves_stop_and_restores_exact_previous_execution_after_failure(self):
    child = self.admit()
    self.c._advance_serialized_operation(copy.deepcopy(self.parent))  # A stale reconciler cannot revive the old plan.
    self.c._advance_deployment_operation(child)
    self.assertEqual([node for node, config in self.c.commands if config["DEEPLOY_OPERATION"]["action"].startswith("retire")],
                     ["newA"])
    # Lose every in-memory marker between retire and STOP processing.
    previous_commands = self.c.commands
    self.c = RepairCoordinator(self.state)
    self.configure(self.c)
    self.c.cmdapi_start_pipeline = self.transport
    child = self.c._operation_records()[child["operation_id"]]
    self.c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "repair_v1_waiting_for_readiness")
    self.assertEqual(child["retired_runtime"]["newB"]["WORKER_APP_RUNNER|worker"]["git_commit"], "b"*40)
    self.c._advance_deployment_operation(child)
    starts = [(node, config["DEEPLOY_OPERATION"]) for node, config in self.c.commands]
    self.assertCountEqual([(node, op["action"], op["parent_operation_id"]) for node, op in starts],
                          [(node, "start_repaired_worker_v1", self.oid) for node in ("newA", "newB")])
    report(self.state, child, "deploy", "failed")
    self.c._advance_deployment_operation(child)
    report(self.state, child, "deploy", "stopped")
    self.c._advance_deployment_operation(child)
    self.c._advance_deployment_operation(child)
    restores = [(node, config) for node, config in self.c.commands if config["DEEPLOY_OPERATION"]["attempt"] == "restore"]
    self.assertCountEqual([node for node, _ in restores], ["newA", "newB"])
    for node, cfg in restores:
      self.assertEqual(worker(cfg)["BUILD_AND_RUN_COMMANDS"], ["setup", "serve"])
      self.assertEqual(worker(cfg)["DEEPLOY_RUNTIME_ARTIFACTS"]["git_commit"], ("a" if node == "newA" else "b")*40)
    report(self.state, child, "restore", "ready")  # Readiness without a commit cannot finalize repair rollback.
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["recovery"]), ("repair_v1_restoring_previous", "blocked"))
    for node, pin in (("newA", "a"*40), ("newB", "b"*40)):
      item = self.state.public[NODE_OPERATIONS_HKEY, node + "|restore"]
      item["instances"][0]["runtime_artifacts"] = {"git_commit": pin}
      Engine(node).sign(item)
    self.c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "repair_v1_finalizing_recovery")
    # A newer contradictory receipt arriving after the readiness barrier must also block publication.
    item = self.state.public[NODE_OPERATIONS_HKEY, "newB|restore"]
    item["instances"][0]["runtime_artifacts"]["git_commit"] = "c"*40
    item["sequence"] += 1
    Engine("newB").sign(item)
    self.c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "repair_v1_restoring_previous")
    self.assertEqual(self.c._get_pipeline_from_cstore(31), self.cid)
    item["instances"][0]["runtime_artifacts"]["git_commit"] = "b"*40
    item["sequence"] += 1
    Engine("newB").sign(item)
    self.c._advance_deployment_operation(child)
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["outcome"], child["recovery"]), ("completed", "failed", "completed"))
    self.c._advance_serialized_operation(self.c._operation_records()[self.oid])
    self.assertEqual(self.c._operation_records()[self.oid]["outcome"], "superseded")
    self.assertTrue(all(node in ("newA", "newB") for node, _ in previous_commands + self.c.commands))

  def test_externally_managed_prior_checkout_fails_before_worker_commands(self):
    for config in (self.stored, self.live):
      worker(config)["SETUP_REPO"] = False
    self.cid = self.state.blobs.add_json(self.stored)
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = self.cid
    self.parent["previous_pipeline_cid"] = self.cid
    self.c._save_operation(self.parent)
    with self.assertRaisesRegex(ValueError, "clone its Git checkout"):
      self.c._assess_job_repair(31, "owner")
    self.assertEqual(self.c.commands, [])
    self.http.assert_not_called()

  def test_verified_per_node_target_mirror_uses_the_signed_target_order(self):
    for config in (self.stored, self.live):
      worker(config)["PER_NODE_TARGET_NODES"] = list(config["DEEPLOY_SPECS"]["current_target_nodes"])
    # Job 69 differs in the two target lists only. The signed proposal still has its original shape.
    for key in ("BUILD_AND_RUN_COMMANDS", "CHAINSTORE_PEERS"):
      worker(self.live)[key] = list(worker(self.stored)[key])
    self.cid = self.state.blobs.add_json(self.stored)
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = self.cid
    self.parent["previous_pipeline_cid"] = self.cid
    self.c._save_operation(self.parent)

    proposal, corrected, *_ = self.c._assess_job_repair(31, "owner")
    self.assertEqual(proposal["orders"], dict(targets=[1, 0], commands=[0, 1], peers=[0, 1]))
    self.assertEqual(worker(corrected)["PER_NODE_TARGET_NODES"], ["oldB", "oldA"])
    self.assertEqual(worker(self.stored)["PER_NODE_TARGET_NODES"], ["oldA", "oldB"])
    restored = relink_pipeline(corrected, {"oldA": "newA", "oldB": "newB"})
    self.assertEqual(worker(restored)["PER_NODE_TARGET_NODES"], ["newB", "newA"])
    self.assertEqual(self.c.commands, [])

    # A different placement in this field may not be repaired implicitly.
    worker(self.live)["PER_NODE_TARGET_NODES"] = ["oldB", "unexpected-node"]
    with self.assertRaisesRegex(ValueError, "outside the reviewed order"):
      self.c._assess_job_repair(31, "owner")

  def test_repair_can_match_unordered_metadata_but_rejects_changed_membership(self):
    self.stored["DEEPLOY_SPECS"].update(spare_nodes=["spareA", "spareB"],
                                      chainstore_response_keys={"oldA": ["key1", "key2"]})
    self.live["DEEPLOY_SPECS"].update(spare_nodes=["spareB", "spareA"],
                                    chainstore_response_keys={"oldA": ["key2", "key1"]})
    self.cid = self.state.blobs.add_json(self.stored)
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = self.cid
    self.parent["previous_pipeline_cid"] = self.cid
    self.c._save_operation(self.parent)

    proposal, corrected, *_ = self.c._assess_job_repair(31, "owner")
    self.assertEqual(proposal["orders"], dict(targets=[1, 0], commands=[1, 0], peers=[1, 0]))
    self.assertEqual(corrected["DEEPLOY_SPECS"]["spare_nodes"], ["spareB", "spareA"])
    self.assertEqual(corrected["DEEPLOY_SPECS"]["chainstore_response_keys"], {"oldA": ["key2", "key1"]})

    self.live["DEEPLOY_SPECS"]["chainstore_response_keys"] = {"oldB": ["key2", "key1"]}
    with self.assertRaisesRegex(ValueError, "outside the reviewed order"):
      self.c._assess_job_repair(31, "owner")

  def test_late_inspections_are_reused_until_they_expire(self):
    proposal, *_ = self.c._assess_job_repair(31, "owner")
    signed = dict(job_id=31, app_id="app", expected_revision=0, target_nodes=[row["current"] for row in proposal["placements"]],
                  repair=dict(proposal=proposal, same_host=True, rotate_main_tunnel=False))
    received = []
    queued = []
    self.c.bc.encrypt_str = Mock(side_effect=["first-scope-seal", "fresh-scope-seal", "expired-scope-seal"])

    def delayed(config, node_address):
      received.append(config["DEEPLOY_OPERATION"])
      queued.append((self.state.now + 15, config, node_address))

    def advance(seconds):
      self.state.now += seconds
      while queued and queued[0][0] <= self.state.now:
        _, wire, node = queued.pop(0)
        self.transport(wire, node)

    self.c.cmdapi_start_pipeline = delayed
    with patch.object(job_repair.time, "monotonic", side_effect=lambda: self.state.now), patch.object(job_repair.time, "sleep", side_effect=advance):
      with self.assertRaisesRegex(DeploymentConflictError, "Retry the update"):
        self.c._prepare_job_repair(signed, "owner")
      self.assertEqual(len(received), 2)
      advance(1)  # Retry before the original reports arrive, while their challenges are still fresh.
      repair = self.c._prepare_job_repair(signed, "owner")
      self.assertEqual(len(received), 4)
      self.assertEqual(received[:2], received[2:])
      self.assertEqual(repair["seals"], {"newA": "first-scope-seal"})
      original = next(meta for meta in received if meta["node_addr"] == "newA")
      self.assertEqual(repair["inspections"]["newA"]["challenge"], original["challenge"])
      self.c.plugins_shmem["CHAIN_DIST_CONFIRMED_RELINKS"]["0xoldA"] = ("0xnewA", 99, "changed-license-owner")
      self.c.bc.get_node_license_info = lambda node_address_eth, **kw: dict(
        nodeAddress=node_address_eth, licenseId=99 if node_address_eth == "0xnewA" else 2,
        owner="changed-license-owner" if node_address_eth == "0xnewA" else "license-owner", isValid=True,
      )
      with self.assertRaisesRegex(DeploymentConflictError, "Retry the update"):
        self.c._prepare_job_repair(signed, "owner")
      self.assertEqual(len(received), 6)  # The same addresses under a different license may not reuse old proof.
      advance(120)
      with self.assertRaisesRegex(DeploymentConflictError, "Retry the update"):
        self.c._prepare_job_repair(signed, "owner")
      self.assertEqual(len({meta["challenge"] for meta in received}), 6)

  def test_expired_repair_without_dispatched_retirement_releases_parent(self):
    child = self.admit()
    self.job["escrowOwner"] = "new-owner"
    self.c.commands.clear()
    with self.assertRaises(DeploymentConflictError):
      self.c._advance_deployment_operation(child)
    held = self.c._operation_records()[child["operation_id"]]
    self.assertEqual(held["repair_block"]["code"], "REPAIR_PLACEMENT_UNCONFIRMED")
    self.assertFalse(held.get("retire_challenges"))  # A persisted hold must not imply that a STOP left the coordinator.
    self.assertEqual(self.c.commands, [])
    self.state.now = max(child["preparation_deadline"], child["deadline"]) + 1
    self.c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "repair_v1_retiring_previous")  # Keep the one-hour worker grace.
    self.state.now = child["deadline"] + 3600
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["error"]["code"]), ("completed", "ADMISSION_PREPARATION_FAILED"))
    self.assertEqual(self.c.commands, [])
    self.c._advance_serialized_operation(self.c._operation_records()[self.oid])
    parent = self.c._operation_records()[self.oid]
    self.assertEqual(parent["phase"], "retiring_previous")
    self.assertNotIn("repair_child", parent)

  def test_retirement_uncertainty_keeps_the_reservation_and_grants_after_deadline(self):
    child = self.admit()
    self.c.cmdapi_start_pipeline = Mock()  # The coordinator sends STOP, but receives no receipt.
    self.c._advance_deployment_operation(child)
    self.assertTrue(child["retire_challenges"])
    self.state.now = max(child["preparation_deadline"], child["deadline"]) + 1
    self.http.reset_mock()
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["error"]["code"]),
                     ("repair_v1_retiring_previous", "PREVIOUS_STOP_UNCONFIRMED"))
    self.assertEqual(self.c._operation_records()[self.oid]["phase"], "holding_for_repair")
    self.http.assert_not_called()

  def test_renewed_inspection_with_a_changed_commit_shows_why_repair_is_held(self):
    child = self.admit()
    self.c._advance_deployment_operation(child)
    retire_key = (NODE_OPERATIONS_HKEY, child["operation_id"] + "|retire|newA")
    self.state.public.pop(retire_key)  # No signed evidence establishes what happened to the dispatched STOP.
    inspection = self.c._load_operation_plan(child)["repair_evidence"]["inspections"]["newA"]
    self.state.now = max(child["deadline"], inspection["expires_at"], self.state.now + 600) + 1

    def changed_checkout(config, node_address):
      self.transport(config, node_address)
      meta = config["DEEPLOY_OPERATION"]
      self.assertEqual(meta["action"], "inspect_worker_v1")
      item = self.state.public[NODE_OPERATIONS_HKEY, self.oid + "|inspect|newA"]
      item["instances"][0]["runtime_artifacts"]["git_commit"] = "c"*40
      Engine(node_address).sign(item)

    self.c.cmdapi_start_pipeline = changed_checkout
    self.c._advance_deployment_operation(child)
    self.state.now += 11
    with self.assertRaisesRegex(DeploymentConflictError, "worker changed"):
      self.c._advance_deployment_operation(child)
    self.c.deeploy_verify_and_get_inputs = lambda *args, **kwargs: ("owner", {})
    self.c.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner"}
    progress = self.c._deployment_status({"operation_id": child["operation_id"]})
    self.assertEqual((progress["recovery"], progress["error"]["code"]), ("blocked", "REPAIR_SOURCE_CHANGED"))
    self.assertEqual(self.c._operation_records()[self.oid]["phase"], "holding_for_repair")
    self.assertNotIn(retire_key, self.state.public)

  def test_success_only_publishes_after_both_current_workers_report_ready(self):
    child = self.admit()
    for _ in range(3):
      self.c._advance_deployment_operation(child)
    report(self.state, child, "deploy", "ready")
    self.c._advance_deployment_operation(child)
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["outcome"]), ("completed", "succeeded"))
    pointer = self.state.public["DEEPLOY_DEPLOYED_JOBS", "31"]
    committed = self.state.blobs.get_json(pointer["pipeline_cid"])
    self.assertEqual(worker(committed)["BUILD_AND_RUN_COMMANDS"], ["setup", "serve-updated"])
    self.assertEqual(committed["DEEPLOY_SPECS"]["current_target_nodes"], ["newB", "newA"])

  def test_changed_authority_blocks_deploy_and_restore_starts_after_retirement(self):
    child = self.admit()
    for _ in range(2):
      self.c._advance_deployment_operation(child)
    self.job["escrowOwner"] = "new-owner"
    count = len(self.c.commands)
    with self.assertRaises(DeploymentConflictError):
      self.c._advance_deployment_operation(child)
    self.assertEqual(len(self.c.commands), count)
    self.c.deeploy_verify_and_get_inputs = lambda *args, **kwargs: ("owner", {})
    self.c.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner"}
    progress = self.c._deployment_status({"operation_id": child["operation_id"]})
    self.assertEqual((progress["recovery"], progress["error"]["code"]), ("blocked", "REPAIR_PLACEMENT_UNCONFIRMED"))
    self.job["escrowOwner"] = "owner"
    self.c._advance_deployment_operation(child)
    self.assertNotIn("repair_block", self.c._operation_records()[child["operation_id"]])
    report(self.state, child, "deploy", "failed")
    self.c._advance_deployment_operation(child)
    report(self.state, child, "deploy", "stopped")
    self.c._advance_deployment_operation(child)
    self.job["activeNodes"] = ["0xoldA", "0xother"]
    count = len(self.c.commands)
    with self.assertRaises(DeploymentConflictError):
      self.c._advance_deployment_operation(child)
    self.assertEqual(len(self.c.commands), count)

  def test_conflicting_fresh_local_stop_blocks_before_custody_or_retirement(self):
    respond = self.c.cmdapi_start_pipeline
    def changed_stop(config, node_address):
      respond(config, node_address)
      meta = config["DEEPLOY_OPERATION"]
      if meta.get("confirm_prior_stop"):
        self.receipt(meta, node_address, "inspect", "observed", "c"*40, challenge=meta["challenge"],
                     confirm_prior_stop=True, expires_at=meta["expires_at"])
    self.c.cmdapi_start_pipeline = changed_stop
    with self.assertRaisesRegex(ValueError, "local Git receipt changed"):
      self.admit()
    self.assertEqual(set(self.c._operation_records()), {self.oid})
    self.assertTrue(all(cfg["DEEPLOY_OPERATION"]["action"] == "inspect_worker_v1" for _, cfg in self.c.commands))
    self.http.assert_not_called()

  def test_progress_uses_original_stop_at_its_actual_signer(self):
    child = self.admit()
    self.c._advance_deployment_operation(child)
    self.state.public.pop((NODE_OPERATIONS_HKEY, child["operation_id"]+"|retire|newA"))
    self.c.deeploy_verify_and_get_inputs = lambda *args, **kwargs: ("owner", {})
    self.c.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner"}
    progress = self.c._deployment_status({"operation_id": child["operation_id"]})
    self.assertEqual({row["node_id"]: row["action"] for row in progress["nodes"]},
                     {"newA": "awaiting_stop_report", "newB": "stop_reported"})
    self.assertEqual((progress["target_nodes"], progress["ready_nodes"]), (2, 0))

  def test_one_time_runtime_commands_cannot_be_replayed_on_repair_or_restore(self):
    for location in ("pipeline", "instance"):
      config = copy.deepcopy(self.stored)
      if location == "pipeline":
        config["PIPELINE_COMMAND"] = {"COMMAND": "pause"}
      else:
        worker(config)["INSTANCE_COMMAND"] = {"COMMAND": "pause"}
      with self.assertRaisesRegex(ValueError, "one-time"):
        worker(config)

  def test_finalization_rechecks_paid_placement_and_accepts_own_committed_retry(self):
    child = self.admit()
    for _ in range(3):
      self.c._advance_deployment_operation(child)
    report(self.state, child, "deploy", "ready")
    self.c._advance_deployment_operation(child)
    self.job["numberOfNodesRequested"] = 1
    with self.assertRaises(DeploymentConflictError):
      self.c._advance_deployment_operation(child)
    self.assertEqual(self.c._get_pipeline_from_cstore(31), self.cid)
    self.job["numberOfNodesRequested"] = 2
    # Simulate a confirmed publication followed by a crash before the child's completion is saved.
    self.c._commit_operation_revision(child, self.c._load_operation_plan(child)["configs"])
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["outcome"]), ("completed", "succeeded"))

  def test_changed_command_unknown_worker_and_stale_pointer_cannot_be_reviewed(self):
    worker(self.live)["BUILD_AND_RUN_COMMANDS"][1] = "changed"
    with self.assertRaisesRegex(ValueError, "changed entries"):
      self.c._assess_job_repair(31, "owner")
    self.c.known["unpaid-extra"] = [self.live]
    with self.assertRaisesRegex(ValueError, "additional node"):
      self.c._assess_job_repair(31, "owner")
    self.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = "newer-cid"
    with self.assertRaises(DeploymentConflictError):
      self.c._assess_job_repair(31, "owner")
    self.assertEqual(self.c.commands, [])
    self.http.assert_not_called()

  def test_between_writes_crash_has_one_recoverable_child_and_never_retires_from_the_parent(self):
    # Simulate child already saved but no held parent persisted before process exit.
    proposal, _, _, _, licenses = self.c._assess_job_repair(31, "owner")
    recovery = dict(proposal=proposal, aliases={row["previous"]: row["current"] for row in proposal["placements"]},
                    licenses=licenses)
    child = dict(self.parent, operation_id=hashlib.sha256(b"oracle").hexdigest()[:16]+"-"+"1"*32,
                 mutation=MUTATION, repair_parent=proposal["parent"], target_revision=2, phase="repair_v1_preparing",
                 request_id="edit", request_hash="same-intent", sequence=0,
                 repair_aliases=list(map(list, recovery["aliases"].items())), repair_licenses=licenses)
    self.c._save_operation(child)
    same = self.c._hold_repair_parent(dict(child, operation_id=child["operation_id"]+"r"), recovery)
    self.assertEqual(same["operation_id"], child["operation_id"])
    with self.assertRaises(DeploymentConflictError):
      self.c._hold_repair_parent(dict(child, request_id="different", request_hash="other-intent"), recovery)
    self.c._advance_serialized_operation(self.parent)
    latest = self.c._operation_records()
    self.assertEqual(len(latest), 2)
    self.assertEqual(latest[self.oid]["repair_child"]["operation_id"], child["operation_id"])
    self.assertEqual(latest[self.oid]["phase"], "holding_for_repair")
    self.assertEqual(self.c.commands, [])

  def test_expired_same_host_stop_accepts_only_the_original_condition_after_restart(self):
    child = self.admit()
    self.state.now += 1  # Same-host retirement uses the worker phase's own deadline.
    self.c._advance_deployment_operation(child)
    self.assertEqual(child["deadline"], self.state.now + self.c.cfg_deployment_readiness_timeout)
    key = (NODE_OPERATIONS_HKEY, child["operation_id"] + "|retire|newA")
    actual = self.state.public.pop(key)
    self.state.now = child["deadline"] + 3600
    self.c._advance_deployment_operation(child)
    self.assertEqual((child["outcome"], child["recovery"], child["unconfirmed_nodes"]), ("failed", "blocked", ["newA"]))
    self.c._reconcile_coordinator_operations()
    self.c._reconcile_coordinator_operations()
    child = self.c._operation_records()[child["operation_id"]]
    self.assertNotIn("abandoned_deploy_revocation_pending", child)
    self.assertEqual(self.c._get_pipeline_from_cstore(31), self.cid)
    count = len(self.c.commands)
    wrong = dict(actual, challenge="not-issued")
    Engine("newA").sign(wrong)
    self.state.public[key] = wrong
    self.assertFalse(self.c._record_late_handoff_stops(child))
    self.state.public[key] = actual
    self.assertTrue(self.c._record_late_handoff_stops(child))
    self.assertEqual(child["late_handoff_stops"], ["newA"])
    self.assertEqual(len(self.c.commands), count)
    self.assertEqual(child["outcome"], "failed")

  def test_delayed_original_stop_is_honored_after_a_renewal(self):
    child = self.admit()
    self.c._advance_deployment_operation(child)
    # The first retire was actually delivered; delay just that report in the replica.
    key = (NODE_OPERATIONS_HKEY, child["operation_id"]+"|retire|newA")
    delayed = self.state.public.pop(key)
    self.state.now += 600
    self.c._advance_deployment_operation(child)  # Non-blocking inspection renewal after the retry interval.
    self.state.now += 11
    self.c._advance_deployment_operation(child)
    self.assertEqual(len(child["retire_challenges"]["newA"]), 2)
    self.state.public[key] = delayed
    self.c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "repair_v1_waiting_for_readiness")
    self.assertEqual(child["retired_runtime"]["newA"]["WORKER_APP_RUNNER|worker"]["git_commit"], "a"*40)

  def test_sensitive_drift_and_file_volumes_are_refused_before_worker_commands(self):
    worker(self.live)["ENV"]["CF_TUNNEL_TOKEN"] = "different-fixture"
    with self.assertRaisesRegex(ValueError, "outside the reviewed order"):
      self.c._assess_job_repair(31, "owner")
    worker(self.live)["ENV"]["CF_TUNNEL_TOKEN"] = "fixture-credential"
    worker(self.live)["FILE_VOLUMES"] = {"state": {"content": "x"}}
    with self.assertRaisesRegex(ValueError, "persistent volumes"):
      self.c._assess_job_repair(31, "owner")
    self.assertEqual(self.c.commands, [])
    self.http.assert_not_called()
