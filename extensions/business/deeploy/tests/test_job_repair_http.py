"""Exercise the CSP's public Deeploy handlers with real update planning and repair custody."""

import copy
import hashlib
import os
import unittest
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from eth_account import Account
from eth_account.messages import encode_defunct
from naeural_core.utils.fastapi_utils import PostponedRequest
from naeural_core.utils.plugins_base.persistence_serialization_mixin import _PersistenceSerializationMixin
from naeural_core.utils.plugins_base.plugin_base_utils import NestedDotDict
from ratio1.bc import DefaultBlockEngine
from ratio1.const.base import BCct
from web3 import Web3

from extensions.business.dauth.deployment_secrets import REVISIONS
from extensions.business.deeploy.deployment_mutations import DeleteScopeUnavailable
from extensions.business.deeploy.deployment_operations import OPERATIONS_HKEY, REPLACEMENT_REFUSALS_HKEY, deployment_operation_phase
from extensions.business.deeploy.repair_relay import _RELAY_KEY
from extensions.business.deeploy.tests import test_update_requests as updates
from extensions.business.deeploy.tests import test_job_repair as lifecycle
from extensions.business.deeploy.tests.lifecycle_custody_support import Engine, report
from extensions.business.deeploy.tests.support import make_inputs
from extensions.business.deeploy.tests.test_same_host_repair_custody import connector


class JobRepairHttpTests(unittest.TestCase):
  def setUp(self):
    # Use the same isolated chain, repositories, signed reports and dAuth SDK/service as the lifecycle replay.
    self.replay = lifecycle.RepairTests()
    self.addCleanup(self.replay.doCleanups)
    self.replay.setUp()
    coordinator = self.replay.c
    live = self.replay.live
    # The saved legacy config used the original main token field. The current editor writes both main-port aliases.
    for config in (self.replay.stored, live):
      config["DEEPLOY_SPECS"]["project_id"] = "project"  # The dApp signs the persisted project context.
      lifecycle.worker(config).update(PORT=8080, TUNNEL_ENGINE="cloudflare", TUNNEL_ENGINE_ENABLED=True,
                                      CLOUDFLARE_TOKEN=connector("a"))
    self.replay.cid = self.replay.state.blobs.add_json(self.replay.stored)
    self.replay.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = self.replay.cid
    self.replay.parent["previous_pipeline_cid"] = self.replay.cid
    coordinator._save_operation(self.replay.parent)
    instance = lifecycle.worker(live)
    self.api, _ = updates.DeeployUpdateRequestPreparationTests()._make_process_update_plugin([])
    # Keep ordinary discovery, normalization, fixed target ordering and capacity selection in the tested path.
    for name in ("_gather_running_pipeline_context", "_normalize_plugins_input", "_extract_pipeline_params",
                 "_check_nodes_availability"):
      delattr(self.api, name)
    self.api._get_online_apps = lambda **kwargs: {"newA": {"app": {
      "deeploy_specs": copy.deepcopy(live["DEEPLOY_SPECS"]),
      "plugins": {"WORKER_APP_RUNNER": [{"instance": instance["INSTANCE_ID"], "instance_conf": copy.deepcopy(instance)}]},
    }}}
    self.api.netmon = SimpleNamespace(network_node_is_supervisor=lambda addr: False)
    self.api._netmon_node_is_online_for_control = lambda node: node in ("newA", "newB")
    self.api.check_node_available_resources = lambda node, inputs: {"status": True}
    # Replace the preparation fixture's admission recorder with the coordinator implementing the actual durable protocol.
    for name in ("_operation_records", "_find_request_operation", "_assess_job_repair", "_prepare_job_repair",
                 "_admit_prepared_deployment", "_accepted_operation_response", "get_job_pipeline_from_cstore",
                 "_refused_replacement_request", "_refuse_replacement_request", "_load_replacement_refusal"):
      setattr(self.api, name, getattr(coordinator, name))
    self.api.bc = coordinator.bc
    directory = self.enterContext(TemporaryDirectory())
    coordinator.log = SimpleNamespace(get_data_folder=lambda: directory)
    coordinator._save_cache_file_strict = _PersistenceSerializationMixin._save_cache_file_strict
    # Keep the production BCWrapper in the call path. Only its underlying test engine supplies a key.
    coordinator.engine.eth_sign_text = lambda message, **kwargs: Account.from_key(bytes([1]) * 32).sign_message(
      encode_defunct(text=message),
    ).signature.to_0x_hex()
    coordinator._get_response = self.api._get_response
    self.api.evm_network = coordinator.evm_network
    self.domains = []
    def verify(request, request_type):
      self.domains.append(request_type)
      return "owner", make_inputs(**copy.deepcopy(request))
    self.api.deeploy_verify_and_get_inputs = verify
    self.api.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner", "sender": "owner", "sender_escrow": "escrow"}
    self.read = dict(nonce="0x1", EE_ETH_SENDER="owner", EE_ETH_SIGN="fixture", EE_HASH="signed-preview",
                     job_id=31, coordinator="oracle", network=coordinator.evm_network)

  def reviewed_update(self):
    status = self.api.get_job_repair_preview(self.read)
    self.assertEqual(status["status"], "reviewable", status)
    self.assertEqual(self.replay.c.commands, [], "read-only preview must never contact a worker")
    self.assertNotIn(connector("a"), str(status))
    proposal = status["proposal"]
    self.assertEqual(proposal["orders"], dict(targets=[1, 0], commands=[1, 0], peers=[1, 0]))
    targets = [row["current"] for row in proposal["placements"]]
    self.assertEqual(targets, ["newB", "newA"])
    # Output of dApp formatGenericJobPayload for a public Git worker, plus its signed update envelope.
    resources = dict(cpu=0.25, memory="512m", storage="2g")
    plugin = dict(instance_id="worker", plugin_signature="WORKER_APP_RUNNER", CONTAINER_RESOURCES=resources,
                  PORT=8080, TUNNEL_ENGINE="cloudflare", TUNNEL_ENGINE_ENABLED=True, CLOUDFLARE_TOKEN=connector("b"),
                  EXPOSED_PORTS={"8080": dict(is_main_port=True, token=connector("b"), protocol="http", engine="cloudflare")},
                  ENV={"CF_TUNNEL_TOKEN": "fixture-credential"}, DYNAMIC_ENV={}, VOLUMES={},
                  FILE_VOLUMES={}, FIXED_SIZE_VOLUMES={}, RESTART_POLICY="always", IMAGE_PULL_POLICY="always",
                  IMAGE="node:22", BUILD_AND_RUN_COMMANDS=["setup", "serve-updated"],
                  VCS_DATA=dict(REPO_URL="https://github.com/owner/repo", USERNAME=None, TOKEN=None, BRANCH="main"))
    return dict(app_alias="app", project_id="project", app_id="app", job_id=31, job_app_type="generic", nonce="0x1",
                request_id="wallet-edit", expected_revision=0, target_nodes=targets, spare_nodes=[],
                allow_replication_in_the_wild=False, target_nodes_count=0, job_tags=[], node_res_req=resources,
                plugins=[plugin], pipeline_input_type="void", pipeline_input_uri=None, chainstore_response=True,
                secret_paths=[], EE_HASH="hash", EE_ETH_SENDER="owner", EE_ETH_SIGN="fixture",
                repair=dict(proposal=proposal, same_host=True, rotate_main_tunnel=True))

  def test_public_edit_admits_ordered_worker_and_preserves_old_stop(self):
    self.replay.state.secrets[REVISIONS, "31|handoff_scope"] = {self.replay.oid: self.replay.c.bc.address}
    request = self.reviewed_update()
    result = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual((result["status_code"], result["status"]), (202, "accepted"), result)
    self.assertEqual(self.domains, ["get job repair preview", "repair update pipeline"])
    # A lost response resends the original envelope. Its operation and the worker inspection remain singletons.
    inspections = list(self.replay.c.commands)
    retry = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual((retry["status_code"], retry.get("operation_id")), (202, result["operation_id"]), retry)
    self.assertEqual(self.replay.c.commands, inspections)
    child = self.replay.c._operation_records()[result["operation_id"]]
    plan = self.replay.c._load_operation_plan(child)
    self.assertEqual(self.replay.c._operation_records()[self.replay.oid]["phase"], "holding_for_repair")
    self.assertEqual(child["nodes"], request["target_nodes"])
    for node in child["nodes"]:
      config, previous = plan["configs"][node], plan["previous_configs"][node]
      self.assertEqual(config["DEEPLOY_SPECS"]["current_target_nodes"], request["target_nodes"])
      self.assertEqual(lifecycle.worker(config)["CHAINSTORE_PEERS"], request["target_nodes"])
      self.assertEqual(lifecycle.worker(config)["INSTANCE_ID"], "worker")
      self.assertEqual(lifecycle.worker(config)["BUILD_AND_RUN_COMMANDS"], ["setup", "serve-updated"])
      self.assertEqual(lifecycle.worker(previous)["BUILD_AND_RUN_COMMANDS"], ["setup", "serve"])
      # Only the custodian can read the retained rollback credential, including after the previous token was rotated.
      restore_id = child["operation_id"] + ":repair_v1:restore"
      secrets = self.replay.dauth._load_revision_runner_secret_bundle("31", restore_id, node)["job_secrets"]
      self.assertEqual(secrets["PLUGINS"][0]["INSTANCES"][0]["CLOUDFLARE_TOKEN"], connector("b"))
    self.assertTrue(self.replay.http.called, "acceptance must pass through dAuth custody")
    self.replay.c._advance_deployment_operation(child)
    retires = [node for node, cfg in self.replay.c.commands if cfg["DEEPLOY_OPERATION"]["action"] == "retire_worker_v1"]
    self.assertEqual(retires, ["newA"], "newB already supplied a signed stop for its old workload")

  def replacement_request(self, mixed=False):
    request = self.reviewed_update()
    if mixed:
      # Exercise a saved native pipeline with the same identities in the ordinary wallet-edit payload.
      for config in (self.replay.stored, self.replay.live):
        config["DEEPLOY_SPECS"]["job_app_type"] = "native"
        config["PLUGINS"].append(dict(SIGNATURE="NATIVE_FIXTURE", INSTANCES=[dict(INSTANCE_ID="native")]))
      self.replay.cid = self.replay.state.blobs.add_json(self.replay.stored)
      self.replay.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = self.replay.cid
      parent = self.replay.parent
      parent["previous_pipeline_cid"] = self.replay.cid
      parent["instances"] = parent["previous_instances"] = {
        node: [["WORKER_APP_RUNNER", "worker"], ["NATIVE_FIXTURE", "native"]] for node in parent["nodes"]
      }
      self.replay.c._save_operation(parent)
      request["job_app_type"] = "native"
      request["plugins"].append(dict(instance_id="native", plugin_signature="NATIVE_FIXTURE"))
    self.replay.c.commands.clear()
    self.replay.c.plugins_shmem.clear()  # No historical relink data is needed for stateless replacement.
    self.replay.state.public.pop((lifecycle.NODE_OPERATIONS_HKEY, self.replay.oid + "|retire|newB"))
    for name in ("_stateless_replacement_proposal", "_prepare_stateless_replacement", "_get_pipeline_from_cstore",
                 "_force_edit_requires_origin", "_ordinary_edit_history"):
      setattr(self.api, name, getattr(self.replay.c, name))
    self.api._job_reports = self.replay.c._job_reports
    self.api.get_pipeline_from_r1fs = self.replay.state.blobs.get_json
    self.replay.c.get_pipeline_from_r1fs = self.replay.state.blobs.get_json
    preview = dict(self.read, replace_stateless=True)
    preview.pop("coordinator")  # The balanced ingress chooses the existing operation owner.
    status = self.api.get_job_repair_preview(preview)
    self.assertEqual(status["status"], "reviewable", status)
    request["repair"] = dict(replace_stateless=True, accept_unconfirmed_stop=True, proposal=status["proposal"])
    request["plugins"][0]["BUILD_AND_RUN_COMMANDS"] = ["build replacement", "serve replacement"]
    return request

  def failed_create_request(self):
    """Prepare a failed first paid create using signed coordinator records and segregated dAuth custody.

    Parameters
    ----------
    None

    Returns
    -------
    tuple
      The preview, signed recovery request and original terminal operation.

    Examples
    --------
    >>> preview, submit, source = self.failed_create_request()  # doctest: +SKIP
    """
    request = self.reviewed_update()
    c, state = self.replay.c, self.replay.state
    state.public.clear()  # This job has never had a published pipeline.
    self.replay.job["startTimestamp"] = 1  # Monitoring observed a worker before the original rollout failed.
    source = self.replay.parent
    source.update(kind="create", mutation=None, previous_revision=None, previous_pipeline_cid=None,
                  previous_nodes=[], previous_instances={}, phase="completed", outcome="failed", recovery="blocked",
                  blocked_phase="stopping_failed_rollout", unconfirmed_nodes=["oldA"],
                  error={"code": "BLOCKED_OPERATION_ENDED"})
    configs = {node: copy.deepcopy(self.replay.stored) for node in source["nodes"]}
    for cfg in configs.values():
      cfg["DEEPLOY_SPECS"].update(job_app_type="generic", revision=1, secret_revision=source["operation_id"] + ":deploy")
    redacted, _ = c._prepare_deployment_secret_configs(configs)  # Production creates persist only the redacted plan.
    source["plan_cid"] = state.blobs.add_json(dict(configs=redacted, previous_configs={}))
    c._save_operation(source)
    revision = source["operation_id"] + ":deploy"
    marker = dict(job_id="31", revision=revision)
    state.secrets[REVISIONS, "31|" + revision + "|revoked"] = marker
    state.secrets[REVISIONS, "31|" + revision] = dict(marker, revoked=True)
    self.api._resume_failed_create_preparation = c._resume_failed_create_preparation
    self.api._load_operation_plan = c._load_operation_plan
    self.api._get_pipeline_from_cstore = c._get_pipeline_from_cstore
    self.api.chainstore_hget = c.chainstore_hget
    self.api.netmon.epoch_manager = c.netmon.epoch_manager
    for plugin in (self.api, c):
      plugin.netmon.network_node_last_heartbeat = lambda node: {"VERSION": "2.10.841 | 7.7.365 | 3.5.74"}
    query = dict(self.read, source_operation_id=source["operation_id"], target_nodes=["newB", "newA"])
    preview = self.api.get_failed_create_recovery_preview(query)
    self.assertEqual(preview["status"], "reviewable", preview)
    request["repair"] = dict(proposal=preview["proposal"], accept_unconfirmed_stop=True, recover_failed_create=True)
    return query, request, source

  def test_failed_first_paid_create_uses_original_payment_and_fenced_worker_command(self):
    """Drive the public preview and recovery endpoints through the real custody implementation.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_failed_first_paid_create_uses_original_payment_and_fenced_worker_command()  # doctest: +SKIP
    """
    query, request, source = self.failed_create_request()
    accepted = self.api.recover_failed_create(copy.deepcopy(request))
    self.assertEqual(accepted.get("status_code"), 202, accepted)
    c = self.replay.c
    child = c._operation_records()[accepted["operation_id"]]
    self.assertEqual((child["app_id"], child["target_revision"], child["kind"]), ("app", 2, "create"))
    self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["operation_id"], child["operation_id"])
    self.assertEqual(self.api.get_failed_create_recovery_preview(query)["status"], "blocked")
    self.assertEqual((c._operation_records()[source["operation_id"]]["outcome"], child["unconfirmed_previous_nodes"]),
                     ("failed", ["oldA"]))
    c._advance_deployment_operation(child)
    self.assertTrue(all(cfg["DEEPLOY_OPERATION"]["action"] == "start_stateless_replacement_v1"
                        for _, cfg in c.commands[-2:]))
    self.assertIsNone(c.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", "31"))
    report(self.replay.state, child, "deploy", "ready")
    for _ in range(4):
      c._advance_deployment_operation(child)
      if child["phase"] == "completed":
        break
    self.assertEqual((child["phase"], child["outcome"]), ("completed", "succeeded"), child.get("error"))
    self.assertEqual(c.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", "31")["operation_id"], child["operation_id"])

  def test_failed_create_refuses_changed_review_and_missing_revocation(self):
    """Keep stale reviews and unconfirmed source revocation away from new grants.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_failed_create_refuses_changed_review_and_missing_revocation()  # doctest: +SKIP
    """
    query, request, source = self.failed_create_request()
    for change in ({"accept_unconfirmed_stop": False}, {"proposal": dict(request["repair"]["proposal"], paid_nodes=3)}):
      refused = self.api.recover_failed_create(dict(request, repair={**request["repair"], **change}))
      self.assertIn(refused["status_code"], (400, 409), refused)
    self.api.netmon.network_node_last_heartbeat = lambda node: {"VERSION": "2.10.830 | 7.7.362 | sdk"}
    self.assertEqual(self.api.get_failed_create_recovery_preview(query)["status"], "blocked")
    self.api.netmon.network_node_last_heartbeat = self.replay.c.netmon.network_node_last_heartbeat
    state = self.replay.state
    revision = source["operation_id"] + ":deploy"
    before = copy.deepcopy((state.public, state.blobs.data, state.writes, self.replay.c.commands))
    for suffix in ("", "|revoked"):
      key = REVISIONS, "31|" + revision + suffix
      original = state.secrets.pop(key)
      for bad_row in (None, dict(original, revision="different:deploy"), dict(original, job_id="32")):
        with self.subTest(suffix=suffix, bad_row=bad_row):
          if bad_row is not None:
            state.secrets[key] = bad_row  # The storage key alone does not establish custody.
          grants = copy.deepcopy(state.secrets)
          preview = self.api.get_failed_create_recovery_preview(query)
          self.assertEqual(preview["status"], "blocked")
          self.assertIn("custodian", preview["reason"])  # Show why retrying the same request can succeed.
          self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["status_code"], 503)
          self.assertEqual(state.secrets, grants)
          self.assertEqual((state.public, state.blobs.data, state.writes, self.replay.c.commands), before)
      state.secrets[key] = original  # Restore independent custody evidence for the other case.
    self.assertEqual(self.api.get_failed_create_recovery_preview(query)["status"], "reviewable")
    self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["status_code"], 202)

  def test_failed_create_requires_fresh_signed_erasure_for_the_exact_source(self):
    """Refuse independently signed status replies whose erasure evidence is missing, stale or mismatched.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_failed_create_requires_fresh_signed_erasure_for_the_exact_source()  # doctest: +SKIP
    """
    query, request, _ = self.failed_create_request()
    vault, state = self.replay.dauth, self.replay.state
    status = vault.process_dauth_deployment_secrets_request
    before = copy.deepcopy((state.public, state.secrets, state.blobs.data, state.writes, self.replay.c.commands))
    for field in ("challenge", "revision", "source_signature", "erased_grant", "prepared"):
      with self.subTest(field=field):
        def different_proof(body, requester, nonce):
          result = status(body, requester, nonce)  # The custodian still signs its response on the normal route.
          if field == "erased_grant":
            result.pop(field)  # Existing dAuth implementations cannot positively confirm this protocol.
          elif field == "prepared":
            result[field] = True
          else:
            result["erased_grant"][field] = "different"
          return result
        with patch.object(vault, "process_dauth_deployment_secrets_request", side_effect=different_proof):
          self.assertEqual(self.api.get_failed_create_recovery_preview(query)["status"], "blocked")
          self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["status_code"], 503)
        self.assertEqual((state.public, state.secrets, state.blobs.data, state.writes, self.replay.c.commands), before)
    self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["status_code"], 202)

  def test_erasure_disappearing_during_submission_leaves_no_durable_change(self):
    """Lose a private erasure row between the two independent checks of a signed submission.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_erasure_disappearing_during_submission_leaves_no_durable_change()  # doctest: +SKIP
    """
    _, request, source = self.failed_create_request()
    vault, state = self.replay.dauth, self.replay.state
    key = REVISIONS, "31|" + source["operation_id"] + ":deploy"
    original = state.secrets[key]
    grants = copy.deepcopy(state.secrets)
    del grants[key]
    before = copy.deepcopy((state.public, state.blobs.data, state.writes, self.replay.c.commands))
    status = vault.process_dauth_deployment_secrets_request
    challenges = []
    def lose_erasure(body, requester, nonce):
      if "erasure_challenge" in body:
        challenges.append(body["erasure_challenge"])  # Each check binds an independently generated challenge.
        if len(challenges) == 2:
          state.secrets.pop(key)  # Read failure during admission, after validation of the signed wallet request.
      return status(body, requester, nonce)
    with patch.object(vault, "process_dauth_deployment_secrets_request", side_effect=lose_erasure):
      self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["status_code"], 503)
    self.assertEqual(len(set(challenges)), 2)
    self.assertEqual((state.public, state.blobs.data, state.writes, self.replay.c.commands), before)
    self.assertEqual(state.secrets, grants)
    state.secrets[key] = original  # The same request can proceed after custody catches up.
    accepted = self.api.recover_failed_create(copy.deepcopy(request))
    self.assertEqual(accepted["status_code"], 202, accepted)
    self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["operation_id"], accepted["operation_id"])
    self.assertEqual(len(self.replay.c._operation_records()), 2)

  def test_failed_create_late_stop_wins_before_admission(self):
    """Keep the original paid retry available when signed cleanup wins the race.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_failed_create_late_stop_wins_before_admission()  # doctest: +SKIP
    """
    query, request, source = self.failed_create_request()
    report(self.replay.state, source, "deploy", "stopped")
    self.assertTrue(self.replay.c._confirm_ended_create_cleanup(source))
    self.assertEqual(self.api.get_failed_create_recovery_preview(query)["status"], "blocked")
    self.assertEqual(self.api.recover_failed_create(request)["status_code"], 409)
    self.assertIsNone(self.replay.c._find_request_operation(
      dict(request_id="ordinary-retry", job_id=31), "owner", "create",
    ))

    # The unchanged ordinary public endpoint can still reserve this started job after confirmed cleanup.
    ordinary = {key: value for key, value in request.items() if key != "repair"}
    ordinary["request_id"] = "ordinary-retry"
    accepted = self.api.create_pipeline(ordinary)
    self.assertEqual(accepted["status_code"], 202, accepted)
    self.assertFalse(self.replay.c._operation_records()[accepted["operation_id"]].get("mutation"))

  def test_ordinary_create_resolves_a_signed_parent_only_replica_before_claim(self):
    """Route ordinary retry on a completed held source before it can create a second local operation.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_ordinary_create_resolves_a_signed_parent_only_replica_before_claim()  # doctest: +SKIP
    """
    _, request, source = self.failed_create_request()
    ordinary = {key: value for key, value in request.items() if key != "repair"}
    ordinary["request_id"] = "ordinary-after-late-stops"
    c, state = self.replay.c, self.replay.state
    directory = self.enterContext(TemporaryDirectory())
    log = SimpleNamespace(P=lambda *args, **kwargs: None, get_data_folder=lambda: directory,
                          get_target_folder=lambda *args: directory, get_base_folder=lambda: directory)
    with patch.dict(os.environ):  # Disposable SDK signing keys for the authoritative writer and the independent ingress.
      writer, reader = (DefaultBlockEngine(directory + name, log, config={BCct.K_PEM_FILE: name + ".pem"},
                                           eth_enabled=False) for name in ("origin", "ingress"))
    prefix = hashlib.sha256(writer.address.encode()).hexdigest()[:16] + "-"
    parent_id, child_id = prefix + "aa" * 16, prefix + "bb" * 16
    source.update(operation_id=parent_id, coordinator=writer.address, recovery="completed",
                  paid_create_successor=dict(operation_id=child_id, request_hash="child-request",
                                             plan_cid="child-plan", base_sequence=source["sequence"]))
    state.public.clear()  # The receiving replica has no canonical pointer and will receive only the signed source.
    c.bc = writer
    c._operation_peers = lambda: [writer.address, reader.address]
    c._save_operation(source)
    c.bc = self.api.bc = reader
    self.assertEqual(list(c._operation_records(job_id=31)), [parent_id])
    self.assertTrue(reader.verify(source).valid)
    before = copy.deepcopy((state.public, state.secrets, state.writes, c.commands))
    self.api._repair_relay_pending = {}
    self.api._is_repair_relay_oracle = lambda node: node == writer.address
    self.api.send_encrypted_payload = Mock()
    self.api.create_postponed_request = lambda *_: {"status": "forwarded"}
    with patch.object(self.api, "_claim_create_job", wraps=self.api._claim_create_job) as claim:
      result = self.api.create_pipeline(copy.deepcopy(ordinary))
      self.assertEqual(result["status"], "forwarded", result)
      relay = self.api.send_encrypted_payload.call_args.kwargs
      self.assertEqual((relay["node_addr"], relay[_RELAY_KEY]["method"], relay[_RELAY_KEY]["request"]),
                       (writer.address, "paid_retry", ordinary))
      self.api._is_repair_relay_oracle = lambda node: False  # A temporarily unavailable route cannot become a local retry.
      self.assertEqual(self.api.create_pipeline(copy.deepcopy(ordinary))["status_code"], 503)
      c.bc = self.api.bc = writer  # The signing coordinator must itself resolve the held child.
      self.assertEqual(self.api.create_pipeline(copy.deepcopy(ordinary))["status_code"], 503)
      claim.assert_not_called()
    self.assertEqual((state.public, state.secrets, state.writes, c.commands), before)
    # A signed success still owns publication while the canonical pointer is making its way to the reader.
    child = dict(source, operation_id=child_id, request_id="replacement", request_hash="child-request",
                 target_revision=2, plan_cid="child-plan", mutation="failed_create_replacement_v1",
                 failed_create_review={"parent": {"operation_id": parent_id}}, outcome="succeeded", recovery=None)
    child.pop("paid_create_successor")
    c._save_operation(child)
    with patch.object(self.api, "_claim_create_job", wraps=self.api._claim_create_job) as claim:
      self.assertEqual(self.api.create_pipeline(copy.deepcopy(ordinary))["status_code"], 409)
      claim.assert_not_called()
    self.assertEqual(len(c._operation_records(job_id=31)), 2)
    self.assertEqual((state.secrets, c.commands), (before[1], before[3]))

  def test_failed_child_recovers_interrupted_reservation_and_preserves_prior_obligations(self):
    """Hold one child across a restart and separate its cleanup from the original failure.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_failed_child_recovers_interrupted_reservation_and_preserves_prior_obligations()  # doctest: +SKIP
    """
    _, request, source = self.failed_create_request()
    c = self.replay.c
    with patch.object(c, "_hold_failed_create_source", side_effect=RuntimeError("test process stopped")):
      self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["status_code"], 503)
    child = next(op for op in c._operation_records().values() if op["operation_id"] != source["operation_id"])
    key = REVISIONS, "31|" + source["operation_id"] + ":deploy"
    original = self.replay.state.secrets.pop(key)  # An interrupted reserve needs fresh proof to reconstruct a hold.
    before = copy.deepcopy((c._operation_records(), self.replay.state.secrets, c.commands))
    with self.assertRaises(RuntimeError):
      c._hold_failed_create_source(child)
    self.assertEqual((c._operation_records(), self.replay.state.secrets, c.commands), before)
    self.replay.state.secrets[key] = original
    c._hold_failed_create_source(child)  # Restart can now recover the same reservation.
    self.assertEqual(c._operation_records()[source["operation_id"]]["paid_create_successor"]["operation_id"], child["operation_id"])
    self.assertNotIn((REVISIONS, "31|" + child["operation_id"] + ":deploy"), self.replay.state.secrets)
    self.assertEqual(self.api.recover_failed_create(copy.deepcopy(request))["operation_id"], child["operation_id"])
    self.assertIn((REVISIONS, "31|" + child["operation_id"] + ":deploy"), self.replay.state.secrets)
    c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "failed_create_v1_accepted")
    report(self.replay.state, source, "deploy", "stopped")
    self.assertFalse(c._confirm_ended_create_cleanup(c._operation_records()[source["operation_id"]]))

  def test_failed_child_uses_only_new_credentials_and_cleans_up_its_own_workers(self):
    """Exercise failed rollout, scoped grants, and eventual confirmed cleanup of both attempts.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_failed_child_uses_only_new_credentials_and_cleans_up_its_own_workers()  # doctest: +SKIP
    """
    _, request, source = self.failed_create_request()
    c, vault = self.replay.c, self.replay.dauth
    accepted = self.api.recover_failed_create(request)
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = c._operation_records()[accepted["operation_id"]]
    revision = child["operation_id"] + ":deploy"
    grant = vault._load_revision_runner_secret_bundle("31", revision, "newA")
    self.assertEqual(grant["revision"], revision)
    with self.assertRaises(ValueError):
      vault._load_revision_runner_secret_bundle("31", revision, "oldA")
    self.assertNotIn("pipelines", self.replay.state.secrets[REVISIONS, "31|" + revision])
    self.assertNotIn("replacement_pipelines", self.replay.state.secrets[REVISIONS, "31|" + revision])
    c._advance_deployment_operation(child)
    report(self.replay.state, child, "deploy", "failed")
    c._advance_deployment_operation(child)
    c._advance_deployment_operation(child)
    report(self.replay.state, child, "deploy", "stopped")
    c._advance_deployment_operation(child)
    self.assertEqual((child["outcome"], child["recovery"], child["unconfirmed_previous_nodes"]),
                     ("failed", "completed", ["oldA"]))
    self.assertIsNone(c.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", "31"))
    with self.assertRaises(ValueError):
      vault._load_revision_runner_secret_bundle("31", revision, "newA")
    with self.assertRaises(ValueError):
      c._find_request_operation(dict(job_id=31, request_id="other"), "owner", "create")
    report(self.replay.state, source, "deploy", "stopped")
    self.assertTrue(c._confirm_ended_create_cleanup(c._operation_records()[source["operation_id"]]))
    self.assertIsNone(c._find_request_operation(dict(job_id=31, request_id="other"), "owner", "create"))

    ordinary = {key: value for key, value in request.items() if key != "repair"}
    ordinary["request_id"] = "after-both-cleanups"
    accepted = self.api.create_pipeline(ordinary)  # Both independent cleanup records release the original payment.
    self.assertEqual(accepted["status_code"], 202, accepted)
    self.assertEqual(accepted["revision"], 3)

  def test_unstarted_closed_expired_and_stateful_sources_cannot_enter_recovery(self):
    """Refuse a missing chain fence or ineligible immutable source before custody.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> self.test_unstarted_closed_expired_and_stateful_sources_cannot_enter_recovery()  # doctest: +SKIP
    """
    query, _, source = self.failed_create_request()
    for change in (dict(startTimestamp=0), dict(activeNodes=[]), dict(lastExecutionEpoch=self.replay.epoch)):
      with self.subTest(change=change), patch.dict(self.replay.job, change):
        self.assertEqual(self.api.get_failed_create_recovery_preview(query)["status"], "blocked")
    changed = self.replay.c._load_operation_plan(source)
    for config in changed["configs"].values():
      lifecycle.worker(config)["VOLUMES"] = {"/data": "/data"}
    source["plan_cid"] = self.replay.state.blobs.add_json(changed)
    self.replay.c._save_operation(source)
    rejected = self.api.get_failed_create_recovery_preview(query)
    self.assertEqual(rejected["status"], "blocked")
    self.assertEqual(len(self.replay.state.secrets), 2)  # Only the original revocation and erased source remain.

  def test_stateless_replacement_edits_and_deploys_without_relations_or_stop_proof(self):
    request = self.replacement_request()
    result = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(result.get("status_code"), 202, result)
    child = self.replay.c._operation_records()[result["operation_id"]]
    self.assertEqual(child["previous_nodes"], [])
    self.assertEqual(child["unconfirmed_previous_nodes"], ["newA", "newB", "oldA", "oldB"])
    self.assertEqual(self.replay.c._operation_records()[self.replay.oid]["phase"], "holding_for_repair")
    for node in child["nodes"]:
      secrets = self.replay.dauth._load_revision_runner_secret_bundle(
        "31", child["operation_id"] + ":deploy", node,
      )["job_secrets"]
      self.assertEqual(secrets["PLUGINS"][0]["INSTANCES"][0]["CLOUDFLARE_TOKEN"], connector("b"))
    self.replay.c._advance_serialized_operation(copy.deepcopy(self.replay.parent))
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual({node for node, _ in self.replay.c.commands}, {"newA", "newB"})
    for _, payload in self.replay.c.commands:
      self.assertEqual(payload["DEEPLOY_OPERATION"]["action"], "start_stateless_replacement_v1")
      self.assertEqual(lifecycle.worker(payload)["BUILD_AND_RUN_COMMANDS"], ["build replacement", "serve replacement"])
      self.assertNotIn(connector("b"), str(payload))  # Worker custody is scoped to the new tracked revision.
    report(self.replay.state, child, "deploy", "ready")
    self.replay.c._advance_deployment_operation(child)
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual(child["outcome"], "succeeded")
    stored = self.replay.c.get_job_pipeline_from_cstore(31)
    self.assertEqual(stored["DEEPLOY_SPECS"]["current_target_nodes"], request["target_nodes"])
    self.assertEqual(lifecycle.worker(stored)["BUILD_AND_RUN_COMMANDS"], ["build replacement", "serve replacement"])

  def test_stateless_replacement_accepts_a_stable_proposal_after_worker_sightings_change(self):
    self.replay.state.secrets[REVISIONS, "31|handoff_scope"] = {self.replay.oid: self.replay.c.bc.address}
    request = self.replacement_request()
    proposal = copy.deepcopy(request["repair"]["proposal"])
    self.replay.c.known["late-worker"] = [self.replay.live]
    refreshed = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(refreshed["proposal"], proposal)
    self.assertIn("late-worker", refreshed["observed_previous_nodes"])
    result = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(result.get("status_code"), 202, result)
    child = self.replay.c._operation_records()[result["operation_id"]]
    self.assertIn("late-worker", child["unconfirmed_previous_nodes"])

  def test_stateless_preview_ignores_departed_relink_without_exact_provenance(self):
    """Keep the editor's approved scope when unrelated signed history survives deregistration.

    Parameters
    ----------
    None

    Returns
    -------
    None
      The regular preview names the same parent and workers before and after the retained row becomes visible.

    Examples
    --------
    >>> case.test_stateless_preview_ignores_departed_relink_without_exact_provenance()  # doctest: +SKIP
    """
    self.replacement_request()  # Bind the ordinary HTTP test fixture to the real stateless proposal builder.
    engine = Engine("departed-publisher")
    prefix = hashlib.sha256(engine.address.encode()).hexdigest()[:16]
    saved = self.replay.stored
    plan = dict(configs={node: saved for node in saved["DEEPLOY_SPECS"]["current_target_nodes"]})
    pointer = dict(job_id="31", revision=1, operation_id=prefix + "-published", coordinator=engine.address,
                   pipeline_cid=self.replay.cid, deleted=False, plan_cid=self.replay.state.blobs.add_json(plan))
    engine.sign(pointer)
    self.replay.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = pointer  # The publisher is independently authenticated.
    before = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(before["status"], "reviewable", before)
    row = dict(self.replay.parent, coordinator=engine.address, operation_id=prefix + "-old-review",
               previous_nodes=["unrelated-worker"])
    engine.sign(row)  # Only a retained replica fixture. The original signed publication says nothing about this relink.
    self.replay.state.public[OPERATIONS_HKEY, f"{row['operation_id']}|{row['sequence'] % 8}"] = row

    after = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(after["status"], "reviewable", after)
    for field in ("coordinator", "parent", "previous_nodes"):
      self.assertEqual(after["proposal"][field], before["proposal"][field])
    self.assertEqual(after["proposal"]["parent"]["operation_id"], self.replay.oid)
    self.assertEqual(self.replay.c.commands, [])

  def _prepare_presence_relay(self):
    """Provide disposable transport inputs for the normal preview and update handlers.

    Parameters
    ----------
    None

    Returns
    -------
    Mock
      Captured outgoing encrypted envelopes.

    Examples
    --------
    >>> case._prepare_presence_relay()  # doctest: +SKIP
    """
    self.api._repair_relay_pending = {}
    self.api.const = self.replay.c.const
    self.api.create_postponed_request = PostponedRequest  # The fixture has no running HTTP plugin monitor.
    self.api._is_repair_relay_oracle = lambda oracle: oracle in ("oracle", "original")
    self.api.receive_and_decrypt_payload = lambda payload: payload
    self.api.send_encrypted_payload = Mock()
    return self.api.send_encrypted_payload

  def test_stateless_preview_keeps_original_after_timely_presence_reply(self):
    """Keep the original route when its released handler gave a timely reply.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Executes the preview solver past its bound after recording a valid reply.

    Examples
    --------
    >>> case.test_stateless_preview_keeps_original_after_timely_presence_reply()  # doctest: +SKIP
    """
    request = self.replacement_request()
    outgoing = self._prepare_presence_relay()
    original = dict(request["repair"]["proposal"], coordinator="original")
    self.api._stateless_replacement_proposal = lambda *_: (original, self.replay.stored)
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      pending = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
      self.assertIsInstance(pending, PostponedRequest)
      envelope = outgoing.call_args.kwargs[_RELAY_KEY]
      self.assertEqual((envelope["method"], envelope["request"]), ("preview", {"coordinator": "original"}))
      clock.return_value = 107.9
      reply = {"id": envelope["id"], "method": "reply", "result": {"status": "blocked", "reason": "A nonce is required."}}
      self.api._handle_job_repair_peer({self.api.const.PAYLOAD_DATA.EE_SENDER: "original", _RELAY_KEY: reply}, authenticated=True)
      clock.return_value = 108.1
      result = pending.get_solver_method()(**pending.get_method_kwargs())
    self.assertEqual(result["status"], "reviewable")
    self.assertEqual(result["proposal"], original)
    self.assertEqual(self.replay.c.commands, [])

  def test_stateless_fallback_first_admission_rechecks_returning_original(self):
    """Offer the local oracle after timeout and refuse first admission if the original returns.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Duplicate attempts share one probe and stop before custody.

    Examples
    --------
    >>> case.test_stateless_fallback_first_admission_rechecks_returning_original()  # doctest: +SKIP
    """
    request = self.replacement_request()
    outgoing = self._prepare_presence_relay()
    original = dict(request["repair"]["proposal"], coordinator="original")
    self.api._stateless_replacement_proposal = lambda *_: (original, self.replay.stored)
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      preview = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
      clock.return_value = 108.1
      fallback = preview.get_solver_method()(**preview.get_method_kwargs())["proposal"]
      self.assertEqual(fallback, dict(original, coordinator=self.api.bc.address))
      request["repair"]["proposal"] = fallback
      pending = self.api.repair_update_pipeline(request)
      self.assertIsInstance(pending, PostponedRequest)
      self.assertIsInstance(self.api.repair_update_pipeline(request), PostponedRequest)
      self.assertEqual(outgoing.call_count, 2)  # One preview probe and one shared admission probe.
      envelope = outgoing.call_args.kwargs[_RELAY_KEY]
      reply = {"id": envelope["id"], "method": "reply", "result": {"status": "blocked"}}
      self.api._handle_job_repair_peer({self.api.const.PAYLOAD_DATA.EE_SENDER: "original", _RELAY_KEY: reply}, authenticated=True)
      refused = pending.get_solver_method()(**pending.get_method_kwargs())
    self.assertEqual(refused["error"]["code"], "REPLACEMENT_REVIEW_STALE")
    self.assertFalse(self.replay.http.called)
    self.assertEqual(self.replay.c.commands, [])

  def test_force_edit_reviews_on_the_receiving_oracle_without_a_presence_probe(self):
    """Choose the eligible receiver regardless of the previous writer's reachability.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Checks preview without a peer exchange and refusal on an ineligible receiver.

    Examples
    --------
    >>> self.test_force_edit_reviews_on_the_receiving_oracle_without_a_presence_probe()  # doctest: +SKIP
    """
    request = self.replacement_request()
    outgoing = self._prepare_presence_relay()
    original = dict(request["repair"]["proposal"], coordinator="original", mode="force_edit_v1", parent=None)
    self.api._stateless_replacement_proposal = lambda *_args, **_kwargs: (original, self.replay.stored)
    preview = dict(self.read, replace_stateless=True, replacement_mode="force_edit_v1")
    result = self.api.get_job_repair_preview(preview)
    self.assertEqual(result["status"], "reviewable")
    self.assertEqual(result["replacement_mode"], "force_edit_v1")
    self.assertEqual(result["proposal"], dict(original, coordinator=self.api.bc.address))
    with patch.object(self.api, "_is_repair_relay_oracle", return_value=False):
      result = self.api.get_job_repair_preview(preview)
      self.assertEqual(result["status"], "blocked")
      self.assertNotIn("proposal", result)
    outgoing.assert_not_called()
    self.replay.http.assert_not_called()
    self.assertFalse(self.replay.c.commands)

  def test_force_edit_with_a_blocked_relink_respects_the_parent_presence(self):
    request = self.replacement_request()
    outgoing = self._prepare_presence_relay()
    # A running parent is an existing operation, even when its stop is blocked.
    original = dict(request["repair"]["proposal"], coordinator="original", mode="force_edit_v1")
    self.assertIsNotNone(original["parent"])
    self.api._stateless_replacement_proposal = lambda *_args, **_kwargs: (original, self.replay.stored)
    preview = dict(self.read, replace_stateless=True, replacement_mode="force_edit_v1")
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      waiting = self.api.get_job_repair_preview(preview)
      self.assertIsInstance(waiting, PostponedRequest)
      probe = outgoing.call_args.kwargs[_RELAY_KEY]
      reply = {"id": probe["id"], "method": "reply", "result": {"replacement_mode": "force_edit_v1"}}
      sender = self.api.const.PAYLOAD_DATA.EE_SENDER
      self.api._handle_job_repair_peer({sender: "original", _RELAY_KEY: reply}, authenticated=True)
      result = waiting.get_solver_method()(**waiting.get_method_kwargs())
      self.assertEqual(result["proposal"]["coordinator"], "original")
      waiting = self.api.get_job_repair_preview(preview)
      self.assertIsInstance(waiting, PostponedRequest)
      clock.return_value += 8.1
      result = waiting.get_solver_method()(**waiting.get_method_kwargs())
      self.assertEqual(result["proposal"], dict(original, coordinator=self.api.bc.address))

  def test_signed_force_edit_accepts_on_the_receiver_with_the_previous_writer_still_registered(self):
    request, outgoing, wallet, _, now = self._start_stateless_fallback()
    # Exercise the actual existing wallet preview and submission domains on another oracle's published job.
    preview = self._sign_request(wallet, "get job repair preview", dict(
      job_id=31, nonce=hex(now * 1000 - 1), network=self.api.evm_network,
      replace_stateless=True, replacement_mode="force_edit_v1",
    ))
    reviewed = self.api.get_job_repair_preview(preview)
    self.assertEqual(reviewed["proposal"]["coordinator"], self.api.bc.address)
    payload = {key: value for key, value in request.items() if not key.startswith("EE_")}
    payload["nonce"] = hex(now * 1000 - 2)
    payload["repair"] = dict(force_edit=True, accept_unconfirmed_stop=True, accept_data_loss=True, proposal=reviewed["proposal"])
    update = self._sign_request(wallet, "force edit pipeline", payload)
    result = self.api.repair_update_pipeline(update)
    self.assertEqual(result["status_code"], 202, result)
    operation = self.replay.c._operation_records()[result["operation_id"]]
    self.assertTrue(operation["stateless_fallback"])
    self.assertEqual(self.api.repair_update_pipeline(update)["operation_id"], result["operation_id"])
    outgoing.assert_not_called()

  def _publish_stateless_fixture(self, job_id, coordinator):
    # Give the reader an actual signed pointer with a saved placement and no active retirement for this job.
    state = self.replay.state
    pipeline_cid = self.replay.cid  # Re-signing keeps the exact saved placement and legacy runtime revision zero.
    if job_id != 31:
      pipeline = copy.deepcopy(self.replay.stored)
      pipeline["DEEPLOY_SPECS"]["job_id"] = job_id
      pipeline_cid = state.blobs.add_json(pipeline)
    # CStore requires a positive publication generation, independently of the saved runtime revision.
    pointer = dict(job_id=str(job_id), coordinator=coordinator, revision=1, deleted=False,
                   operation_id=hashlib.sha256(coordinator.encode()).hexdigest()[:16] + f"-{job_id}",
                   pipeline_cid=pipeline_cid)
    lifecycle.Engine(coordinator).sign(pointer)
    state.public["DEEPLOY_DEPLOYED_JOBS", str(job_id)] = pointer

  def _start_stateless_fallback(self):
    # Reuse the normal update payload, then model a published job whose coordinator is registered but offline.
    request = self.replacement_request()
    for key in tuple(self.replay.state.public):
      if key[0] == OPERATIONS_HKEY:
        del self.replay.state.public[key]
    self._publish_stateless_fixture(31, "original")
    outgoing = self._prepare_presence_relay()
    self.replay.c.engine.web3_get_oracles = lambda: ["0xoracle", "0xoriginal"]
    membership = dict(isActive=True, escrowOwner="owner", escrowAddress="escrow", permissions=4)
    now = self._use_wallet_verification(lambda address: membership)
    wallet = Account.create()
    payload = dict(job_id=31, replace_stateless=True, network=self.api.evm_network, nonce=hex(now * 1000 - 1))
    preview = self._sign_request(wallet, "get job repair preview", payload)
    return request, outgoing, wallet, preview, now

  def _complete_stateless_preview(self, preview, clock):
    # Let the original's authenticated presence check finish without a reply.
    waiting = self.api.get_job_repair_preview(preview)
    self.assertIsInstance(waiting, PostponedRequest, waiting)
    clock.return_value += 8.1
    result = waiting.get_solver_method()(**waiting.get_method_kwargs())
    self.assertEqual(result["status"], "reviewable", result)
    self.assertEqual(result["proposal"]["coordinator"], self.api.bc.address)
    return result["proposal"]

  def _sign_stateless_update(self, wallet, request, proposal, nonce):
    body = {key: value for key, value in request.items() if not key.startswith("EE_")}
    body["nonce"] = nonce
    body["repair"] = dict(body["repair"], proposal=proposal)
    return self._sign_request(wallet, "repair update pipeline", body)

  def test_stateless_fallback_survives_preview_delay_and_wallet_wait(self):
    request, outgoing, wallet, preview, now = self._start_stateless_fallback()
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      clock.return_value += 301  # The editor stays open past the old preview-cache timeout.
      update = self._sign_stateless_update(wallet, request, proposal, hex((now + 301) * 1000))
      self.api.time = lambda: now + 602  # The wallet signature also arrives more than five minutes after its own nonce.
      waiting = self.api.repair_update_pipeline(update)
      self.assertIsInstance(waiting, PostponedRequest, waiting)
      self.assertFalse(self.replay.http.called)
      clock.return_value += 8.1
      result = waiting.get_solver_method()(**waiting.get_method_kwargs())
    self.assertEqual(result["status_code"], 202, result)
    self.assertEqual(outgoing.call_count, 2)
    self.assertTrue(self.replay.http.called)

  def test_stateless_fallback_survives_unrelated_authorized_reviews(self):
    request, _, wallet, preview, now = self._start_stateless_fallback()
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      for job_id in range(32, 160):
        # A distinct paid job from the same authorized escrow can get a local offer for its departed writer.
        self._publish_stateless_fixture(job_id, "departed")
        payload = dict(job_id=job_id, replace_stateless=True, network=self.api.evm_network, nonce=preview["nonce"])
        unrelated = self._sign_request(wallet, "get job repair preview", payload)
        self.assertEqual(self.api.get_job_repair_preview(unrelated)["status"], "reviewable")
      update = self._sign_stateless_update(wallet, request, proposal, hex(now * 1000 - 2))
      waiting = self.api.repair_update_pipeline(update)
      self.assertIsInstance(waiting, PostponedRequest, waiting)
      clock.return_value += 8.1
      result = waiting.get_solver_method()(**waiting.get_method_kwargs())
    self.assertEqual(result["status_code"], 202, result)

  def test_stateless_fallback_rechecks_after_restart_before_acceptance(self):
    request, outgoing, wallet, preview, now = self._start_stateless_fallback()
    # Start another HTTP handler with the same oracle identity and durable backing, but freshly initialized relay state.
    restarted = type(self.api).__new__(type(self.api))
    vars(restarted).update(vars(self.api), _repair_relay_pending={})
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      update = self._sign_stateless_update(wallet, request, proposal, hex(now * 1000 - 2))
      lost = self.api.repair_update_pipeline(update)
      self.assertIsInstance(lost, PostponedRequest, lost)
      lost_relay_id = outgoing.call_args.kwargs[_RELAY_KEY]["id"]
      waiting = restarted.repair_update_pipeline(update)
      self.assertIsInstance(waiting, PostponedRequest, waiting)
      self.assertNotEqual(outgoing.call_args.kwargs[_RELAY_KEY]["id"], lost_relay_id)
      self.assertFalse(self.replay.http.called)
      clock.return_value += 8.1
      result = waiting.get_solver_method()(**waiting.get_method_kwargs())
      again = restarted.repair_update_pipeline(update)
    self.assertEqual(result["status_code"], 202, result)
    self.assertEqual(again["operation_id"], result["operation_id"])
    self.assertEqual(outgoing.call_count, 3)  # A durable exact retry does not send another presence query.

  def test_stateless_fallback_requires_current_source_when_probe_completes(self):
    request, outgoing, wallet, preview, now = self._start_stateless_fallback()
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      update = self._sign_stateless_update(wallet, request, proposal, hex(now * 1000 - 2))
      waiting = self.api.repair_update_pipeline(update)
      self.assertIsInstance(waiting, PostponedRequest, waiting)
      # The CID and paid placement stay the same while the signed canonical writer changes.
      self._publish_stateless_fixture(31, "different-original")
      clock.return_value += 8.1
      result = waiting.get_solver_method()(**waiting.get_method_kwargs())
    self.assertEqual(result["error"]["code"], "REPLACEMENT_REVIEW_STALE", result)
    self.assertEqual(outgoing.call_count, 2)
    self.assertFalse(self.replay.http.called)

  def test_stateless_fallback_requires_same_source_at_first_save(self):
    request, _, wallet, preview, now = self._start_stateless_fallback()
    coordinator = self.replay.c
    prepare = coordinator._prepare_runner_storage_configs

    def finish_preparing(*args, **kwargs):
      # Change the authenticated writer after the completed probe was consumed, before the final save.
      self._publish_stateless_fixture(31, "different-original")
      return prepare(*args, **kwargs)

    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      update = self._sign_stateless_update(wallet, request, proposal, hex(now * 1000 - 2))
      waiting = self.api.repair_update_pipeline(update)
      self.assertIsInstance(waiting, PostponedRequest, waiting)
      clock.return_value += 8.1
      with patch.object(coordinator, "_prepare_runner_storage_configs", side_effect=finish_preparing):
        result = waiting.get_solver_method()(**waiting.get_method_kwargs())
    self.assertEqual(result["error"]["code"], "REPLACEMENT_REVIEW_STALE", result)
    self.assertFalse(self.replay.http.called)
    self.assertEqual(coordinator._operation_records(job_id=31), {})

  def test_stateless_fallback_retry_after_prewrite_failure_checks_original_again(self):
    request, outgoing, wallet, preview, now = self._start_stateless_fallback()
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      update = self._sign_stateless_update(wallet, request, proposal, hex(now * 1000 - 2))
      waiting = self.api.repair_update_pipeline(update)
      self.assertIsInstance(waiting, PostponedRequest, waiting)
      clock.return_value += 8.1
      with patch.object(self.api, "_prepare_stateless_replacement", side_effect=RuntimeError("fixture unavailable")):
        uncertain = waiting.get_solver_method()(**waiting.get_method_kwargs())
      self.assertEqual(uncertain["status_code"], 503, uncertain)
      retry = self.api.repair_update_pipeline(update)
      self.assertIsInstance(retry, PostponedRequest, retry)
      envelope = outgoing.call_args.kwargs[_RELAY_KEY]
      reply = {"id": envelope["id"], "method": "reply", "result": {"status": "blocked"}}
      self.api._handle_job_repair_peer({self.api.const.PAYLOAD_DATA.EE_SENDER: "original", _RELAY_KEY: reply}, authenticated=True)
      refused = retry.get_solver_method()(**retry.get_method_kwargs())
    self.assertEqual(refused["error"]["code"], "REPLACEMENT_REVIEW_STALE", refused)
    self.assertEqual(outgoing.call_count, 3)  # The initial preview, the first submit, and the fresh retry each probe.
    self.assertFalse(self.replay.http.called)

  def test_stateless_fallback_still_requires_a_fresh_update_nonce(self):
    request, outgoing, wallet, preview, now = self._start_stateless_fallback()
    with patch("extensions.business.deeploy.repair_relay.time.monotonic", return_value=100) as clock:
      proposal = self._complete_stateless_preview(preview, clock)
      update = self._sign_stateless_update(wallet, request, proposal, hex(now * 1000 - 2))
      self.api.time = lambda: now + 12 * 60 * 60 + 1  # The wallet took longer than the shared nonce policy permits.
      self.assertIn("Nonce is expired", self.api.get_job_repair_preview(preview)["reason"])
      result = self.api.repair_update_pipeline(update)
    self.assertEqual(result["status_code"], 400, result)
    self.assertIn("Nonce is expired", result["error"]["message"])
    self.assertEqual(outgoing.call_count, 1)
    self.assertFalse(self.replay.http.called)

  def test_stateless_exact_retry_skips_presence_after_acceptance(self):
    """Keep the original accepting oracle and ID on an exact retry.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Durable acceptance takes precedence over a new canonical review.

    Examples
    --------
    >>> case.test_stateless_exact_retry_skips_presence_after_acceptance()  # doctest: +SKIP
    """
    request = self.replacement_request()
    accepted = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(accepted["status_code"], 202)
    outgoing = self._prepare_presence_relay()
    self.api._stateless_replacement_proposal = Mock(side_effect=RuntimeError("fixture history unavailable"))
    self.assertEqual(self.api.repair_update_pipeline(request)["operation_id"], accepted["operation_id"])
    self.api._stateless_replacement_proposal.assert_not_called()
    outgoing.assert_not_called()

  def test_stateless_replacement_does_not_elect_a_local_fallback(self):
    self.replacement_request()
    c = self.replay.c
    for key in list(self.replay.state.public):
      if key[0] == "DEEPLOY_OPERATIONS":
        del self.replay.state.public[key]
    c.bc.get_oracles = lambda **kwargs: (["oracle"], None)
    c.bc.get_eth_oracles = lambda: ["0xOther"]
    c.bc.eth_addr_to_checksum_address = lambda address: address
    c.bc.eth_addr_to_internal_addr = lambda address: None
    denied = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(denied["status"], "blocked")
    self.assertIn("selected replacement coordinator is not reachable", denied["reason"])
    c.bc.eth_addr_to_internal_addr = lambda address: "other"
    reviewed = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(reviewed["proposal"]["coordinator"], "other")

  def test_stateless_replacement_preserves_native_components_and_waits_for_readiness(self):
    request = self.replacement_request(mixed=True)
    # A separate parent-less replacement at this oracle must not block linked admission.
    other = dict(self.replay.parent, job_id=99, mutation="stateless_replacement_v1",
                 operation_id=self.replay.oid[:-1] + "e", phase="stateless_v1_waiting_for_readiness")
    self.replay.c._save_operation(other)
    result = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(result.get("status_code"), 202, result)
    child = self.replay.c._operation_records()[result["operation_id"]]
    expected = [("WORKER_APP_RUNNER", "worker"), ("NATIVE_FIXTURE", "native")]
    self.assertEqual(child["instances"], {node: expected for node in child["nodes"]})
    self.replay.c._advance_deployment_operation(child)

    # A ready runner alone cannot publish a mixed pipeline.
    report(self.replay.state, child, "deploy", "ready")
    for node in child["nodes"]:
      row = self.replay.state.public[lifecycle.NODE_OPERATIONS_HKEY, node + "|deploy"]
      row["instances"] = row["instances"][:1]
      lifecycle.Engine(node).sign(row)
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual(child["phase"], "stateless_v1_waiting_for_readiness")
    self.assertEqual(self.replay.c._get_pipeline_from_cstore(31), self.replay.cid)

    # The complete signed observation publishes the same native and runner identities.
    self.replay.state.now += 1
    report(self.replay.state, child, "deploy", "ready")
    self.replay.c._advance_deployment_operation(child)
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual(child["outcome"], "succeeded")
    saved = self.replay.c.get_job_pipeline_from_cstore(31)
    self.assertEqual({plugin["SIGNATURE"] for plugin in saved["PLUGINS"]}, {"WORKER_APP_RUNNER", "NATIVE_FIXTURE"})
    # The superseded parent's prepared grants can no longer serve the old credentials.
    for attempt in ("deploy", "restore"):
      with self.assertRaisesRegex(ValueError, "revoked"):
        self.replay.dauth._deployment_secret_record("31", self.replay.oid + ":" + attempt)


  def test_stateless_replacement_without_a_pending_operation(self):
    request = self.replacement_request()
    for key in list(self.replay.state.public):
      if key[0] == "DEEPLOY_OPERATIONS":
        del self.replay.state.public[key]
    self.replay.c.bc.get_oracles = lambda **kwargs: ([], None)  # Local heartbeat visibility cannot change election.
    status = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(status["status"], "reviewable", status)
    self.assertIsNone(status["proposal"]["parent"])
    request["repair"]["proposal"] = status["proposal"]
    result = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(result.get("status_code"), 202, result)
    child = self.replay.c._operation_records()[result["operation_id"]]
    self.assertNotIn("repair_parent", child)
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual(len(self.replay.c.commands), 2)

    # A first successful handoff can leave the entire prior placement offline.
    c, state = self.replay.c, self.replay.state
    initial_nodes = set(self.replay.stored["DEEPLOY_SPECS"]["current_target_nodes"])
    self.assertTrue(initial_nodes.isdisjoint(child["nodes"]))
    report(state, child, "deploy", "ready")
    c._advance_deployment_operation(child)
    # Publication can finish while the separate custody release is temporarily unavailable.
    with patch.object(c, "_release_unused_secret_revisions", side_effect=RuntimeError("fixture custody pending")):
      with self.assertRaisesRegex(RuntimeError, "fixture custody pending"):
        c._advance_deployment_operation(child)

    # A cold ingress can have the new pointer before it has the complete signed handoff.
    canonical = c._get_pipeline_from_cstore(31)
    self.assertNotEqual(canonical, self.replay.cid)
    c.known.clear()
    c.get_job_pipeline_from_cstore = lambda *a, **k: state.blobs.get_json(canonical)
    c.bc.get_job_details = lambda job_id: {"escrowOwner": "owner"}
    delete = dict(job_id=31, expected_revision=child["target_revision"], request_id="delete-after-first-move")
    auth = {"escrow_owner": "owner"}
    count = len(c.commands)
    with patch.object(c, "_operation_records", return_value={}):
      with self.assertRaises(DeleteScopeUnavailable):  # Custody has the active handoff, even if ingress does not.
        c._admit_delete_operation(delete, auth)
      active = {key: row for key, row in state.public.items()
                if key[0] == OPERATIONS_HKEY and row.get("operation_id") == child["operation_id"]}
      self.assertTrue(active)
      for key in active:
        del state.public[key]
      with self.assertRaises(DeleteScopeUnavailable):  # The private reservation also survives a missing snapshot.
        c._admit_delete_operation(dict(delete, request_id="delete-on-cold-custody"), auth)
      state.public.update(active)
    self.assertEqual(len(c.commands), count)
    self.assertEqual(c._get_pipeline_from_cstore(31), canonical)

    # The original operation is allowed to recover its own publication and release its staged grants.
    resumed = c._operation_records()[child["operation_id"]]
    c._advance_deployment_operation(resumed)
    self.assertEqual(resumed["outcome"], "succeeded")
    self.assertNotIn(self.replay.cid, state.blobs.data)
    accepted = c._admit_delete_operation(dict(delete, request_id="delete-after-terminal-history"), auth)
    deletion = c._operation_records()[accepted["operation_id"]]
    self.assertEqual(set(deletion["handoff_sources"]), initial_nodes)
    self.assertEqual(set(deletion["previous_nodes"]), initial_nodes | set(child["nodes"]))
    c._advance_delete_operation(deletion)
    report(state, deletion, "retire", "stopped")
    # The fixture emits a single revision. Remove the prior workers' rows until their exact receipts arrive.
    for node in initial_nodes:
      del state.public[lifecycle.NODE_OPERATIONS_HKEY, node + "|retire"]
    c._advance_delete_operation(deletion)
    self.assertEqual(c._get_pipeline_from_cstore(31), canonical)

  def test_stateless_replacement_rejects_missing_attestation_and_stateful_edits(self):
    request = self.replacement_request()
    request["repair"]["accept_unconfirmed_stop"] = False
    self.assertEqual(self.api.repair_update_pipeline(copy.deepcopy(request))["status_code"], 400)
    request["repair"]["accept_unconfirmed_stop"] = True
    request["plugins"][0]["VOLUMES"] = {"/persistent": "/data"}
    refusal = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(refusal["status_code"], 400, refusal)
    self.assertEqual(set(self.replay.c._operation_records()), {self.replay.oid})
    self.assertEqual(self.replay.c.commands, [])

  def test_stateless_replacement_failure_cleans_up_only_its_own_targets(self):
    request = self.replacement_request()
    result = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(result.get("status_code"), 202, result)
    child = self.replay.c._operation_records()[result["operation_id"]]
    self.replay.c._advance_deployment_operation(child)
    report(self.replay.state, child, "deploy", "failed")
    self.replay.c._advance_deployment_operation(child)
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual({cfg["DEEPLOY_OPERATION"]["action"] for _, cfg in self.replay.c.commands},
                     {"start_stateless_replacement_v1", "stop"})
    report(self.replay.state, child, "deploy", "stopped")
    self.replay.c._advance_deployment_operation(child)
    self.assertEqual((child["phase"], child["outcome"]), ("completed", "failed"))
    self.assertEqual(self.replay.c._get_pipeline_from_cstore(31), self.replay.cid)

  def expired_published_handoff(self):
    request = self.replacement_request()
    accepted = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(accepted["status_code"], 202, accepted)
    c, state = self.replay.c, self.replay.state
    child = c._operation_records()[accepted["operation_id"]]
    c._advance_deployment_operation(child)
    report(state, child, "deploy", "failed")
    c._advance_deployment_operation(child)
    state.now = child["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3599
    c._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    count = len(c.commands)
    state.now += 1
    c._advance_deployment_operation(child)
    self.assertEqual((child["outcome"], child["recovery"]), ("failed", "blocked"))
    self.assertEqual(child["unconfirmed_nodes"], sorted(child["dispatched_nodes"]))
    c._reconcile_coordinator_operations()
    c._reconcile_coordinator_operations()
    self.assertEqual(len(c.commands), count)
    self.assertEqual(c._get_pipeline_from_cstore(31), self.replay.cid)
    parent = c._operation_records()[self.replay.oid]
    self.assertEqual((parent["phase"], parent["outcome"], parent["recovery"]), ("completed", "superseded", "blocked"))
    record = c._operation_records()[child["operation_id"]]
    self.assertNotIn("abandoned_deploy_revocation_pending", record)
    return request, record

  def test_ordinary_move_accepts_the_same_wallet_request_from_an_older_relay(self):
    request = self.reviewed_update()
    request.pop("repair")
    c, state = self.replay.c, self.replay.state
    for key in list(state.public):
      if key[0] in (OPERATIONS_HKEY, lifecycle.NODE_OPERATIONS_HKEY):
        del state.public[key]
    pointer = dict(job_id="31", revision=1, operation_id=self.replay.oid, coordinator="oracle",
                   pipeline_cid=self.replay.cid, deleted=False)
    c.bc.sign(pointer)
    state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = pointer
    c.known = {node: [self.replay.stored] for node in ("oldA", "oldB")}
    c.get_job_pipeline_from_cstore = lambda *a, **k: copy.deepcopy(self.replay.stored)
    writer = self.api
    writer.const = writer.ct
    writer.get_job_pipeline_from_cstore = c.get_job_pipeline_from_cstore
    writer.chainstore_hget = c.chainstore_hget
    writer._published_placement_writer = c._published_placement_writer
    ingress = copy.copy(writer)
    ingress.bc = SimpleNamespace(address="ingress", get_eth_oracles=lambda: ["0xoracle","0xingress"],
                                 node_address_to_eth_address=lambda node: "0x" + node)
    ingress._repair_relay_pending = {}
    ingress.create_postponed_request = PostponedRequest
    ingress.receive_and_decrypt_payload = writer.receive_and_decrypt_payload = lambda payload: payload
    sent = []
    ingress.send_encrypted_payload = writer.send_encrypted_payload = lambda node_addr, **msg: sent.append((node_addr, msg))
    response = ingress._queue_job_repair_request(copy.deepcopy(request), "oracle", "placement")
    self.assertIsInstance(response, PostponedRequest)
    dest, envelope = sent.pop()
    self.assertEqual((dest, envelope[_RELAY_KEY]["method"], envelope[_RELAY_KEY]["request"]), ("oracle", "placement", request))
    original_domains = len(self.domains)
    writer._handle_job_repair_peer(dict(envelope, EE_SENDER="ingress"), authenticated=True)
    self.assertEqual(self.domains[original_domains:], ["update pipeline"])
    dest, answer = sent.pop()
    self.assertEqual(dest, "ingress")
    ingress._handle_job_repair_peer(dict(answer, EE_SENDER="oracle"), authenticated=True)
    result = response.get_solver_method()(**response.get_method_kwargs())
    self.assertEqual(result.get("status_code"), 202, result)
    self.assertEqual(c._operation_records()[result["operation_id"]]["coordinator"], "oracle")
    self.assertEqual(c.commands, [])

  def failing_ordinary_placement_change(self, persistent=False):
    request = self.reviewed_update()
    request.pop("repair")  # Ordinary update_pipeline accepts explicit different paid targets.
    if persistent:
      request["plugins"][0]["VOLUMES"] = {"saved": "/data"}
    c, state = self.replay.c, self.replay.state
    for key in list(state.public):
      if key[0] in (OPERATIONS_HKEY, lifecycle.NODE_OPERATIONS_HKEY):
        del state.public[key]  # This is a normally running legacy job with no pending license relink.
    c.plugins_shmem.clear()
    c.get_pipeline_from_r1fs = state.blobs.get_json
    c.get_job_pipeline_from_cstore = lambda *a, **k: copy.deepcopy(self.replay.stored)
    c.known = {node: [self.replay.stored] for node in ("oldA", "oldB")}
    accepted = self.api.update_pipeline(request)
    self.assertEqual(accepted.get("status_code"), 202, accepted)
    move = c._operation_records()[accepted["operation_id"]]
    self.assertEqual((move["kind"], move.get("mutation")), ("update", None))
    self.assertEqual((set(move["previous_nodes"]), set(move["nodes"])), ({"oldA", "oldB"}, {"newA", "newB"}))
    c._advance_deployment_operation(move)
    report(state, move, "retire", "stopped")
    c._advance_deployment_operation(move)
    c._advance_deployment_operation(move)
    self.assertIn("newB", [node for node, cfg in c.commands if cfg["DEEPLOY_OPERATION"]["action"] == "start"])
    report(state, move, "deploy", "failed")
    c._advance_deployment_operation(move)
    c._advance_deployment_operation(move)
    return c, state, move, request

  def test_ordinary_placement_change_preserves_unconfirmed_worker_for_review_and_delete(self):
    c, state, move, original_request = self.failing_ordinary_placement_change()
    report(state, move, "deploy", "stopped")
    del state.public[lifecycle.NODE_OPERATIONS_HKEY, "newB|deploy"]  # B disappeared before its signed stop reached the coordinator.
    state.now = move["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3600
    c._advance_deployment_operation(move)
    self.assertEqual((move["outcome"], move["blocked_phase"], move["unconfirmed_nodes"]),
                     ("failed", "stopping_failed_rollout", ["newB"]))
    c._reconcile_coordinator_operations()
    review, _ = c._stateless_replacement_proposal(31, "owner")
    self.assertEqual(set(review["previous_nodes"]), {"oldA", "oldB", "newB"})
    ordinary = dict(original_request, request_id="redeploy-on-A", target_nodes=["oldA", "oldB"])
    before = len(c.commands)
    refused = self.api.update_pipeline(ordinary)
    self.assertEqual(refused.get("status_code"), 409, refused)  # A signed ordinary settings edit could start a second copy.
    self.assertEqual(len(c.commands), before)
    self.assertEqual(state.secrets[REVISIONS, "31|handoff_scope"][move["operation_id"]], move["coordinator"])
    # Released writers had no placement flag or separate scope marker. The signed placement and erased grant survive.
    state.secrets.pop((REVISIONS, "31|handoff_scope"))
    for key, source in state.public.items():
      if key[0] == OPERATIONS_HKEY and source.get("operation_id") == move["operation_id"]:
        source.pop("require_handoff_scope", None)
        c.bc.sign(source, add_data=True, use_digest=True)
    c.known.clear()
    delete = c._admit_delete_operation({"job_id": 31, "request_id": "explicit-delete", "expected_revision": 0},
                                      {"escrow_owner":"owner"})
    deletion = c._operation_records()[delete["operation_id"]]
    self.assertEqual(deletion["handoff_sources"]["newB"], [
      dict(source_operation_id=move["operation_id"], expected_operation_id=move["operation_id"], revision=move["target_revision"])])
    sent = []
    c.cmdapi_start_pipeline = lambda config, node_address: sent.append((node_address, config["DEEPLOY_OPERATION"]))
    c._advance_delete_operation(deletion)
    self.assertTrue(any(node == "newB" and cmd["operation_id"] == move["operation_id"] and cmd["attempt"] == "deploy"
                        and cmd["action"] == "stop" and cmd["revision"] == move["target_revision"] for node, cmd in sent))
    report(state, deletion, "retire", "stopped")
    c._advance_delete_operation(deletion)
    self.assertEqual(c._get_pipeline_from_cstore(31), self.replay.cid)
    report(state, move, "deploy", "stopped")
    proof = state.public[lifecycle.NODE_OPERATIONS_HKEY, "newB|retire"]
    proof["revision"] = move["target_revision"]  # The historical target owes its extra revision-specific retirement.
    lifecycle.Engine("newB").sign(proof)
    c._advance_delete_operation(deletion)
    self.assertEqual(deletion["outcome"], "succeeded")

  def test_previously_queued_ordinary_edit_cannot_start_after_missing_history_reappears(self):
    c, state, move, request = self.failing_ordinary_placement_change()
    report(state, move, "deploy", "stopped")
    del state.public[lifecycle.NODE_OPERATIONS_HKEY, "newB|deploy"]
    state.now = move["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3600
    c._advance_deployment_operation(move)
    c._reconcile_coordinator_operations()
    history = {key: value for key, value in state.public.items() if key[0] == OPERATIONS_HKEY}
    for key in history:
      del state.public[key]
    marker = state.secrets.pop((REVISIONS, "31|handoff_scope"))
    self.api._netmon_node_is_online_for_control = lambda node: node in ("oldA", "oldB")
    accepted = self.api.update_pipeline(dict(request, request_id="already-queued", target_nodes=["oldA", "oldB"]))
    self.assertEqual(accepted.get("status_code"), 202, accepted)
    queued = c._operation_records()[accepted["operation_id"]]
    state.now += 4000  # The accepted request can wait longer than a nominal retirement window.
    c._advance_deployment_operation(queued)
    self.assertEqual(queued["phase"], "retiring_previous")
    self.assertEqual(queued["deadline"], state.now + c.cfg_deployment_readiness_timeout)
    state.public.update(history)
    state.secrets[REVISIONS, "31|handoff_scope"] = marker
    report(state, queued, "retire", "stopped")  # The newly arriving A receipts would previously have permitted dispatch.
    issued = len(c.commands)
    c._advance_deployment_operation(queued)
    self.assertEqual((queued["phase"], queued["outcome"]), ("completed", "failed"))
    self.assertIn("newB", queued["error"]["message"])
    self.assertEqual(len(c.commands), issued)
    self.assertEqual(c._get_pipeline_from_cstore(31), self.replay.cid)

    c._reconcile_coordinator_operations()
    self.assertNotIn("abandoned_deploy_revocation_pending", c._operation_records()[queued["operation_id"]])
    self.assertEqual(len(c.commands), issued)

  def test_previously_queued_ordinary_edit_ends_before_dispatch_when_history_returns(self):
    c, state, move, request = self.failing_ordinary_placement_change()
    report(state, move, "deploy", "stopped")
    del state.public[lifecycle.NODE_OPERATIONS_HKEY, "newB|deploy"]
    state.now = move["recovery_deadline"] + 3600
    c._advance_deployment_operation(move)
    c._reconcile_coordinator_operations()
    history = {key: value for key, value in state.public.items() if key[0] == OPERATIONS_HKEY}
    for key in history:
      del state.public[key]
    marker = state.secrets.pop((REVISIONS, "31|handoff_scope"))
    self.api._netmon_node_is_online_for_control = lambda node: node in ("oldA", "oldB")
    accepted = self.api.update_pipeline(dict(request, request_id="queued-no-stop", target_nodes=["oldA", "oldB"]))
    self.assertEqual(accepted.get("status_code"), 202, accepted)
    queued = c._operation_records()[accepted["operation_id"]]

    # The worker pass learns the prior scope before delivering any command for the queued edit.
    state.public.update(history)
    state.secrets[REVISIONS, "31|handoff_scope"] = marker
    issued = len(c.commands)
    c._advance_deployment_operation(queued)
    self.assertEqual((queued["phase"], queued["outcome"], queued["unconfirmed_nodes"]), ("completed", "failed", []))
    self.assertIn("newB", queued["error"]["message"])
    self.assertEqual(len(c.commands), issued)
    self.assertEqual(c._get_pipeline_from_cstore(31), self.replay.cid)
    c._reconcile_coordinator_operations()
    self.assertNotIn("abandoned_deploy_revocation_pending", c._operation_records()[queued["operation_id"]])
    for attempt in ("deploy", "restore"):
      with self.assertRaisesRegex(ValueError, "revoked"):
        self.replay.dauth._deployment_secret_record("31", queued["operation_id"] + ":" + attempt)

  def test_public_stateless_approval_after_an_ordinary_move_binds_the_missing_worker(self):
    c, state, move, request = self.failing_ordinary_placement_change()
    report(state, move, "deploy", "stopped")
    del state.public[lifecycle.NODE_OPERATIONS_HKEY, "newB|deploy"]
    state.now = move["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3600
    c._advance_deployment_operation(move)
    c._reconcile_coordinator_operations()
    for name in ("_stateless_replacement_proposal", "_prepare_stateless_replacement", "_job_reports", "_get_pipeline_from_cstore"):
      setattr(self.api, name, getattr(c, name))
    self.api.get_pipeline_from_r1fs = state.blobs.get_json
    for participant in (c, self.replay.dauth):
      participant.engine.web3_is_node_licensed = lambda address, **kw: address.lower() in ("0xnewc", "0xnewd")
      participant.bc.get_node_license_info = lambda node_address_eth, **kw: dict(nodeAddress=node_address_eth,
        licenseId=1 if node_address_eth.lower().endswith("c") else 2, owner="license-owner", isValid=True)
    self.api._netmon_node_is_online_for_control = lambda node: node in ("newC", "newD")
    preview = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    proposal = preview["proposal"]
    self.assertEqual(set(proposal["previous_nodes"]), {"oldA", "oldB", "newB"})
    request.update(target_nodes=["newC", "newD"], request_id="replacement-on-C",
                   repair=dict(replace_stateless=True, accept_unconfirmed_stop=True, proposal=proposal))
    stale = copy.deepcopy(request)
    stale["request_id"] = "omits-missing-B"
    stale["repair"]["proposal"]["previous_nodes"].remove("newB")
    refused = self.api.repair_update_pipeline(stale)
    self.assertEqual(refused.get("status_code"), 409, refused)
    accepted = self.api.repair_update_pipeline(request)
    self.assertEqual(accepted.get("status_code"), 202, accepted)
    successor = c._operation_records()[accepted["operation_id"]]
    self.assertEqual((set(successor["reviewed_previous_nodes"]), set(successor["nodes"])),
                     ({"oldA", "oldB", "newB"}, {"newC", "newD"}))

  def test_ordinary_placement_change_with_unconfirmed_persistent_target_refuses_stateless_move(self):
    c, state, move, _ = self.failing_ordinary_placement_change(persistent=True)
    state.now = move["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3600
    c._advance_deployment_operation(move)
    self.assertEqual(move["blocked_phase"], "stopping_failed_rollout")
    with self.assertRaisesRegex(ValueError, "mount"):
      c._stateless_replacement_proposal(31, "owner")
    self.assertEqual(c._get_pipeline_from_cstore(31), self.replay.cid)

  def test_ordinary_move_with_unconfirmed_restore_stops_the_exact_restore_attempt(self):
    c, state, move, _ = self.failing_ordinary_placement_change()
    report(state, move, "deploy", "stopped")
    c._advance_deployment_operation(move)
    c._advance_deployment_operation(move)
    self.assertEqual(move["phase"], "restoring_previous")
    report(state, move, "restore", "ready")
    del state.public[lifecycle.NODE_OPERATIONS_HKEY, "oldA|restore"]
    state.now = move["restore_deadline"] + 24 * c.cfg_deployment_readiness_timeout
    c._advance_deployment_operation(move)
    self.assertIn("oldA", move["unconfirmed_nodes"])
    self.assertEqual(move["blocked_phase"], "restoring_previous")
    c._reconcile_coordinator_operations()
    c.known.clear()
    response = c._admit_delete_operation({"job_id": 31, "request_id": "delete-restoration", "expected_revision": 0},
                                        {"escrow_owner":"owner"})
    deletion = c._operation_records()[response["operation_id"]]
    self.assertEqual(deletion["handoff_sources"]["oldA"], [
      dict(source_operation_id=move["operation_id"], expected_operation_id=move["operation_id"], revision=move["previous_revision"])])
    sent = []
    c.cmdapi_start_pipeline = lambda config, node_address: sent.append((node_address, config["DEEPLOY_OPERATION"]))
    c._advance_delete_operation(deletion)
    self.assertTrue(any(node == "oldA" and cmd["operation_id"] == move["operation_id"] and cmd["attempt"] == "restore"
                        and cmd["action"] == "stop" and cmd["revision"] == move["previous_revision"] for node, cmd in sent))

  def test_fresh_stateless_review_includes_expired_targets_and_rejects_stale_approval(self):
    request, child = self.expired_published_handoff()
    c, state = self.replay.c, self.replay.state
    proposal, _ = c._stateless_replacement_proposal(31, "owner")
    self.assertEqual(set(proposal["previous_nodes"]), set(child["dispatched_nodes"]) | set(self.replay.stored["DEEPLOY_SPECS"]["current_target_nodes"]))
    self.assertEqual(proposal["coordinator"], child["coordinator"])
    # The original signed scope cannot authorize another start after the previous target went missing.
    request["request_id"] = "new-wallet-action"
    self.assertEqual(self.api.repair_update_pipeline(copy.deepcopy(request))["status_code"], 409)
    with self.assertRaisesRegex(lifecycle.DeploymentConflictError, "unconfirmed workers"):
      c._find_request_operation(request, "owner", "update")
    self.assertIsNone(c._find_request_operation(dict(request_id="other-payment", job_id=32), "owner", "create"))
    # Presence alone advances nothing. The original signed STOP, if it arrives later, reduces the current scope.
    self.assertFalse(c._record_late_handoff_stops(child))
    before = len(c.commands)
    report(state, child, "deploy", "stopped")
    self.assertTrue(c._record_late_handoff_stops(child))
    self.assertEqual(c._stateless_replacement_proposal(31, "owner")[0]["previous_nodes"], sorted(self.replay.stored["DEEPLOY_SPECS"]["current_target_nodes"]))
    self.assertEqual(len(c.commands), before)
    self.assertEqual(child["outcome"], "failed")

  def test_fresh_approval_rechecks_stateful_jobs_after_shutdown_expiry(self):
    request, child = self.expired_published_handoff()
    coordinator = self.replay.c
    proposal, _ = coordinator._stateless_replacement_proposal(31, "owner")
    request.update(request_id="fresh-confirmation")
    request["repair"]["proposal"] = proposal
    before = len(coordinator.commands)
    for service in (False, True):
      saved = copy.deepcopy(self.replay.stored)
      if service:
        saved["DEEPLOY_SPECS"]["service_kind"] = "cockroachdb"
      else:
        lifecycle.worker(saved)["VOLUMES"] = {"saved": "/data"}
      # The current saved configuration is always checked, including after a fresh owner acknowledgment.
      with patch.object(coordinator, "get_pipeline_from_r1fs", return_value=saved), self.subTest(service=service):
        self.assertEqual(self.api.repair_update_pipeline(copy.deepcopy(request))["status_code"], 400)
      self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)
      self.assertEqual(len(coordinator.commands), before)
    # The same fresh reviewed placement is accepted for the original stateless configuration.
    accepted = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(accepted["status_code"], 202, accepted)
    self.assertNotEqual(accepted["operation_id"], child["operation_id"])
    self.assertEqual(len(coordinator.commands), before)  # Only subsequent worker readiness can publish it.

    next_move = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(next_move)
    report(self.replay.state, next_move, "deploy", "ready")
    coordinator._advance_deployment_operation(next_move)
    coordinator._advance_deployment_operation(next_move)
    self.assertEqual(next_move["outcome"], "succeeded")
    # C's publication carries A forward until A receives a scoped retirement or is actually taken over.
    subsequent, _ = coordinator._stateless_replacement_proposal(31, "owner")
    self.assertTrue(set(self.replay.stored["DEEPLOY_SPECS"]["current_target_nodes"]) <= set(subsequent["previous_nodes"]))

    # Publication releases the former raw CID. Its verified identity still permits a later delete covering the old A.
    self.assertNotIn(self.replay.cid, self.replay.state.blobs.data)
    canonical = coordinator._get_pipeline_from_cstore(31)
    coordinator.get_job_pipeline_from_cstore = lambda *a, **k: self.replay.state.blobs.get_json(canonical)
    coordinator.bc.get_job_details = lambda job_id: dict(escrowOwner="owner")
    coordinator.known.clear()
    response = coordinator._admit_delete_operation(
      dict(job_id=31, expected_revision=next_move["target_revision"], request_id="after-publish"), {"escrow_owner":"owner"})
    deletion = coordinator._operation_records()[response["operation_id"]]
    self.assertTrue(set(self.replay.stored["DEEPLOY_SPECS"]["current_target_nodes"]) <= set(deletion["previous_nodes"]))

  def test_never_published_successor_expires_but_both_attempts_still_own_the_payment(self):
    preview, request, source = self.failed_create_request()
    c, state = self.replay.c, self.replay.state
    accepted = self.api.recover_failed_create(copy.deepcopy(request))
    child = c._operation_records()[accepted["operation_id"]]
    c._advance_deployment_operation(child)
    report(state, child, "deploy", "failed")
    c._advance_deployment_operation(child)
    state.now = child["recovery_started_at"] + c.cfg_deployment_readiness_timeout + 3600
    c._advance_deployment_operation(child)
    c._reconcile_coordinator_operations()
    child = c._operation_records()[child["operation_id"]]
    self.assertEqual((child["outcome"], child["recovery"]), ("failed", "blocked"))
    self.assertNotIn("abandoned_deploy_revocation_pending", child)
    self.assertIsNone(c._get_pipeline_from_cstore(31))
    ordinary = dict(job_id=31, request_id="other-payment-attempt")
    report(state, child, "deploy", "stopped")
    self.assertTrue(c._confirm_ended_create_cleanup(child))
    with self.assertRaises(ValueError):
      c._find_request_operation(ordinary, "owner", "create")
    report(state, source, "deploy", "stopped")
    self.assertTrue(c._confirm_ended_create_cleanup(c._operation_records()[source["operation_id"]]))
    self.assertIsNone(c._find_request_operation(ordinary, "owner", "create"))

  def test_fresh_whole_job_delete_retires_each_unresolved_revision_and_rechecks_custody(self):
    _, child = self.expired_published_handoff()
    c, state = self.replay.c, self.replay.state
    c.bc.get_job_details = lambda job_id: dict(escrowOwner="owner")
    request = dict(job_id=31, expected_revision=0, request_id="delete-after-failed-move")
    # Use the saved authoritative pointer for old placement; no observation of B is available.
    c.get_job_pipeline_from_cstore = lambda *a, **k: copy.deepcopy(self.replay.stored)
    c.known.clear()  # No workers are reporting a different live job in the cold-owner scenario.
    with self.assertRaisesRegex(ValueError, "entire job"):
      c._admit_delete_operation(dict(request, target_nodes=self.replay.parent["previous_nodes"]), {"escrow_owner": "owner"})
    deleted = c._admit_delete_operation(request, {"escrow_owner": "owner"})
    op = c._operation_records()[deleted["operation_id"]]
    for node in child["dispatched_nodes"]:
      binding, = op["handoff_sources"][node]
      self.assertEqual((binding["expected_operation_id"], binding["revision"]), (child["operation_id"], child["target_revision"]))
    # The private per-job marker survives a cold public replica and defers every STOP or publication until its source returns.
    hidden = {key: value for key, value in state.public.items() if key[0] == OPERATIONS_HKEY and value.get("operation_id") == child["operation_id"]}
    for key in hidden:
      del state.public[key]
    with self.assertRaisesRegex(RuntimeError, "history is pending"):
      self.replay.dauth.process_dauth_deployment_secrets_request(dict(action="status", job_id=31, operation=op, check_delete_scope=True), "oracle", "n")
    state.public.update(hidden)
    # A worker returning online without the historical command gets a fresh scoped retirement under this delete.
    sent = []
    c.cmdapi_start_pipeline = lambda config, node_address: sent.append((node_address, config["DEEPLOY_OPERATION"]))
    c._advance_delete_operation(op)
    self.assertEqual(set(n for n, _ in sent), set(op["previous_nodes"]))
    report(state, op, "retire", "stopped")
    c._advance_delete_operation(op)
    self.assertEqual(op["phase"], "retiring_previous")
    report(state, child, "deploy", "stopped")
    c._advance_delete_operation(op)
    self.assertEqual(op["phase"], "retiring_previous")  # Canonical-revision STOPs cannot stand in for the failed rollout.
    for node in op["handoff_retirements"]:
      item = state.public[lifecycle.NODE_OPERATIONS_HKEY, node + "|retire"]
      item["revision"] = child["target_revision"]
      lifecycle.Engine(node).sign(item)
    c._advance_delete_operation(op)
    self.assertEqual((op["phase"], op["outcome"]), ("completed", "succeeded"))
    self.assertTrue(state.public["DEEPLOY_DEPLOYED_JOBS", "31"]["deleted"])

  def test_raw_pointer_delete_waits_for_known_handoff_records_from_another_replica(self):
    from extensions.business.deeploy.deployment_mutations import DeleteScopeUnavailable
    _, child = self.expired_published_handoff()
    c, state = self.replay.c, self.replay.state
    c.bc.get_job_details = lambda job_id: dict(escrowOwner="owner")
    c.get_job_pipeline_from_cstore = lambda *a, **k: copy.deepcopy(self.replay.stored)
    c.known.clear()
    rows = {key: value for key, value in state.public.items() if key[0] == OPERATIONS_HKEY}
    for key in rows:
      del state.public[key]
    # Keep the new custody marker while this raw-CID ingress has lost its signed operation replicas.
    self.assertEqual(state.secrets[REVISIONS, "31|handoff_scope"][child["operation_id"]], c.bc.address)
    request = dict(job_id=31, expected_revision=0, request_id="recover-job-history")
    previous_count = len(c.commands)
    with self.assertRaisesRegex(DeleteScopeUnavailable, "could not confirm this job's deletion scope"):
      c._admit_delete_operation(request, {"escrow_owner":"owner"})
    self.assertEqual(len(c.commands), previous_count)
    self.assertEqual(state.public["DEEPLOY_DEPLOYED_JOBS", "31"], self.replay.cid)
    # When the matching signed snapshots arrive, the same wallet request covers A and B.
    state.public.update(rows)
    result = c._admit_delete_operation(request, {"escrow_owner":"owner"})
    deletion = c._operation_records()[result["operation_id"]]
    self.assertEqual(set(deletion["handoff_sources"]), set(child["dispatched_nodes"]))

  def test_cold_delete_ingress_and_custodian_reach_known_writer_before_exact_cleanup(self):
    _, child = self.expired_published_handoff()
    owner, state, vault = self.replay.c, self.replay.state, self.replay.dauth
    pointer = dict(job_id="31", revision=0, operation_id=self.replay.oid, coordinator="oracle",
                   pipeline_cid=self.replay.cid, deleted=False)
    owner.bc.sign(pointer)
    state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = pointer
    owner.known.clear()
    owner.get_job_pipeline_from_cstore = lambda *a, **k: copy.deepcopy(self.replay.stored)
    owner.bc.get_job_details = lambda job_id: dict(escrowOwner="owner")
    cold_state = lifecycle.State()
    cold_state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = copy.deepcopy(pointer)
    ingress = lifecycle.RepairCoordinator(cold_state)
    ingress.configure(cold_state, "cold")
    ingress.bc.get_job_details = owner.bc.get_job_details
    ingress._is_repair_relay_oracle = lambda writer: writer == "oracle"
    seen = []
    def relay(request, writer, method):
      seen.append((writer, method))
      return owner._admit_delete_operation(request, {"escrow_owner":"owner"}, relayed=True)
    ingress._queue_job_repair_request = relay
    old_records, old_marker = vault.chainstore_hgetall, vault.chainstore_hget
    def read_row(hkey, key):
      if hkey == REVISIONS and key.endswith("|handoff_scope"):
        return None  # The receiving custodian has neither a job marker nor its signed public histories.
      return old_marker(hkey=hkey, key=key)
    with patch.object(vault, "chainstore_hget", side_effect=read_row), \
         patch.object(vault, "chainstore_hgetall", side_effect=lambda hkey: {} if hkey == OPERATIONS_HKEY else old_records(hkey=hkey)):
      request = dict(job_id=31, expected_revision=0, request_id="cold-delete")
      accepted = ingress._admit_delete_operation(request, {"escrow_owner":"owner"})
    self.assertEqual(seen, [("oracle", "delete")])
    self.assertFalse(ingress.commands)
    deletion = owner._operation_records()[accepted["operation_id"]]
    self.assertEqual(set(deletion["handoff_sources"]), set(child["dispatched_nodes"]))
    owner._advance_delete_operation(deletion)  # Establish the saved phase deadline on the first worker pass.
    state.now = deletion["deadline"] + 3600
    count = len(owner.commands)
    owner._advance_delete_operation(deletion)
    self.assertEqual((deletion["outcome"], deletion["recovery"]), ("failed", "blocked"))
    self.assertEqual(set(deletion["unconfirmed_nodes"]), set(deletion["previous_nodes"]))
    self.assertEqual(state.public["DEEPLOY_DEPLOYED_JOBS", "31"], pointer)
    self.assertEqual(len(owner.commands), count)

  def test_stateless_replacement_expiry_before_dispatch_releases_parent_and_preserves_its_grants(self):
    request = self.replacement_request()
    coordinator, state, vault = self.replay.c, self.replay.state, self.replay.dauth
    coordinator.known["earlier-offline-worker"] = [self.replay.live]
    parent_refs = [f"{self.replay.oid}:{attempt}" for attempt in ("deploy", "restore")]
    for revision in parent_refs:
      state.secrets[REVISIONS, f"31|{revision}"] = dict(
        job_id="31", revision=revision, pipelines={"newA": self.replay.stored}, job_secrets={},
      )
    accepted = self.api.repair_update_pipeline(request)
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    state.now = child["deadline"] + 1  # The coordinator resumes its accepted operation after its rollout deadline.
    coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    coordinator._advance_deployment_operation(coordinator._operation_records()[child["operation_id"]])
    coordinator._advance_serialized_operation(coordinator._operation_records()[self.replay.oid])
    self.assertEqual(coordinator.commands, [])  # No start or stop may be sent to an untouched target.
    self.assertEqual(coordinator._operation_records()[self.replay.oid]["phase"], "retiring_previous")
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)
    coordinator.deeploy_verify_and_get_inputs = lambda *args, **kwargs: ("owner", {})
    coordinator.deeploy_get_auth_result = lambda inputs: {"escrow_owner": "owner"}
    status = coordinator._deployment_status({"operation_id": child["operation_id"]})
    self.assertIn("newA", status["unconfirmed_previous_nodes"])  # A selected target never received this replacement.
    for revision in parent_refs:
      self.assertEqual(vault._load_revision_runner_secret_bundle("31", revision, "newA")["revision"], revision)
    with self.assertRaisesRegex(ValueError, "revoked"):
      vault._load_revision_runner_secret_bundle("31", child["operation_id"] + ":deploy", "newA")
    del coordinator.known["earlier-offline-worker"]
    proposal, _ = coordinator._stateless_replacement_proposal(31, "owner")
    preview = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertIn("earlier-offline-worker", preview["observed_previous_nodes"])
    request["repair"]["proposal"] = proposal
    request["request_id"] = "replacement-after-expiry"
    following = self.api.repair_update_pipeline(request)
    self.assertEqual(following["status_code"], 202, following)
    next_attempt = coordinator._operation_records()[following["operation_id"]]
    self.assertIn("earlier-offline-worker", next_attempt["unconfirmed_previous_nodes"])

  def test_operation_reads_isolate_unrelated_registry_failures(self):
    coordinator, state = self.replay.c, self.replay.state
    remote_id = hashlib.sha256(b"remote").hexdigest()[:16] + "-fixture"
    remote = dict(self.replay.parent, job_id=99, coordinator="remote", operation_id=remote_id)
    lifecycle.Engine("remote").sign(remote)
    state.public[OPERATIONS_HKEY, remote_id] = remote
    unavailable = Mock(side_effect=ConnectionError("fixture registry unavailable"))
    coordinator.bc.get_eth_oracles = unavailable
    self.assertEqual(set(coordinator._operation_records(job_id=31)), {self.replay.oid})
    self.assertEqual(set(coordinator._operation_records(own_only=True)), {self.replay.oid})
    unavailable.assert_not_called()
    with self.assertRaisesRegex(RuntimeError, "authority is temporarily unavailable"):
      coordinator._operation_records(job_id=99)

  def test_stateless_replacement_checks_expiry_and_returns_definite_stale_review(self):
    request = self.replacement_request()
    stale = copy.deepcopy(request)
    stale["repair"]["proposal"]["pipeline_cid"] = "earlier-cid"
    # A stale decision is provisional until the coordinator has stored it.
    with patch.object(self.replay.c, "_save_cache_file_strict", side_effect=OSError("disk unavailable")):
      unavailable = self.api.repair_update_pipeline(stale)
    self.assertEqual(unavailable["status_code"], 503, unavailable)
    self.assertNotIn("non_admission", unavailable)
    # The first broadcast fails after the atomic local save. Retrying the exact request must publish that proof.
    self.replay.state.fail_write = lambda namespace, key: "before" if namespace == REPLACEMENT_REFUSALS_HKEY else None
    self.assertEqual(self.api.repair_update_pipeline(stale)["status_code"], 503)
    self.assertFalse(any(key[0] == REPLACEMENT_REFUSALS_HKEY for key in self.replay.state.public))
    self.replay.state.fail_write = None
    refusal = self.api.repair_update_pipeline(stale)
    self.assertEqual(refusal["status_code"], 409, refusal)
    self.assertEqual(refusal["error"]["code"], "REPLACEMENT_REVIEW_STALE")
    self.assertEqual(refusal["non_admission"]["request_id"], stale["request_id"])
    self.assertEqual(refusal["non_admission"]["request_hash"], stale["EE_HASH"])
    self.assertTrue(any(key[0] == REPLACEMENT_REFUSALS_HKEY for key in self.replay.state.public))
    # Lookup after a lost reply gets the same proof. Another escrow and another request ID do not.
    lookup = dict(job_id=31, request_id=stale["request_id"], kind="update", replacement_coordinator="oracle")
    self.assertEqual(self.api.get_deployment_status(lookup)["non_admission"], refusal["non_admission"])
    self.assertNotIn("non_admission", self.api.get_deployment_status(dict(lookup, request_id="other")))
    with patch.object(self.api, "deeploy_get_auth_result", return_value={"escrow_owner": "another-csp"}):
      self.assertNotIn("non_admission", self.api.get_deployment_status(lookup))
    # Even when the previously refused proposal is current again, the exact retry cannot enter custody.
    monitor = self.replay.c
    # Model a coordinator restart before its CStore replica reached disk.
    for key in list(self.replay.state.public):
      if key[0] == REPLACEMENT_REFUSALS_HKEY:
        del self.replay.state.public[key]
    with patch.object(monitor, "_stateless_replacement_proposal",
                      return_value=(stale["repair"]["proposal"], self.replay.stored)):
      self.assertEqual(self.api.repair_update_pipeline(stale)["non_admission"], refusal["non_admission"])
      self.assertEqual(set(monitor._operation_records()), {self.replay.oid})
    request["request_id"] += "-new"
    self.replay.epoch = self.replay.job["lastExecutionEpoch"]  # The last execution epoch is already unpaid.
    preview = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(preview["status"], "blocked")
    self.assertIn("no paid execution epochs", preview["reason"])
    self.assertIn("no paid execution epochs", self.api.repair_update_pipeline(request)["error"]["message"])
    self.assertEqual(self.replay.c.commands, [])

  def test_stateless_preview_declines_cross_network_and_ambiguous_component_ids(self):
    self.replacement_request()
    wrong = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True, network="other"))
    self.assertIn("name this network", wrong["reason"])
    coordinator = self.replay.c
    first, second = copy.deepcopy(self.replay.stored), copy.deepcopy(self.replay.stored)
    lifecycle.worker(second)["INSTANCE_ID"] = "different-slot"
    plan_cid = coordinator.r1fs.add_json({"configs": {"oldA": first, "oldB": second}})
    self.replay.state.public["DEEPLOY_DEPLOYED_JOBS", "31"] = {
      "pipeline_cid": self.replay.cid, "plan_cid": plan_cid,
    }
    preview = self.api.get_job_repair_preview(dict(self.read, replace_stateless=True))
    self.assertEqual(preview["status"], "blocked")
    self.assertIn("different component IDs", preview["reason"])
    self.assertEqual(coordinator.commands, [])

  def test_replacement_grant_denies_expired_job_and_observes_extension(self):
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    self.assertEqual(accepted["status_code"], 202, accepted)
    vault = self.replay.dauth
    reference = accepted["operation_id"] + ":deploy"
    self.replay.epoch = self.replay.job["lastExecutionEpoch"]
    with self.assertRaisesRegex(ValueError, "no paid execution epochs"):
      vault._load_revision_runner_secret_bundle("31", reference, "newA")
    self.replay.job["lastExecutionEpoch"] += 2
    bundle = vault._load_revision_runner_secret_bundle("31", reference, "newA")
    self.assertEqual(bundle["revision"], reference)
    self.assertNotIn("replacement_owner", bundle)

  def test_published_replacement_grant_survives_a_capacity_purchase(self):
    coordinator, state = self.replay.c, self.replay.state
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    child = coordinator._operation_records()[accepted["operation_id"]]
    reference = child["operation_id"] + ":deploy"
    self.replay.job["numberOfNodesRequested"] += 1
    with self.assertRaisesRegex(ValueError, "no longer has its paid placement"):
      self.replay.dauth._load_revision_runner_secret_bundle("31", reference, child["nodes"][0])
    self.replay.job["numberOfNodesRequested"] -= 1
    coordinator._advance_deployment_operation(child)
    report(state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    coordinator._advance_deployment_operation(child)
    self.assertEqual(child["outcome"], "succeeded")
    cid = coordinator._get_pipeline_from_cstore(31)
    self.replay.job["numberOfNodesRequested"] += 1
    for node in child["nodes"]:
      bundle = self.replay.dauth._load_revision_runner_secret_bundle("31", reference, node)
      self.assertEqual(bundle["revision"], reference)
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), cid)
    with self.assertRaisesRegex(ValueError, "not authorized"):
      self.replay.dauth._load_revision_runner_secret_bundle("31", reference, "extra")

  def test_first_signed_prewrite_refusal_starts_cleanup_when_payment_expires(self):
    coordinator, state = self.replay.c, self.replay.state
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    save = coordinator._save_pipeline_to_r1fs

    def expire_during_upload(*args, **kwargs):
      cid = save(*args, **kwargs)
      self.replay.epoch = self.replay.job["lastExecutionEpoch"]
      return cid

    with patch.object(coordinator, "_save_pipeline_to_r1fs", side_effect=expire_during_upload):
      coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    self.assertNotIn(("DAUTH_JOB_SECRETS", "31"), state.secrets)
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)

  def test_stateless_replacement_rechecks_target_license_after_acceptance(self):
    request = self.replacement_request()
    coordinator, vault = self.replay.c, self.replay.dauth
    accepted = self.api.repair_update_pipeline(request)
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    self.assertEqual(child["replacement_licenses"]["newA"], [1, "license-owner"])
    # A valid registration at the same node address can now belong to another license owner.
    for plugin in (coordinator, vault):
      read = plugin.bc.get_node_license_info
      plugin.bc.get_node_license_info = lambda read=read, **kwargs: dict(read(**kwargs), owner="new-license-owner")
    with self.assertRaisesRegex(ValueError, "no longer owns"):
      vault._load_revision_runner_secret_bundle("31", child["operation_id"] + ":deploy", "newA")
    coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    self.assertEqual(child["error"]["code"], "REPLACEMENT_PLACEMENT_CHANGED")
    self.assertEqual(coordinator.commands, [])

  def test_stateless_replacement_checks_license_again_before_publication(self):
    request = self.replacement_request()
    coordinator, vault = self.replay.c, self.replay.dauth
    accepted = self.api.repair_update_pipeline(request)
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(self.replay.state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "finalizing")
    read = vault.bc.get_node_license_info
    vault.bc.get_node_license_info = lambda **kwargs: dict(read(**kwargs), owner="new-license-owner")
    coordinator._advance_deployment_operation(child)  # Only the custodian observes the transfer at this boundary.
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)

  def test_capacity_purchase_during_upload_cleans_up_after_definite_first_refusal(self):
    coordinator, state = self.replay.c, self.replay.state
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    upload = coordinator._save_pipeline_to_r1fs

    def purchase_during_upload(*args, **kwargs):
      cid = upload(*args, **kwargs)
      self.replay.job["numberOfNodesRequested"] += 1
      return cid

    with patch.object(coordinator, "_save_pipeline_to_r1fs", side_effect=purchase_during_upload):
      coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    self.assertNotIn(("DAUTH_JOB_SECRETS", "31"), state.secrets)
    report(state, child, "deploy", "stopped")
    coordinator._advance_deployment_operation(child)
    parent = coordinator._operation_records()[self.replay.oid]
    coordinator._advance_serialized_operation(parent)
    self.assertEqual((deployment_operation_phase(child), child["outcome"]), ("completed", "failed"))
    self.assertNotEqual(coordinator._operation_records()[self.replay.oid]["phase"], "holding_for_repair")
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)

  def test_custodian_chain_failure_is_not_a_definitive_refusal(self):
    coordinator, vault = self.replay.c, self.replay.dauth
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(self.replay.state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    with patch.object(vault.bc, "get_job_details", side_effect=ConnectionError("chain temporarily unavailable")):
      with self.assertRaises(ConnectionError):  # This fixture calls dAuth in-process, without its HTTP error wrapper.
        coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "finalizing")
    self.assertTrue(child["replacement_publication_started"])
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)

  def test_failed_pipeline_upload_does_not_create_publication_intent(self):
    coordinator = self.replay.c
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(self.replay.state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "finalizing")
    with patch.object(coordinator, "_save_pipeline_to_r1fs", return_value=None):
      with self.assertRaisesRegex(RuntimeError, "metadata persistence"):
        coordinator._advance_deployment_operation(child)
    child = coordinator._operation_records()[accepted["operation_id"]]
    self.assertNotIn("replacement_publication_started", child)
    self.replay.epoch = self.replay.job["lastExecutionEpoch"]
    coordinator._advance_deployment_operation(child)
    self.assertEqual(deployment_operation_phase(child), "stopping_failed_rollout")
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)

  def test_replacement_resumes_exact_partial_custody_write_after_expiry(self):
    coordinator, state = self.replay.c, self.replay.state
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    state.fail_write = lambda hkey, key: "before" if hkey == "DEEPLOY_DEPLOYED_JOBS" else None
    with self.assertRaises(RuntimeError):
      coordinator._advance_deployment_operation(child)
    child = coordinator._operation_records()[accepted["operation_id"]]
    intent = child["replacement_publication"]["pipeline_cid"]
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)
    self.assertEqual(state.secrets["DAUTH_JOB_SECRETS", "31"]["pipeline_cid"], intent)
    self.replay.epoch = self.replay.job["lastExecutionEpoch"]
    state.fail_write = None
    coordinator._advance_deployment_operation(child)
    self.assertEqual(child["outcome"], "succeeded")
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), intent)
    self.assertTrue(all(cfg["DEEPLOY_OPERATION"]["action"] != "stop" for _, cfg in coordinator.commands))

  def test_unconfirmed_custody_send_cannot_start_publication_after_expiry(self):
    coordinator, state = self.replay.c, self.replay.state
    accepted = self.api.repair_update_pipeline(self.replacement_request())
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    coordinator._advance_deployment_operation(child)
    report(state, child, "deploy", "ready")
    coordinator._advance_deployment_operation(child)
    with patch.object(coordinator, "_deployment_secret_request", side_effect=RuntimeError("fixture lost call")):
      with self.assertRaisesRegex(RuntimeError, "lost call"):
        coordinator._advance_deployment_operation(child)
    child = coordinator._operation_records()[accepted["operation_id"]]
    intent = child["replacement_publication"]["pipeline_cid"]
    self.replay.epoch = self.replay.job["lastExecutionEpoch"]
    with self.assertRaisesRegex(RuntimeError, "verify replacement publication"):
      coordinator._advance_deployment_operation(child)
    self.assertEqual((deployment_operation_phase(child), child["recovery"]), ("finalizing", "blocked"))
    self.assertNotIn(("DAUTH_JOB_SECRETS", "31"), state.secrets)
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), self.replay.cid)
    self.replay.job["lastExecutionEpoch"] += 2
    coordinator._advance_deployment_operation(child)
    self.assertEqual(child["outcome"], "succeeded")
    self.assertEqual(coordinator._get_pipeline_from_cstore(31), intent)

  def test_stateless_replacement_cleans_up_only_durably_dispatched_targets(self):
    request = self.replacement_request()
    coordinator, state = self.replay.c, self.replay.state
    accepted = self.api.repair_update_pipeline(request)
    self.assertEqual(accepted["status_code"], 202, accepted)
    child = coordinator._operation_records()[accepted["operation_id"]]
    send = coordinator.cmdapi_start_pipeline

    def interrupted_send(**command):
      send(**command)
      raise RuntimeError("The first command acknowledgement was lost")

    coordinator.cmdapi_start_pipeline = interrupted_send
    with self.assertRaisesRegex(RuntimeError, "acknowledgement was lost"):
      coordinator._advance_deployment_operation(child)
    child = coordinator._operation_records()[accepted["operation_id"]]
    first = coordinator.commands[0][0]
    self.assertEqual(child["dispatched_nodes"], [first])
    state.now = child["deadline"] + 1
    coordinator.cmdapi_start_pipeline = send
    coordinator._advance_deployment_operation(child)
    coordinator._advance_deployment_operation(child)
    self.assertEqual([(node, cfg["DEEPLOY_OPERATION"]["action"]) for node, cfg in coordinator.commands],
                     [(first, "start_stateless_replacement_v1"), (first, "stop")])

  def test_ordinary_endpoint_and_wrong_receiver_refuse_before_custody_or_inspection(self):
    request = self.reviewed_update()
    refused = self.api.update_pipeline(copy.deepcopy(request))
    self.assertEqual(refused["status_code"], 400, refused)
    self.assertEqual(refused["error"]["code"], "INVALID_DEPLOYMENT_REQUEST")
    self.api.bc = SimpleNamespace(address="other", get_eth_oracles=lambda: ["0xoracle"],
                                  node_address_to_eth_address=lambda address: "0x" + address)
    self.api._operation_records = lambda **kwargs: {}  # Without a verified parent this receiver cannot forward.
    self.assertEqual(self.api.get_job_repair_preview(self.read)["status"], "blocked")
    wrong = self.api.repair_update_pipeline(copy.deepcopy(request))
    self.assertEqual(wrong["status_code"], 503, wrong)
    self.assertEqual(wrong["error"]["code"], "ADMISSION_UNAVAILABLE")
    self.assertEqual(set(self.replay.c._operation_records()), {self.replay.oid})
    self.replay.http.assert_not_called()
    self.assertEqual(self.replay.c.commands, [])

  def test_repair_preview_signature_binds_job_and_coordinator(self):
    self.api.bc.eth_verify_text_signature = lambda **kwargs: "owner"  # Isolate signature recovery from v3 payload validation.
    verify = self.api._DeeployMixin__verify_signature_v3
    self.api.deeploy_verify_and_get_inputs = lambda request, request_type: (
      verify(request, request_type), make_inputs(**request)
    )
    valid = dict(self.read, EE_HASH=self.api._deeploy_payload_hash(self.read))
    self.assertEqual(self.api.get_job_repair_preview(valid)["status"], "reviewable")
    for changes in (dict(job_id=32), dict(coordinator="other")):
      blocked = self.api.get_job_repair_preview(dict(valid, **changes))
      self.assertEqual(blocked["status"], "blocked")
      self.assertIn("Invalid payload hash", blocked["reason"])
    unsigned = {key: value for key, value in valid.items() if key != "EE_HASH"}
    self.assertEqual(self.api.get_job_repair_preview(unsigned)["status"], "blocked")
    self.assertEqual(self.replay.c.commands, [])

  def test_forwarded_preview_keeps_the_envelope_and_only_accepts_its_coordinators_reply(self):
    self.api.const = self.api.ct
    self.api.bc = SimpleNamespace(address="ingress", get_eth_oracles=lambda: ["0xoracle", "0xother"],
                                  node_address_to_eth_address=lambda address: "0x" + address,
                                  verify=lambda payload, **kw: SimpleNamespace(valid=True))
    self.api._repair_relay_pending = {}
    self.api.create_postponed_request = PostponedRequest
    sent = []
    self.api.send_encrypted_payload = lambda node_addr, **message: sent.append((node_addr, message))
    self.api.receive_and_decrypt_payload = lambda payload: payload  # This test isolates reply correlation.

    response = self.api.get_job_repair_preview(self.read)
    self.assertIsInstance(response, PostponedRequest)
    destination, message = sent.pop()
    relay = message[_RELAY_KEY]
    self.assertEqual((destination, relay["request"]), ("oracle", self.read))
    reply = {"id": relay["id"], "method": "reply", "result": {"status": "reviewable"}}

    self.api._handle_job_repair_peer({"EE_SENDER": "other", _RELAY_KEY: reply})
    self.assertIsInstance(response.get_solver_method()(**response.get_method_kwargs()), PostponedRequest)
    self.api._handle_job_repair_peer({"EE_SENDER": "oracle", _RELAY_KEY: reply})
    self.assertEqual(response.get_solver_method()(**response.get_method_kwargs()), reply["result"])
    self.assertEqual(self.api._repair_relay_pending, {})

  def test_relay_processing_checks_the_registry_once_and_bounds_a_batch(self):
    self.api.const = self.api.ct
    fields = self.api.const.PAYLOAD_DATA
    registry_reads = []
    inspected = []
    def read_registry():
      registry_reads.append(True)
      return ["0xOracle"]
    self.api.bc = SimpleNamespace(address="receiver", get_eth_oracles=read_registry,
                                  node_address_to_eth_address=lambda address: "0x" + address,
                                  verify=lambda payload, **kwargs: SimpleNamespace(valid=payload["trusted_fixture"]))
    frame = {
      fields.EE_IS_ENCRYPTED: True,
      fields.EE_PAYLOAD_PATH: ["peer", "admin", "DEEPLOY_MANAGER_API", "instance"],
      fields.EE_DESTINATION: "receiver",
      fields.EE_ENCRYPTED_DATA: "fixture",
      fields.EE_SENDER: "oracle",
      "trusted_fixture": True,
    }
    later = dict(frame, sequence="next tick")
    rejected = dict(frame, trusted_fixture=False)
    batches = iter([[rejected, *[frame] * 32, later], []])
    self.api.dataapi_struct_datas = lambda **kwargs: next(batches)
    self.api._handle_job_repair_peer = lambda payload, **kwargs: inspected.append(payload)

    self.api._process_job_repair_relay()
    self.assertEqual(registry_reads, [True])
    self.assertEqual(inspected, [frame] * 32)
    self.api._process_job_repair_relay()
    self.assertEqual(registry_reads, [True, True])
    self.assertEqual(inspected[-1], later)
    self.assertEqual(self.api._repair_relay_backlog, [])

  def _use_wallet_verification(self, escrow_details):
    # Keep production v3 verification and nonce/escrow authorization with fixture chain responses.
    check_time = 1795096800
    self.api.time = lambda: check_time
    self.api.time_to_str = str
    self.api.NestedDotDict = NestedDotDict
    del self.api.deeploy_verify_and_get_inputs, self.api.deeploy_get_auth_result
    self.api.bc.is_valid_eth_address = Web3.is_address
    self.api.bc.get_user_escrow_details = escrow_details
    self.api.bc.eth_verify_text_signature = lambda text, signature, **kwargs: Account.recover_message(
      encode_defunct(text=text), signature=signature)
    return check_time

  def _sign_request(self, account, request_type, payload):
    # Sign the same payload and endpoint domain as the dApp with a disposable wallet.
    digest = self.api._deeploy_payload_hash(payload)
    message = self.api._deeploy_wrapper_message(request_type, payload, digest)
    signature = account.sign_message(encode_defunct(text=message)).signature.to_0x_hex()
    return dict(payload, EE_HASH=digest, EE_ETH_SIGN=signature, EE_ETH_SENDER=account.address)

  def test_signed_ordinary_edits_and_scale_up_require_the_delegated_edit_permission(self):
    owner, editor, creator = (Account.create() for _ in range(3))  # All three wallets resolve to the same active escrow.
    masks = {owner.address: 0, editor.address: 1 << 2, creator.address: 1}
    now = self._use_wallet_verification(lambda address: dict(
      isActive=True, escrowOwner=owner.address, escrowAddress="escrow", permissions=masks[address],
    ))
    payload = dict(job_id=31, expected_revision=1, request_id="permission-review", nonce=hex(now * 1000 - 1))
    for domain, endpoint in (("update pipeline", self.api.update_pipeline),
                             ("scale up workers", self.api.scale_up_job_workers)):
      with self.subTest(domain=domain):
        forbidden = self._sign_request(creator, domain, payload)
        refused = endpoint(forbidden)  # Reject before validating or writing any placement.
        self.assertEqual(refused["status_code"], 400)
        self.assertIn("lacks permission", refused["error"]["message"])
        for wallet in (owner, editor):
          request = self._sign_request(wallet, domain, payload)
          sender, inputs = self.api.deeploy_verify_and_get_inputs(request, request_type=domain)
          self.assertEqual((sender, inputs.wallet_escrow_owner), (wallet.address, owner.address))
    self.replay.http.assert_not_called()
    self.assertFalse(self.replay.c.commands)

  def test_force_edit_requires_its_wallet_domain_and_active_editor_permission(self):
    """Verify role, wallet intent and exact-retry behavior at public admission.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Uses disposable signed requests and the existing verified custody fixture.

    Examples
    --------
    >>> self.test_force_edit_requires_its_wallet_domain_and_active_editor_permission()  # doctest: +SKIP
    """
    request = self.replacement_request()
    membership = dict(isActive=True, escrowOwner="owner", escrowAddress="escrow", permissions=4)
    now = self._use_wallet_verification(lambda address: membership)
    wallet = Account.create()
    nonce = hex(now * 1000 - 1)
    preview = self._sign_request(wallet, "get job repair preview", dict(
      job_id=31, nonce=nonce, network=self.api.evm_network, replace_stateless=True, replacement_mode="force_edit_v1",
    ))
    reviewed = self.api.get_job_repair_preview(preview)
    self.assertEqual((reviewed["status"], reviewed["proposal"]["mode"]), ("reviewable", "force_edit_v1"), reviewed)
    payload = {key: value for key, value in request.items() if not key.startswith("EE_")}
    payload["nonce"] = nonce
    payload["repair"] = dict(force_edit=True, accept_unconfirmed_stop=True, accept_data_loss=True, proposal=reviewed["proposal"])
    payload["plugins"][0]["VOLUMES"] = {"./saved": "/data"}
    update = self._sign_request(wallet, "force edit pipeline", payload)
    legacy = self._sign_request(wallet, "repair update pipeline", payload)
    self.assertEqual(self.api.repair_update_pipeline(legacy)["status_code"], 400)
    membership["permissions"] = 1  # Other escrow privileges do not permit editing a job.
    blocked = self.api.get_job_repair_preview(preview)
    self.assertEqual((blocked["status"], blocked["replacement_mode"]), ("blocked", "force_edit_v1"))
    self.assertIn("permission", self.api.repair_update_pipeline(update)["error"]["message"])
    self.replay.http.assert_not_called()
    membership["permissions"] = 4
    result = self.api.repair_update_pipeline(copy.deepcopy(update))
    self.assertEqual(result["status_code"], 202, result)
    admitted = self.replay.c._operation_records()[result["operation_id"]]
    self.assertEqual(admitted["replacement_mode"], "force_edit_v1")
    self.assertEqual(self.replay.c._operation_metadata(admitted, "deploy", "start")["action"], "start_force_edit_v1")
    self.assertEqual(self.api.repair_update_pipeline(update)["operation_id"], result["operation_id"])

  def test_delegate_can_preview_and_submit_with_escrow_scoped_retry(self):
    delegate = Account.create()
    request = self.reviewed_update()
    # Use the coordinator's existing paid-job owner fixture and an active delegate with no secret-reveal permission.
    membership = dict(isActive=True, escrowOwner="owner", escrowAddress="escrow", permissions=4)
    check_time = self._use_wallet_verification(lambda address: membership)
    nonce = hex(check_time * 1000 - 1)
    preview = self._sign_request(delegate, "get job repair preview", dict(job_id=31, coordinator="oracle", nonce=nonce))
    result = self.api.get_job_repair_preview(preview)
    self.assertEqual((result["status"], result.get("proposal")), ("reviewable", request["repair"]["proposal"]), result)

    payload = {key: value for key, value in request.items() if key not in ("EE_HASH", "EE_ETH_SIGN", "EE_ETH_SENDER")}
    update = self._sign_request(delegate, "repair update pipeline", dict(payload, nonce=nonce))
    # A preview does not authorize submission after the delegate leaves or switches escrow.
    for status, owner in ((False, "owner"), (True, "unrelated-owner")):
      membership.update(isActive=status, escrowOwner=owner)
      blocked = self.api.get_job_repair_preview(preview)
      self.assertEqual(blocked["status"], "blocked")
      self.assertIn("does not belong" if status else "no active escrow", blocked["reason"])
      self.assertNotEqual(self.api.repair_update_pipeline(copy.deepcopy(update))["status_code"], 202)
      self.assertEqual(set(self.replay.c._operation_records()), {self.replay.oid})
      self.replay.http.assert_not_called()
      self.assertEqual(self.replay.c.commands, [])
    membership.update(isActive=True, escrowOwner="owner", permissions=1 << 4)
    blocked = self.api.get_job_repair_preview(preview)
    self.assertIn("lacks permission to edit", blocked["reason"])
    self.assertIn("lacks permission to edit", self.api.repair_update_pipeline(copy.deepcopy(update))["error"]["message"])
    self.replay.http.assert_not_called()
    membership["permissions"] = 1 << 2

    accepted = self.api.repair_update_pipeline(copy.deepcopy(update))
    self.assertEqual((accepted["status_code"], accepted["status"]), (202, "accepted"), accepted)
    child = self.replay.c._operation_records()[accepted["operation_id"]]
    self.assertEqual(child["owner"], "owner")  # Custody and job ownership remain scoped to the escrow.
    inspections = list(self.replay.c.commands)
    retry = self.api.repair_update_pipeline(copy.deepcopy(update))
    self.assertEqual((retry["status_code"], retry.get("operation_id")), (202, accepted["operation_id"]), retry)
    self.assertEqual(self.replay.c.commands, inspections)
    self.assertTrue(self.replay.http.called)
    membership["isActive"] = False
    # A previous successful submission still requires current escrow access on a signed retry.
    revoked = self.api.repair_update_pipeline(copy.deepcopy(update))
    self.assertIn("no active escrow", revoked["error"]["message"])
    self.assertEqual(self.replay.c.commands, inspections)

  def test_dapp_preview_payload_passes_real_wallet_authorization_and_nonce_validation(self):
    account = Account.create()
    check_time = self._use_wallet_verification(
      lambda address: dict(isActive=True, escrowOwner=address, escrowAddress=address),
    )
    self.api._assess_job_repair = lambda job_id, owner, coordinator: (
      {"job_id": job_id, "coordinator": coordinator, "owner": owner},
    )

    def sign(payload):
      return self._sign_request(account, "get job repair preview", payload)

    # EditJobPage signs exactly these three fields.
    payload = dict(job_id=31, coordinator="oracle", nonce=hex(check_time * 1000 - 1))
    request = sign(payload)
    result = self.api.get_job_repair_preview(request)
    self.assertEqual(result, {"status": "reviewable", "proposal": {
      "job_id": 31, "coordinator": "oracle", "owner": account.address,
    }})
    missing = self.api.get_job_repair_preview(sign({"job_id": 31, "coordinator": "oracle"}))
    self.assertIn("nonce is required", missing["reason"])
    stale = sign(dict(payload, nonce=hex((check_time - 12 * 3600 - 1) * 1000)))
    self.assertIn("expired", self.api.get_job_repair_preview(stale)["reason"])
    tampered = dict(request, nonce=hex(check_time * 1000 - 2))
    self.assertIn("Invalid payload hash", self.api.get_job_repair_preview(tampered)["reason"])
    self.assertEqual(self.replay.c.commands, [])
