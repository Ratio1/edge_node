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
from extensions.business.deeploy.deployment_operations import OPERATIONS_HKEY, REPLACEMENT_REFUSALS_HKEY, deployment_operation_phase
from extensions.business.deeploy.repair_relay import _RELAY_KEY
from extensions.business.deeploy.tests import test_update_requests as updates
from extensions.business.deeploy.tests import test_job_repair as lifecycle
from extensions.business.deeploy.tests.lifecycle_custody_support import report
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
    for name in ("_stateless_replacement_proposal", "_prepare_stateless_replacement", "_get_pipeline_from_cstore"):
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
