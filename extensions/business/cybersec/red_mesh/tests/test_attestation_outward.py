"""RM-295 phase 2 fix round 1: launches without a usable registry, and what leaves the node.

A launch that asks for on-chain proof runs with proof disabled when the registry is unusable. A stored
attestation keeps its preimage and salts (verification needs them); no outward representation carries
them. The chain is the fake `w3` of `test_redmesh_registry`."""
import unittest
from types import MethodType
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.mixins.attestation import _AttestationMixin
from extensions.business.cybersec.red_mesh.services import finalization
from extensions.business.cybersec.red_mesh.services.launch_api import announce_launch  # noqa: F401  (import check)

from . import test_api as api_fixtures
from . import test_model_testing as model_fixtures
from .test_redmesh_registry import KEY, REGISTRY, FakeW3

SALT = "0x" + "5a" * 32
PLAINTEXT = {"job_id": "job-1", "tenant_id": "tn_x", "execution_salt": SALT, "report_salt": SALT, "score_salt": SALT}
RECORD = {"tx_hash": "0xabc", "function": "jobStarted", "commitments": {"executionIdHash": "0x" + "11" * 32},
          "commitment_plaintext": PLAINTEXT}


def bind_attestation(owner, cfg, w3=None):
  """The real attestation status and submit methods on a test owner, with the given ATTESTATION config."""
  owner.cfg_attestation = cfg
  owner.bc = MagicMock(spec=["get_evm_network", "_get_web3_vars"])  # the SDK's shape: no top-level registry address
  owner.bc.get_evm_network.return_value = "testnet"
  owner.bc._get_web3_vars.return_value = MagicMock(attestation_registry_address=None)
  owner.REDMESH_ATTESTATION_NETWORK = "base-sepolia"
  owner.P = lambda *args, **kwargs: None
  owner._attestation_web3 = lambda: w3
  for name in ("get_attestation_status", "_attestation_registry_check", "_attestation_shared_registry_address", "_attestation_expected_chain_id",
               "_attestation_ready", "_attestation_get_tenant_private_key",
               "_submit_redmesh_job_start_attestation"):
    setattr(owner, name, MethodType(getattr(_AttestationMixin, name), owner))
  return owner


# The ways a launch can meet an unusable registry, with the status code each one reports.
UNUSABLE = (
  ("missing address", {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": ""}, None, "registry_address_missing"),
  ("invalid address", {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": "0xnope"}, None, "registry_address_invalid"),
  ("proof disabled", {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "PROOF": "disabled"}, None, "proof_disabled"),
  ("failed startup check", {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY}, FakeW3(chain_id=1),
   "registry_check_failed"),
)


class TestLaunchWithoutAUsableRegistry(unittest.TestCase):
  def test_a_scan_launch_asking_for_proof_runs_with_proof_disabled(self):
    case = api_fixtures.TestPhase1ConfigCID()
    for label, cfg, w3, code in UNUSABLE:
      with self.subTest(label):
        plugin = case._build_mock_plugin(job_id="job-no-proof")
        bind_attestation(plugin, cfg, w3)
        result = case._launch_network(plugin, blockchain_attestation_enabled=True)
        self.assertNotIn("error", result)
        job_specs = case._extract_job_specs(plugin, "job-no-proof")
        self.assertFalse(job_specs["blockchain_attestation_enabled"])
        self.assertFalse(job_specs["end_attestation_required"])
        self.assertEqual((job_specs["attestation_status"], job_specs["attestation_failure_reason"]),
                         ("disabled", code))
        self.assertNotIn("redmesh_job_start_attestation", job_specs)

  def test_a_model_test_launch_asking_for_proof_runs_with_proof_disabled(self):
    for label, cfg, w3, code in UNUSABLE:
      with self.subTest(label):
        owner = bind_attestation(model_fixtures._owner(cfg_model_testing={"ENABLED": True}), cfg, w3)
        result = model_fixtures.launch_model_test(
          owner, **model_fixtures._valid_launch_kwargs(), blockchain_attestation_enabled=True,
          execution_context=model_fixtures._context())
        self.assertNotIn("error", result)
        job_specs = result["job_specs"]
        self.assertFalse(job_specs["blockchain_attestation_enabled"])
        self.assertEqual((job_specs["attestation_status"], job_specs["attestation_failure_reason"]),
                         ("disabled", code))

  def test_a_failed_startup_check_by_an_rpc_error_disables_proof_and_refuses_no_launch(self):
    """An RPC exception at startup is `disabled` with its reason, like every other unusable registry."""
    cfg = {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY}

    def down():
      w3 = FakeW3()
      w3.eth.get_code = MagicMock(side_effect=ConnectionError("down"))
      return w3

    case = api_fixtures.TestPhase1ConfigCID()
    plugin = bind_attestation(case._build_mock_plugin(job_id="job-rpc-down"), cfg, down())
    result = case._launch_network(plugin, blockchain_attestation_enabled=True)
    self.assertNotIn("error", result)
    job_specs = case._extract_job_specs(plugin, "job-rpc-down")
    self.assertEqual((job_specs["attestation_status"], job_specs["attestation_failure_reason"]),
                     ("disabled", "rpc_unavailable"))
    owner = bind_attestation(model_fixtures._owner(cfg_model_testing={"ENABLED": True}), cfg, down())
    launched = model_fixtures.launch_model_test(
      owner, **model_fixtures._valid_launch_kwargs(), blockchain_attestation_enabled=True,
      execution_context=model_fixtures._context())
    self.assertNotIn("error", launched)
    self.assertEqual(launched["job_specs"]["attestation_failure_reason"], "rpc_unavailable")

  def test_a_start_conflict_refuses_the_launch_with_the_public_event_on_both_paths(self):
    """`jobStarted` is anchored with other commitments: the refusal says `anchor_mismatch` and carries the
    public event, and a log line names it; no plaintext or salt is in either."""
    evidence = {"function": "jobStarted", "tx_hash": "0x" + "dd" * 32, "event": {"workerSetHash": "0x" + "09" * 32}}

    def conflicted(job_id, job_specs, workers=None):
      job_specs["redmesh_attestation_conflict"] = evidence
      return None

    case = api_fixtures.TestPhase1ConfigCID()
    plugin = case._build_mock_plugin(job_id="job-conflict")
    plugin._submit_redmesh_job_start_attestation = MagicMock(side_effect=lambda **kw: conflicted(**kw))
    plugin.get_attestation_status = MagicMock(return_value={"state": "enabled", "code": "ok"})
    logged = []
    plugin.P = lambda message, **kwargs: logged.append(message)
    scan = case._launch_network(plugin, blockchain_attestation_enabled=True)

    owner = model_fixtures._owner(
      cfg_model_testing={"ENABLED": True}, _submit_redmesh_job_start_attestation=MagicMock(side_effect=conflicted),
      get_attestation_status=MagicMock(return_value={"state": "enabled", "code": "ok"}))
    owner.P = lambda message, **kwargs: logged.append(message)
    model = model_fixtures.launch_model_test(
      owner, **model_fixtures._valid_launch_kwargs(), blockchain_attestation_enabled=True,
      execution_context=model_fixtures._context())
    for label, refusal in (("scan", scan), ("model test", model)):
      self.assertEqual((refusal["error"], refusal["reason"]), ("attestation_failed", "anchor_mismatch"), label)
      self.assertEqual(refusal["conflict"], evidence, label)
      self.assertNotIn("commitment_plaintext", str(refusal), label)
      # The conflict is the cause: the message never reads "attestation status: ok" beside it.
      self.assertIn("anchor_mismatch", refusal["detail"], label)
      self.assertNotIn("attestation status", refusal["detail"], label)
    self.assertEqual(len([m for m in logged if "anchor_mismatch" in m and evidence["tx_hash"] in m]), 2)


class TestNothingOutwardCarriesThePlaintext(unittest.TestCase):
  def _case(self, archive=None):
    case = api_fixtures.TestPhase5Endpoints()
    stub = {**case._build_finalized_stub("out-job"), "redmesh_job_start_attestation": RECORD}
    plugin = case._build_plugin({"out-job": stub})
    plugin.r1fs.get_json.return_value = archive  # before the reader is installed, as the endpoint tests do
    plugin.chainstore_hget.side_effect = lambda hkey, key: None  # no triage rows, as the archive read test does
    actor = case._read_actor(plugin)
    return case, plugin, actor

  def _assert_clean(self, result):
    text = str(result)
    self.assertNotIn("commitment_plaintext", text)
    self.assertNotIn(SALT, text)
    self.assertIn("0xabc", text)  # the public part of the record is still there

  def test_get_job_data(self):
    case, plugin, actor = self._case()
    Plugin = case._get_plugin_class()
    result = Plugin.get_job_data(plugin, job_id="out-job", request_actor=actor, tenant_id=case._tenant_id)
    self._assert_clean(result)

  def test_get_job_archive(self):
    archive = {
      "archive_version": api_fixtures.JOB_ARCHIVE_VERSION, "job_id": "out-job", "job_config": {}, "timeline": [],
      "ui_aggregate": {}, "duration": 0, "date_created": 0, "date_completed": 0, "start_attestation": RECORD,
      "passes": [{"pass_nr": 1, "findings": [{"finding_id": "f-1", "title": "Issue"}],
                  "redmesh_test_attestation": {**RECORD, "function": "testCompleted"}}]}
    case, plugin, actor = self._case(archive)
    result = case._get_plugin_class().get_job_archive(
      plugin, job_id="out-job", request_actor=actor, tenant_id=case._tenant_id)
    self.assertEqual(result["archive"]["start_attestation"]["tx_hash"], "0xabc")
    self._assert_clean(result)
    self.assertEqual(result["archive"]["passes"][0]["redmesh_test_attestation"]["tx_hash"], "0xabc")

  def test_get_report(self):
    case = api_fixtures.TestPhase5Endpoints()
    plugin = case._build_plugin({"out-job": {"job_id": "out-job", "workers": {"node-a": {"report_cid": "QmReportCID"}}}})
    plugin.r1fs.get_json.return_value = {"job_id": "out-job", "redmesh_test_attestation": RECORD}
    result = case._get_plugin_class().get_report(
      plugin, "QmReportCID", "out-job", request_actor=case._read_actor(plugin), tenant_id=case._tenant_id)
    self._assert_clean(result)

  def test_a_scan_launch_response(self):
    """RM-313: the launch sends no V1 start record; the response carries none of its plaintext either."""
    case = api_fixtures.TestPhase1ConfigCID()
    plugin = api_fixtures._recording(case._build_mock_plugin(job_id="job-resp"))
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
         patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now", return_value={"ok": True, "state": "sent"}):
      result = case._launch_network(plugin, blockchain_attestation_enabled=True)
    self.assertNotIn("commitment_plaintext", str(result))
    self.assertNotIn(SALT, str(result))
    self.assertNotIn("redmesh_job_start_attestation", case._extract_job_specs(plugin, "job-resp"))

  def test_a_model_test_launch_response(self):
    owner = model_fixtures._owner(cfg_model_testing={"ENABLED": True}, cfg_attestation=model_fixtures.RECORDING)
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
         patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now", return_value={"ok": True, "state": "sent"}):
      result = model_fixtures.launch_model_test(
        owner, **model_fixtures._valid_launch_kwargs(), blockchain_attestation_enabled=True,
        execution_context=model_fixtures._context())
    self.assertNotIn("commitment_plaintext", str(result))
    self.assertNotIn("redmesh_job_start_attestation", result["job_specs"])

  def test_a_scan_launch_response_with_recording_off(self):
    case = api_fixtures.TestPhase1ConfigCID()
    plugin = case._build_mock_plugin(job_id="job-resp")
    plugin._submit_redmesh_job_start_attestation = MagicMock(return_value=RECORD)
    result = case._launch_network(plugin, blockchain_attestation_enabled=True)
    self._assert_clean(result)
    stored = case._extract_job_specs(plugin, "job-resp")["redmesh_job_start_attestation"]
    self.assertEqual(stored["commitment_plaintext"], PLAINTEXT)  # the stored record keeps what verification needs

  def test_a_model_test_launch_response_with_recording_off(self):
    owner = model_fixtures._owner(
      cfg_model_testing={"ENABLED": True}, _submit_redmesh_job_start_attestation=MagicMock(return_value=RECORD))
    result = model_fixtures.launch_model_test(
      owner, **model_fixtures._valid_launch_kwargs(), blockchain_attestation_enabled=True,
      execution_context=model_fixtures._context())
    self._assert_clean(result)

  def test_the_timeline_events_of_the_launch_and_every_finalization_branch(self):
    """The `public_attestation` sites of `_finish_pass` (the four end states), for a job that carries an old V1 end record."""
    for label, run_mode, stop_scheduled, job_pass in (
        ("single pass", "SINGLEPASS", False, 1), ("soft stop", "CONTINUOUS_MONITORING", True, 2),
        ("pass cap", "CONTINUOUS_MONITORING", False, finalization.MAX_CONTINUOUS_PASSES),
        ("next pass", "CONTINUOUS_MONITORING", False, 1)):
      with self.subTest(label):
        owner = MagicMock()
        owner.REDMESH_ATTESTATION_NETWORK = "base-sepolia"
        owner.cfg_monitor_interval, owner.cfg_monitor_jitter = 60, 0
        owner.time.return_value = 1000.0
        specs = {"job_id": "job-timeline", "job_pass": job_pass, "run_mode": run_mode, "job_status": "FINALIZING"}
        with patch.object(finalization, "_write_job_record"), patch.object(finalization, "_enqueue_misp_auto_push"), \
            patch.object(finalization, "enqueue_misp_auto_push"), patch.object(finalization, "emit_lifecycle_event"):
          finalization._finish_pass(
            owner, "job-timeline", specs, workers={}, job_config={}, abort_state=None,
            redmesh_test_attestation={**RECORD, "function": "testCompleted"}, pass_date_started=1,
            pass_date_completed=2, pass_window_egress_ips=[], pass_window_report_refs={}, stop_scheduled=stop_scheduled)
        metas = [call.kwargs.get("meta") for call in owner._emit_timeline_event.call_args_list]
        submitted = [meta for meta in metas if meta and meta.get("tx_hash") == "0xabc"]
        self.assertEqual(len(submitted), 1, label)
        self.assertNotIn("commitment_plaintext", submitted[0])
        self.assertNotIn(SALT, str(submitted[0]))


class TestAttestationNeedsThePinnedFactory(unittest.TestCase):
  """RM-291 phase 11: a registry the pinned factory does not name receives no attestation."""
  CFG = {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY}

  def _status(self, **patch_kwargs):
    owner = bind_attestation(MagicMock(), dict(self.CFG), FakeW3())
    with patch("extensions.business.cybersec.red_mesh.services.redmesh_registry.check_factory", **patch_kwargs) as check:
      return owner.get_attestation_status(), owner._attestation_ready("job start"), check

  def test_a_factory_that_does_not_name_the_registry_disables_proof(self):
    status, ready, check = self._status(return_value=(False, "registry_not_created_by_factory"))
    self.assertEqual((status["state"], status["code"]), ("disabled", "registry_check_failed"))
    self.assertIn("registry_not_created_by_factory", status["reason"])
    self.assertIsNone(ready)

  def test_a_factory_read_failure_fails_closed(self):
    status, ready, _ = self._status(side_effect=ConnectionError("down"))
    self.assertEqual((status["state"], status["code"]), ("disabled", "rpc_unavailable"))
    self.assertIsNone(ready)

  def test_a_factory_scan_past_its_page_cap_keeps_its_name_in_the_reason(self):
    # RM-291 repair 5: the operator is told to set REGISTRY_DEPLOY_BLOCK, not only that the RPC was unavailable.
    from extensions.business.cybersec.red_mesh.services.redmesh_registry import RegistryError
    status, ready, _ = self._status(side_effect=RegistryError("factory_scan_incomplete", "set ATTESTATION.REGISTRY_DEPLOY_BLOCK"))
    self.assertEqual((status["state"], status["code"]), ("disabled", "rpc_unavailable"))
    self.assertIn("factory_scan_incomplete", status["reason"])
    self.assertIsNone(ready)

  def test_a_valid_factory_leaves_proof_enabled(self):
    status, ready, check = self._status(return_value=(True, "ok"))
    self.assertEqual((status["state"], status["code"]), ("enabled", "ok"))
    self.assertIsNotNone(ready)
    check.assert_called_once()


if __name__ == "__main__":
  unittest.main()
