"""RM-221: a finished job whose end attestation failed keeps its results and can retry the attestation."""
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.models import CStoreJobFinalized, JobArchive, PassReport
from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied

from . import test_api as api_fixtures

ARCHIVE = {
  "archive_version": 1, "job_id": "retry-job", "job_config": {}, "timeline": [], "ui_aggregate": {},
  "duration": 0, "date_created": 0, "date_completed": 0,
  "passes": [{"pass_nr": 1, "date_started": 1, "date_completed": 2, "risk_score": 50,
              "aggregated_report_cid": "QmAggregate",
              "worker_reports": {"node-a": {"node_ip": "192.0.2.1"}, "node-b": {"node_ip": "192.0.2.2"}},
              "findings": [{"finding_id": "f-1", "title": "Issue"}]}],
}


def _stub(**fields):
  case = api_fixtures.TestPhase5Endpoints()
  stub = {**case._build_finalized_stub("retry-job"), "scan_type": "network", "risk_score": 50,
          "attestation_status": "failed", "attestation_failure_reason": "account_changed", **fields}
  return case, stub


def _plugin(case, stub, archive=ARCHIVE):
  Plugin = case._get_plugin_class()
  plugin = case._build_plugin({"retry-job": stub})
  plugin.r1fs.get_json.return_value = archive
  actor = case._read_actor(plugin)
  plugin._write_job_record = MagicMock(side_effect=lambda job_id, value, **kwargs: value)
  plugin._submit_redmesh_test_attestation = MagicMock(return_value={"tx_hash": "0xretry"})
  plugin._attestation_get_tenant_private_key = MagicMock(return_value="key")
  plugin.get_attestation_status = MagicMock(return_value={"state": "enabled"})  # RM-295: a usable registry
  plugin._execution_service().execution_basis_end_reason.return_value = None  # engagement and contract valid
  return Plugin, plugin, actor


def _retry(Plugin, plugin, actor, case):
  return Plugin.retry_job_attestation(plugin, job_id="retry-job", request_actor=actor, tenant_id=case._tenant_id)


def test_retry_submits_the_end_attestation_from_the_archive_without_rescanning():
  case, stub = _stub(worker_count=3)  # three workers assigned, two reported in the last pass
  Plugin, plugin, actor = _plugin(case, stub)
  def emit(owner, job_specs, **kwargs):
    job_specs["soc_event_status"] = {"attestation": "delivered"}  # what the real hook records on the job
  with patch("extensions.business.cybersec.red_mesh.services.event_hooks.emit_attestation_status_event",
             side_effect=emit) as soc:
    result = _retry(Plugin, plugin, actor, case)
  assert result == {"success": True, "attestation_status": "submitted", "tx_hash": "0xretry"}
  args, kwargs = plugin._submit_redmesh_test_attestation.call_args
  assert (len(args[2]), kwargs["vulnerability_score"], kwargs["report_cid"], kwargs["node_ips"]) == (
    3, 50, "QmAggregate", ["192.0.2.1", "192.0.2.2"])
  assert soc.call_args.kwargs == {"state": "submitted", "network": plugin.REDMESH_ATTESTATION_NETWORK,
                                  "tx_hash": "0xretry"}
  claim, settle = (call.args[1] for call in plugin._write_job_record.call_args_list)
  assert claim["attestation_status"] == "submitting" and not claim.get("attestation_failure_reason")
  assert settle["soc_event_status"] == {"attestation": "delivered"}  # emitted before the settle write, so persisted
  assert settle["attestation_status"] == "submitted" and settle["redmesh_test_attestation"] == {
    "tx_hash": "0xretry", "network": plugin.REDMESH_ATTESTATION_NETWORK}
  assert plugin._log_audit_event.call_args.args[1]["outcome"] == "submitted"
  assert not plugin.scan_jobs.mock_calls  # nothing was rescanned or restarted


def test_the_retry_hands_the_archives_start_attestation_to_the_end_attestation():
  """RM-295: the finalized stub holds no start attestation; without the archive's one the end would name a new execution."""
  case, stub = _stub()
  start = {"tx_hash": "0xstart", "commitments": {"executionIdHash": "0x" + "11" * 32},
           "commitment_plaintext": {"execution_salt": "0x" + "22" * 32}}
  Plugin, plugin, actor = _plugin(case, stub, archive={**ARCHIVE, "start_attestation": start})
  assert _retry(Plugin, plugin, actor, case)["success"] is True
  assert plugin._submit_redmesh_test_attestation.call_args.args[1]["redmesh_job_start_attestation"] == start


def test_a_conflicting_anchor_settles_failed_with_its_reason_and_keeps_the_event():
  case, stub = _stub()
  Plugin, plugin, actor = _plugin(case, stub)
  conflict = {"function": "testCompleted", "tx_hash": "0xother", "event": {}}

  def conflicted(job_id, specs, *args, **kwargs):
    specs["redmesh_attestation_conflict"] = conflict
    return None
  plugin._submit_redmesh_test_attestation = MagicMock(side_effect=conflicted)
  result = _retry(Plugin, plugin, actor, case)
  assert (result["success"], result["attestation_failure_reason"]) == (False, "anchor_mismatch")
  settle = plugin._write_job_record.call_args_list[-1].args[1]
  assert settle["redmesh_attestation_conflict"] == conflict


def test_a_failed_retry_settles_back_to_failed_with_its_reason():
  case, stub = _stub()
  Plugin, plugin, actor = _plugin(case, stub)
  plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
  result = _retry(Plugin, plugin, actor, case)
  assert result == {"success": False, "attestation_status": "failed", "attestation_failure_reason": "submit_failed"}
  assert plugin._write_job_record.call_args.args[1]["attestation_status"] == "failed"


def test_only_a_failed_attestation_can_be_retried():
  for status in ("submitted", "submitting", None):
    case, stub = _stub(attestation_status=status)
    Plugin, plugin, actor = _plugin(case, stub)
    assert _retry(Plugin, plugin, actor, case) == {
      "success": False, "error": "attestation_not_failed", "status_code": 409}
    plugin._submit_redmesh_test_attestation.assert_not_called()
    plugin._write_job_record.assert_not_called()


def test_a_refused_reauthorization_blocks_the_retry_names_the_reason_and_audits_it():
  for error, expected in (("account_changed", "account_changed"), ("", "forbidden")):  # an empty code fails closed
    case, stub = _stub()
    Plugin, plugin, actor = _plugin(case, stub)
    service = MagicMock()
    service.reauthorize_execution.side_effect = AdministrationDenied(409, error)
    plugin._execution_service = lambda: service
    result = _retry(Plugin, plugin, actor, case)
    assert (result["error"], result["attestation_failure_reason"]) == ("execution_denied", expected)
    plugin._submit_redmesh_test_attestation.assert_not_called()
    plugin._write_job_record.assert_not_called()  # not claimed: the record is left alone
    assert plugin._log_audit_event.call_args.args == (
      "attestation_retry", {"job_id": "retry-job", "actor": "reader", "outcome": "denied", "reason": expected})


def test_an_ended_engagement_or_an_unreadable_store_blocks_the_retry():
  from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
  for ended, expected in (("engagement_revoked", "engagement_revoked"), ("engagement_expired", "engagement_expired"),
                          ("contract_invalid", "contract_invalid"),
                          (TenantStoreError("down"), "store_unavailable")):  # owner 2026-11-20: active engagements only
    case, stub = _stub()
    Plugin, plugin, actor = _plugin(case, stub)
    service = plugin._execution_service()
    service.execution_basis_end_reason = MagicMock(side_effect=ended if isinstance(ended, Exception) else None,
                                              return_value=None if isinstance(ended, Exception) else ended)
    plugin._execution_service = lambda: service
    result = _retry(Plugin, plugin, actor, case)
    assert (result["error"], result["attestation_failure_reason"]) == ("execution_denied", expected)
    plugin._submit_redmesh_test_attestation.assert_not_called()
    plugin._write_job_record.assert_not_called()


def test_a_failing_soc_event_still_settles_and_audits_the_submitted_retry():
  case, stub = _stub()
  Plugin, plugin, actor = _plugin(case, stub)
  with patch("extensions.business.cybersec.red_mesh.services.event_hooks.emit_attestation_status_event",
             side_effect=RuntimeError("no export secret")):
    result = _retry(Plugin, plugin, actor, case)
  assert result == {"success": True, "attestation_status": "submitted", "tx_hash": "0xretry"}
  assert plugin._write_job_record.call_args.args[1]["attestation_status"] == "submitted"
  assert plugin._log_audit_event.call_args.args[1]["outcome"] == "submitted"


def test_a_settle_failure_after_a_submit_still_returns_and_audits_the_tx_hash():
  for settle in (None, RuntimeError("cstore down")):  # the settle write is refused, or raises
    case, stub = _stub()
    Plugin, plugin, actor = _plugin(case, stub)
    plugin._write_job_record = MagicMock(side_effect=[stub, settle])  # claim lands, settle fails
    result = _retry(Plugin, plugin, actor, case)
    assert result == {"success": False, "error": "conflict", "status_code": 409, "tx_hash": "0xretry"}
    assert plugin._log_audit_event.call_args.args[1]["outcome"] == "settle_failed"
    assert plugin._log_audit_event.call_args.args[1]["tx_hash"] == "0xretry"


def test_a_model_test_retry_attests_the_stub_worker_count():
  case, stub = _stub(job_type="model_test", scan_type="model_test", worker_count=1)
  Plugin, plugin, actor = _plugin(
    case, stub, archive={"job_id": "retry-job", "ui_aggregate": {"worker_result_cid": "QmWorker"}})
  assert _retry(Plugin, plugin, actor, case)["success"] is True
  args, kwargs = plugin._submit_redmesh_test_attestation.call_args
  assert (len(args[2]), kwargs["report_cid"], kwargs["vulnerability_score"]) == (1, "QmWorker", 0)


def test_a_caller_without_the_operation_or_another_tenants_job_is_refused_before_any_submit():
  from .read_endpoint_fixtures import install_tenant_read_store
  case, stub = _stub()
  Plugin, plugin, actor = _plugin(case, stub)
  weak, tenant = install_tenant_read_store(case, plugin, Plugin, jobs={"retry-job": stub}, role="tenant_user")
  denied = Plugin.retry_job_attestation(plugin, job_id="retry-job", request_actor=weak, tenant_id=tenant)
  assert (denied["success"], denied["status_code"]) == (False, 403)
  foreign = Plugin.retry_job_attestation(
    plugin, job_id="retry-job", request_actor=actor, tenant_id="tn_00000000-0000-4000-8000-000000000000")
  assert foreign["success"] is False and foreign["status_code"] in (403, 404)
  plugin._submit_redmesh_test_attestation.assert_not_called()
  plugin._write_job_record.assert_not_called()


def test_a_lost_claim_submits_nothing():
  case, stub = _stub()
  Plugin, plugin, actor = _plugin(case, stub)
  plugin._write_job_record = MagicMock(return_value=None)
  assert _retry(Plugin, plugin, actor, case)["error"] == "conflict"
  plugin._submit_redmesh_test_attestation.assert_not_called()


def test_a_legacy_attestation_failed_archive_stays_readable():
  case, stub = _stub(job_status="FAILED", failure_class="attestation_failed", attestation_status=None)
  Plugin, plugin, actor = _plugin(case, stub)
  args = dict(job_id="retry-job", request_actor=actor, tenant_id=case._tenant_id)
  archive = Plugin.get_job_archive(plugin, **args)["archive"]
  assert archive["passes"][0]["findings"][0]["finding_id"] == "f-1" and archive["passes"][0]["risk_score"] == 50
  job = Plugin.get_job_data(plugin, **args)["job"]
  assert (job["job_status"], job["failure_class"], job["job_cid"]) == ("FAILED", "attestation_failed", "QmArchiveCID")
  # Not a retry candidate: only a record that carries attestation_status failed can be retried.
  assert _retry(Plugin, plugin, actor, case)["error"] == "attestation_not_failed"


def test_the_attestation_and_narrative_reasons_survive_the_models():
  stub = CStoreJobFinalized.from_dict({
    **_stub()[1], "redmesh_test_attestation": {"tx_hash": "0x1"}, "attestation_status": "submitted"}).to_dict()
  assert (stub["attestation_status"], stub["redmesh_test_attestation"]["tx_hash"]) == ("submitted", "0x1")
  archive = JobArchive.from_dict({**ARCHIVE, "attestation_status": "failed",
                                  "attestation_failure_reason": "identity_mismatch"}).to_dict()
  assert (archive["attestation_status"], archive["attestation_failure_reason"]) == ("failed", "identity_mismatch")
  report = PassReport.from_dict({**ARCHIVE["passes"][0], "llm_failed": True,
                                 "llm_failure_reason": "execution_authority_denied"}).to_dict()
  assert report["llm_failure_reason"] == "execution_authority_denied"


def _real_submit_rig(reason, key):
  """The retry endpoint on a failed stub with the real submit against a fake chain. The job's start proof
  was anchored under KEY; the deployment key is `key` now. Returns (plugin, Plugin, actor, case, host, started)."""
  from types import MethodType
  from extensions.business.cybersec.red_mesh.mixins.attestation import _AttestationMixin
  from . import test_redmesh_registry as chain
  from .test_attestation_outward import bind_attestation

  host = chain.make_host()
  started = chain.start(host)
  case = api_fixtures.TestPhase5Endpoints()
  stub = {**case._build_finalized_stub("jobid123"), "scan_type": "network", "risk_score": 50, "worker_count": 1,
          "attestation_status": "failed", "attestation_failure_reason": reason}
  Plugin = case._get_plugin_class()
  plugin = case._build_plugin({"jobid123": stub})
  plugin.r1fs.get_json.return_value = {
    "archive_version": 1, "job_id": "jobid123", "job_config": {}, "timeline": [], "ui_aggregate": {},
    "duration": 0, "date_created": 0, "date_completed": 0, "start_attestation": started,
    "passes": [{"pass_nr": 1, "date_started": 1, "date_completed": 2, "risk_score": 50,
                "aggregated_report_cid": "QmAggregate", "worker_reports": {}}]}
  plugin.r1fs.get_file.side_effect = chain.fetch_report
  actor = case._read_actor(plugin)
  plugin._write_job_record = MagicMock(side_effect=lambda job_id, value, **kwargs: value)
  plugin._execution_service().execution_basis_end_reason.return_value = None
  bind_attestation(plugin, {"PRIVATE_KEY": key, "REGISTRY_ADDRESS": chain.REGISTRY, "RETRIES": 1}, host.w3)
  plugin._get_job_state_repository = lambda: Plugin._get_job_state_repository(plugin)  # the real repository
  for name, member in vars(_AttestationMixin).items():
    if isinstance(member, staticmethod):
      setattr(plugin, name, member.__func__)
    elif callable(member) and not name.startswith("__") and name != "_attestation_web3":  # the fake chain stays
      setattr(plugin, name, MethodType(member, plugin))
  plugin.eth_address = chain.NODE_ETH
  plugin.bc.eth_address = chain.NODE_ETH
  return plugin, Plugin, actor, case, host, started


def test_the_endpoint_passes_the_archives_start_to_the_real_submit_and_persists_a_conflict():
  """No mocked submit: the real `_submit_redmesh_test_attestation` runs against a fake chain. The key is anchored
  with other commitments under the execution the archive's start proof named. The deployment key was rotated
  since the start, so a retry that dropped the archive's start proof would derive another execution and not
  find that event: the conflict below is only reachable when the endpoint hands the start proof through."""
  from extensions.business.cybersec.red_mesh.services import redmesh_registry as rr
  from . import test_redmesh_registry as chain

  plugin, Plugin, actor, case, host, started = _real_submit_rig("submit_failed", "0x" + "11" * 32)
  other = {"executionIdHash": bytes.fromhex(started["commitments"]["executionIdHash"][2:]),
           "tenantIdHash": rr.tenant_id_hash(case._tenant_id), "reportCommitment": bytes([7]) * 32,
           "vulnerabilityScoreCommitment": bytes([8]) * 32, "testMode": 0, "nodeCount": 1, "nodeAddressHash": bytes(32)}
  host.w3.eth.estimate_error = chain.revert_with("AlreadyAnchored", bytes(32))
  host.w3.eth.anchored_at = 1050
  host.w3.eth.logs = [chain.event_log("TestCompleted", other, tx_hash=bytes.fromhex("dd" * 32))]

  result = Plugin.retry_job_attestation(plugin, job_id="jobid123", request_actor=actor, tenant_id=case._tenant_id)

  assert (result["success"], result["attestation_failure_reason"]) == (False, "anchor_mismatch")
  settle = plugin._write_job_record.call_args_list[-1].args[1]
  assert settle["redmesh_attestation_conflict"]["tx_hash"] == "0x" + "dd" * 32
  assert settle["attestation_status"] == "failed"


def test_a_retry_after_the_rpc_recovers_anchors_the_end_proof_of_a_job_failed_with_rpc_unavailable():
  """The finalization met an RPC error: its attestation is `failed / rpc_unavailable`, which the endpoint
  accepts. With the RPC back, the retry submits the end proof for the execution the start proof named."""
  from . import test_redmesh_registry as chain

  plugin, Plugin, actor, case, host, started = _real_submit_rig("rpc_unavailable", "0x" + "11" * 32)
  result = Plugin.retry_job_attestation(plugin, job_id="jobid123", request_actor=actor, tenant_id=case._tenant_id)

  assert (result["success"], result["attestation_status"]) == (True, "submitted")
  name, args = chain.decoded_call(host.w3.eth.estimates[-1])
  assert (name, "0x" + args[0].hex()) == ("testCompleted", started["commitments"]["executionIdHash"])


def test_the_retry_of_a_v2_job_queues_its_end_entry_and_sends_no_v1_attestation():
  """RM-313: a V2 job (V2 start pointer, chain recording on) retries through the chain service, never V1."""
  v2_pointers = {"test_started": {"seq": 6, "entry_hash": "b" * 64}, "test_ended": {"seq": 7, "entry_hash": "c" * 64}}
  case, stub = _stub(chain_entries=v2_pointers)
  Plugin, plugin, actor = _plugin(case, stub)
  api_fixtures._recording(plugin)
  with patch("extensions.business.cybersec.red_mesh.services.job_chain.retry_end", return_value=(True, None)) as retry_end:
    result = _retry(Plugin, plugin, actor, case)
  assert result == {"success": True, "attestation_status": "submitted"}
  retry_end.assert_called_once()
  plugin._submit_redmesh_test_attestation.assert_not_called()
  settle = plugin._write_job_record.call_args_list[-1].args[1]
  assert settle["attestation_status"] == "submitted" and settle["chain_entries"] == stub["chain_entries"] and "redmesh_test_attestation" not in settle
  with patch("extensions.business.cybersec.red_mesh.services.job_chain.retry_end", return_value=(False, "submit_failed")):
    case, stub = _stub(chain_entries=v2_pointers)
    Plugin, plugin, actor = _plugin(case, stub)
    api_fixtures._recording(plugin)
    failed = _retry(Plugin, plugin, actor, case)
  assert (failed["success"], failed["attestation_failure_reason"]) == (False, "submit_failed")


def test_the_retry_with_recording_off_is_v1_even_for_a_job_that_has_trail_entries():
  """The trail entries exist with recording off, but the chain write of a retry follows the switch: V1 when it is off."""
  case, stub = _stub(chain_entries={"test_ended": {"seq": 7, "entry_hash": "c" * 64}})
  Plugin, plugin, actor = _plugin(case, stub)
  with patch("extensions.business.cybersec.red_mesh.services.job_chain.retry_end") as retry_end:
    result = _retry(Plugin, plugin, actor, case)
  assert result == {"success": True, "attestation_status": "submitted", "tx_hash": "0xretry"}
  retry_end.assert_not_called()


def test_c3_a_v2_job_saved_submitted_whose_chain_row_failed_can_be_retried_and_one_with_no_failed_row_cannot():
  """A chain revert comes after the finalize wrote `submitted`: the job reply shows `failed` from the row, and the retry follows the row."""
  pointers = {"test_started": {"seq": 6, "entry_hash": "b" * 64}, "test_ended": {"seq": 7, "entry_hash": "c" * 64}}
  for state, allowed in (("failed", True), ("recorded", False)):
    case, stub = _stub(attestation_status="submitted", chain_entries=pointers)
    Plugin, plugin, actor = _plugin(case, stub)
    api_fixtures._recording(plugin)
    with patch("extensions.business.cybersec.red_mesh.services.job_chain._row", return_value={"state": state}), \
         patch("extensions.business.cybersec.red_mesh.services.job_chain.retry_end", return_value=(True, None)) as retry_end:
      result = _retry(Plugin, plugin, actor, case)
    assert (result.get("success"), retry_end.called) == (allowed, allowed)
    if not allowed:
      assert result == {"success": False, "error": "attestation_not_failed", "status_code": 409}


def test_codex_edge_trim_a_retry_on_the_other_version_than_the_jobs_start_is_refused_before_anything_is_queued():
  """No V1-to-V2 migration: a V1 start retried with recording on (or a V2 start with it off) is refused, unclaimed, with nothing sent."""
  for start, recording in (({"seq": 6, "entry_hash": "b" * 64, "audit_only": True}, True), (None, True),
                           ({"seq": 6, "entry_hash": "b" * 64}, False)):
    pointers = {"test_ended": {"seq": 7, "entry_hash": "c" * 64, "audit_only": True}, **({"test_started": start} if start else {})}
    case, stub = _stub(chain_entries=pointers)
    Plugin, plugin, actor = _plugin(case, stub)
    if recording:
      api_fixtures._recording(plugin)
    with patch("extensions.business.cybersec.red_mesh.services.chain_service.enqueue") as enqueue:
      result = _retry(Plugin, plugin, actor, case)
    assert (result["error"], result["attestation_failure_reason"]) == ("execution_denied", "recording_mode_changed")
    enqueue.assert_not_called()
    plugin._submit_redmesh_test_attestation.assert_not_called()
    plugin._write_job_record.assert_not_called()
