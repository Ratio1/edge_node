import json
import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.services.resilience import run_bounded_retry
from extensions.business.cybersec.red_mesh.services.triage import _merge_triage_into_archive_dict

from .conftest import mock_plugin_modules


class TestRegressionScenarios(unittest.TestCase):

  def _get_plugin_class(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def test_archive_retry_after_partial_failure(self):
    """Bounded retry recovers a transient archive verification failure."""
    from .audit_fixtures import AuditOwner, install_audit_store
    host = AuditOwner(_stream_id="namespace", cfg_instance_id="jobs", ee_addr="test-node")
    install_audit_store(host, self._get_plugin_class())
    attempts = {"count": 0}

    def _operation():
      attempts["count"] += 1
      if attempts["count"] < 2:
        return None
      return {"job_id": "job-1"}

    result = run_bounded_retry(
      host,
      "archive_verify",
      3,
      _operation,
      is_success=lambda payload: isinstance(payload, dict) and payload.get("job_id") == "job-1",
    )

    self.assertEqual(result["job_id"], "job-1")
    self.assertEqual(attempts["count"], 2)
    entries = host._audit_store().list()["entries"]
    self.assertEqual([entry["action"] for entry in entries], ["retry_attempt", "retry_recovered"])

  def test_unrecorded_retry_decision_never_stops_the_second_attempt(self):
    # RM-308: a missed audit entry never aborts a bounded retry.
    from .audit_fixtures import AuditOwner, install_audit_store
    from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError
    host = AuditOwner(_stream_id="namespace", cfg_instance_id="jobs", ee_addr="test-node")
    install_audit_store(host, self._get_plugin_class())
    attempts = MagicMock(return_value=None)
    host._audit_store = MagicMock(side_effect=AuditStoreError("fixture failure"))
    self.assertIsNone(run_bounded_retry(host, "archive_verify", 2, attempts))
    self.assertEqual(attempts.call_count, 2)


  def test_failed_recovery_append_does_not_repeat_a_successful_callback(self):
    from .audit_fixtures import AuditOwner, install_audit_store
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
    from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError
    from unittest.mock import patch
    host = AuditOwner(_stream_id="namespace", cfg_instance_id="jobs", ee_addr="test-node")
    install_audit_store(host, self._get_plugin_class())
    callback = MagicMock(side_effect=[False, True, True])
    append = CstoreAuditStore.append
    def fail_recovery(store, body):
      if body["action"] == "retry_recovered":
        raise AuditStoreError("fixture refusal")
      return append(store, body)

    with patch.object(CstoreAuditStore, "append", fail_recovery):
      self.assertIs(run_bounded_retry(host, "fixture", 3, callback), True)  # RM-308: fail-open
    self.assertEqual(callback.call_count, 2)
    self.assertEqual([e["action"] for e in host._audit_store().list()["entries"]], ["retry_attempt"])

  def test_callback_failure_text_stays_out_of_process_memory_and_durable_sinks(self):
    from .audit_fixtures import AuditOwner, install_audit_store
    marker = "fixture-only-private-error"
    host = AuditOwner(_stream_id="namespace", cfg_instance_id="jobs", ee_addr="test-node",
                      P=MagicMock(), _audit_log=[])
    install_audit_store(host, self._get_plugin_class())
    callback = MagicMock(side_effect=RuntimeError(marker))
    self.assertIsNone(run_bounded_retry(host, "fixture", 1, callback))
    entries = host._audit_store().list()["entries"]
    self.assertEqual([entry["action"] for entry in entries], ["retry_exhausted"])
    self.assertNotIn(marker, repr([host.P.call_args_list, host._audit_log, entries]))
    self.assertEqual(host._audit_log[0]["error"], "operation_failed")


  def test_stale_write_conflict_detection_regression(self):
    """Revision mismatch still produces a stale-write audit event."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hget.return_value = {"job_id": "job-1", "job_revision": 5}
    plugin.chainstore_hset = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.P = MagicMock()

    updated = Plugin._write_job_record(plugin, "job-1", {"job_id": "job-1", "job_revision": 3}, context="regression")

    self.assertEqual(updated["job_revision"], 6)
    plugin._log_audit_event.assert_called_once()

  def test_triage_merge_does_not_mutate_archive_source(self):
    """Triage view merging must not rewrite the immutable archive payload."""
    archive = {
      "job_id": "job-1",
      "passes": [{"findings": [{"finding_id": "f-1", "title": "Issue"}]}],
      "ui_aggregate": {"top_findings": [{"finding_id": "f-1", "title": "Issue"}]},
    }
    triage_map = {"f-1": {"status": "accepted_risk"}}

    merged = _merge_triage_into_archive_dict(archive, triage_map)

    self.assertEqual(merged["passes"][0]["findings"][0]["triage"]["status"], "accepted_risk")
    self.assertNotIn("triage", archive["passes"][0]["findings"][0])

  def test_multi_node_completion_order_variance_keeps_archive_query_stable(self):
    """Equivalent job listings should remain stable across completion-order variance."""
    Plugin = self._get_plugin_class()
    jobs = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_pass": 2,
        "run_mode": "SINGLEPASS",
        "launcher": "node-a",
        "launcher_alias": "node-a",
        "target": "example.com",
        "scan_type": "network",
        "target_url": "",
        "task_name": "Test",
        "start_port": 1,
        "end_port": 10,
        "date_created": 1.0,
        "job_config_cid": "QmConfig",
        "workers": {
          "node-a": {"finished": True},
          "node-b": {"finished": True},
        },
        "timeline": [],
        "pass_reports": [{"pass_nr": 1, "report_cid": "Qm1"}, {"pass_nr": 2, "report_cid": "Qm2"}],
      },
    }
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hgetall.return_value = jobs
    plugin._normalize_job_record = MagicMock(side_effect=lambda key, value: (key, value))
    plugin._get_all_network_jobs = lambda: Plugin._get_all_network_jobs(plugin)

    from .read_endpoint_fixtures import install_tenant_read_store
    actor, tenant_id = install_tenant_read_store(self, plugin, Plugin, jobs=jobs)
    first = Plugin.list_network_jobs(plugin, request_actor=actor, tenant_id=tenant_id)
    second = Plugin.list_network_jobs(plugin, request_actor=actor, tenant_id=tenant_id)

    self.assertIn("job-1", first)
    self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
