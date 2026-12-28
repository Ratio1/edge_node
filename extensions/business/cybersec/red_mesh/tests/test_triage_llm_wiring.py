"""Step 4a S6: closed and confirmed findings in the structured LLM input, read from the live host triage."""
import unittest

from extensions.business.cybersec.red_mesh.cve_view import apply_triage
from extensions.business.cybersec.red_mesh.llm_input_builder import build_llm_input
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from .test_execution_binding_models import binding_payload
from .test_triage_cve_view import compute
from .test_cve_view import raw
from .test_triage_store import TENANT_A, TENANT_B

HOST = "192.0.2.10"


class Host:
  cfg_instance_id = "inst"

  def __init__(self, records=None, tenant=TENANT_A):
    binding = {**binding_payload(), "tenant_id": tenant}
    self.record = {"job_id": "j", "execution_binding": binding}
    self.rows = records or {}

  def chainstore_hgetall(self, hkey):
    return dict(self.rows.get(hkey, {}))

  def chainstore_hget(self, hkey, key):
    return self.rows.get(hkey, {}).get(key)

  def P(self, *args, **kwargs):
    pass


def finding(n, severity="HIGH", **kw):
  f = raw(n, severity, **kw)
  f.update(severity=severity, port=80, probe="p", evidence="e", description="apache 1.5 is vulnerable to CVE-2030-%04d. x" % n)
  return f


def payload(host, findings):
  triage = JobStateRepository(host).list_triage_for_record(host.record)
  return build_llm_input(findings=findings, aggregated_report={}, triage=triage).to_dict()


def triage_row(tenant, finding_id, **fields):
  return {f"inst:triage:t:{tenant}": {f"{HOST}\x1f{finding_id}": {
    "job_id": "older", "finding_id": finding_id, "tenant_id": tenant, "host": HOST, **fields}}}


class TestLlmInputReadsHostTriage(unittest.TestCase):
  def findings(self):
    return [finding(1, "CRITICAL", kev=True), finding(2, "HIGH", kev=True)]

  def test_a_closed_cve_is_not_sent_and_is_counted_closed(self):
    open_payload = payload(Host(), self.findings())
    self.assertEqual(open_payload["scan_summary"]["cve_view"]["counts"]["closed"], 0)
    self.assertEqual(len(open_payload["findings"]), 2)
    host = Host(triage_row(TENANT_A, "id0002", status="false_positive"))
    closed = payload(host, self.findings())
    self.assertEqual(closed["scan_summary"]["cve_view"]["counts"]["closed"], 1)
    self.assertEqual(len(closed["findings"]), 1)

  def test_another_tenants_record_on_the_same_host_closes_nothing(self):
    host = Host(triage_row(TENANT_B, "id0002", status="false_positive"))
    self.assertEqual(payload(host, self.findings())["scan_summary"]["cve_view"]["counts"]["closed"], 0)

  def test_a_confirmed_possible_finding_is_listed(self):
    findings = [finding(1, "CRITICAL", kev=True, confidence="tentative", reason="banner_only")]
    self.assertEqual(payload(Host(), findings)["scan_summary"]["cve_view"]["counts"]["possible"], 1)
    host = Host(triage_row(TENANT_A, "id0001", status="open", confirmed=True, confirmed_by="a"))
    confirmed = payload(host, findings)
    counts = confirmed["scan_summary"]["cve_view"]["counts"]
    self.assertEqual((counts["possible"], counts["listed"]), (0, 1))


class TestStructuredInputReadsStampedFindings(unittest.TestCase):
  def test_the_structured_llm_input_drops_a_closed_cve_via_the_stamp_from_the_live_map(self):
    # finalization stamps the live host map on the flat findings (`apply_triage`) for the structured analysis only
    findings = [finding(1, "CRITICAL", kev=True), finding(2, "HIGH", kev=True)]
    triage = {"id0002": {"status": "remediated"}}
    _, flat = compute(findings, triage)
    out = build_llm_input(findings=flat, aggregated_report={}, triage=triage)
    self.assertEqual(out.to_dict()["scan_summary"]["cve_view"]["counts"]["closed"], 1)
    self.assertEqual(len(out.to_dict()["findings"]), 1)

  def test_a_worker_supplied_triage_field_closes_nothing(self):
    # Only the live host map closes a finding: a `triage` field a worker put on its finding is dropped at
    # normalization, and the builder never reads an embedded one.
    findings = [finding(1, "CRITICAL", kev=True), dict(finding(2, "HIGH", kev=True), triage={"status": "false_positive"})]
    _, flat = compute(findings, {})
    self.assertFalse(any("triage" in f for f in flat))
    out = build_llm_input(findings=apply_triage(findings, {}), aggregated_report={})
    self.assertEqual(out.to_dict()["scan_summary"]["cve_view"]["counts"]["closed"], 0)
    self.assertEqual(len(out.to_dict()["findings"]), 2)


if __name__ == "__main__":
  unittest.main()
