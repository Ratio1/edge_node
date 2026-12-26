"""A continuous job whose engagement names a contract its tenant row does not hold (a row restored from an older
backup): the next pass is held until the row is back, and a stop still ends the job. The same for a soft stop while
the tenant store cannot be read."""
import copy
import json
import unittest

from extensions.business.cybersec.red_mesh.services.control import stop_monitoring
from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError

from .conftest import mock_plugin_modules
from .test_engagement_end_stop import EngagementOwner, SuspendedOwner
from .test_tenant_contracts import _ContractSetCase
from .test_tenant_drafts import TENANCY_HKEY, ok

PASS_REPORT = {"pass_nr": 1, "report_cid": "pass-report", "risk_score": 0}


def tick(owner, *instants):
  for owner.now in instants:
    maybe_finalize_pass(owner)


def denied(owner):
  return [event["meta"] for event in owner.job["timeline"] if event["type"] == "execution_denied"]


class ServiceOwner(EngagementOwner):
  """The finalizer over the real tenancy service, through the plugin's own seams."""

  def __init__(self, service, binding):
    super().__init__()
    self.service = service
    self.job.update(execution_binding=binding.to_dict(), next_pass_at=50, pass_reports=[dict(PASS_REPORT)])
    self.r1fs.values["config"]["execution_binding"] = binding.to_dict()

  def _execution_service(self):
    return self.service

  def _execution_denial_reason(self, job_specs, **kwargs):
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin._execution_denial_reason(self, job_specs, **kwargs)

  def _engagement_end_reason(self, job_specs):
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin._engagement_end_reason(self, job_specs)


class TestTenantRowOlderThanTheEngagementsContract(_ContractSetCase):
  def setUp(self):
    super().setUp()
    mock_plugin_modules()
    self.tenant_id, contract_id = self.second_contract_tenant()
    self.store.grant("acme.admin", self.tenant_id)
    self.engagement_id = ok(self, self.engagement(self.tenant_id, contract_id=contract_id))["engagementId"]
    self.service = self.admission_service()
    self.binding = self.service.resolve_execution_admission(
      self.actor, self.tenant_id, self.engagement_id, "ea_1").build_binding("node-a", ["Node-A"])
    self.current = copy.deepcopy(self.tenant_row(self.tenant_id))

  def restore_older_row(self):
    """The tenant row as it was before `c_2` was activated."""
    older = {key: value for key, value in self.current.items() if key not in ("contracts", "contract_superseded_by")}
    self.repo.put("tenant", self.tenant_id, record=older)

  def test_only_a_new_pass_is_refused_and_the_engagement_does_not_read_as_ended(self):
    self.service.reauthorize_execution(self.binding, new_pass=True)
    self.restore_older_row()
    with self.assertRaises(AdministrationDenied) as caught:
      self.service.reauthorize_execution(self.binding, new_pass=True)
    self.assertEqual((caught.exception.status_code, caught.exception.error), (409, "contract_unmatched"))
    self.service.reauthorize_execution(self.binding)  # the running pass finishes
    self.assertIsNone(self.service.engagement_end_reason(self.tenant_id, self.engagement_id))

  def test_the_job_is_held_with_one_entry_and_goes_on_when_the_newer_row_is_back(self):
    owner = ServiceOwner(self.service, self.binding)
    workers = copy.deepcopy(owner.job["workers"])
    self.restore_older_row()
    tick(owner, 100, 101, 130, 161, 222)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"], owner.job["workers"]), ("RUNNING", 1, workers))
    self.assertEqual(denied(owner), [{"operation": "new_pass", "reason": "contract_unmatched", "pass_nr": 1}])
    self.assertNotIn("pass_started", [event["type"] for event in owner.job["timeline"]])
    self.repo.put("tenant", self.tenant_id, record=self.current)
    tick(owner, 283)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 2))
    self.assertFalse(owner.job["workers"]["node-a"]["finished"])

  def test_an_engagement_row_without_a_contract_hash_stays_unreadable(self):
    row = self.repo.get("engagement", self.tenant_id, self.engagement_id)
    del row["contract_sha256"]
    key = json.dumps(["engagement", "deployment", self.tenant_id, self.engagement_id], separators=(",", ":"))
    self.store.data[(TENANCY_HKEY, key)] = row
    with self.assertRaises(TenantStoreError):
      self.service.reauthorize_execution(self.binding, new_pass=True)


class TestStopWhileTheNextPassIsRefused(unittest.TestCase):
  def refused(self, reason):
    owner = SuspendedOwner()
    owner.new_pass_denial = reason
    owner.job.update(next_pass_at=50, pass_reports=[dict(PASS_REPORT)])
    owner.r1fs.values["pass-report"] = {"pass_nr": 1}
    tick(owner, 100)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 1))
    return owner

  def assert_ended(self, owner, reason):
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"], owner.job["stop_info"]["reason"]),
                     ("STOPPED", 1, reason))
    self.assertEqual(owner.job["pass_reports"], [PASS_REPORT])
    self.assertEqual([job["pass_reports"] for job in owner.archives], [[PASS_REPORT]])

  def test_a_soft_stop_ends_the_job_and_keeps_its_pass_reports(self):
    for reason in ("contract_unmatched", "store_unavailable"):
      with self.subTest(reason=reason):
        owner = self.refused(reason)
        stop_monitoring(owner, "job-1", "SOFT")
        self.assertEqual(owner.job["job_status"], "SCHEDULED_FOR_STOP")
        tick(owner, 161)
        self.assert_ended(owner, "soft_stop")

  def test_a_hard_stop_ends_the_job_and_keeps_its_pass_reports(self):
    owner = self.refused("contract_unmatched")
    stop_monitoring(owner, "job-1", "HARD")
    tick(owner, 161)
    self.assert_ended(owner, "operator")

  def test_a_short_store_outage_leaves_the_job_running_and_the_next_pass_starts_after_it(self):
    owner = self.refused("store_unavailable")
    tick(owner, 101, 102)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"], denied(owner)), ("RUNNING", 1, []))
    owner.suspended = False
    tick(owner, 103)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 2))


if __name__ == "__main__":
  unittest.main()
