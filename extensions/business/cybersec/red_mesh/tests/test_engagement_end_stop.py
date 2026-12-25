"""RM-095 (owner, 2026-09-28): a continuous job hard-stops when its engagement ends.

The engagement ends at `valid_until` or when it is revoked. The launcher checks it while a pass
runs (at most once a minute) and always before it starts the next pass; a job whose engagement
still covers it is left alone. RM-360: a single-pass job stops too (its own section below). RM-107 gives every bound job an engagement
(there is no longer a bound job without one).
"""
from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import finalization
from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
from extensions.business.cybersec.red_mesh.services.reconciliation import reconcile_workers_from_live
from extensions.business.cybersec.red_mesh.tenancy.administration import TenantStoreError

from . import test_tenant_engagements as engagements
from .conftest import mock_plugin_modules
from .test_execution_binding_models import binding_payload
from .test_tenant_execution_finalization import FinalizationOwner, execution_binding

INSIDE = datetime(2026, 10, 15, tzinfo=timezone.utc)
ENGAGEMENT_ID = execution_binding()["engagement_id"]


class TestEngagementEndReason(unittest.TestCase):
  """The service answer, through the real service and CStore store."""
  # Borrowed, not inherited, so the phase 2 tests are not collected twice.
  setUp_engagements = engagements.TestTenantEngagements.setUp
  new_tenant = engagements.TestTenantEngagements.new_tenant
  fields = engagements.TestTenantEngagements.fields
  default_assets = engagements.TestTenantEngagements.default_assets
  create = engagements.TestTenantEngagements.create

  def setUp(self):
    self.setUp_engagements()
    created = self.create()
    self.assertTrue(created["success"], created)
    self.engagement_id = created["data"]["engagementId"]

  def reason(self, instant=INSIDE, engagement_id=None):
    self.service.clock = lambda: instant
    return self.service.engagement_end_reason(self.tenant, engagement_id or self.engagement_id)

  def test_an_engagement_in_force_has_no_end_reason(self):
    self.assertIsNone(self.reason())
    self.assertIsNone(self.reason(datetime(2026, 10, 30, 23, 59, 59, tzinfo=timezone.utc)))

  def test_the_window_ends_at_valid_until(self):
    self.assertEqual(self.reason(datetime(2026, 10, 31, tzinfo=timezone.utc)), "engagement_expired")

  def test_a_revoked_engagement_has_ended(self):
    self.assertTrue(self.service.revoke_engagement(self.actor, self.tenant, self.engagement_id, "Contract ended")["success"])
    self.assertEqual(self.reason(), "engagement_revoked")

  def test_an_unknown_engagement_has_ended(self):
    self.assertEqual(self.reason(engagement_id="en_00000000-0000-4000-8000-000000000000"), "engagement_not_found")
    self.assertEqual(self.reason(engagement_id="not-an-id"), "engagement_not_found")


class TestPluginEngagementEndReason(unittest.TestCase):
  """The plugin seam never stops a job on a store it cannot read."""

  def plugin(self, answer):
    def engagement_end_reason(tenant_id, engagement_id):
      if isinstance(answer, Exception):
        raise answer
      self.asked = (tenant_id, engagement_id)
      return answer
    return SimpleNamespace(_execution_service=lambda: SimpleNamespace(engagement_end_reason=engagement_end_reason))

  def reason(self, answer, job=None):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    job = job if job is not None else {"execution_binding": execution_binding()}
    return PentesterApi01Plugin._engagement_end_reason(self.plugin(answer), job)

  def test_it_asks_about_the_bound_tenant_and_the_snapshot_engagement(self):
    self.assertEqual(self.reason("engagement_revoked"), "engagement_revoked")
    self.assertEqual(self.asked, (execution_binding()["tenant_id"], ENGAGEMENT_ID))

  def test_a_schema_2_binding_names_the_engagement(self):
    binding = binding_payload()
    self.assertEqual(self.reason("engagement_revoked", job={"execution_binding": binding}),
                     "engagement_revoked")
    self.assertEqual(self.asked, (binding["tenant_id"], binding["engagement_id"]))

  def test_an_unreadable_store_or_a_job_without_a_binding_is_not_an_end(self):
    self.assertIsNone(self.reason(TenantStoreError("down")))
    self.assertIsNone(self.reason("engagement_expired", job={}))


class EngagementOwner(FinalizationOwner):
  def __init__(self, *, continuous=True, reason=None):
    super().__init__(continuous=continuous)
    self.scan_jobs = {}
    self.now = 100
    self.reason = reason
    self.reason_checks = []
    self.audit = []

  def time(self):
    return self.now

  def _log_audit_event(self, event, data):
    self.audit.append((event, data))

  def _engagement_end_reason(self, job_specs):
    binding = job_specs.get("execution_binding")
    self.reason_checks.append(binding.get("engagement_id") if isinstance(binding, dict) else None)
    return self.reason

  def running_pass(self):
    self.job["workers"]["node-a"] = {"finished": False, "start_port": 443, "end_port": 443}
    return self


class TestContinuousJobStopsWhenTheEngagementEnds(unittest.TestCase):
  def assert_stopped_for(self, owner, reason):
    self.assertEqual(owner.job["job_status"], "STOPPED")
    self.assertIn("engagement_ended", [event["type"] for event in owner.job["timeline"]])
    self.assertIn(("continuous_stopped_engagement_ended",
                   {"job_id": "job-1", "engagement_id": ENGAGEMENT_ID, "reason": reason, "pass_nr": owner.job["job_pass"]}),
                  owner.audit)

  def test_a_running_pass_is_hard_stopped(self):
    owner = EngagementOwner(reason="engagement_expired").running_pass()
    maybe_finalize_pass(owner)
    self.assert_stopped_for(owner, "engagement_expired")
    self.assertTrue(owner.job["workers"]["node-a"]["finished"])

  def test_the_next_pass_is_not_started(self):
    owner = EngagementOwner(reason="engagement_revoked")
    owner.job["next_pass_at"] = 50
    maybe_finalize_pass(owner)
    self.assert_stopped_for(owner, "engagement_revoked")
    self.assertEqual(owner.job["job_pass"], 1)

  def test_an_engagement_in_force_lets_the_next_pass_start(self):
    owner = EngagementOwner()
    owner.job["next_pass_at"] = 50
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_pass"], 2)
    self.assertEqual(owner.reason_checks, [ENGAGEMENT_ID])

  def test_a_worker_canceled_in_one_pass_reports_again_in_the_next(self):
    owner = EngagementOwner().running_pass()
    owner.current_allowed = False  # no queued analysis: each pass is recorded on its tick
    live = {}
    jobs = owner.chainstore_hgetall
    owner.chainstore_hgetall = lambda hkey: dict(live) if hkey.endswith(":live") else jobs(hkey)
    repo = JobStateRepository(owner)
    owner._get_job_state_repository = lambda: repo

    def finish(pass_nr, canceled):
      live["job-1:node-a"] = {"job_id": "job-1", "worker_addr": "node-a", "pass_nr": pass_nr, "finished": True,
                              "canceled": canceled, "report_cid": "worker-report"}
      self.assertTrue(reconcile_workers_from_live(owner, "job-1"))
      maybe_finalize_pass(owner)
      self.assertEqual(len(owner.job["pass_reports"]), pass_nr)

    finish(1, True)
    self.assertIs(owner.job["workers"]["node-a"]["canceled"], True)
    owner.now = owner.job["next_pass_at"] + 1
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_pass"], owner.job["workers"]["node-a"]["canceled"]), (2, False))
    finish(2, False)

  def test_a_running_pass_is_checked_at_most_once_a_minute_but_always_before_a_new_pass(self):
    owner = EngagementOwner().running_pass()
    maybe_finalize_pass(owner)
    owner.reason = "engagement_expired"
    owner.now = 130
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "RUNNING")
    self.assertEqual(owner.reason_checks, [ENGAGEMENT_ID])
    owner.now = 160
    maybe_finalize_pass(owner)
    self.assert_stopped_for(owner, "engagement_expired")

    due = EngagementOwner()
    due.job["next_pass_at"] = 50
    due.running_pass()
    maybe_finalize_pass(due)
    due.job["workers"]["node-a"] = {"finished": True, "report_cid": "worker-report", "start_port": 443, "end_port": 443}
    due.reason = "engagement_expired"
    due.now = 101
    maybe_finalize_pass(due)
    self.assert_stopped_for(due, "engagement_expired")

  def test_a_finishing_pass_is_finalized_first_and_the_job_stops_after(self):
    owner = EngagementOwner(reason="engagement_expired")
    owner.current_allowed = False  # no queued analysis: the pass is recorded on this tick
    maybe_finalize_pass(owner)
    self.assertEqual(len(owner.job["pass_reports"]), 1)
    self.assertEqual(owner.reason_checks, [])
    owner.now = 200
    maybe_finalize_pass(owner)
    self.assert_stopped_for(owner, "engagement_expired")

  def test_a_scheduled_stop_is_hard_stopped_when_the_engagement_ends(self):
    owner = EngagementOwner(reason="engagement_revoked").running_pass()
    owner.job["job_status"] = "SCHEDULED_FOR_STOP"
    maybe_finalize_pass(owner)
    self.assert_stopped_for(owner, "engagement_revoked")

  def test_a_schema_2_job_is_stopped_even_when_its_config_cannot_be_read(self):
    # RM-107: the binding names the engagement, so an R1FS outage cannot let a pass start after the
    # engagement ended.
    class Unreadable(EngagementOwner):
      def _get_job_config(self, job_specs, **kwargs):
        raise ValueError("R1FS unavailable")
    owner = Unreadable(reason="engagement_revoked")
    binding = binding_payload()
    owner.job["execution_binding"] = binding
    owner.job["next_pass_at"] = 50
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "STOPPED")
    self.assertEqual(owner.job["job_pass"], 1)
    self.assertIn(("continuous_stopped_engagement_ended",
                   {"job_id": "job-1", "engagement_id": binding["engagement_id"], "reason": "engagement_revoked",
                    "pass_nr": 1}), owner.audit)

  def test_the_engagement_check_never_reads_the_config(self):
    owner = EngagementOwner().running_pass()
    maybe_finalize_pass(owner)
    owner.now = 200
    maybe_finalize_pass(owner)
    self.assertEqual(owner.reason_checks, [ENGAGEMENT_ID, ENGAGEMENT_ID])
    self.assertEqual(owner.r1fs.reads.count("config"), 0)


class TestSinglePassJobStopsWhenTheEngagementEnds(unittest.TestCase):
  """RM-360: any profile. The nodes halt their own threads; the launcher finalizes what they produced."""

  def halted(self, reason):
    owner = EngagementOwner(continuous=False, reason=reason)
    owner.current_allowed = False  # no queued analysis: the pass is recorded on this tick
    owner.r1fs.values["worker-report"]["engagement_halt"] = reason
    owner.job["workers"]["node-a"]["canceled"] = True
    return owner

  def test_a_halted_pass_ends_stopped_with_the_reason_and_keeps_the_partial_result(self):
    for reason in ("engagement_revoked", "engagement_expired", "contract_archived"):
      with self.subTest(reason=reason):
        owner = self.halted(reason)
        maybe_finalize_pass(owner)
        self.assertEqual(owner.job["job_status"], "STOPPED")
        self.assertEqual((owner.job["stop_info"]["reason"], owner.job["stop_info"]["actor"],
                          owner.job["stop_info"]["progress"]), (reason, "system", None))
        [ref] = owner.job["pass_reports"]
        report = owner.r1fs.values[ref["report_cid"]]
        self.assertEqual((report["aborted"], report["abort_reason"], report["abort_reason_class"]),
                         (True, f"run cut short ({reason})", "engagement_ended"))
        self.assertEqual(owner.r1fs.values[report["aggregated_report_cid"]]["open_ports"], [443])
        self.assertEqual(owner.archives[-1]["job_status"], "STOPPED")
        stopped = [event["meta"] for event in owner.job["timeline"] if event["type"] == "stopped"]
        self.assertEqual(stopped, [{"reason": reason}])
        self.assertNotIn("scan_completed", [event["type"] for event in owner.job["timeline"]])
        self.assertIn(("job_stopped_engagement_ended",
                       {"job_id": "job-1", "engagement_id": ENGAGEMENT_ID, "reason": reason, "pass_nr": 1}), owner.audit)

  def test_a_pass_cut_short_by_a_stop_the_launcher_has_not_seen_records_who_stopped_it_and_is_not_analyzed(self):
    for reason, actor, audit in (("operator", "user", "scan_stopped"),
                                 ("engagement_stop_all", "system", "job_stopped_engagement_stop_all"),
                                 ("worker_unreachable", "system", "scan_stopped"),
                                 ("worker_error", "system", "scan_stopped")):
      with self.subTest(reason=reason):
        owner = self.halted(reason)
        owner.current_allowed = True
        owner.reason = None  # the launcher's replica shows no end yet
        maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], owner.executor.submissions), ("STOPPED", []))
        self.assertEqual((owner.job["stop_info"]["reason"], owner.job["stop_info"]["actor"]), (reason, actor))
        events = {event["type"]: event["actor_type"] for event in owner.job["timeline"]}
        self.assertEqual(events.get("stopped"), actor)
        self.assertNotIn("engagement_ended", events)
        self.assertEqual([event for event, _ in owner.audit], [audit])
        report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
        self.assertEqual(report["abort_reason_class"], "stopped")

  def test_a_halted_pass_sends_nothing_to_the_analysis_provider(self):
    owner = self.halted("engagement_revoked")
    owner.current_allowed = True
    maybe_finalize_pass(owner)
    self.assertEqual((owner.executor.submissions, owner.job["job_status"]), ([], "STOPPED"))

  def test_a_halted_pass_is_anchored_as_stopped_not_completed(self):
    owner = self.halted("engagement_revoked")
    with patch.object(finalization, "record_stopped") as stopped, patch.object(finalization, "record_completed") as done:
      maybe_finalize_pass(owner)
    self.assertEqual(stopped.call_args.kwargs, {"stop_type": "HARD", "pass_nr": 1})
    done.assert_not_called()

  def test_a_pass_that_finished_normally_just_before_the_revoke_keeps_its_report(self):
    owner = EngagementOwner(continuous=False, reason="engagement_revoked")
    owner.current_allowed = False
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("FINALIZED", 1))
    self.assertNotIn("stop_info", owner.job)

  def test_an_unreadable_report_of_an_ended_engagement_still_counts_as_cut_short(self):
    owner = EngagementOwner(continuous=False, reason="engagement_revoked")
    owner.job["workers"]["node-b"] = {"finished": True, "report_cid": "gone", "canceled": True}
    owner._execution_service = lambda: SimpleNamespace(engagement_stop_state=lambda *ref: {
      "generation": 0, "stop_all_at": None, "ended": "engagement_revoked"})
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "engagement_revoked"))
    self.assertEqual(owner.executor.submissions, [])

  def test_an_end_reason_a_node_report_makes_up_is_ignored(self):
    owner = self.halted("<script>")
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "FINALIZED")
    self.assertNotIn("stop_info", owner.job)

  def test_a_model_test_that_outlasts_the_grace_is_asked_to_cancel(self):
    owner = EngagementOwner(continuous=False, reason="engagement_revoked")
    owner.job.update(job_type="model_test", scan_type="model_test",
                     workers={"node-a": {"worker_type": "model_test", "assignment_revision": 1}})
    for now, status in ((100, "RUNNING"), (399, "RUNNING"), (460, "SCHEDULED_FOR_STOP")):
      owner.now = now
      maybe_finalize_pass(owner)
      self.assertEqual(owner.job["job_status"], status)
    self.assertTrue(owner.job["workers"]["node-a"]["cancel_requested"])
    self.assertEqual([event["actor_type"] for event in owner.job["timeline"] if event["type"] == "cancel_requested"],
                     ["system"])

  def test_workers_get_a_grace_to_report_before_the_launcher_hard_stops(self):
    owner = EngagementOwner(continuous=False, reason="engagement_revoked").running_pass()
    for now in (100, 160, 399):
      owner.now = now
      maybe_finalize_pass(owner)
      self.assertEqual(owner.job["job_status"], "RUNNING")
    owner.now = 460
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "engagement_revoked"))
    self.assertTrue(owner.job["workers"]["node-a"]["finished"])


class SuspendedOwner(EngagementOwner):
  """RM-248: the engagement is suspended; only a new pass is refused, the current pass is not."""
  suspended = True
  new_pass_denial = "engagement_suspended"

  def __init__(self, **kwargs):
    super().__init__(**kwargs)
    self.denials = []

  def _execution_denial_reason(self, job_specs, *, operation="current", config=None, **kwargs):
    self.denials.append(operation)
    return self.new_pass_denial if self.suspended and operation == "new_pass" else None


class TestContinuousJobHoldsItsNextPassWhileSuspended(unittest.TestCase):
  def held(self):
    owner = SuspendedOwner()
    owner.job["next_pass_at"] = 50
    return owner

  def test_the_next_pass_is_held_not_stopped_and_starts_after_the_resume(self):
    owner = self.held()
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_pass"], owner.job["job_status"]), (1, "RUNNING"))
    self.assertEqual(owner.audit, [])
    owner.suspended = False
    owner.now = 161
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_pass"], 2)
    self.assertIn("pass_started", [event["type"] for event in owner.job["timeline"]])

  def test_one_timeline_entry_while_held(self):
    # RM-358: a pass before the contract's term is held the same way.
    for reason in ("engagement_suspended", "contract_not_yet_effective"):
      with self.subTest(reason=reason):
        owner = self.held()
        owner.new_pass_denial = reason
        for now in (100, 130, 190):
          owner.now = now
          maybe_finalize_pass(owner)
        entries = [event for event in owner.job["timeline"] if event["type"] == "execution_denied"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["meta"], {"operation": "new_pass", "reason": reason, "pass_nr": 1})

  def test_a_new_hold_reason_gets_its_own_timeline_entry(self):
    owner = self.held()
    for now, reason in ((100, "engagement_suspended"), (161, "contract_not_yet_effective"),
                        (222, "contract_not_yet_effective"), (283, "engagement_suspended")):
      owner.now, owner.new_pass_denial = now, reason
      maybe_finalize_pass(owner)
    self.assertEqual([event["meta"]["reason"] for event in owner.job["timeline"] if event["type"] == "execution_denied"],
                     ["engagement_suspended", "contract_not_yet_effective"])

  def test_a_soft_stop_of_a_held_job_ends_it_after_its_last_pass(self):
    held = {"engagement_suspended": {}, None: {"PRIVATE_KEY": "0x" + "11" * 32}}  # None: held by the missing registry
    for denial, attestation in held.items():
      with self.subTest(denial=denial):
        owner = self.held()
        owner.new_pass_denial, owner.cfg_attestation = denial, attestation
        owner.job["pass_reports"] = [{"pass_nr": 1, "report_cid": "pass-report", "risk_score": 0}]
        maybe_finalize_pass(owner)
        self.assertEqual(owner.job["job_status"], "RUNNING")
        owner.job["job_status"] = "SCHEDULED_FOR_STOP"
        owner.now = 161
        maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("STOPPED", 1))
        self.assertEqual(owner.job["stop_info"]["reason"], "soft_stop")
        self.assertIsNone(owner.job["next_pass_at"])
        self.assertEqual(len(owner.archives), 1)
        if denial is None:
          self.assertEqual([i["key"] for i in owner.job["anchor_intents"]], ["completed:1"])

  def test_a_soft_stop_of_a_held_job_reads_100_percent_only_after_a_completed_pass(self):
    aborted = {"aborted": True, "abort_reason": "unreachable", "abort_phase": "scan", "abort_reason_class": "host_failed"}
    for name, report, progress in (("completed", {"pass_nr": 2}, 100.0), ("aborted", {"pass_nr": 2, **aborted}, None),
                                   ("unreadable", None, None)):
      with self.subTest(last_pass=name):
        owner = self.held()
        owner.r1fs.values["last-pass"] = report
        owner.job.update(job_pass=2, job_status="SCHEDULED_FOR_STOP",
                         pass_reports=[{"pass_nr": 2, "report_cid": "last-pass", "risk_score": 0}])
        maybe_finalize_pass(owner)
        self.assertEqual(owner.job["job_status"], "STOPPED")
        self.assertEqual(owner.job["stop_info"]["progress"], progress)
        completed = next(e for e in owner.job["timeline"] if e["type"] == "scan_completed")
        self.assertEqual((completed.get("meta") or {}).get("aborted", False), name == "aborted")
        self.assertNotIn("pass_aborted", [e["type"] for e in owner.job["timeline"]])  # announced when the pass ended

  def test_a_held_pass_is_rechecked_at_most_once_a_minute_and_written_once(self):
    owner = self.held()
    for now in (100, 130, 159, 161):
      owner.now = now
      maybe_finalize_pass(owner)
    self.assertEqual(owner.denials.count("new_pass"), 2)  # at 100 and at 161
    self.assertEqual(len(owner.reason_checks), 2)  # the end-stop check keeps the same cadence
    self.assertEqual(owner.job["job_revision"], 1)

  def test_a_held_pass_stays_held_when_the_store_is_unavailable(self):
    owner = self.held()
    owner.new_pass_denial = "store_unavailable"
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_pass"], owner.job["job_status"]), (1, "RUNNING"))
    self.assertEqual(owner.audit, [])

  def test_a_single_pass_job_under_a_suspended_engagement_runs_to_completion(self):
    owner = SuspendedOwner(continuous=False)
    maybe_finalize_pass(owner)
    self.assertNotIn(owner.job["job_status"], ("STOPPED", "FAILED"))
    self.assertNotIn("new_pass", owner.denials)
    self.assertEqual(owner.audit, [])

  def test_the_hard_stop_still_stops_a_suspended_job_on_revoke_and_expiry(self):
    for reason in ("engagement_revoked", "engagement_expired"):
      with self.subTest(reason=reason):
        owner = SuspendedOwner(reason=reason)
        owner.job["next_pass_at"] = 50
        maybe_finalize_pass(owner)
        self.assertEqual(owner.job["job_status"], "STOPPED")
        self.assertEqual(owner.job["job_pass"], 1)


class TestContinuousJobStopsBeforeTheNextPassOnNodeIpDrift(unittest.TestCase):
  def test_the_next_pass_is_not_started_and_the_stop_records_why(self):
    owner = SuspendedOwner()
    owner.new_pass_denial = "ip_changed"
    owner.job["next_pass_at"] = 50
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("STOPPED", 1))
    stopped = [event for event in owner.job["timeline"] if event["type"] == "stopped"]
    self.assertEqual([event["meta"] for event in stopped], [{"reason": "ip_changed"}])
    self.assertEqual((owner.job["stop_info"]["reason"], owner.job["stop_info"]["actor"]), ("ip_changed", "system"))
    self.assertIn(("continuous_stopped_node_ip_changed", {"job_id": "job-1", "reason": "ip_changed", "pass_nr": 1}),
                  owner.audit)


class TestContinuousJobStopsBeforeTheNextPassOfAReplacedEngagement(unittest.TestCase):
  def test_the_next_pass_is_not_started_and_the_job_is_stopped_not_held(self):
    owner = SuspendedOwner()
    owner.new_pass_denial = "engagement_replaced"
    owner.job["next_pass_at"] = 50
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("STOPPED", 1))
    self.assertEqual([event["meta"] for event in owner.job["timeline"] if event["type"] == "stopped"],
                     [{"reason": "engagement_replaced"}])
    self.assertEqual((owner.job["stop_info"]["reason"], owner.job["stop_info"]["actor"]),
                     ("engagement_replaced", "system"))
    self.assertIn(("continuous_stopped_engagement_replaced",
                   {"job_id": "job-1", "reason": "engagement_replaced", "pass_nr": 1}), owner.audit)


class TestPluginHoldsOnlyANewPass(unittest.TestCase):
  """The plugin seam asks the service for a new pass only with `new_pass`."""

  def test_the_denial_reason_passes_new_pass_to_the_service(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    asked = []
    service = SimpleNamespace(reauthorize_execution=lambda binding, worker_node=None, new_pass=False:
                              asked.append(new_pass))
    plugin = SimpleNamespace(_execution_service=lambda: service)
    job = {"execution_binding": execution_binding(), "scan_type": "network"}
    for operation in ("current", "new_pass"):
      PentesterApi01Plugin._execution_denial_reason(plugin, job, operation=operation)
    self.assertEqual(asked, [False, True])


if __name__ == "__main__":
  unittest.main()
