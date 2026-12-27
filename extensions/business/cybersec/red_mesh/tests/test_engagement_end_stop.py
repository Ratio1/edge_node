"""RM-095 (owner, 2026-09-28): a continuous job hard-stops when its engagement ends.

The engagement ends at `valid_until` or when it is revoked. The launcher checks it while a pass
runs (at most once a minute) and always before it starts the next pass; a job whose engagement
still covers it is left alone. RM-360: a single-pass job stops too (its own section below). RM-107 gives every bound job an engagement
(there is no longer a bound job without one).
"""
from copy import deepcopy
from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.models import CStoreJobRunning
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import finalization
from extensions.business.cybersec.red_mesh.services.control import stop_monitoring
from extensions.business.cybersec.red_mesh.services.engagement_stop import engagement_stop_state, stop_confirmation
from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
from extensions.business.cybersec.red_mesh.services.reconciliation import reconcile_workers_from_live
from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService, TenantStoreError
from extensions.business.cybersec.red_mesh.tenancy.identity import IdentityStoreError

from . import test_tenant_engagements as engagements
from .conftest import mock_plugin_modules
from .test_execution_binding_models import binding_payload
from .test_tenant_execution_finalization import FinalizationOwner, execution_binding

INSIDE = datetime(2026, 10, 15, tzinfo=timezone.utc)
ENGAGEMENT_ID = execution_binding()["engagement_id"]
PLUGIN = "extensions.business.cybersec.red_mesh.pentester_api_01"


def plugin_class():
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  return PentesterApi01Plugin


def loop_tick(owner):
  """One `process()` of the plugin on an `EngagementOwner`. The launcher's steps are real and in their real order (the
  copy of the live rows, the re-announcement, the finalization); the other duties of the loop are stubbed out."""
  def nothing(*args, **kwargs):
    return None

  cls = plugin_class()
  steps = ("_discard_drained_manual_analysis", "_maybe_retire_tenant_integration_records", "_maybe_cleanup_checkpoints")
  calls = ("halt_local_engagement_jobs", "release_deleted_files", "scan_event_sweep", "signed_sweep", "anchor_sender_tick")
  with patch.multiple(cls, **dict.fromkeys(steps, nothing)), patch.multiple(PLUGIN, **dict.fromkeys(calls, nothing)), \
       patch(PLUGIN + ".super", lambda *args: SimpleNamespace(process=nothing), create=True):
    cls.process(owner)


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


class TestAMissingRowIsAnEndOnlyOnceConfirmed(unittest.TestCase):
  """ChainStore answers None for a failed read and for a row not replicated here yet."""

  def node(self):
    owner = EngagementOwner(continuous=False)
    owner.ended = "engagement_not_found"
    owner._execution_service = lambda: SimpleNamespace(
      engagement_stop_state=lambda *ref: {"generation": 0, "stop_all_at": None, "ended": owner.ended},
      engagement_end_reason=lambda *ref: owner.ended)
    return owner

  def read(self, owner, now):
    owner.now = now
    return engagement_stop_state(owner, owner.job, fresh=True)["ended"]

  def launcher_read(self, owner, now):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    owner.now = now
    return PentesterApi01Plugin._engagement_end_reason(owner, owner.job)

  def test_it_ends_only_after_the_row_stayed_missing_for_the_window(self):
    for name, read in (("node", self.read), ("launcher", self.launcher_read)):
      with self.subTest(name):
        owner = self.node()
        self.assertEqual([read(owner, now) for now in (100, 250, 399, 400)],
                         [None, None, None, "engagement_not_found"])

  def test_a_row_read_again_starts_the_window_over(self):
    owner = self.node()
    self.assertIsNone(self.read(owner, 100))
    owner.ended = None
    self.assertIsNone(self.read(owner, 250))
    owner.ended = "engagement_not_found"
    self.assertEqual([self.read(owner, now) for now in (400, 550, 700)], [None, None, "engagement_not_found"])

  def test_two_misses_far_apart_with_no_read_between_confirm_nothing(self):
    owner = self.node()
    self.assertIsNone(self.read(owner, 100))
    self.assertIsNone(self.read(owner, 5000))

  def test_an_end_confirmed_long_ago_does_not_halt_a_job_started_after_the_row_returned(self):
    owner = self.node()
    self.assertEqual([self.read(owner, now) for now in (0, 150, 300, 700)], [None, None, "engagement_not_found", None])

  def test_a_row_that_reads_as_ended_ends_at_once(self):
    owner = self.node()
    owner.ended = "engagement_revoked"
    self.assertEqual(self.read(owner, 100), "engagement_revoked")
    self.assertEqual(self.launcher_read(owner, 101), "engagement_revoked")


class EngagementOwner(FinalizationOwner):
  # What `loop_tick` needs.
  _PentesterApi01Plugin__warmupstart = 0
  _PentesterApi01Plugin__warmup_done = True
  cfg_warmup_delay = 0
  cfg_check_jobs_each = 0
  _last_worker_reconcile_check = float("-inf")
  _last_live_hsync_at = float("-inf")
  _maybe_publish_node_ip = _maybe_launch_jobs = _maybe_launch_model_test_jobs = FinalizationOwner.P
  _publish_live_progress = _maybe_stop_canceled_jobs = _maybe_close_jobs = FinalizationOwner.P
  _maybe_close_model_test_jobs = _maybe_finalize_finished_model_test_jobs = FinalizationOwner.P
  _maybe_fail_stale_model_test_jobs = FinalizationOwner.P

  def __init__(self, *, continuous=True, reason=None):
    super().__init__(continuous=continuous)
    self.scan_jobs = {}
    self.now = 100
    self.reason = reason
    self.reason_checks = []
    self.audit = []
    self.fetches = []
    self._report_uploads = {}

  def time(self):
    return self.now

  def _log_audit_event(self, event, data):
    self.audit.append((event, data))

  def _engagement_end_reason(self, job_specs):
    binding = job_specs.get("execution_binding")
    self.reason_checks.append(binding.get("engagement_id") if isinstance(binding, dict) else None)
    return self.reason

  def is_plugin_ready(self):
    return True

  def chainstore_hsync(self, *, extra_peers=(), **kwargs):
    self.fetches.append((self.now, *extra_peers))

  def _maybe_hsync_live_progress(self):
    return plugin_class()._maybe_hsync_live_progress(self)

  def _maybe_reannounce_worker_assignments(self):
    return plugin_class()._maybe_reannounce_worker_assignments(self)

  def _maybe_finalize_pass(self):
    return plugin_class()._maybe_finalize_pass(self)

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

  def test_a_halted_pass_ends_stopped_with_the_reason_keeps_the_partial_result_and_is_not_analyzed(self):
    for reason in ("engagement_revoked", "engagement_expired", "contract_archived"):
      with self.subTest(reason=reason):
        owner = self.halted(reason)
        owner.current_allowed = True
        maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], owner.executor.submissions), ("STOPPED", []))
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
    for owner.now in (100, 340):  # the read is retried first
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
    self.assertIn("job_stopped_engagement_ended", [event for event, _ in owner.audit])
    self.assertNotIn("continuous_stopped_engagement_ended", [event for event, _ in owner.audit])

  def test_an_end_that_cleared_does_not_use_up_the_grace_of_a_later_one(self):
    owner = EngagementOwner(continuous=False, reason="engagement_expired").running_pass()
    maybe_finalize_pass(owner)
    owner.now, owner.reason = 160, None
    owner._execution_service = lambda: SimpleNamespace(engagement_stop_state=lambda *ref: {
      "generation": 0, "stop_all_at": None, "ended": None})  # the row is read, and it is in force
    maybe_finalize_pass(owner)
    self.assertNotIn("engagement_end", owner.job)
    owner.reason = "engagement_revoked"
    for now in (500, 799):
      owner.now = now
      maybe_finalize_pass(owner)
      self.assertEqual(owner.job["job_status"], "RUNNING")
    owner.now = 860
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "STOPPED")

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
    self.assertEqual([event for event, _ in owner.audit if event.endswith("engagement_ended")],
                     ["job_stopped_engagement_ended"])


  def one_node_offline(self):
    """node-a saved its report; node-b is assigned and never answers."""
    owner = EngagementOwner(continuous=False, reason="engagement_revoked")
    owner.current_allowed = False
    owner.job["workers"]["node-b"] = {"finished": False, "start_port": 444, "end_port": 444}
    return owner

  def test_the_hard_stop_after_the_grace_keeps_the_report_a_node_saved(self):
    owner = self.one_node_offline()
    for now in (100, 399):
      owner.now = now
      maybe_finalize_pass(owner)
      self.assertEqual((owner.job["job_status"], owner.job["pass_reports"]), ("RUNNING", []))
    owner.now = 460
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.archives), ("STOPPED", []))
    owner.now = 520  # node-b had this long to confirm the stop
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["stop_info"]["reason"], owner.job["stop_info"]["unconfirmed_nodes"]),
                     ("engagement_revoked", ["node-b"]))
    [ref] = owner.job["pass_reports"]
    report = owner.r1fs.values[ref["report_cid"]]
    self.assertEqual(report["abort_reason"], "run cut short (engagement_revoked)")
    self.assertEqual(owner.r1fs.values[report["aggregated_report_cid"]]["open_ports"], [443])
    self.assertEqual(len(owner.archives), 1)
    self.assertEqual([event for event, _ in owner.audit], ["job_stopped_engagement_ended"])

  def test_the_hard_stop_after_the_grace_stops_a_thread_still_running_here(self):
    owner = self.one_node_offline()
    owner.job["workers"]["node-a"] = {"finished": False, "start_port": 443, "end_port": 443}
    owner.job["workers"]["node-b"] = {"finished": True, "report_cid": "worker-report", "start_port": 444, "end_port": 444}
    thread = SimpleNamespace(state={"done": False}, stopped=[])
    thread.stop = lambda: thread.stopped.append(True)
    owner.scan_jobs = {"job-1": {"w": thread}}
    for now in (100, 460):
      owner.now = now
      maybe_finalize_pass(owner)
    self.assertEqual((thread.stopped, thread.state["engagement_halt"]), ([True], "engagement_revoked"))
    self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("STOPPED", 1))


class TestAGivenUpNodeNeverLeavesTheJobOpen(unittest.TestCase):
  """The grace gave up on node-b; storing node-a's report can fail, and the launcher can restart meanwhile."""

  def given_up(self, *, failing):
    owner = EngagementOwner(continuous=False, reason="engagement_revoked")
    owner.current_allowed = False
    owner.job["workers"]["node-b"] = {"finished": False, "start_port": 444, "end_port": 444}
    owner.store = owner.r1fs.add_json
    owner.now = 100
    maybe_finalize_pass(owner)
    if failing:
      owner.r1fs.add_json = lambda *args, **kwargs: None
    return owner

  def tick(self, owner, now):
    owner.now = now
    maybe_finalize_pass(owner)

  def assert_stopped_once(self, owner, *, reports):
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "engagement_revoked"))
    self.tick(owner, owner.now + 60)  # node-b still has this long to confirm the stop
    self.assertEqual(stop_confirmation(owner.job, {}, owner.now)["stop_unconfirmed_nodes"], ["node-b"])
    self.assertIn({"node": "node-b", "report_cid": None}, owner.job["stop_info"]["missing_reports"])
    self.assertEqual(len(owner.job["pass_reports"]), reports)
    self.tick(owner, owner.now + 60)
    self.assertEqual(len(owner.job["pass_reports"]), reports)
    self.assertEqual([event for event, _ in owner.audit if event == "job_stopped_engagement_ended"],
                     ["job_stopped_engagement_ended"])
    self.assertEqual([e["type"] for e in owner.job["timeline"]].count("stopped"), 1)

  def assert_cut_short_report(self, owner):
    report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
    self.assertEqual(report["abort_reason"], "run cut short (engagement_revoked)")

  def test_a_store_that_fails_once_is_retried_on_a_later_tick(self):
    def raising(*args, **kwargs):
      raise OSError("r1fs")
    for name, failure in (("none", lambda *args, **kwargs: None), ("raises", raising)):
      with self.subTest(name):
        owner = self.given_up(failing=False)
        owner.r1fs.add_json = failure
        try:
          self.tick(owner, 460)
        except OSError:
          pass
        self.assertEqual(owner.job["job_status"], "COLLECTING")
        owner.r1fs.add_json = owner.store
        self.tick(owner, 470)
        self.assert_cut_short_report(owner)
        self.assert_stopped_once(owner, reports=1)

  def test_a_restarted_launcher_finishes_the_given_up_pass(self):
    before = self.given_up(failing=True)
    self.tick(before, 460)
    owner = EngagementOwner(continuous=False, reason=None)
    owner.current_allowed = False
    owner.job = before.job
    self.tick(owner, 470)
    self.assert_cut_short_report(owner)
    self.assert_stopped_once(owner, reports=1)

  def test_a_record_an_older_node_rewrote_meanwhile_still_finishes_the_pass(self):
    owner = self.given_up(failing=True)
    self.tick(owner, 400)
    self.assertEqual(owner.job["job_status"], "COLLECTING")
    for field in ("collecting", "engagement_end"):  # an older node's job model drops the fields it does not know
      del owner.job[field]
    owner.r1fs.add_json = owner.store
    state = {"generation": 0, "stop_all_at": None, "ended": "engagement_revoked"}
    owner._execution_service = lambda: SimpleNamespace(engagement_stop_state=lambda *ref: state)
    self.tick(owner, 430)
    self.assert_stopped_once(owner, reports=1)
    self.assert_cut_short_report(owner)

  def test_a_restart_after_the_report_was_stored_finishes_the_pass(self):
    class Exit(Exception):
      pass

    class Exiting(EngagementOwner):
      def _write_job_record(self, key, value, **kwargs):
        if kwargs.get("context") == "finalize_terminal":
          raise Exit
        return super()._write_job_record(key, value, **kwargs)

    owner = self.given_up(failing=False)
    owner.__class__ = Exiting
    with self.assertRaises(Exit):
      self.tick(owner, 460)
    self.assertEqual((owner.job["job_status"], owner.audit), ("FINALIZING", []))
    owner.__class__ = EngagementOwner  # the restarted launcher
    owner.reason = None
    self.tick(owner, 470)
    self.assert_stopped_once(owner, reports=1)

  def test_a_store_that_keeps_failing_ends_the_job_without_a_report_at_the_bound(self):
    owner = self.given_up(failing=True)
    for now in (460, 600, 759, 760, 761, 762):  # from the bound on it is tried three times more
      self.tick(owner, now)
      self.assertEqual(owner.job["job_status"], "COLLECTING")
      self.assertNotIn("job_stopped_engagement_ended", [event for event, _ in owner.audit])
    self.tick(owner, 763)
    self.assertIs(owner.job["stop_info"]["pass_report_unavailable"], True)
    self.assertEqual(owner.job["stop_info"]["partial_reports"], [{"report_cid": "worker-report"}])
    self.assert_stopped_once(owner, reports=0)

  def test_an_unreadable_saved_report_is_retried_not_stored_empty(self):
    owner = self.given_up(failing=False)
    saved = owner.r1fs.values.pop("worker-report")
    self.tick(owner, 460)
    self.assertEqual((owner.job["job_status"], owner.job["pass_reports"]), ("COLLECTING", []))
    owner.r1fs.values["worker-report"] = saved
    self.tick(owner, 490)
    self.assert_stopped_once(owner, reports=1)


class TestAReportThatFailsAfterTheEndKeepsTheOthers(unittest.TestCase):
  """The engagement ended; one node cannot store its report, or the launcher cannot read a saved one."""

  def two_nodes(self, ended, **node):
    owner = EngagementOwner(continuous=False, reason=ended)
    owner.current_allowed = False
    owner.job["workers"]["node-b"] = {"start_port": 444, "end_port": 444, **node}
    owner.ended = ended

    def read(*ref):
      if owner.ended == "unreadable":
        raise TenantStoreError("down")
      return {"generation": 0, "stop_all_at": None, "ended": owner.ended}

    owner._execution_service = lambda: SimpleNamespace(engagement_stop_state=read)
    return owner

  def tick(self, owner, now):
    owner.now = now
    loop_tick(owner)

  def failing_upload(self, ended):
    """node-b cannot store its report. `publish` writes a node's final `:live` row; only the loop copies it."""
    owner = self.two_nodes(ended, finished=False)
    owner.job["workers"]["node-a"] = {"finished": False, "start_port": 443, "end_port": 443}
    live = {}
    jobs = owner.chainstore_hgetall
    owner.chainstore_hgetall = lambda hkey: dict(live) if hkey.endswith(":live") else jobs(hkey)
    repo = JobStateRepository(owner)
    owner._get_job_state_repository = lambda: repo

    def publish(node, **row):
      live[f"job-1:{node}"] = {
        "job_id": "job-1", "worker_addr": node, "pass_nr": 1, "finished": True,
        "assignment_revision_seen": owner.job["workers"][node].get("assignment_revision", 1), **row}

    return owner, publish

  def assert_stopped_with_the_saved_report(self, owner):
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"],
                      owner.job["stop_info"]["unconfirmed_nodes"]), ("STOPPED", "engagement_revoked", []))
    [ref] = owner.job["pass_reports"]
    report = owner.r1fs.values[ref["report_cid"]]
    self.assertEqual(report["abort_reason"], "run cut short (engagement_revoked)")
    self.assertEqual(owner.r1fs.values[report["aggregated_report_cid"]]["open_ports"], [443])
    self.assertEqual([event for event, _ in owner.audit if event == "job_stopped_engagement_ended"],
                     ["job_stopped_engagement_ended"])

  def test_a_failed_upload_keeps_the_report_the_other_node_saved(self):
    rows = {"node-b": {"error_class": "report_storage_failed"}, "node-a": {"canceled": True, "report_cid": "worker-report"}}
    for order in (("node-b", "node-a"), ("node-a", "node-b")):
      with self.subTest(order=order):
        owner, publish = self.failing_upload("engagement_revoked")
        publish(order[0], **rows[order[0]])
        self.tick(owner, 100)
        self.assertEqual(owner.job["job_status"], "RUNNING")  # the other node is still waited for
        publish(order[1], **rows[order[1]])
        self.tick(owner, 110)
        self.assert_stopped_with_the_saved_report(owner)

  def test_an_engagement_read_that_fails_at_the_last_row_does_not_leave_the_job_open(self):
    owner, publish = self.failing_upload("engagement_revoked")
    publish("node-b", error_class="report_storage_failed")
    self.tick(owner, 90)
    owner.ended, owner.reason = "unreadable", None
    owner._engagement_stop_reads = {}  # a restarted launcher has no earlier answer either
    publish("node-a", canceled=True, report_cid="worker-report")
    store, owner.r1fs.add_json = owner.r1fs.add_json, lambda *args, **kwargs: None
    self.tick(owner, 110)
    self.assertEqual(owner.job["job_status"], "COLLECTING")
    owner.r1fs.add_json = store
    self.tick(owner, 120)
    self.assert_stopped_with_the_saved_report(owner)

  def test_a_last_failed_upload_uses_the_end_the_launcher_already_saw_when_the_read_fails(self):
    owner, publish = self.failing_upload("engagement_revoked")
    publish("node-a", canceled=True, report_cid="worker-report")
    self.tick(owner, 100)
    owner.ended = "unreadable"
    owner.now = 200
    publish("node-b", error_class="report_storage_failed")
    self.tick(owner, 200)
    self.assert_stopped_with_the_saved_report(owner)

  def test_every_upload_failing_after_the_end_stops_the_job_at_once_without_a_pass_report(self):
    owner, publish = self.failing_upload("engagement_expired")
    for node in ("node-a", "node-b"):
      publish(node, error_class="report_storage_failed")
    self.tick(owner, 100)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"],
                      owner.job["stop_info"]["pass_report_unavailable"], owner.job["pass_reports"]),
                     ("STOPPED", "engagement_expired", True, []))

  def test_a_failed_upload_under_an_engagement_in_force_stays_a_worker_error(self):
    owner, publish = self.failing_upload(None)
    publish("node-b", error_class="report_storage_failed")
    self.tick(owner, 100)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "worker_error"))

  def unreadable_report(self):
    """Both nodes finished normally and saved their reports; then the revoke, and node-b's report does not read."""
    owner = self.two_nodes("engagement_revoked", finished=True, report_cid="report-b")
    saved = {**owner.r1fs.values["worker-report"], "start_port": 444, "end_port": 444, "open_ports": [444]}
    return owner, saved

  def test_a_clean_pass_waits_for_a_saved_report_that_cannot_be_read_yet(self):
    for later in ("engagement_revoked", "unreadable", "engagement_not_found"):  # what the next engagement read says
      with self.subTest(later=later):
        owner, saved = self.unreadable_report()
        self.tick(owner, 100)
        owner.ended = later
        self.tick(owner, 130)
        self.assertEqual((owner.job["job_status"], owner.job["pass_reports"]), ("COLLECTING", []))
        owner.r1fs.values["report-b"] = saved
        self.tick(owner, 160)
        self.assertEqual(owner.job["job_status"], "FINALIZED")
        self.assertNotIn("stop_info", owner.job)
        report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
        self.assertEqual(set(report["worker_reports"]), {"node-a", "node-b"})
        self.assertEqual(sorted(owner.r1fs.values[report["aggregated_report_cid"]]["open_ports"]), [443, 444])

  def test_a_given_up_pass_waits_for_a_saved_report_that_cannot_be_read_yet(self):
    owner, saved = self.unreadable_report()
    owner.job["workers"]["node-c"] = {"finished": False, "start_port": 445, "end_port": 445}
    for now in (100, 400):  # the grace gives up on node-c
      self.tick(owner, now)
    self.assertEqual((owner.job["job_status"], owner.job["pass_reports"]), ("COLLECTING", []))
    owner.r1fs.values["report-b"] = saved
    self.tick(owner, 430)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "engagement_revoked"))
    report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
    self.assertEqual(sorted(owner.r1fs.values[report["aggregated_report_cid"]]["open_ports"]), [443, 444])

  def test_a_report_that_stays_unreadable_ends_the_job_cut_short_at_the_bound(self):
    owner, _ = self.unreadable_report()
    for now in (100, 110, 130, 339):
      self.tick(owner, now)
      self.assertEqual((owner.job["job_status"], owner.job["pass_reports"]), ("COLLECTING", []))
    self.assertEqual(owner.r1fs.reads.count("report-b"), 3)  # at 100, 130 and 339, not on every tick
    self.tick(owner, 370)
    self.assert_stopped_with_the_saved_report(owner)


class TestAnEndSeenOnceIsKeptOnTheJobRecord(unittest.TestCase):
  """Reads that fail and a launcher restart after the end was seen change nothing: the record holds it."""
  two_nodes = TestAReportThatFailsAfterTheEndKeepsTheOthers.two_nodes
  tick = TestAReportThatFailsAfterTheEndKeepsTheOthers.tick
  failing_upload = TestAReportThatFailsAfterTheEndKeepsTheOthers.failing_upload
  unreadable_report = TestAReportThatFailsAfterTheEndKeepsTheOthers.unreadable_report

  def restarted(self, before, ended="unreadable"):
    """A new launcher process: the stored record, as the job model keeps it, and no memory."""
    owner = self.two_nodes(ended)
    record = {**before.job, "launcher_alias": "node-a", "execution_binding": binding_payload()}
    owner.job = CStoreJobRunning.from_dict(record).to_dict()
    owner.job.setdefault("timeline", [])
    owner.r1fs, owner.reason = before.r1fs, None
    return owner

  def assert_stopped(self, owner, *, missing, reports):
    info = owner.job["stop_info"]
    self.assertEqual((owner.job["job_status"], info["reason"], info.get("missing_reports"),
                      len(owner.job["pass_reports"])), ("STOPPED", "engagement_revoked", missing, reports))
    self.assertNotIn("engagement_end", owner.job)

  def test_a_restart_during_the_wait_and_a_failed_engagement_read_keep_the_wait_and_the_end(self):
    for later in ("unreadable", "engagement_not_found"):
      with self.subTest(later=later):
        before, _ = self.unreadable_report()
        self.tick(before, 100)
        owner = self.restarted(before, later)
        self.tick(owner, 200)
        self.assertEqual((owner.job["job_status"], owner.job["pass_reports"]), ("COLLECTING", []))
        self.tick(owner, 340)  # 240 s after the first try, not after the restart
        self.assert_stopped(owner, missing=[{"node": "node-b", "report_cid": "report-b"}], reports=1)

  def test_the_wait_survives_the_real_record_write(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    owner = self.restarted(self.unreadable_report()[0], "engagement_revoked")

    class Stored(EngagementOwner):
      def _write_job_record(self, key, value, **kwargs):
        return PentesterApi01Plugin._write_job_record(self, key, value, **kwargs)

      def chainstore_hset(self, hkey, key, value):
        self.job = deepcopy(value)

    owner.__class__ = Stored
    self.tick(owner, 100)
    self.assertEqual(owner.job["engagement_end"], {"reason": "engagement_revoked", "at": 100})
    self.assertEqual(owner.job["collecting"], {"since": 100, "tries": 0, "failures": 1, "left_out": ["node-b"],
                                               "reason": None, "retry_at": 130})
    self.tick(owner, 340)
    self.assert_stopped(owner, missing=[{"node": "node-b", "report_cid": "report-b"}], reports=1)

  def test_a_record_without_the_new_fields_ends_and_names_the_report_that_never_read(self):
    for ended, reason in (("engagement_revoked", "engagement_revoked"), (None, "worker_error")):
      with self.subTest(ended=ended):
        before, _ = self.unreadable_report()
        before.job["job_status"] = "COLLECTING"
        owner = self.restarted(before, ended)
        self.assertNotIn("engagement_end", owner.job)
        for now in (100, 340):
          self.tick(owner, now)
        self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], len(owner.job["pass_reports"])),
                         ("STOPPED", reason, 1))
        self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": "report-b"}])

  def test_a_dead_node_and_failed_engagement_reads_do_not_leave_the_job_open(self):
    owner, publish = self.failing_upload("engagement_revoked")
    publish("node-b", error_class="report_storage_failed")  # node-a is dead: no row, ever
    self.tick(owner, 90)
    owner.ended, owner.reason = "unreadable", None
    for now in (100, 400):
      self.tick(owner, now)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "engagement_revoked"))

  def test_a_row_missing_after_a_restart_does_not_hide_the_end(self):
    owner, publish = self.failing_upload("engagement_revoked")
    owner.reason = None
    self.tick(owner, 100)
    owner._engagement_stop_reads = {}
    owner.ended = "engagement_not_found"
    owner.now = 120
    publish("node-b", error_class="report_storage_failed")
    publish("node-a", canceled=True, report_cid="worker-report")
    self.tick(owner, 120)
    self.assert_stopped(owner, missing=[{"node": "node-b", "report_cid": None}], reports=1)

  def test_a_report_read_during_the_wait_is_not_lost_by_a_later_failed_read(self):
    owner, _ = self.unreadable_report()
    for now in (100, 310):
      self.tick(owner, now)
    del owner.r1fs.values["worker-report"]
    self.tick(owner, 340)
    self.assert_stopped(owner, missing=[{"node": "node-b", "report_cid": "report-b"}], reports=1)

  def test_a_store_that_fails_for_ever_after_the_reports_read_ends_the_job_and_names_every_node(self):
    owner, saved = self.unreadable_report()
    self.tick(owner, 100)
    owner.r1fs.values["report-b"] = saved
    owner.r1fs.add_json = lambda *args, **kwargs: None
    for now in (130, 399, 400, 410, 420):
      self.tick(owner, now)
      self.assertEqual(owner.job["job_status"], "COLLECTING")
    self.tick(owner, 430)
    self.assert_stopped(owner, reports=0, missing=[{"node": "node-a", "report_cid": "worker-report"},
                                                   {"node": "node-b", "report_cid": "report-b"}])

  def test_a_store_outage_under_an_engagement_in_force_is_waited_out(self):
    owner, saved = self.unreadable_report()
    owner.r1fs.values["report-b"], owner.ended = saved, None
    store, owner.r1fs.add_json = owner.r1fs.add_json, lambda *args, **kwargs: None
    for now in (100, 500, 510, 520, 530):
      self.tick(owner, now)
    owner.r1fs.add_json = store
    self.tick(owner, 540)
    self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("FINALIZED", 1))
    self.assertNotIn("collecting", owner.job)

  def test_every_node_without_a_report_is_named_when_the_job_is_stopped_with_no_report_at_all(self):
    owner, publish = self.failing_upload("engagement_revoked")
    self.tick(owner, 100)
    publish("node-b", error_class="report_storage_failed")  # node-a is dead
    self.tick(owner, 400)
    self.assertEqual(owner.job["job_status"], "STOPPED")
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-a", "report_cid": None},
                                                                 {"node": "node-b", "report_cid": None}])

  def test_a_node_marked_finished_with_no_report_and_no_error_is_a_missing_report(self):
    owner = self.two_nodes(None)
    owner.job["workers"]["node-b"] = {"finished": True}
    self.tick(owner, 100)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], len(owner.job["pass_reports"])),
                     ("STOPPED", "worker_error", 1))
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def test_a_report_that_arrives_after_the_stop_is_no_longer_named_as_missing(self):
    owner, publish = self.failing_upload(None)
    publish("node-b", error_class="report_storage_failed")
    self.tick(owner, 100)
    self.assertEqual([entry["node"] for entry in owner.job["stop_info"]["missing_reports"]], ["node-a", "node-b"])
    publish("node-a", canceled=True, report_cid="worker-report")
    self.tick(owner, 110)
    self.assertEqual(owner.job["stop_info"]["missing_reports"], [{"node": "node-b", "report_cid": None}])

  def test_a_pass_without_the_report_a_node_could_not_store_never_ends_as_complete(self):
    for change in ("the row returns", "an older node rewrites the record"):
      for store_fails in (False, True):
        with self.subTest(change=change, store_fails=store_fails):
          owner, publish = self.failing_upload("engagement_revoked")
          self.tick(owner, 100)
          publish("node-b", error_class="report_storage_failed")
          self.tick(owner, 110)
          owner.ended = owner.reason = None
          if change == "an older node rewrites the record":
            del owner.job["engagement_end"]
            owner.ended = "unreadable"
          owner._engagement_stop_reads = {}
          self.tick(owner, 160)
          self.assertEqual(owner.job["job_status"], "RUNNING")
          publish("node-a", report_cid="worker-report")  # node-a always saw the row, and finished normally
          if store_fails:
            store, owner.r1fs.add_json = owner.r1fs.add_json, lambda *args, **kwargs: None
            self.tick(owner, 170)
            owner.r1fs.add_json = store
          self.tick(owner, 180)
          self.assert_stopped(owner, missing=[{"node": "node-b", "report_cid": None}], reports=1)
          report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
          self.assertEqual((report["aborted"], set(report["worker_reports"])), (True, {"node-a"}))

  def test_an_excused_node_does_not_keep_the_job_open_for_a_dead_one_when_the_row_returns(self):
    owner, publish = self.failing_upload("engagement_revoked")
    self.tick(owner, 100)
    publish("node-b", error_class="report_storage_failed")
    owner.ended = owner.reason = None
    for now in (160, 400):
      self.tick(owner, now)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "engagement_revoked"))

  def test_reports_that_do_not_merge_at_the_bound_fail_the_job_and_name_the_missing_one(self):
    owner, _ = self.unreadable_report()
    self.tick(owner, 100)
    with patch.object(finalization, "get_host_aggregated_report", return_value={}):
      self.tick(owner, 340)
    self.assertEqual((owner.job["job_status"], owner.job["failure_class"], owner.job["stop_info"]["missing_reports"]),
                     ("FAILED", "report_aggregation_failed", [{"node": "node-b", "report_cid": "report-b"}]))
    self.assertNotIn("engagement_end", owner.job)

  def outage_after_the_end(self, rows):
    """The end is on the record and every report is in, but no pass report can be stored; `rows` is what the
    engagement row answers in each try, the last three of them after the bound."""
    owner = self.two_nodes("engagement_expired", finished=False)
    self.tick(owner, 100)
    self.assertEqual(owner.job["engagement_end"]["reason"], "engagement_expired")
    saved = {**owner.r1fs.values["worker-report"], "start_port": 444, "end_port": 444, "open_ports": [444]}
    owner.r1fs.values["report-b"] = saved
    owner.job["workers"]["node-b"].update(finished=True, report_cid="report-b")
    owner.reason, store = None, owner.r1fs.add_json
    owner.r1fs.add_json = lambda *args, **kwargs: None
    for now, owner.ended in zip((120, 420, 430, 440), rows, strict=True):
      self.tick(owner, now)
      self.assertEqual(owner.job["job_status"], "COLLECTING")
    return owner, store

  def test_an_end_that_was_lifted_does_not_stop_the_job_in_a_store_outage(self):
    bad = "unreadable"
    for rows, later in (((None,) * 4, (None,)), ((None,) * 4, (bad,)), ((None,) * 4, (None, bad, None)),
                        ((bad, None, bad, bad), (bad, bad)), ((bad,) * 4, (None, bad))):
      with self.subTest(rows=rows, later=later):
        owner, store = self.outage_after_the_end(rows)
        for now, owner.ended in enumerate(later, 450):
          self.tick(owner, now)
          self.assertEqual(owner.job["job_status"], "COLLECTING")
        owner.r1fs.add_json = store
        self.tick(owner, 460)
        self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("FINALIZED", 1))
        self.assertNotIn("engagement_end", owner.job)

  def test_an_end_that_no_read_shows_as_lifted_stops_the_job_at_the_bound(self):
    bad, ended = "unreadable", "engagement_expired"
    for rows in ((bad,) * 5, (ended,) * 5, (ended, bad, bad, ended, bad), (None, bad, bad, bad, ended)):
      with self.subTest(rows=rows):
        owner, _ = self.outage_after_the_end(rows[:4])
        owner.ended = rows[4]
        self.tick(owner, 450)
        self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"], owner.job["pass_reports"]),
                         ("STOPPED", ended, []))

  def slow_store(self):
    """Three saved reports whose reads take 90 s and fail until `owner.up`; node-d never reports."""
    owner = self.two_nodes("engagement_revoked", finished=True, report_cid="report-b")
    owner.job["workers"]["node-c"] = {"finished": True, "report_cid": "report-c", "start_port": 445, "end_port": 445}
    owner.job["workers"]["node-d"] = {"finished": False, "start_port": 446, "end_port": 446}
    for port, cid in ((444, "report-b"), (445, "report-c")):
      owner.r1fs.values[cid] = {**owner.r1fs.values["worker-report"], "start_port": port, "end_port": port,
                                "open_ports": [port]}
    owner.up, read = False, owner.r1fs.get_json

    def slow_read(cid, **kwargs):
      if cid not in ("worker-report", "report-b", "report-c"):
        return read(cid, **kwargs)
      owner.now += 90
      return read(cid, **kwargs) if owner.up else None

    owner.r1fs.get_json = slow_read
    for now in (100, 400):  # the grace gives up on node-d; the first try at the reads ends 270 s later
      self.tick(owner, now)
    self.assertEqual((owner.now, owner.job["job_status"]), (670, "COLLECTING"))
    return owner

  def test_reads_that_use_up_the_wait_in_the_first_try_get_a_second_one(self):
    owner = self.slow_store()
    owner.up = True
    self.tick(owner, 671)
    self.assertEqual(owner.now, 671)  # not on the next tick, but after the retry interval
    self.tick(owner, 701)
    self.assert_stopped(owner, missing=[{"node": "node-d", "report_cid": None}], reports=1)
    report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
    self.assertEqual(set(report["worker_reports"]), {"node-a", "node-b", "node-c"})

  def test_slow_reads_that_fail_twice_end_the_job(self):
    owner = self.slow_store()
    self.tick(owner, 701)
    self.assertEqual((owner.job["job_status"], len(owner.job["stop_info"]["missing_reports"])), ("STOPPED", 4))

  def test_a_launcher_back_after_the_bound_does_not_lose_a_report_to_one_failed_read(self):
    before, saved = self.unreadable_report()
    with patch.object(before, "_collect_node_reports", side_effect=KeyboardInterrupt), \
        self.assertRaises(KeyboardInterrupt):  # exits in its first read
      self.tick(before, 100)
    owner = self.restarted(before)
    self.tick(owner, 400)
    self.assertEqual(owner.job["job_status"], "COLLECTING")
    owner.r1fs.values["report-b"] = saved
    self.tick(owner, 430)
    self.assertEqual(owner.job["job_status"], "FINALIZED")

  def test_a_pass_with_no_readable_report_ends_without_a_pass_report(self):
    owner, _ = self.unreadable_report()
    del owner.r1fs.values["worker-report"]
    for now in (100, 339):
      self.tick(owner, now)
      self.assertEqual(owner.job["job_status"], "COLLECTING")
    self.tick(owner, 370)
    self.assert_stopped(owner, reports=0, missing=[{"node": "node-a", "report_cid": "worker-report"},
                                                   {"node": "node-b", "report_cid": "report-b"}])
    self.assertIs(owner.job["stop_info"]["pass_report_unavailable"], True)
    self.assertEqual(owner.archives, [])

  def test_a_launcher_back_after_the_bound_uses_the_report_that_reads(self):
    before, _ = self.unreadable_report()
    before.job["workers"]["node-c"] = {"finished": False, "start_port": 445, "end_port": 445}
    for now in (100, 400):  # the grace gives up on node-c
      self.tick(before, now)
    for readable in (True, False):
      with self.subTest(readable=readable):
        owner = self.restarted(before)
        if not readable:
          del owner.r1fs.values["worker-report"]
        self.tick(owner, 800)
        self.assertEqual(len(owner.job["pass_reports"]), int(readable))
        self.assertEqual(owner.job["job_status"], "STOPPED")
        self.assertIn({"node": "node-b", "report_cid": "report-b"}, owner.job["stop_info"]["missing_reports"])

  def test_a_launcher_that_exits_in_the_read_after_the_bound_tries_again_but_not_for_ever(self):
    class Exit(Exception):
      pass

    for exits, reports in ((2, 1), (3, 0)):
      with self.subTest(exits=exits):
        owner, _ = self.unreadable_report()
        owner.job["workers"]["node-c"] = {"finished": False, "start_port": 445, "end_port": 445}
        for now in (100, 400):  # the grace gives up on node-c
          self.tick(owner, now)
        for now in range(800, 800 + exits):
          owner = self.restarted(owner)
          with patch.object(owner, "_collect_node_reports", side_effect=Exit), self.assertRaises(Exit):
            self.tick(owner, now)
        owner = self.restarted(owner)
        self.tick(owner, 810)
        self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("STOPPED", reports))

  def test_an_end_during_the_analysis_does_not_drop_a_pass_that_was_read_after_an_outage(self):
    for discarded in (False, True):  # the end also refuses the running analysis, and its answer is dropped
      with self.subTest(discarded=discarded):
        owner = EngagementOwner(continuous=False)
        service = SimpleNamespace(**vars(owner._execution_service()), engagement_stop_state=lambda *ref: {
          "generation": 0, "stop_all_at": None, "ended": owner.reason})
        owner._execution_service = lambda: service
        read, owner._get_job_config = owner._get_job_config, MagicMock(side_effect=OSError("store down"))
        for now in (100, 400, 410, 420):
          owner.now = now
          with self.assertRaises(OSError):
            maybe_finalize_pass(owner)
        self.assertEqual(owner.job["collecting"]["tries"], 3)
        owner._get_job_config, owner.now = read, 430
        maybe_finalize_pass(owner)
        self.assertEqual(owner.job["job_status"], "ANALYZING")
        owner.reason, owner.current_allowed, owner.now = "engagement_expired", not discarded, 440
        owner.executor.run()
        maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("FINALIZED", 1))

  def test_a_restart_after_a_pass_without_a_report_was_stored_finishes_it(self):
    class Exit(Exception):
      pass

    owner, _ = self.unreadable_report()
    self.tick(owner, 100)
    with patch.object(finalization, "_finish_pass", side_effect=Exit), self.assertRaises(Exit):
      self.tick(owner, 340)
    self.assertEqual(owner.job["job_status"], "FINALIZING")
    owner = self.restarted(owner)
    self.tick(owner, 350)
    self.assert_stopped(owner, missing=[{"node": "node-b", "report_cid": "report-b"}], reports=1)

  def test_a_report_that_fails_again_after_it_was_read_is_still_in_the_pass(self):
    owner, saved = self.unreadable_report()
    self.tick(owner, 100)
    owner.r1fs.values["report-b"] = saved
    store, owner.r1fs.add_json = owner.r1fs.add_json, lambda *args, **kwargs: None
    self.tick(owner, 330)  # reads, but the pass cannot be stored
    owner.r1fs.add_json = store
    del owner.r1fs.values["report-b"]
    self.tick(owner, 350)
    self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("FINALIZED", 1))
    report = owner.r1fs.values[owner.job["pass_reports"][0]["report_cid"]]
    self.assertEqual(set(report["worker_reports"]), {"node-a", "node-b"})

  def test_a_launch_that_failed_after_the_end_stays_a_worker_error(self):
    owner, publish = self.failing_upload("engagement_revoked")
    publish("node-b", error_class="launch_failed")
    self.tick(owner, 100)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "worker_error"))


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

  # Refusals of a new pass that neither hold the job with an entry nor stop it.
  OTHER_REFUSALS = ("account_changed", "not_found", "forbidden", "ineligible_node", "contract_archived",
                    "contract_expired", "invalid_execution_binding")

  def test_a_soft_stop_between_passes_ends_the_job_whatever_refuses_the_next_pass(self):
    ref = {"pass_nr": 1, "report_cid": "pass-report", "risk_score": 0}
    for denial in self.OTHER_REFUSALS + ("store_unavailable", "engagement_suspended", None):
      for refused_before in (True, False) if denial else (False,):
        with self.subTest(denial=denial, refused_before=refused_before):
          owner = self.held()
          owner.new_pass_denial = denial
          owner.job["pass_reports"] = [dict(ref)]
          owner.r1fs.values["pass-report"] = {"pass_nr": 1}
          if refused_before:
            maybe_finalize_pass(owner)
            self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 1))
          stop_monitoring(owner, "job-1", "SOFT")
          owner.now = 161
          maybe_finalize_pass(owner)
          self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "soft_stop"))
          self.assertEqual([job["pass_reports"] for job in owner.archives], [[ref]])
          owner.suspended = False
          owner.now = 9000
          maybe_finalize_pass(owner)
          self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("STOPPED", 1))
          self.assertNotIn("pass_started", [event["type"] for event in owner.job["timeline"]])

  def test_without_a_stop_any_other_refusal_leaves_the_job_running_until_it_clears(self):
    for denial in self.OTHER_REFUSALS:
      with self.subTest(denial=denial):
        owner = self.held()
        owner.new_pass_denial = denial
        for owner.now in (100, 161):
          maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], owner.job["job_pass"], owner.job["timeline"]), ("RUNNING", 1, []))
        owner.suspended = False
        owner.now = 222
        maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 2))

  def test_a_soft_stop_lets_the_running_pass_finish_first(self):
    owner = SuspendedOwner().running_pass()
    owner.new_pass_denial = "account_changed"
    stop_monitoring(owner, "job-1", "SOFT")
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.job["workers"]["node-a"]["finished"]), ("SCHEDULED_FOR_STOP", False))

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


class AccountsUnreadableOwner(EngagementOwner):
  """Held before its next pass; the real service answers, through the plugin's seam, over accounts it cannot read."""

  def __init__(self):
    super().__init__()
    self.job.update(next_pass_at=50, pass_reports=[{"pass_nr": 1, "report_cid": "pass-report", "risk_score": 0}])
    self.r1fs.values["pass-report"] = {"pass_nr": 1}
    self.service = TenantAdministrationService(SimpleNamespace(get_account=self.unreadable),
                                               SimpleNamespace(namespace=self.job["execution_binding"]["namespace"]))
    self.account_reads = 0

  def unreadable(self, account_id):
    self.account_reads += 1
    raise IdentityStoreError("unreachable")

  def _execution_service(self):
    return self.service

  def _execution_denial_reason(self, job_specs, **kwargs):
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin._execution_denial_reason(self, job_specs, **kwargs)


class TestContinuousJobWhileTheAccountStoreIsDown(unittest.TestCase):
  def refused(self):
    mock_plugin_modules()
    owner = AccountsUnreadableOwner()
    for owner.now in (100, 101, 102):
      maybe_finalize_pass(owner)
    self.assertGreater(owner.account_reads, 0)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"], owner.job["timeline"]), ("RUNNING", 1, []))
    return owner

  def accounts_are_back(self, owner):
    owner.service = SimpleNamespace(reauthorize_execution=lambda binding, **kwargs: None)
    owner.now = 9000
    maybe_finalize_pass(owner)

  def test_a_short_outage_neither_stops_the_job_nor_writes_an_entry_and_the_next_pass_starts_after_it(self):
    owner = self.refused()
    self.accounts_are_back(owner)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("RUNNING", 2))

  def test_a_soft_stop_ends_the_job_during_the_outage_and_no_pass_starts_after_it(self):
    owner = self.refused()
    stop_monitoring(owner, "job-1", "SOFT")
    owner.now = 161
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], owner.job["stop_info"]["reason"]), ("STOPPED", "soft_stop"))
    self.assertEqual([[ref["report_cid"] for ref in job["pass_reports"]] for job in owner.archives], [["pass-report"]])
    self.accounts_are_back(owner)
    self.assertEqual((owner.job["job_status"], owner.job["job_pass"]), ("STOPPED", 1))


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
