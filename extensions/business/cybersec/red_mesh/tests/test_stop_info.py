"""RM-269 K: a STOPPED job records why, by whom, when and how far it was stopped, at each real stop site."""
from datetime import datetime
from unittest.mock import MagicMock, patch
import unittest

from extensions.business.cybersec.red_mesh.constants import MAX_CONTINUOUS_PASSES
from extensions.business.cybersec.red_mesh.models import CStoreJobFinalized, CStoreJobRunning, JobArchive
from extensions.business.cybersec.red_mesh.services.control import stop_and_delete_job, stop_monitoring
from extensions.business.cybersec.red_mesh.services.engagement_stop import STOP_ALL_REASON
from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass, stop_for_stop_all
from extensions.business.cybersec.red_mesh.services.reconciliation import (
  build_stop_info, reconcile_workers_from_live,
)

from .test_engagement_end_stop import EngagementOwner


def _live(job_id, worker, progress, pass_nr=1):
  return {f"{job_id}:{worker}": {
    "job_id": job_id, "worker_addr": worker, "pass_nr": pass_nr, "assignment_revision_seen": 1,
    "progress": progress, "phase": "scanning", "ports_scanned": 1, "ports_total": 10,
    "open_ports_found": [], "completed_tests": [], "updated_at": 100.0, "started_at": 90.0,
    "first_seen_live_at": 90.0, "last_seen_at": 100.0, "finished": False,
  }}


class TestStopInfoAtEachStopSite(unittest.TestCase):

  def assert_info(self, job, reason, actor, progress=None, status="STOPPED"):
    info = job["stop_info"]
    self.assertEqual((info["reason"], info["actor"], info["progress"]), (reason, actor, progress))
    self.assertEqual(datetime.fromisoformat(info["at"]).utcoffset().total_seconds(), 0)
    self.assertEqual(job["job_status"], status)

  def test_operator_hard_stop(self):
    owner = EngagementOwner().running_pass()
    stop_monitoring(owner, "job-1", "HARD")
    self.assert_info(owner.job, "operator", "user")

  def test_operator_stop_and_delete(self):
    owner = EngagementOwner().running_pass()
    with patch("extensions.business.cybersec.red_mesh.services.control.purge_job", return_value={"status": "success"}):
      stop_and_delete_job(owner, "job-1")
    self.assert_info(owner.job, "operator", "user")

  def test_each_engagement_end_reason_is_recorded_as_a_system_stop(self):
    for reason in ("engagement_expired", "engagement_revoked", "contract_archived", "engagement_not_found"):
      with self.subTest(reason=reason):
        owner = EngagementOwner(reason=reason).running_pass()
        maybe_finalize_pass(owner)
        self.assert_info(owner.job, reason, "system")

  def test_engagement_stop_all(self):
    owner = EngagementOwner().running_pass()
    self.assertTrue(stop_for_stop_all(owner, owner.job, {"stop_all_at": "2026-12-19T00:00:00+00:00", "generation": 1}))
    self.assert_info(owner.job, STOP_ALL_REASON, "system")

  def test_soft_stop_after_a_completed_pass_is_100_percent(self):
    owner = EngagementOwner()
    owner.job["job_status"] = "SCHEDULED_FOR_STOP"
    owner.current_allowed = False
    maybe_finalize_pass(owner)
    self.assert_info(owner.job, "soft_stop", "user", 100.0)
    self.assertEqual(owner.archives[-1]["stop_info"]["reason"], "soft_stop")

  def test_soft_stop_after_an_empty_abort_pass_has_no_progress(self):
    owner = EngagementOwner()
    owner.job["job_status"] = "SCHEDULED_FOR_STOP"
    owner.job["job_pass"] = 2
    owner.current_allowed = False
    empty = {"aborted": True, "empty": True, "abort_phase": "scanning", "abort_reason": "unreachable", "abort_reason_class": "host_failed"}
    with patch("extensions.business.cybersec.red_mesh.services.finalization._pass_abort_state", return_value=empty):
      maybe_finalize_pass(owner)
    self.assert_info(owner.job, "soft_stop", "user", None)

  def test_soft_stop_after_a_partial_abort_pass_has_no_progress(self):
    owner = EngagementOwner()
    owner.job["job_status"] = "SCHEDULED_FOR_STOP"
    owner.job["job_pass"] = 2
    owner.current_allowed = False
    partial = {"aborted": True, "empty": False, "abort_phase": "scanning", "abort_reason": "unreachable", "abort_reason_class": "host_failed"}
    with patch("extensions.business.cybersec.red_mesh.services.finalization._pass_abort_state", return_value=partial):
      maybe_finalize_pass(owner)
    self.assert_info(owner.job, "soft_stop", "user", None)

  def test_pass_cap_stop_is_a_completed_pass(self):
    owner = EngagementOwner()
    owner.job["job_pass"] = MAX_CONTINUOUS_PASSES
    owner.current_allowed = False
    maybe_finalize_pass(owner)
    self.assert_info(owner.job, "max_passes", "system", 100.0)

  def test_worker_error_found_in_reconciliation(self):
    job_specs = {"job_id": "job-1", "job_status": "RUNNING", "job_pass": 2, "launcher": "launcher-A",
                 "workers": {"worker-A": {"start_port": 1, "end_port": 10, "assignment_revision": 3}}}
    payloads = _live("job-1", "worker-A", 30.0, pass_nr=2)
    payloads["job-1:worker-A"].update(assignment_revision_seen=3, phase="failed", error_class="launch_failed",
                                      finished=True)
    repo = MagicMock()
    repo.get_job.return_value = job_specs
    repo.list_live_progress.return_value = payloads
    owner = MagicMock(ee_addr="launcher-A")
    owner._get_job_state_repository.return_value = repo
    owner._normalize_job_record.side_effect = lambda key, raw: (key, raw)
    owner.time.return_value = 100.0
    self.assertTrue(reconcile_workers_from_live(owner, "job-1", live_payloads=payloads))
    self.assertEqual(job_specs["job_status"], "FAILED")
    self.assertNotIn("stop_info", job_specs)  # STOPPED-only: a FAILED job was not "stopped early"

  def test_a_finalized_job_has_no_stop_info(self):
    owner = EngagementOwner(continuous=False)
    owner.current_allowed = False
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "FINALIZED")
    self.assertNotIn("stop_info", owner.archives[-1])


class TestStopProgress(unittest.TestCase):

  def test_progress_is_the_mean_of_the_workers_with_a_sample_and_null_without(self):
    owner = EngagementOwner()
    owner.job["workers"] = {"a": {"assignment_revision": 1}, "b": {"assignment_revision": 1},
                            "c": {"assignment_revision": 1}}
    live = {**_live("job-1", "a", 20.0), **_live("job-1", "b", 60.0)}  # c has no sample
    self.assertEqual(build_stop_info(owner, owner.job, "operator", "user", live_payloads=live)["progress"], 40.0)
    self.assertIsNone(build_stop_info(owner, owner.job, "operator", "user", live_payloads={})["progress"])


class TestStopInfoSurvivesArchiving(unittest.TestCase):
  INFO = {"reason": "operator", "actor": "user", "at": "2026-12-19T10:00:00+00:00", "progress": 12.5}

  def test_job_record_stub_and_archive_keep_it_and_old_records_have_none(self):
    running = {"job_id": "j", "job_status": "STOPPED", "run_mode": "SINGLEPASS", "launcher": "l", "target": "t",
               "start_port": 1, "end_port": 2, "date_created": 1, "job_config_cid": "cc", "stop_info": self.INFO}
    self.assertEqual(CStoreJobRunning.from_dict(running).to_dict()["stop_info"], self.INFO)
    stub = {**running, "job_cid": "c", "job_config_cid": "cc", "date_completed": 2}
    self.assertEqual(CStoreJobFinalized.from_dict(stub).to_dict()["stop_info"], self.INFO)
    archive = {"job_id": "j", "job_config": {}, "timeline": [], "passes": [], "ui_aggregate": {},
               "duration": 1, "date_created": 1, "date_completed": 2, "stop_info": self.INFO}
    self.assertEqual(JobArchive.from_dict(archive).to_dict()["stop_info"], self.INFO)
    del archive["stop_info"]
    self.assertNotIn("stop_info", JobArchive.from_dict(archive).to_dict())
