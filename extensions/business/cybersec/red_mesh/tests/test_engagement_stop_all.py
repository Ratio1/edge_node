"""RM-164 Phase 2b / RM-165 contract (roe-targeting-and-reach.md, stop-all): the engagement row write, its
replay and read-back, the permission split, the write paths that must keep the marker, and the launch facts."""
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import uuid4

from . import test_tenant_engagements as base  # a module import: pytest must not collect its classes here
from types import SimpleNamespace

from extensions.business.cybersec.red_mesh.services.engagement_stop import (
  engagement_stop_state, halt_local_engagement_jobs, serve_stop_all)
from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
from extensions.business.cybersec.red_mesh.tenancy.engagements import STOP_ALL_KEYS, validate_engagement
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
from . import test_engagement_end_stop as end_stop  # a module import, as above
from . import test_tenant_engagement_plugin as base_plugin


class TestEngagementStopAllService(unittest.TestCase):
  setUp_engagements = base.TestTenantEngagements.setUp
  new_tenant = base.TestTenantEngagements.new_tenant
  fields = base.TestTenantEngagements.fields
  default_assets = base.TestTenantEngagements.default_assets
  create = base.TestTenantEngagements.create
  refused = base.TestTenantEngagements.refused

  def setUp(self):
    self.setUp_engagements()
    self.service.clock = lambda: datetime(2026, 10, 15, tzinfo=timezone.utc)
    self.engagement = self.create()["data"]
    self.id = self.engagement["engagementId"]

  def stop(self, request_id=None, reason="Client called stop", actor=None):
    return self.service.stop_engagement_jobs(actor or self.actor, self.tenant, self.id,
                                             request_id or str(uuid4()), reason)

  def row(self):
    return self.store.get("engagement", self.tenant, self.id)

  def read(self):
    return self.service.get_engagement(self.actor, self.tenant, self.id)["data"]["engagement"]

  def test_one_write_sets_the_suspend_and_the_marker_and_the_read_shows_it(self):
    request_id = str(uuid4())
    writes = len(self.owner.writes)
    result = self.stop(request_id, " Client called stop ")
    self.assertTrue(result["success"], result)
    self.assertEqual(len(self.owner.writes), writes + 1)
    data = result["data"]
    self.assertEqual((data["engagementId"], data["replayed"], data["stopAllGeneration"]), (self.id, False, 1))
    row = self.row()
    self.assertEqual((row["suspended"], row["suspend_reason"], row["stop_all_generation"], row["stop_all_by"],
                      row["stop_all_reason"], row["stop_all_request_id"], row["stop_all_at"]),
                     (True, "Client called stop", 1, "creator", "Client called stop", request_id, data["stopAllAt"]))
    read = self.read()
    self.assertEqual((read["stopAllAt"], read["stopAllBy"], read["stopAllReason"], read["status"]),
                     (data["stopAllAt"], "creator", "Client called stop", "suspended"))
    self.assertNotIn("stopAllRequestId", read)
    self.assertNotIn(request_id, str(read))
    self.assertEqual(read["engagementHash"], self.engagement["engagementHash"])

  def test_a_replay_writes_nothing_and_a_new_request_raises_the_generation(self):
    request_id = str(uuid4())
    first = self.stop(request_id)["data"]
    writes = len(self.owner.writes)
    replay = self.stop(request_id, "other words")["data"]
    self.assertEqual((replay["replayed"], replay["stopAllAt"], len(self.owner.writes)), (True, first["stopAllAt"], writes))
    self.service.clock = lambda: datetime(2026, 10, 16, tzinfo=timezone.utc)
    second = self.stop()["data"]
    self.assertEqual((second["replayed"], second["stopAllGeneration"], self.row()["suspended"]), (False, 2, True))
    # The suspend of the first stop-all is kept: its reason and time are not rewritten.
    self.assertEqual(self.row()["suspend_reason"], "Client called stop")

  def test_a_revoked_engagement_takes_the_marker_without_a_suspend(self):
    self.assertTrue(self.service.revoke_engagement(self.actor, self.tenant, self.id, "Done")["success"])
    result = self.stop()
    self.assertTrue(result["success"], result)
    row = self.row()
    self.assertEqual((row["active"], row["stop_all_generation"]), (False, 1))
    self.assertNotIn("suspended", row)
    validate_engagement(row, (self.tenant, self.id))

  def serve(self, data):
    """A fresh serving node on the same store: its own memory, the shared engagement rows."""
    node = LauncherOwner(self.service)
    node.chainstore_hgetall = lambda hkey: {}
    serve_stop_all(node, data)
    return [details for event, details in node.audit if event == "engagement_stop_all"]

  def test_every_serving_call_is_audited_with_its_request_id_and_replay(self):
    # The audit log is per node and in memory: a retry is a visible duplicate, never a lost event.
    request_id = str(uuid4())
    first = self.serve(self.stop(request_id)["data"])
    writes = len(self.owner.writes)
    retry = self.serve(self.stop(request_id)["data"])
    self.assertEqual([(audit["request_id"], audit["replayed"]) for audit in first + retry],
                     [(request_id, False), (request_id, True)])
    self.assertEqual(len(self.owner.writes), writes)  # serving writes no row

  def test_a_failed_write_or_read_back_answers_unconfirmed_with_the_marker_it_wrote(self):
    # I-290: the serving node still stops its own jobs on this answer, then answers 503 for a retry.
    self.owner.fail_write = len(self.owner.writes) + 1
    result = self.stop()
    self.assertTrue(result["success"], result)
    self.assertEqual((result["data"]["confirmed"], result["data"]["stopAllGeneration"], result["data"]["replayed"]),
                     (False, 1, False))
    self.owner.fail_write = None
    self.assertNotIn("suspended", self.row())
    real_put = self.store.put
    self.store.put = lambda *args, **kwargs: None  # the write is lost: the read-back has no marker
    self.assertFalse(self.stop()["data"]["confirmed"])
    self.store.put = real_put
    self.assertTrue(self.stop()["data"]["confirmed"])

  def test_refusals(self):
    self.refused(self.stop(reason=" "), 400, "invalid_request")
    self.refused(self.stop(reason="x" * 501), 400, "invalid_request")
    self.refused(self.stop(request_id="not-a-uuid"), 400, "invalid_request")
    self.refused(self.service.stop_engagement_jobs(self.actor, self.tenant, "en_" + str(uuid4()), str(uuid4()), "x"),
                 404, "not_found")
    self.owner.account("viewer", memberships=[{"role": "tenant_user", "tenant_id": self.tenant}])
    self.refused(self.stop(actor={"account_id": "viewer"}), 403, "forbidden")

  def test_tasks_stop_halts_and_resume_still_needs_engagements_revoke(self):
    self.owner.account("platform-pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    pentester = {"account_id": "platform-pentester"}
    self.assertTrue(self.stop(actor=pentester)["success"])
    self.refused(self.service.resume_engagement(pentester, self.tenant, self.id, "go"), 403, "forbidden")
    self.assertTrue(self.service.resume_engagement(self.actor, self.tenant, self.id, "go")["success"])

  def test_every_engagement_write_path_keeps_the_marker(self):
    self.stop()
    marker = {key: self.row()[key] for key in STOP_ALL_KEYS}
    kept = lambda: self.assertEqual({key: self.row().get(key) for key in STOP_ALL_KEYS}, marker)
    self.assertTrue(self.service.resume_engagement(self.actor, self.tenant, self.id, "go")["success"])
    kept()
    self.assertTrue(self.service.suspend_engagement(self.actor, self.tenant, self.id, "hold")["success"])
    kept()
    self.assertTrue(self.service.revoke_engagement(self.actor, self.tenant, self.id, "Done")["success"])
    kept()
    self.assertEqual(self.stop()["data"]["stopAllGeneration"], 2)

  def test_a_replacement_revoke_keeps_the_marker(self):
    self.stop()
    marker = {key: self.row()[key] for key in STOP_ALL_KEYS}
    new = {"tenant_id": self.tenant, "engagement_id": "en_" + str(uuid4()), "supersedes": self.id,
           "revoke_superseded": True, "created_by": "creator", "created_at": "2026-12-20T00:00:00+00:00"}
    self.service._finish_replacement(new)
    row = self.row()
    self.assertEqual((row["active"], {key: row[key] for key in STOP_ALL_KEYS}), (False, marker))

  def test_the_validator_refuses_a_malformed_marker(self):
    self.stop()
    row, ids = self.row(), (self.tenant, self.id)
    for bad in ({key: value for key, value in row.items() if key != "stop_all_by"},
                {**row, "stop_all_generation": 0}, {**row, "stop_all_generation": True},
                {**row, "stop_all_reason": " "}, {**row, "stop_all_request_id": "x"},
                {**row, "stop_all_at": "2026-10-15T00:00:00"}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        validate_engagement(bad, ids)

  def test_a_launch_after_the_resume_snapshots_the_generation(self):
    tenant = self.store.get("tenant", self.tenant)
    facts = lambda: self.service._execution_engagement(tenant, self.row(), self.row()["assets"][0])
    self.assertNotIn("stop_all_generation", facts())
    self.stop()
    with self.assertRaises(Exception) as caught:
      facts()
    self.assertEqual(caught.exception.error, "engagement_suspended")
    self.service.resume_engagement(self.actor, self.tenant, self.id, "go")
    self.assertEqual(facts()["stop_all_generation"], 1)

  def test_the_stop_state_reads_the_generation_and_the_end(self):
    self.assertEqual(self.service.engagement_stop_state(self.tenant, self.id),
                     {"generation": 0, "stop_all_at": None, "ended": None})
    stopped = self.stop()["data"]
    self.assertEqual(self.service.engagement_stop_state(self.tenant, self.id),
                     {"generation": 1, "stop_all_at": stopped["stopAllAt"], "ended": None})
    self.service.revoke_engagement(self.actor, self.tenant, self.id, "Done")
    self.assertEqual(self.service.engagement_stop_state(self.tenant, self.id)["ended"], "engagement_revoked")


class StopStateService:
  """The `engagement_stop_state` seam: a scripted answer or an outage, and the reads it served."""

  def __init__(self, generation=0, ended=None):
    self.state = {"generation": generation, "stop_all_at": STOP_AT if generation else None, "ended": ended}
    self.down = False
    self.reads = []

  def engagement_stop_state(self, tenant_id, engagement_id):
    self.reads.append((tenant_id, engagement_id))
    if self.down:
      raise TenantStoreError("down")
    return dict(self.state)


STOP_AT = "2026-10-15T00:00:00+00:00"
STOP_EPOCH = datetime.fromisoformat(STOP_AT).timestamp()


class LauncherOwner(end_stop.EngagementOwner):
  def __init__(self, service=None, **kwargs):
    super().__init__(**kwargs)
    self.service = service or StopStateService()
    self.now = STOP_EPOCH + 1

  def _execution_service(self):
    return self.service

  def events(self, kind):
    return [event for event in self.job["timeline"] if event["type"] == kind]


class TestLauncherStopAll(unittest.TestCase):
  def test_a_running_job_under_a_newer_generation_is_hard_stopped_with_the_reason(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "STOPPED")
    stopped = owner.events("stopped")
    self.assertEqual(len(stopped), 1)
    self.assertEqual(stopped[0]["meta"], {"reason": "engagement_stop_all", "stop_all_at": STOP_AT})
    self.assertTrue(owner.job["workers"]["node-a"]["finished"])
    self.assertIn("job_stopped_engagement_stop_all", [event for event, _ in owner.audit])

  def test_a_job_launched_after_the_resume_is_not_stopped_by_the_earlier_marker(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    owner.job["engagement_stop_generation"] = 1
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "RUNNING")

  def test_a_failed_read_keeps_the_job_and_is_retried_on_the_next_tick(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    owner.service.down = True
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "RUNNING")
    owner.service.down = False
    owner.now += 1
    maybe_finalize_pass(owner)
    self.assertEqual((owner.job["job_status"], len(owner.service.reads)), ("STOPPED", 2))

  def test_the_engagement_is_read_at_most_once_per_15_seconds(self):
    owner = LauncherOwner().running_pass()
    for step in (0, 5, 14):
      owner.now = STOP_EPOCH + 1 + step
      maybe_finalize_pass(owner)
    self.assertEqual(len(owner.service.reads), 1)
    owner.now = STOP_EPOCH + 16
    maybe_finalize_pass(owner)
    self.assertEqual(len(owner.service.reads), 2)

  def test_a_pass_about_to_finalize_reads_fresh_so_a_halt_seen_elsewhere_ends_stopped(self):
    owner = LauncherOwner().running_pass()
    maybe_finalize_pass(owner)
    # A worker node saw the marker first, halted and acknowledged; this node's cached read is 5 s old.
    owner.service.state = {"generation": 1, "stop_all_at": STOP_AT, "ended": None}
    owner.job["workers"]["node-a"] = {"finished": True, "canceled": True, "report_cid": "worker-report",
                                      "start_port": 443, "end_port": 443}
    owner.now += 5
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "STOPPED")
    self.assertEqual(owner.job["pass_reports"], [])

  def test_a_pass_whose_workers_all_finished_normally_finalizes_with_its_report(self):
    for state in ({"generation": 1}, {"ended": "engagement_revoked"}, {"ended": "engagement_expired"}):
      with self.subTest(state=state):
        owner = LauncherOwner(StopStateService(**state), continuous=False)
        owner.current_allowed = False  # no queued analysis: the pass is recorded on this tick
        maybe_finalize_pass(owner)
        self.assertEqual((owner.job["job_status"], len(owner.job["pass_reports"])), ("FINALIZED", 1))

  def test_an_entry_still_open_60_seconds_after_the_marker_is_named_once(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    owner.job["execution_binding"]["participant_order"] = ["node-a", "node-b"]
    owner.job["workers"]["node-b"] = {"finished": False, "start_port": 443, "end_port": 443}
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "STOPPED")
    owner.now = STOP_EPOCH + 59
    maybe_finalize_pass(owner)
    self.assertEqual(owner.events("stop_all_overdue"), [])
    owner.now = STOP_EPOCH + 61
    maybe_finalize_pass(owner)
    maybe_finalize_pass(owner)
    overdue = owner.events("stop_all_overdue")
    self.assertEqual([event["meta"] for event in overdue], [{"nodes": ["node-b"]}])

  def test_nothing_is_overdue_once_every_entry_acknowledged(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    maybe_finalize_pass(owner)
    owner.now = STOP_EPOCH + 120
    maybe_finalize_pass(owner)
    self.assertEqual(owner.events("stop_all_overdue"), [])


class FakeWorker:
  def __init__(self):
    self.stopped = 0
    self.state = {"done": False}
    self.stop_event = SimpleNamespace(is_set=lambda: self.stopped > 0)
    self.thread = SimpleNamespace(is_alive=lambda: True)

  def stop(self):
    self.stopped += 1


class NodeOwner:
  """A worker node that is not the launcher: local threads, the job record, the engagement read."""

  def __init__(self, service, **job):
    self.ee_addr = "node-b"
    self.service = service
    self.now = STOP_EPOCH + 1
    self.worker = FakeWorker()
    self.scan_jobs = {"job-1": {"RM-1": self.worker}}
    self.model_test_jobs = {}
    self.job = {"job_id": "job-1", "job_status": "RUNNING", "run_mode": "SINGLEPASS", "launcher": "node-a",
                "execution_binding": end_stop.execution_binding(), "workers": {}, **job}
    self.audit = []

  def time(self):
    return self.now

  def P(self, *args, **kwargs):
    pass

  def _execution_service(self):
    return self.service

  def _get_job_state_repository(self):
    return SimpleNamespace(get_job=lambda job_id: dict(self.job) if job_id == "job-1" else None)

  def _normalize_job_record(self, key, value):
    return key, value

  def _log_audit_event(self, event, data):
    self.audit.append((event, data))


class TestNodeHalt(unittest.TestCase):
  def test_a_worker_node_stops_its_threads_on_a_newer_generation_without_the_launcher(self):
    owner = NodeOwner(StopStateService(generation=1))
    halt_local_engagement_jobs(owner)
    self.assertEqual(owner.worker.stopped, 1)
    self.assertEqual(owner.job["job_status"], "RUNNING")  # the record is the launcher's to change
    halt_local_engagement_jobs(owner)
    self.assertEqual(owner.worker.stopped, 1)

  def test_the_snapshot_generation_and_a_failed_read_keep_the_threads(self):
    owner = NodeOwner(StopStateService(generation=1), engagement_stop_generation=1)
    halt_local_engagement_jobs(owner)
    self.assertEqual(owner.worker.stopped, 0)
    down = NodeOwner(StopStateService(generation=1))
    down.service.down = True
    halt_local_engagement_jobs(down)
    self.assertEqual(down.worker.stopped, 0)
    down.service.down = False
    down.now += 1
    halt_local_engagement_jobs(down)
    self.assertEqual(down.worker.stopped, 1)

  def test_a_node_keeps_the_highest_generation_it_saw(self):
    owner = NodeOwner(StopStateService(generation=2), engagement_stop_generation=1)
    halt_local_engagement_jobs(owner)
    self.assertEqual(owner.worker.stopped, 1)
    owner.service.state["generation"] = 1  # a stale row replicated later
    owner.now += 20
    self.assertEqual(engagement_stop_state(owner, owner.job)["generation"], 2)

  def test_a_single_pass_job_of_any_profile_halts_and_marks_its_threads_when_its_engagement_ended(self):
    for profile, run_mode, halted in (("roe_strict", "SINGLEPASS", 1), (None, "SINGLEPASS", 1),
                                      (None, "CONTINUOUS_MONITORING", 0)):
      with self.subTest(profile=profile, run_mode=run_mode):
        job = {"run_mode": run_mode, **({"safety_profile": profile} if profile else {})}
        owner = NodeOwner(StopStateService(ended="engagement_revoked"), **job)
        model = FakeWorker()
        owner.model_test_jobs = {"job-1": model}
        halt_local_engagement_jobs(owner)
        self.assertEqual((owner.worker.stopped, model.stopped), (halted, halted))
        self.assertEqual(owner.worker.state.get("engagement_halt"), "engagement_revoked" if halted else None)

  def test_a_thread_that_already_finished_is_not_marked_as_cut_short(self):
    owner = NodeOwner(StopStateService(ended="engagement_revoked"))
    owner.worker.state["done"] = True
    halt_local_engagement_jobs(owner)
    self.assertEqual(owner.worker.stopped, 0)
    self.assertNotIn("engagement_halt", owner.worker.state)

  def test_one_unreadable_record_does_not_end_the_tick(self):
    owner = NodeOwner(StopStateService(generation=1))
    second = FakeWorker()
    owner.scan_jobs = {"job-0": {"RM-0": FakeWorker()}, "job-1": {"RM-1": second}}
    logs = []
    owner.P = lambda message, **kwargs: logs.append(message)

    def get_job(job_id):
      if job_id == "job-0":
        raise ValueError("corrupt")
      return dict(owner.job)
    with patch.object(NodeOwner, "_get_job_state_repository", lambda self: SimpleNamespace(get_job=get_job)):
      halt_local_engagement_jobs(owner)
    self.assertEqual(second.stopped, 1)
    self.assertTrue(any("job-0" in line and "ValueError" in line for line in logs), logs)

  def test_a_failed_read_is_logged_once_per_engagement_per_window(self):
    owner = NodeOwner(StopStateService(generation=1))
    owner.service.down = True
    owner.scan_jobs = {"job-1": {"RM-1": FakeWorker()}, "job-2": {"RM-2": FakeWorker()}}
    logs = []
    owner.P = lambda message, **kwargs: logs.append(message)
    repository = lambda self: SimpleNamespace(get_job=lambda job_id: dict(owner.job, job_id=job_id))
    with patch.object(NodeOwner, "_get_job_state_repository", repository):
      for step in (0, 1, 14):
        owner.now = STOP_EPOCH + 1 + step
        halt_local_engagement_jobs(owner)
      self.assertEqual(len([line for line in logs if "unavailable" in line]), 1)
      owner.now = STOP_EPOCH + 17
      halt_local_engagement_jobs(owner)
    self.assertEqual(len([line for line in logs if "unavailable" in line]), 2)

  def test_a_model_test_worker_is_stopped_too(self):
    owner = NodeOwner(StopStateService(generation=1))
    owner.scan_jobs, model = {}, FakeWorker()
    owner.model_test_jobs = {"job-1": model}
    halt_local_engagement_jobs(owner)
    self.assertEqual(model.stopped, 1)


class TestServingNode(unittest.TestCase):
  """The plugin side of the endpoint: the engagement's jobs in this tenant, the ones this node launched
  stopped before the answer, and the audit."""

  def owner(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    other = dict(owner.job, job_id="job-2", launcher="node-b")
    foreign = dict(owner.job, job_id="job-3",
                   execution_binding={**owner.job["execution_binding"], "tenant_id": "tn_22222222-2222-4222-8222-222222222222"})
    done = dict(owner.job, job_id="job-4", job_status="FINALIZED")
    jobs = {"job-2": other, "job-3": foreign, "job-4": done}
    owner.chainstore_hgetall = lambda hkey: {"job-1": dict(owner.job), **{key: dict(value) for key, value in jobs.items()}}
    return owner

  def test_the_answer_lists_the_engagement_jobs_and_the_own_ones_are_stopped(self):
    owner = self.owner()
    binding = owner.job["execution_binding"]
    data = {"tenantId": binding["tenant_id"], "engagementId": binding["engagement_id"], "stopAllAt": STOP_AT,
            "stopAllGeneration": 1, "stopAllReason": "Client called stop", "actor": "creator", "replayed": False,
            "requestId": str(uuid4())}
    answer = serve_stop_all(owner, data)
    self.assertEqual(answer, {"engagementId": binding["engagement_id"], "stopAllAt": STOP_AT, "replayed": False,
                              "jobs": [{"jobId": "job-1", "launcher": "node-a", "jobStatus": "RUNNING"},
                                       {"jobId": "job-2", "launcher": "node-b", "jobStatus": "RUNNING"}]})
    self.assertEqual(owner.job["job_status"], "STOPPED")
    self.assertIn(("engagement_stop_all", {"tenant_id": binding["tenant_id"], "engagement_id": binding["engagement_id"],
                                           "reason": "Client called stop", "actor": "creator", "job_count": 2,
                                           "request_id": data["requestId"], "replayed": False, "confirmed": True}),
                  owner.audit)
    serve_stop_all(owner, dict(data, confirmed=False))   # I-290: an unconfirmed write is audited as such
    self.assertFalse(owner.audit[-1][1]["confirmed"])

  def stop_all_data(self, owner, **changes):
    binding = owner.job["execution_binding"]
    return {"tenantId": binding["tenant_id"], "engagementId": binding["engagement_id"], "stopAllAt": STOP_AT,
            "stopAllGeneration": 1, "stopAllReason": "Client called stop", "actor": "creator", "replayed": False,
            "requestId": str(uuid4()), **changes}

  def test_a_first_call_whose_serving_failed_after_the_write_has_its_retry_audited(self):
    owner = self.owner()
    data = self.stop_all_data(owner)
    with patch("extensions.business.cybersec.red_mesh.services.engagement_stop.engagement_jobs",
               side_effect=RuntimeError("down")):
      with self.assertRaises(RuntimeError):
        serve_stop_all(owner, data)
    serve_stop_all(owner, {**data, "replayed": True})
    self.assertEqual([(details["request_id"], details["replayed"]) for event, details in owner.audit
                      if event == "engagement_stop_all"], [(data["requestId"], True)])

  def test_a_replay_after_a_resume_lists_only_the_jobs_the_stop_covers(self):
    owner = LauncherOwner(StopStateService(generation=1)).running_pass()
    stopping = dict(owner.job, job_id="job-2", launcher="node-b", job_status="SCHEDULED_FOR_STOP")
    jobs = [dict(owner.job, launcher="node-b"), stopping]
    owner.chainstore_hgetall = lambda hkey: {job["job_id"]: dict(job) for job in jobs}
    data = self.stop_all_data(owner)
    for replayed in (False, True):
      with self.subTest(replayed=replayed):
        answer = serve_stop_all(owner, {**data, "replayed": replayed})
        self.assertEqual([(job["jobId"], job["jobStatus"]) for job in answer["jobs"]],
                         [("job-1", "RUNNING"), ("job-2", "SCHEDULED_FOR_STOP")])
        self.assertEqual((owner.audit[-1][0], owner.audit[-1][1]["job_count"]), ("engagement_stop_all", 2))
      jobs.append(dict(owner.job, job_id="job-3", engagement_stop_generation=1))  # launched after a resume

  def test_a_job_whose_stored_generation_has_a_wrong_type_is_listed_audited_and_stopped(self):
    for generation in ("1", [1], {}, True):
      with self.subTest(generation=generation):
        owner = self.owner()
        owner.job["engagement_stop_generation"] = generation
        answer = serve_stop_all(owner, self.stop_all_data(owner))
        self.assertEqual([job["jobId"] for job in answer["jobs"]], ["job-1", "job-2"])
        self.assertIn("engagement_stop_all", [event for event, _ in owner.audit])
        self.assertEqual(owner.job["job_status"], "STOPPED")


class TestStopAllEndpoint(unittest.TestCase):
  """The real plugin endpoint: signature, the row write, the answer shape and one audit per stop-all."""
  setUpClass = classmethod(lambda cls: base_plugin.TestTenantEngagementPlugin.setUpClass.__func__(cls))
  setUp_plugin = base_plugin.TestTenantEngagementPlugin.setUp
  call_json = base_plugin.TestTenantEngagementPlugin.call_json
  upload = base_plugin.TestTenantEngagementPlugin.upload
  create = base_plugin.TestTenantEngagementPlugin.create

  def setUp(self):
    self.setUp_plugin()
    self.plugin.cfg_instance_id = "jobs"  # the job records' hash; this fixture holds none

  def test_the_endpoint_answers_the_contract_shape_and_audits(self):
    engagement = self.create()["data"]
    self.events.clear()
    answer = self.call_json("stop_engagement_jobs", actor={"account_id": "platform-pentester"}, tenant_id=self.tenant,
                            engagement_id=engagement["engagementId"], request_id=str(uuid4()), reason="Client called stop")
    self.assertTrue(answer["success"], answer)
    self.assertEqual(set(answer["data"]), {"engagementId", "stopAllAt", "replayed", "jobs"})
    self.assertEqual([event for event, _ in self.events], ["engagement_stop_all"])

  def test_an_unconfirmed_write_stops_the_own_jobs_then_answers_unavailable(self):
    # I-290: a read-back lost under load must not leave the serving node's workers running.
    engagement = self.create()["data"]
    served = []
    with patch.object(self.plugin, "_call_tenant_administration", return_value={"success": True, "data": {
          "tenantId": self.tenant, "engagementId": engagement["engagementId"], "stopAllAt": "2026-10-15T00:00:00+00:00",
          "stopAllGeneration": 1, "stopAllReason": "r", "requestId": "x", "actor": "a", "replayed": False,
          "confirmed": False}}), \
         patch("extensions.business.cybersec.red_mesh.pentester_api_01.serve_stop_all", side_effect=lambda owner, data: served.append(data) or {}), \
         patch.object(self.plugin, "P"):
      answer = self.call_json("stop_engagement_jobs", actor={"account_id": "platform-pentester"}, tenant_id=self.tenant,
                              engagement_id=engagement["engagementId"], request_id=str(uuid4()), reason="r")
    self.assertEqual((answer.get("success"), answer.get("status_code"), answer.get("error")), (False, 503, "unavailable"))
    self.assertEqual(len(served), 1)


if __name__ == "__main__":
  unittest.main()
