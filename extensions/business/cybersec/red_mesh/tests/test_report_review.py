"""Report review 2.0.0 (RM-088): a per-pass verdict on a job's report.

Service-level, on the same owner double the rulebook review tests use. The
tenant admission of the three endpoints is covered by the scope matrix in
`test_tenant_rulebook_scope.py`, which lists them beside the rulebook ones.
Contract: `docs/resources/redmesh/contracts/report-review.md` (project-red-mesh).
"""
import unittest
from copy import deepcopy
from unittest import mock

from .conftest import mock_plugin_modules  # noqa: F401  (installs the plugin stubs)
from extensions.business.cybersec.red_mesh.repositories.cstore import ReportReviewStoreError
from .test_rulebook_assessment import _Owner, _sample_job_specs, checked_read_producer
from .test_scan_event_anchors import _Docs, _pdf
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services.report_review import (
  EVENT_APPROVED,
  EVENT_REJECTED,
  EVENT_REVIEWED_UPLOADED,
  approve_report,
  get_report_review,
  reject_report,
  upload_reviewed_report,
)


class TestReportReviewVerdicts(unittest.TestCase):

  def test_a_finalized_job_without_a_verdict_is_pending(self):
    owner = _Owner()
    view = get_report_review(owner, "job-1")
    self.assertEqual(view["status"], "ok")
    self.assertEqual(view["review_status"], "pending")
    self.assertIsNone(view["review"])
    self.assertEqual(view["review_revision"], 0)
    self.assertEqual(view["latest_pass_nr"], 1)
    self.assertEqual(view["history"], [])

  def test_a_job_that_is_not_finalized_is_not_reviewable(self):
    owner = _Owner(job_specs=_sample_job_specs(job_status="RUNNING"))
    view = get_report_review(owner, "job-1")
    self.assertIsNone(view["review_status"])
    self.assertFalse(view["can_approve"])
    self.assertEqual([item["code"] for item in view["approve_blocked"]], ["job_not_finalized"])

  def test_approve_records_the_signer_for_the_latest_pass(self):
    owner = _Owner()
    view = approve_report(owner, "job-1", expected_review_revision=0, note="Looks right", actor="alice", reviewer=None)
    self.assertEqual(view["status"], "ok", view)
    self.assertEqual(view["review_status"], "approved")
    self.assertEqual(view["review_revision"], 1)
    review = view["review"]
    self.assertEqual(review["state"], "approved")
    self.assertEqual(review["pass_nr"], 1)
    self.assertEqual(review["reviewer"], "alice")
    self.assertEqual(review["note"], "Looks right")
    self.assertEqual(review["nis2_submission_ref"], "")
    self.assertTrue(review["decided_at"].endswith("Z"))
    self.assertEqual([event for event, _ in owner.audit_events], [EVENT_APPROVED])
    audit = JobStateRepository(owner).get_report_review_audit("job-1")
    self.assertEqual([(row["event_type"], row["pass_nr"]) for row in audit], [(EVENT_APPROVED, 1)])

  def test_a_row_stored_with_the_old_anchor_fields_reads_without_them(self):
    owner = _Owner(job_specs=_sample_job_specs(pass_count=2))
    storage = {"attest_owed": True, "tenant_id": "t-1", "launcher": "0xai_node1", "item_type": "blackbox",
               "reviewed_on_verdict": True}
    for pass_nr in (1, 2):
      repo = JobStateRepository(owner)  # written raw: `put_report_review` would drop the old fields
      owner.chainstore_hset(hkey=repo._report_review_hkey, key=repo.report_review_key("job-1", pass_nr),
                            value={"job_id": "job-1", "pass_nr": pass_nr, "state": "approved", "review_revision": 1,
                                   "reviewer": "alice", **storage})
    view = get_report_review(owner, "job-1")
    for row in (view["review"], *view["history"]):
      self.assertEqual(set(row) & set(storage), set(), row)

  def test_the_jobs_list_summary_says_whether_a_reviewed_pdf_is_in(self):
    from extensions.business.cybersec.red_mesh.services.report_review import review_summaries
    owner = _Owner()
    self.assertEqual(review_summaries(owner, {"job-1": owner.job_specs})["job-1"]["reviewed"], False)
    JobStateRepository(owner).put_report_review({"job_id": "job-1", "pass_nr": 1, "state": "rejected", "review_revision": 1,
                                                 "reviewed_sha256": "a" * 64, "reviewed_at": "2026-12-21T10:00:00Z"})
    summary = review_summaries(owner, {"job-1": owner.job_specs})["job-1"]
    self.assertEqual((summary["review_status"], summary["reviewed"], summary["reviewedAt"]),
                     ("rejected", True, "2026-12-21T10:00:00Z"))

  def test_reject_requires_a_note(self):
    owner = _Owner()
    for note in ("", "   ", None):
      result = reject_report(owner, "job-1", expected_review_revision=0, note=note, actor="alice", reviewer=None)
      self.assertEqual(result["error"], "note_required")
    self.assertEqual(get_report_review(owner, "job-1")["review_status"], "pending")

  def test_reject_then_approve_under_the_fence(self):
    owner = _Owner()
    rejected = reject_report(owner, "job-1", expected_review_revision=0,
                             note="Findings 3 and 4 are duplicates", actor="alice", reviewer=None)
    self.assertEqual(rejected["review_status"], "rejected", rejected)
    self.assertEqual(rejected["review"]["note"], "Findings 3 and 4 are duplicates")
    self.assertEqual(rejected["review_revision"], 1)
    approved = approve_report(owner, "job-1", expected_review_revision=1, actor="bob", reviewer=None)
    self.assertEqual(approved["review_status"], "approved", approved)
    self.assertEqual(approved["review"]["reviewer"], "bob")
    self.assertEqual(approved["review"]["note"], "")
    self.assertEqual(approved["review_revision"], 2)
    self.assertEqual([event for event, _ in owner.audit_events], [EVENT_REJECTED, EVENT_APPROVED])

  def test_a_stale_revision_is_a_typed_conflict_and_a_repeat_is_a_replay(self):
    owner = _Owner()
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    wrong = approve_report(owner, "job-1", expected_review_revision=0, actor="bob", reviewer=None)
    self.assertEqual(wrong["error"], "review_revision_conflict")
    self.assertEqual(wrong["current_review_revision"], 1)
    wrong = reject_report(owner, "job-1", expected_review_revision=0, note="no", actor="bob", reviewer=None)
    self.assertEqual(wrong["error"], "review_revision_conflict")
    replay = approve_report(owner, "job-1", expected_review_revision=1, actor="bob", reviewer=None)
    self.assertTrue(replay.get("idempotent_replay"), replay)
    self.assertEqual(replay["review"]["reviewer"], "alice")
    self.assertEqual(replay["review_revision"], 1)
    for bad in (None, "x", -1):
      self.assertEqual(
        approve_report(owner, "job-1", expected_review_revision=bad, actor="bob", reviewer=None)["error"],
        "review_revision_conflict",
      )

  def test_a_newer_pass_is_pending_and_keeps_the_earlier_verdict_as_history(self):
    # A finalized record is the pruned CStoreJobFinalized: `pass_count`, no
    # `pass_reports`. Nothing re-runs a FINALIZED job today, so this pins the
    # rule for the day a re-run path exists (contract §State model).
    owner = _Owner()
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    owner.job_specs = _sample_job_specs(pass_count=2)
    view = get_report_review(owner, "job-1")
    self.assertEqual(view["review_status"], "pending")
    self.assertEqual(view["latest_pass_nr"], 2)
    self.assertIsNone(view["review"])
    self.assertEqual(view["review_revision"], 0)
    self.assertEqual([(row["pass_nr"], row["state"]) for row in view["history"]], [(1, "approved")])
    rejected = reject_report(owner, "job-1", expected_review_revision=0, note="Pass 2 regressed", actor="bob", reviewer=None)
    self.assertEqual(rejected["review"]["pass_nr"], 2)
    self.assertEqual(rejected["review_revision"], 1)
    self.assertEqual(rejected["history"][0]["state"], "approved")

  def test_verdicts_are_refused_on_a_job_that_is_not_finalized(self):
    owner = _Owner(job_specs=_sample_job_specs(job_status="RUNNING"))
    self.assertEqual(
      approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)["error"],
      "job_not_finalized")
    self.assertEqual(
      reject_report(owner, "job-1", expected_review_revision=0, note="no", actor="alice", reviewer=None)["error"],
      "job_not_finalized")

  def test_verdicts_are_refused_without_a_server_derived_actor(self):
    owner = _Owner()
    for actor in ("", None, "Not An Id!"):
      self.assertEqual(
        approve_report(owner, "job-1", expected_review_revision=0, actor=actor, reviewer=None)["error"],
        "invalid_review_actor")
      self.assertEqual(
        reject_report(owner, "job-1", expected_review_revision=0, note="no", actor=actor, reviewer=None)["error"],
        "invalid_review_actor")
    self.assertIsNone(get_report_review(owner, "job-1")["review"])

  def test_an_account_id_shaped_like_an_ip_is_stored_as_itself(self):
    # `_safe_text` would pseudonymise it; the signer is validated as an id instead.
    owner = _Owner()
    view = approve_report(owner, "job-1", expected_review_revision=0, actor="10.0.0.1", reviewer=None)
    self.assertEqual(view["review"]["reviewer"], "10.0.0.1")

  def test_the_note_passes_through_the_redaction_rule(self):
    owner = _Owner()
    view = reject_report(
      owner, "job-1", expected_review_revision=0, actor="alice",
      note="checked; password=hunter2 was the shipped default",
      reviewer=None)
    self.assertNotIn("hunter2", view["review"]["note"])
    self.assertIn("<redacted>", view["review"]["note"])

  def test_purge_removes_every_pass_row_and_the_audit(self):
    from extensions.business.cybersec.red_mesh.services.control import purge_job
    owner = _Owner()
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    owner.job_specs = _sample_job_specs(pass_count=2)
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    owner.records[(owner.cfg_instance_id, "job-1")] = owner.job_specs
    result = purge_job(owner, "job-1")
    self.assertEqual(result["status"], "success", result)
    hkey = f"{owner.cfg_instance_id}:report_review"
    self.assertEqual(owner.chainstore_hgetall(hkey), {})
    self.assertIsNone(owner.records[(f"{hkey}:audit", "job-1")])

  def test_a_verdict_that_waited_out_a_purge_is_refused_and_writes_no_row(self):
    owner = _Owner()
    owner._get_job_from_cstore = mock.MagicMock(side_effect=[owner.job_specs, None])  # admitted, then purged
    result = approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual(result["error"], "job_not_found")
    self.assertEqual(owner.chainstore_hgetall(f"{owner.cfg_instance_id}:report_review"), {})

  def test_an_unknown_contract_version_is_refused_not_misread(self):
    owner = _Owner()
    owner.chainstore_hset(f"{owner.cfg_instance_id}:report_review", "job-1:1",
                          {"job_id": "job-1", "pass_nr": 1, "state": "approved",
                           "contract_version": "1.0.0"})
    self.assertEqual(get_report_review(owner, "job-1")["error"], "review_contract_unsupported")

  def test_a_1_0_0_row_under_the_old_key_is_ignored(self):
    owner = _Owner()
    owner.chainstore_hset(f"{owner.cfg_instance_id}:report_review", "job-1",
                          {"job_id": "job-1", "state": "approved", "contract_version": "1.0.0",
                           "approved_pass_nr": 1})
    self.assertEqual(get_report_review(owner, "job-1")["review_status"], "pending")

  def test_a_verdict_and_its_reviewed_pdf_are_stored_on_a_node_that_did_not_launch_the_job(self):
    owner = _Owner()
    owner.ee_addr = "another-node"
    approved = approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual(approved["review_status"], "approved", approved)
    uploaded = upload_reviewed_report(owner, "job-1", _pdf(), actor="alice", documents=_Docs())
    self.assertEqual(uploaded["status"], "ok", uploaded)
    self.assertEqual(get_report_review(owner, "job-1")["reviewedDocument"]["sha256"], _pdf().sha256_hex)

  def test_every_reviewed_pdf_uploaded_after_the_verdict_has_one_audit_entry(self):
    owner, docs = _Owner(), _Docs()
    upload = lambda raw: upload_reviewed_report(owner, "job-1", _pdf(raw), actor="alice", documents=docs)
    events = lambda: [row["event_type"] for row in JobStateRepository(owner).get_report_review_audit("job-1")]
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    upload(b"%PDF one")
    self.assertEqual(events(), [EVENT_APPROVED, EVENT_REVIEWED_UPLOADED])
    owner.time = lambda: 1770000460.0
    upload(b"%PDF two")
    self.assertTrue(upload(b"%PDF two").get("idempotent_replay"))
    self.assertTrue(approve_report(owner, "job-1", expected_review_revision=1, actor="alice", reviewer=None)
                    .get("idempotent_replay"))
    self.assertEqual(events(), [EVENT_APPROVED, EVENT_REVIEWED_UPLOADED, EVENT_REVIEWED_UPLOADED])

  def test_an_old_pdf_sent_again_to_a_node_with_a_stale_row_keeps_the_newer_pdf(self):
    owner, docs = _Owner(), _Docs()
    upload = lambda raw: upload_reviewed_report(owner, "job-1", _pdf(raw), actor="alice", documents=docs)
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    upload(b"%PDF one")
    repo = JobStateRepository(owner)
    old_row, old_audit = deepcopy(repo.get_report_review("job-1", 1)), deepcopy(repo.get_report_review_audit("job-1"))
    owner.time = lambda: 1770000460.0
    upload(b"%PDF two")  # stored through another node
    new_row, new_audit = deepcopy(repo.get_report_review("job-1", 1)), deepcopy(repo.get_report_review_audit("job-1"))
    stale = {f"{owner.cfg_instance_id}:report_review": old_row,
             f"{owner.cfg_instance_id}:report_review:audit": old_audit}
    read = owner.chainstore_hget
    with mock.patch.object(owner, "chainstore_hget",
                           side_effect=lambda hkey, key: deepcopy(stale[hkey]) if hkey in stale else read(hkey=hkey, key=key)):
      self.assertTrue(upload(b"%PDF one").get("idempotent_replay"))
    self.assertEqual(repo.get_report_review("job-1", 1), new_row)
    self.assertEqual(repo.get_report_review_audit("job-1"), new_audit)

  def test_a_verdict_retried_on_a_node_with_a_stale_row_keeps_the_newer_pdf_and_audit(self):
    for verdict, decide, note in (("approved", approve_report, ""), ("rejected", reject_report, "Wrong scope")):
      for expected in (0, 1):  # the original request, then a repeat at the current revision
        with self.subTest(verdict=verdict, expected=expected):
          owner, docs = _Owner(), _Docs()
          upload = lambda raw: upload_reviewed_report(owner, "job-1", _pdf(raw), actor="alice", documents=docs)
          retry = lambda revision: decide(owner, "job-1", expected_review_revision=revision, note=note,
                                          actor="alice", reviewer=None)
          retry(0)
          upload(b"%PDF one")
          repo = JobStateRepository(owner)
          stale = {f"{owner.cfg_instance_id}:report_review": deepcopy(repo.get_report_review("job-1", 1)),
                   f"{owner.cfg_instance_id}:report_review:audit": deepcopy(repo.get_report_review_audit("job-1"))}
          owner.time = lambda: 1770000460.0
          upload(b"%PDF two")  # stored through another node
          new_row = deepcopy(repo.get_report_review("job-1", 1))
          new_audit = deepcopy(repo.get_report_review_audit("job-1"))
          read = owner.chainstore_hget
          with mock.patch.object(owner, "chainstore_hget",
                                 side_effect=lambda hkey, key: deepcopy(stale[hkey]) if hkey in stale
                                 else read(hkey=hkey, key=key)):
            self.assertTrue(retry(expected).get("idempotent_replay"))
          self.assertEqual(repo.get_report_review("job-1", 1), new_row)
          self.assertEqual(repo.get_report_review_audit("job-1"), new_audit)

  def test_a_verdict_sent_again_succeeds_while_the_audit_cannot_be_written(self):
    owner = _Owner()
    approve = lambda: approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    approve()
    with mock.patch.object(type(JobStateRepository(owner)), "append_report_review_audit",
                           side_effect=RuntimeError("timeout")):
      self.assertTrue(approve().get("idempotent_replay"))

  def test_a_verdict_the_peers_did_not_acknowledge_is_written_again_before_success(self):
    owner = _Owner()
    approve = lambda: approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    real = owner.chainstore_hset
    owner.chainstore_hset = lambda **kw: real(**kw) and not kw["hkey"].endswith(":report_review")  # lands locally only
    for _ in range(2):  # the request and its retry while the peers are still silent
      with self.assertRaises(ReportReviewStoreError):
        approve()
    writes = []
    owner.chainstore_hset = lambda **kw: writes.append(kw["hkey"]) or real(**kw)
    self.assertTrue(approve().get("idempotent_replay"))
    self.assertEqual([hkey.split(":", 1)[1] for hkey in writes], ["report_review", "report_review:audit"])
    writes.clear()
    self.assertTrue(approve().get("idempotent_replay"))
    self.assertEqual(writes, [])

  def test_an_unacknowledged_verdict_replaced_since_is_not_written_again(self):
    owner, docs = _Owner(), _Docs()
    approve = lambda: approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    real = owner.chainstore_hset
    owner.chainstore_hset = lambda **kw: real(**kw) and False
    with self.assertRaises(ReportReviewStoreError):
      approve()
    owner.chainstore_hset = real
    repo = JobStateRepository(owner)
    row = {**repo.get_report_review("job-1", 1), "reviewed_sha256": "f" * 64}  # changed through another node
    owner.chainstore_hset(hkey=f"{owner.cfg_instance_id}:report_review", key=repo.report_review_key("job-1", 1), value=row)
    self.assertTrue(approve().get("idempotent_replay"))
    self.assertEqual(repo.get_report_review("job-1", 1), row)

  def test_a_stored_pdf_sent_again_succeeds_while_the_audit_cannot_be_written(self):
    owner, docs = _Owner(), _Docs()
    upload = lambda: upload_reviewed_report(owner, "job-1", _pdf(), actor="alice", documents=docs)
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    upload()
    with mock.patch.object(type(JobStateRepository(owner)), "append_report_review_audit",
                           side_effect=RuntimeError("timeout")):
      self.assertTrue(upload().get("idempotent_replay"))


class TestReportReviewNis2Recommendation(unittest.TestCase):
  """A missing or stale NIS2 review is recommended on the view and never blocks (RM-348).

  `checked_read_producer` drives the real rulebook writers; its fixture archive's
  latest pass is 3, so the job record is given `pass_count=3` to agree with it.
  """

  def _owner(self, nis2_state, pass_count=3):
    owner = checked_read_producer(nis2_state)
    owner.job_specs = {**owner.job_specs, "pass_count": pass_count}
    return owner

  def _codes(self, view):
    return [item["code"] for item in view["approve_recommendations"]]

  def _approve_and_attach(self, owner):
    """Approve, then attach the reviewer's PDF; the view after both."""
    approved = approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual((approved["review_status"], approved["reopened"]), ("approved", None), approved)
    self.assertEqual(approved["review"]["nis2_submission_ref"], "")
    view = upload_reviewed_report(owner, "job-1", _pdf(), actor="alice", documents=_Docs())
    self.assertEqual((view["review_status"], view["reviewedDocument"]["sha256"]), ("approved", _pdf().sha256_hex), view)
    return view

  def test_a_job_without_a_nis2_assessment_gets_no_recommendation(self):
    owner = self._owner("missing")
    view = get_report_review(owner, "job-1")
    self.assertTrue(view["can_approve"], view)
    self.assertEqual((view["approve_blocked"], view["approve_recommendations"]), ([], []))
    approved = approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual(approved["review_status"], "approved", approved)
    self.assertEqual(approved["review"]["nis2_submission_ref"], "")

  def test_an_assessment_without_a_submitted_review_is_recommended_before_and_after_approval(self):
    for nis2_state in ("generated", "draft", "reopened"):
      with self.subTest(nis2_state=nis2_state):
        owner = self._owner(nis2_state)
        recommended = [{"code": "nis2_review_not_submitted",
                        "detail": {"profile_id": "nis2.eu_baseline.v1", "pass_nr": 3}}]
        view = get_report_review(owner, "job-1")
        self.assertEqual((view["can_approve"], view["approve_blocked"]), (True, []))
        self.assertEqual(view["approve_recommendations"], recommended)
        self.assertEqual(self._approve_and_attach(owner)["approve_recommendations"], recommended)

  def test_a_signed_report_is_filed_without_a_nis2_submission(self):
    from extensions.business.cybersec.red_mesh.services.report_review import _UNSET
    from extensions.business.cybersec.red_mesh.services.report_upload import store_signed_report
    owner = self._owner("generated")
    owner.chainstore_hkeys = lambda hkey: list(owner.chainstore_hgetall(hkey))
    result = store_signed_report(
      owner, _Docs(), job_id="job-1", checked_job=_UNSET, document=_pdf(), signers=[], actor="alice",
      identity={"pass_nr": 3, "identified_by": "footer", "unchanged": False}, tenant_id="t-1", request_id="r-1")
    self.assertEqual((result.get("status"), result.get("revision")), ("ok", 1), result)

  def test_a_submission_for_an_older_pass_is_recommended_as_stale_and_not_recorded(self):
    owner = self._owner("submitted", pass_count=4)
    view = self._approve_and_attach(owner)
    self.assertEqual(view["approve_recommendations"], [{
      "code": "nis2_submission_stale",
      "detail": {"profile_id": "nis2.eu_baseline.v1", "submitted_pass_nr": 3, "latest_pass_nr": 4},
    }])

  def test_a_failed_submission_reads_as_not_submitted(self):
    # The registry holds a pending entry with its error; the NIS2 view reads draft.
    owner = self._owner("submission_failed")
    self.assertEqual(self._codes(get_report_review(owner, "job-1")), ["nis2_review_not_submitted"])

  def test_an_unreadable_nis2_registry_reads_as_not_submitted(self):
    owner = self._owner("submitted")
    owner.chainstore_hset(f"{owner.cfg_instance_id}:rulebook_review:submissions",
                          "job-1:nis2.eu_baseline.v1", {"contract_version": "9.9.9"})
    self.assertEqual(self._codes(get_report_review(owner, "job-1")), ["nis2_review_not_submitted"])

  def test_a_legacy_reviewed_state_counts_as_submitted_for_its_pass(self):
    owner = self._owner("legacy")
    self.assertEqual(self._codes(get_report_review(owner, "job-1")), [])

  def test_a_legacy_reviewed_state_with_no_recorded_pass_is_not_submitted(self):
    owner = self._owner("legacy")
    meta = dict(owner.job_specs["rulebook_assessments"]["nis2.eu_baseline.v1"])
    meta.pop("pass_nr"); meta.pop("latest_pass_nr")
    owner.job_specs = {**owner.job_specs, "rulebook_assessments": {"nis2.eu_baseline.v1": meta}}
    self.assertEqual(self._codes(get_report_review(owner, "job-1")), ["nis2_review_not_submitted"])

  def test_a_current_submission_gets_no_recommendation_and_is_recorded(self):
    owner = self._owner("submitted")
    self.assertEqual(self._codes(get_report_review(owner, "job-1")), [])
    approved = approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual(approved["review_status"], "approved", approved)
    ref = approved["review"]["nis2_submission_ref"]
    self.assertEqual(ref["profile_id"], "nis2.eu_baseline.v1")
    self.assertEqual(ref["revision"], 1)
    self.assertTrue(ref["cid"].startswith("QmRulebook"), ref)


def _continuous(job_status="RUNNING", passes=(1,), **extra):
  """A continuous monitor's record: completed passes live in `pass_reports` until it stops."""
  return _sample_job_specs(
    run_mode="CONTINUOUS_MONITORING", job_status=job_status, job_cid=None,
    pass_reports=[{"pass_nr": nr, "report_cid": f"pass-{nr}"} for nr in passes], **extra)


class TestReportReviewContinuousJobs(unittest.TestCase):
  """Owner decision (RM-088): a continuous monitor is reviewable per completed pass, also while
  it runs; a new pass reads pending and earlier verdicts stay as history."""

  def test_a_running_monitor_reviews_its_latest_completed_pass(self):
    owner = _Owner(job_specs=_continuous(passes=(1, 2)))
    view = get_report_review(owner, "job-1")
    self.assertEqual((view["review_status"], view["latest_pass_nr"], view["can_approve"]), ("pending", 2, True))
    approved = approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual((approved["review_status"], approved["review"]["pass_nr"]), ("approved", 2), approved)

  def test_the_next_completed_pass_reads_pending_with_the_verdict_as_history(self):
    owner = _Owner(job_specs=_continuous(passes=(1,)))
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    owner.job_specs = _continuous(passes=(1, 2))
    view = get_report_review(owner, "job-1")
    self.assertEqual((view["review_status"], view["latest_pass_nr"]), ("pending", 2))
    self.assertEqual([(row["pass_nr"], row["state"]) for row in view["history"]], [(1, "approved")])
    from extensions.business.cybersec.red_mesh.services.query import list_network_jobs
    owner.records[(owner.cfg_instance_id, "job-1")] = owner.job_specs
    self.assertEqual(list_network_jobs(owner)["job-1"]["review"],
                     {"review_status": "pending", "pass_nr": 2, "reviewer": "", "decided_at": "", "reviewed": False,
                      "reviewedAt": ""})

  def test_a_running_monitors_job_data_carries_its_review(self):
    from extensions.business.cybersec.red_mesh.services.query import get_job_data
    owner = _Owner(job_specs=_continuous(passes=(1,)))
    reject_report(owner, "job-1", expected_review_revision=0, note="Too noisy", actor="bob", reviewer=None)
    self.assertEqual(get_job_data(owner, "job-1")["job"]["review"]["review_status"], "rejected")
    single = _Owner(job_specs=_sample_job_specs(job_status="RUNNING", job_cid=None))
    self.assertNotIn("review", get_job_data(single, "job-1")["job"])

  def test_a_stopped_monitor_with_its_archive_is_reviewable(self):
    owner = _Owner(job_specs=_sample_job_specs(run_mode="CONTINUOUS_MONITORING", job_status="STOPPED",
                                               job_cid="archive-cid", pass_count=3))
    view = get_report_review(owner, "job-1")
    self.assertEqual((view["review_status"], view["latest_pass_nr"]), ("pending", 3))

  def test_nothing_without_a_completed_pass_is_reviewable(self):
    cases = {
      "monitor before its first pass": _continuous(passes=()),
      "failed monitor": _continuous(job_status="FAILED"),
      "running single pass": _sample_job_specs(job_status="RUNNING"),
      "single pass stopped mid-run": _sample_job_specs(job_status="STOPPED", job_cid=None),
    }
    for name, specs in cases.items():
      with self.subTest(name):
        owner = _Owner(job_specs=specs)
        self.assertIsNone(get_report_review(owner, "job-1")["review_status"])
        self.assertEqual(approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)["error"],
                         "job_not_finalized")

  def test_the_nis2_review_of_a_running_monitor_is_readable(self):
    from extensions.business.cybersec.red_mesh.services.rulebook_assessment import get_rulebook_review
    owner = _Owner(job_specs=_continuous(passes=(1,)))
    self.assertNotEqual(get_rulebook_review(owner, "job-1").get("error"), "job_not_finalized")


class TestApprovalAfterANis2Change(unittest.TestCase):
  """An approval stays approved when the NIS2 submission it recorded changes (RM-348)."""

  def setUp(self):
    self.owner = checked_read_producer("submitted")
    self.owner.job_specs = {**self.owner.job_specs, "pass_count": 3}
    approved = approve_report(self.owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    self.assertEqual(approved["review_status"], "approved", approved)
    self.approved_ref = approved["review"]["nis2_submission_ref"]

  def _nis2_revision(self):
    from extensions.business.cybersec.red_mesh.services.rulebook_assessment import get_rulebook_review
    return get_rulebook_review(self.owner, "job-1")["review_revision"]

  def _reopen_nis2(self):
    from extensions.business.cybersec.red_mesh.services.rulebook_assessment import reopen_rulebook_review
    result = reopen_rulebook_review(self.owner, "job-1", expected_review_revision=self._nis2_revision(),
                                    idempotency_key="reopen-1", actor="fixture-reviewer")
    self.assertEqual(result["status"], "ok", result)

  def _resubmit_nis2(self):
    from extensions.business.cybersec.red_mesh.services.rulebook_assessment import submit_rulebook_review
    result = submit_rulebook_review(self.owner, "job-1", expected_review_revision=self._nis2_revision(),
                                    expected_pass_nr=3, expected_profile_version="1.0.0",
                                    idempotency_key="resubmit-1", actor="fixture-reviewer")
    self.assertIsNone(result.get("error"), result)

  def _assert_still_approved(self, recommended):
    view = get_report_review(self.owner, "job-1")
    self.assertEqual((view["review_status"], view["reopened"], view["review_revision"]), ("approved", None, 1), view)
    self.assertEqual(view["review"]["nis2_submission_ref"], self.approved_ref)
    self.assertEqual([item["code"] for item in view["approve_recommendations"]], recommended)

  def test_a_reopened_or_resubmitted_nis2_review_leaves_the_approval_approved(self):
    self._reopen_nis2()
    self._assert_still_approved(["nis2_review_not_submitted"])
    from extensions.business.cybersec.red_mesh.services.query import list_network_jobs
    self.owner.records[(self.owner.cfg_instance_id, "job-1")] = self.owner.job_specs
    self.assertEqual(list_network_jobs(self.owner)["job-1"]["review"]["review_status"], "approved")
    self._resubmit_nis2()
    self._assert_still_approved([])
    again = approve_report(self.owner, "job-1", expected_review_revision=1, actor="bob", reviewer=None)
    self.assertTrue(again.get("idempotent_replay"), again)

  def test_approving_again_with_another_pdf_after_a_new_nis2_submission_stores_it_on_a_fresh_approval(self):
    self.owner = checked_read_producer("submitted")
    self.owner.job_specs = {**self.owner.job_specs, "pass_count": 3}
    docs, first, second = _Docs(), _pdf(b"%PDF one"), _pdf(b"%PDF two")
    approve = lambda pdf, expected: approve_report(
      self.owner, "job-1", expected_review_revision=expected, actor="alice", reviewer=None, reviewed=pdf, documents=docs)
    self.assertEqual(approve(first, 0)["review_revision"], 1)
    self._reopen_nis2()
    self._resubmit_nis2()
    again = approve(second, 1)
    self.assertEqual((again["review_status"], again["review_revision"]), ("approved", 2), again)
    self.assertEqual(again["review"]["nis2_submission_ref"]["revision"], 2)
    self.assertEqual(again["reviewedDocument"]["sha256"], second.sha256_hex)
    self.assertEqual([envelope["sha256"] for envelope in docs.files.values()], [second.sha256_hex])
    for expected in (1, 2):  # the same request retried, then repeated
      self.assertTrue(approve(second, expected).get("idempotent_replay"))
    self.assertEqual(get_report_review(self.owner, "job-1")["review_revision"], 2)


class TestReportReviewOnTheJobsList(unittest.TestCase):

  def _list(self, owner):
    from extensions.business.cybersec.red_mesh.services.query import list_network_jobs
    owner.records[(owner.cfg_instance_id, "job-1")] = owner.job_specs
    return list_network_jobs(owner)

  def test_a_finalized_job_lists_pending_then_its_verdict(self):
    owner = _Owner()
    self.assertEqual(self._list(owner)["job-1"]["review"], {
      "review_status": "pending", "pass_nr": 1, "reviewer": "", "decided_at": "", "reviewed": False,
      "reviewedAt": ""})
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    review = self._list(owner)["job-1"]["review"]
    self.assertEqual((review["review_status"], review["pass_nr"], review["reviewer"]),
                     ("approved", 1, "alice"))
    self.assertTrue(review["decided_at"].endswith("Z"))

  def test_a_verdict_on_an_earlier_pass_lists_as_pending(self):
    owner = _Owner()
    approve_report(owner, "job-1", expected_review_revision=0, actor="alice", reviewer=None)
    owner.job_specs = _sample_job_specs(pass_count=2)
    self.assertEqual(self._list(owner)["job-1"]["review"]["review_status"], "pending")

  def test_the_finalized_job_read_carries_the_same_summary(self):
    from extensions.business.cybersec.red_mesh.services.query import get_job_data
    owner = _Owner()
    reject_report(owner, "job-1", expected_review_revision=0, note="Duplicates", actor="bob", reviewer=None)
    review = get_job_data(owner, "job-1")["job"]["review"]
    self.assertEqual((review["review_status"], review["pass_nr"], review["reviewer"]), ("rejected", 1, "bob"))

  def test_a_running_job_lists_no_review(self):
    owner = _Owner(job_specs=_sample_job_specs(job_status="RUNNING", job_cid=None))
    self.assertIsNone(self._list(owner)["job-1"]["review"])


if __name__ == "__main__":
  unittest.main()
