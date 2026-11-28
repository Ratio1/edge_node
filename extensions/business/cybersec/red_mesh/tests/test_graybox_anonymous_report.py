"""RM-273 Phase 3g: auth_mode / auth_outcome and the coverage note in the report and the LLM input."""
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.llm_input_builder import build_llm_input
from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin
from .test_graybox_worker_anonymous import _none_worker, _head_session, WORKER
from extensions.business.cybersec.red_mesh.graybox.safety import GrayboxAbort
from .test_worker import _make_worker


def _row(sid, status, *evidence):
  return {"scenario_id": sid, "status": status, "evidence": list(evidence)}


def _results(**stores):
  return {"8000": {key: {"findings": rows} for key, rows in stores.items()}}


def _aggregated(auth_mode="none", graybox=None, crawl_refused=None):
  out = {"service_info": {"8000": {"_graybox_discovery": {"routes": [], "forms": []}}},
         "graybox_results": graybox or {}}
  if auth_mode:
    out["auth_mode"] = auth_mode
  if crawl_refused is not None:
    out["service_info"]["8000"]["_graybox_discovery"]["crawl_refused_by_worker"] = {"w1": crawl_refused}
  return out


def _stats(aggregated, job_config=None):
  return _ReportMixin._extract_graybox_ui_stats(
    MagicMock(_dedupe_items=lambda items: items), aggregated, None, job_config)


class TestCredentialAttemptsUnderNone(unittest.TestCase):

  def test_none_job_is_effectively_auth_only_at_the_worker(self):
    self.assertEqual(_none_worker(engagement_credential_attempts="allowed").credential_attempts, "auth_only")

  def test_required_job_with_allowed_keeps_allowed(self):
    self.assertEqual(_make_worker(engagement_credential_attempts="allowed").credential_attempts, "allowed")


class TestWorkerPublishes(unittest.TestCase):

  def test_report_carries_the_job_auth_mode_from_the_start(self):
    self.assertEqual(_none_worker().state["auth_mode"], "none")
    self.assertEqual(_make_worker().state["auth_mode"], "required")

  def test_refused_crawl_count_is_published_under_the_worker_key(self):
    worker = _none_worker()
    worker.http_client.note_crawl_refused()
    worker.http_client.note_crawl_refused()
    worker._store_discovery_results([], [])
    worker._publish_crawl_refused()
    found = worker.state["service_info"]["8000"]["_graybox_discovery"]
    self.assertEqual(found["crawl_refused_by_worker"], {worker.local_worker_id: 2})
    self.assertEqual(found["routes"], [])  # the discovery result is kept

  def _publish_cuts(self, *paths):
    worker = _none_worker()
    cuts = [{"scenario_id": "discovery", "cap_bytes": 65536, "bytes_read": 65536, "path": p} for p in paths]
    worker._store_discovery_results([], [])
    with patch.object(worker.http_client, "record", return_value={"refusals": [], "cuts": cuts, "crawl_refused": 0}):
      worker._publish_crawl_refused()
    return worker.state["service_info"]["8000"]["_graybox_discovery"]["crawl_cut_by_worker"][worker.local_worker_id]

  def test_the_cut_discovery_paths_are_published_once_each_under_the_worker_key(self):
    published = self._publish_cuts("/openapi.json", "/big", "/openapi.json")
    self.assertEqual((published["count"], published["paths"], len(published["ids"])), (2, ["/big", "/openapi.json"], 2))

  def test_past_the_kept_paths_the_count_stays_whole_and_each_path_is_cut_to_length(self):
    published = self._publish_cuts(*[f"/p{n:02d}" for n in range(25)], "/" + "a" * 5000)
    self.assertEqual((published["count"], len(published["paths"])), (26, 20))
    long_paths = self._publish_cuts("/" + "a" * 5000, "/" + "a" * 4999 + "b")
    self.assertEqual((long_paths["count"], len(set(long_paths["ids"]))), (2, 2))  # counted before the length cut
    self.assertTrue(all(len(p) <= 200 for p in long_paths["paths"]))
    deep = self._publish_cuts("/" + "x" * 15 + "/y" * 150)   # one kept segment, then masked ones: the length cut applies
    self.assertEqual(deep["paths"], [("/" + "x" * 15 + "/<masked>" * 150)[:200]])
    self.assertEqual(self._publish_cuts("/reset/abc123def456ghi")["paths"], ["/reset/<masked>"])   # a token is never stored

  def test_an_abort_mid_crawl_keeps_the_count(self):
    worker = _none_worker()
    worker.http_client.note_crawl_refused()
    worker.discovery.discover_result.side_effect = GrayboxAbort("halt")
    with self.assertRaises(GrayboxAbort):
      worker._run_discovery_phase()
    found = worker.state["service_info"]["8000"]["_graybox_discovery"]
    self.assertEqual(found["crawl_refused_by_worker"], {worker.local_worker_id: 1})

  def test_a_required_job_publishes_no_crawl_count(self):
    worker = _make_worker()
    worker.auth.primary_principal = "regular"
    worker.auth.admin_context = "absent"
    worker._store_discovery_results([], [])
    worker._publish_crawl_refused()
    self.assertNotIn("crawl_refused_by_worker", worker.state["service_info"]["8000"]["_graybox_discovery"])
    self.assertNotIn("crawl_cut_by_worker", worker.state["service_info"]["8000"]["_graybox_discovery"])

  def test_not_run_rows_are_not_scenario_stats(self):
    worker = _none_worker()
    worker.state["graybox_results"]["8000"] = {
      "_graybox_misconfig": {"findings": [_row("A", "vulnerable"), _row("B", "not_vulnerable")]},
      "_graybox_not_run": {"findings": [_row("C", "inconclusive")] * 3}}
    self.assertEqual(worker._compute_scenario_stats()["total"], 2)


class TestReportAndLlmInput(unittest.TestCase):
  RUN = {"_graybox_misconfig": [
    _row("A", "not_vulnerable"), _row("B", "inconclusive", "reason=response_truncated"),
    _row("B", "inconclusive", "reason=response_truncated"), _row("C", "inconclusive"),
    _row("ERR-x", "inconclusive", "reason=boom")],
    "_graybox_api_access": [_row("B", "inconclusive", "reason=response_truncated")],
    "_graybox_not_run": [_row("N1", "inconclusive", "reason=requires_auth"),
                         _row("N2", "inconclusive", "reason=requires_auth"),
                         _row("N3", "inconclusive", "reason=anonymous_read_only")]}

  def _aggregated(self, **kw):
    return _aggregated(graybox=_results(**self.RUN), crawl_refused=3, **kw)

  def test_coverage_counts_scenarios_once_and_names_every_reason(self):
    note = _stats(self._aggregated())["graybox_coverage_note"]
    for part in ("Anonymous scan, partial coverage", "not a clean result", "3 scenarios ran",
                 "3 did not (anonymous_read_only 1, requires_auth 2)",
                 "Inconclusive: response_truncated 1, unspecified 1", "3 crawl URLs refused"):
      self.assertIn(part, note)

  def test_the_crawl_count_is_the_max_over_workers_and_one_id_is_not_run_once(self):
    graybox = _results(_graybox_not_run=[
      _row("N1", "inconclusive", "reason=requires_auth"), _row("N1", "inconclusive", "reason=login_probe_suppressed_by_roe"),
      _row("N2", "inconclusive", "reason=requires_auth"), _row("N2", "inconclusive", "reason=interrupted")])
    aggregated = _aggregated(graybox=graybox, crawl_refused=5)
    aggregated["service_info"]["8000"]["_graybox_discovery"]["crawl_refused_by_worker"]["w2"] = 1
    note = _stats(aggregated)["graybox_coverage_note"]
    self.assertIn("2 did not (login_probe_suppressed_by_roe 1, requires_auth 1)", note)
    self.assertIn("5 crawl URLs refused", note)

  def _note_with_cuts(self, cuts):
    aggregated = _aggregated(graybox={}, crawl_refused=2)
    aggregated["service_info"]["8000"]["_graybox_discovery"]["crawl_cut_by_worker"] = cuts
    return _stats(aggregated)["graybox_coverage_note"]

  def test_the_cut_pages_are_the_max_count_over_workers_with_the_union_of_paths(self):
    note = self._note_with_cuts({"w1": {"count": 2, "paths": ["/big", "/openapi.json"]},
                                 "w2": {"count": 1, "paths": ["/big"]}})
    self.assertIn("2 crawl URLs refused; 2 crawl pages cut (/big, /openapi.json).", note)

  def test_workers_whose_long_paths_share_the_listed_prefix_count_by_their_digests(self):
    self.assertIn("2 crawl pages cut", self._note_with_cuts({"w1": {"count": 1, "paths": ["/a"], "ids": ["x1"]},
                                                            "w2": {"count": 1, "paths": ["/a"], "ids": ["x2"]}}))

  def test_workers_that_cut_different_pages_count_at_least_their_union(self):
    self.assertIn("2 crawl pages cut (/a, /b).", self._note_with_cuts({"w1": {"count": 1, "paths": ["/a"]},
                                                                      "w2": {"count": 1, "paths": ["/b"]}}))

  def test_a_count_past_the_listed_paths_says_more_were_cut(self):
    self.assertIn("26 crawl pages cut (/a, /b, ...).", self._note_with_cuts({"w1": {"count": 26, "paths": ["/a", "/b"]}}))

  def test_a_report_without_the_cut_record_says_not_recorded_not_zero(self):
    self.assertIn("3 crawl URLs refused; Crawl pages cut: not recorded.", _stats(self._aggregated())["graybox_coverage_note"])

  def test_llm_input_takes_the_mode_from_the_job_config_first(self):
    summary = build_llm_input(findings=[], aggregated_report=_aggregated(None), job_config={"auth_mode": "none"}
                              ).to_dict()["scan_summary"]
    self.assertEqual((summary["auth_mode"], summary["auth_outcome"]), ("none", "anonymous_by_policy"))
    self.assertIn("partial coverage", summary["anonymous_coverage_note"])
    summary = build_llm_input(findings=[], aggregated_report=_aggregated("none"), job_config={"auth_mode": "required"}
                              ).to_dict()["scan_summary"]
    self.assertEqual((summary["auth_mode"], summary["auth_outcome"]), ("required", "authenticated"))

  def test_total_scenarios_does_not_count_not_run_rows(self):
    self.assertEqual(_stats(self._aggregated())["total_scenarios"], 6)  # the 6 rows of the two run stores

  def test_a_none_job_aborted_before_auth_still_prints_mode_outcome_and_note(self):
    for job_config, aggregated in (({"auth_mode": "none"}, _aggregated(None)), (None, _aggregated("none"))):
      stats = _stats(aggregated, job_config)
      self.assertEqual((stats["graybox_auth_mode"], stats["graybox_auth_outcome"]), ("none", "anonymous_by_policy"))
      self.assertIn("partial coverage", stats["graybox_coverage_note"])
      self.assertIn("0 scenarios ran", stats["graybox_coverage_note"])

  def test_old_data_reads_as_required_and_authenticated(self):
    stats = _stats(_aggregated(None))
    self.assertEqual((stats["graybox_auth_mode"], stats["graybox_auth_outcome"]), ("required", "authenticated"))
    self.assertNotIn("partial", stats["graybox_coverage_note"])

  def test_llm_input_carries_mode_outcome_and_note(self):
    summary = build_llm_input(findings=[], aggregated_report=self._aggregated()).to_dict()["scan_summary"]
    self.assertEqual((summary["auth_mode"], summary["auth_outcome"]), ("none", "anonymous_by_policy"))
    self.assertIn("3 scenarios ran", summary["anonymous_coverage_note"])

  def test_llm_input_old_data_defaults(self):
    summary = build_llm_input(findings=[], aggregated_report=_aggregated(None)).to_dict()["scan_summary"]
    self.assertEqual((summary["auth_mode"], summary["auth_outcome"]), ("required", "authenticated"))
    self.assertEqual(summary["anonymous_coverage_note"], "")


class TestSection57Gaps(unittest.TestCase):

  def test_login_path_returning_404_reaches_the_probe_phase(self):
    worker = _none_worker(target_config={"login_path": "/signin"})
    session = _head_session(200)
    session.get.return_value = MagicMock(status_code=404, headers={})
    worker.auth.make_anonymous_session.return_value = session
    worker.execute_job()
    self.assertFalse(worker.state["aborted"], worker.state["abort_reason"])
    self.assertIn("graybox_probes", worker.state["completed_tests"])
    self.assertNotIn("/signin", str(session.head.call_args_list))

  def test_robots_disallow_to_an_action_path_is_counted_and_not_fetched(self):
    from types import SimpleNamespace
    from extensions.business.cybersec.red_mesh.graybox.discovery import DiscoveryModule
    from .test_graybox_anonymous_client import _setup
    client, session, adapter = _setup({
      "/": (200, {"Content-Type": "text/html"}, b"<html></html>"),
      "/robots.txt": (200, {"Content-Type": "text/plain"}, b"User-agent: *\nDisallow: /logout\n")})
    auth = SimpleNamespace(primary_session=None, anon_session=session)
    cfg = SimpleNamespace(discovery=SimpleNamespace(scope_prefix="", max_pages=20, max_depth=2),
                          logout_path="", api_security=None)
    DiscoveryModule("http://target.local", auth, MagicMock(), cfg).discover_result()
    self.assertEqual(client.record()["crawl_refused"], 1)
    self.assertFalse([r for r in adapter.sent if "logout" in r.url])


class TestUiAggregateAuthFields(unittest.TestCase):

  def test_archive_fields_default_for_old_data_and_round_trip(self):
    from extensions.business.cybersec.red_mesh.models.archive import UiAggregate
    old = UiAggregate.from_dict({})
    self.assertEqual((old.graybox_auth_mode, old.graybox_auth_outcome), ("required", "authenticated"))
    new = UiAggregate.from_dict({"graybox_auth_mode": "none", "graybox_auth_outcome": "anonymous_by_policy"})
    self.assertEqual(new.to_dict()["graybox_auth_mode"], "none")

  def test_stats_carry_the_aggregated_detected_app_or_none(self):
    rec = {"product": "custom", "version": None, "framework": None, "evidence": {"markers": []}}
    self.assertEqual(_stats({**_aggregated(None), "detected_app": rec})["graybox_detected_app"], rec)
    self.assertIsNone(_stats(_aggregated(None))["graybox_detected_app"])

  def test_detected_app_round_trips_and_old_archives_read_none(self):
    from extensions.business.cybersec.red_mesh.models.archive import UiAggregate
    self.assertIsNone(UiAggregate.from_dict({}).graybox_detected_app)
    self.assertNotIn("graybox_detected_app", UiAggregate.from_dict({}).to_dict())
    rec = {"product": "wordpress", "version": "6.4", "framework": None, "evidence": {"markers": ["wp-login"]}}
    self.assertEqual(UiAggregate.from_dict({"graybox_detected_app": rec}).to_dict()["graybox_detected_app"], rec)
