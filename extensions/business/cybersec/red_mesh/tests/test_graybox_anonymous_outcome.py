"""RM-273 Phase 3d2: the anonymous outcome map (design graybox-unauthenticated-mode §5.3, piece 3)."""

import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.graybox import anonymous_runner as ar
from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxFinding
from extensions.business.cybersec.red_mesh.graybox.models import DiscoveryResult
from extensions.business.cybersec.red_mesh.graybox.safety import GrayboxAbort
from extensions.business.cybersec.red_mesh.graybox.scenario_catalog import graybox_scenario_ids
from extensions.business.cybersec.red_mesh.graybox.scenario_runtime import runtime_scenario_ids

from .test_graybox_anonymous_runner import _FakeProbe
from .test_graybox_worker_anonymous import _none_worker


def _f(sid, status, **kw):
  return GrayboxFinding(scenario_id=sid, title=sid, status=status, severity="HIGH", owasp="A", **kw)


def _res(rows, refusals=(), cuts=(), interrupted=False):
  return {"findings": list(rows), "interrupted": interrupted,
          "record": {"refusals": list(refusals), "cuts": list(cuts), "crawl_refused": 0}}


CALLED = {r.scenario_id for r in ar.ANONYMOUS_RUNNER_TABLE}


REFUSAL = {"scenario_id": "x", "reason": "action_pattern", "method": "GET", "path": "/logout"}
CUT = {"scenario_id": "x", "cap_bytes": 65536, "bytes_read": 65536}


class TestCalledRows(unittest.TestCase):

  def test_clean_run_is_untouched(self):
    rows = [_f("PT-A02-03", "not_vulnerable")]
    self.assertEqual(ar.map_called_rows({"PT-A02-03": _res(rows)}), {"PT-A02-03": rows})

  def test_refusal_drops_not_vulnerable_and_adds_one_inconclusive_with_reason(self):
    out = ar.map_called_rows({"PT-A02-01": _res([_f("PT-A02-01", "not_vulnerable")], refusals=[REFUSAL])})
    (row,) = out["PT-A02-01"]
    self.assertEqual((row.scenario_id, row.status), ("PT-A02-01", "inconclusive"))
    self.assertIn("reason=action_pattern", row.evidence)

  def test_cut_keeps_cap_and_bytes_on_the_inconclusive_row(self):
    out = ar.map_called_rows({"PT-OAPI9-01": _res([_f("PT-OAPI9-01", "not_vulnerable")], cuts=[CUT])})
    (row,) = out["PT-OAPI9-01"]
    self.assertEqual(row.status, "inconclusive")
    self.assertEqual(row.evidence, ["reason=response_truncated", "cap_bytes=65536", "bytes_read=65536"])
    (row,) = ar.map_called_rows({"PT-OAPI9-01": _res([], cuts=[{**CUT, "path": "/openapi.json"}])})["PT-OAPI9-01"]
    self.assertEqual(row.evidence[-1], "path=/openapi.json")
    (row,) = ar.map_called_rows({"PT-OAPI9-01": _res([], cuts=[{**CUT, "path": "/reset/abc123def456ghi/confirm"}])})["PT-OAPI9-01"]
    self.assertEqual(row.evidence[-1], "path=/reset/<masked>/<masked>")   # a token in a cut path is never stored
    for path, stored in (("/reset/abcdefghijklmno/confirm", "/reset/<masked>/<masked>"), ("/u/12345678", "/u/<masked>"),
                         ("/openapi.json", "/openapi.json"), ("/big", "/big"), ("/", "/"),
                         ("/Zx81kQ0pLm2v", "/<masked>"), ("/12345678", "/<masked>"), ("/abcdefghijklmnopq", "/<masked>")):
      self.assertEqual(ar.masked_path(path), stored)

  def test_vulnerable_on_bytes_read_survives_a_cut(self):
    vuln = _f("PT-OAPI9-01", "vulnerable")
    out = ar.map_called_rows({"PT-OAPI9-01": _res([vuln], cuts=[CUT])})
    self.assertEqual([(r.status) for r in out["PT-OAPI9-01"]], ["vulnerable", "inconclusive"])
    self.assertIs(out["PT-OAPI9-01"][0], vuln)

  def test_vulnerable_on_absence_becomes_inconclusive_for_that_endpoint(self):
    out = ar.map_called_rows({"PT-OAPI5-02": _res([_f("PT-OAPI5-02", "vulnerable", url="http://t/a")], cuts=[CUT])})
    (row,) = out["PT-OAPI5-02"]
    self.assertEqual((row.status, row.severity, row.url), ("inconclusive", "INFO", "http://t/a"))
    self.assertIn("bytes_read=65536", row.evidence)

  def test_absence_rule_is_per_endpoint_for_a_cut(self):
    a, b = _f("PT-OAPI5-02", "vulnerable", url="http://t/a"), _f("PT-OAPI5-02", "vulnerable", url="http://t/b")
    cut_a = {"scenario_id": "x", "cap_bytes": 10, "bytes_read": 10, "path": "/a"}
    out = ar.map_called_rows({"PT-OAPI5-02": _res([a, b], cuts=[cut_a])})["PT-OAPI5-02"]
    self.assertEqual([(r.url, r.status) for r in out], [("http://t/a", "inconclusive"), ("http://t/b", "vulnerable")])
    self.assertIn("bytes_read=10", out[0].evidence)

  def test_path_match_ignores_encoding_and_doubled_slashes(self):
    for raw, enc in (("/caf\u00e9 x", "/caf%C3%A9%20x"), ("/a b", "/a%20b"), ("//a//b", "/a/b")):
      row = _f("PT-OAPI5-02", "vulnerable", url="http://t" + raw)
      cut = {"scenario_id": "x", "cap_bytes": 10, "bytes_read": 10, "path": enc}
      out = ar.map_called_rows({"PT-OAPI5-02": _res([row], cuts=[cut])})["PT-OAPI5-02"]
      self.assertEqual([r.status for r in out], ["inconclusive"], raw)

  def test_absence_rule_is_per_endpoint_for_a_refusal(self):
    b = _f("PT-OAPI5-02", "vulnerable", url="http://t/b")
    refused_a = dict(REFUSAL, path="/a")
    out = ar.map_called_rows({"PT-OAPI5-02": _res([b], refusals=[refused_a])})["PT-OAPI5-02"]
    self.assertEqual([r.status for r in out], ["vulnerable", "inconclusive"])  # /a still gets its reason row
    self.assertIn("reason=action_pattern", out[1].evidence)

  def test_interrupted_row_drops_clean_rows_and_says_why(self):
    rows = [_f("PT-A02-03", "not_vulnerable"), _f("PT-A02-03", "vulnerable")]
    out = ar.map_called_rows({"PT-A02-03": _res(rows, interrupted=True)})["PT-A02-03"]
    self.assertEqual([r.status for r in out], ["vulnerable", "inconclusive"])
    self.assertEqual(out[1].evidence, ["reason=interrupted"])

  def test_vulnerable_on_absence_without_cut_is_kept(self):
    rows = [_f("PT-OAPI5-02", "vulnerable")]
    self.assertEqual(ar.map_called_rows({"PT-OAPI5-02": _res(rows)})["PT-OAPI5-02"], rows)

  def test_called_scenario_with_no_row_gets_no_result(self):
    out = ar.map_called_rows({"PT-A02-02": _res([])})
    self.assertEqual([(r.status, r.evidence) for r in out["PT-A02-02"]], [("inconclusive", ["reason=no_result"])])

  def test_discovery_record_is_not_a_scenario(self):
    self.assertEqual(ar.map_called_rows({"discovery": _res([], refusals=[REFUSAL])}), {})

  def test_ids_outside_the_catalogue_are_untouched(self):
    rows = [_f("ERR-_graybox_misconfig", "not_vulnerable"), _f("FATAL", "vulnerable"),
            _f("PT-A02-03", "not_vulnerable")]
    out = ar.map_called_rows({"PT-A02-03": _res(rows, refusals=[REFUSAL])})
    self.assertEqual(out["PT-A02-03"][:2], rows[:2])
    self.assertNotIn(rows[2], out["PT-A02-03"])


class TestNotRunRows(unittest.TestCase):

  def _reasons(self, assigned=None, excluded=()):
    return {r.scenario_id: r.evidence for r in ar.not_run_rows(assigned, set(excluded), CALLED)}

  def test_reasons_and_precedence(self):
    got = self._reasons()
    for sid in ("PT-A07-02", "PT-A02-18", "PT-A02-12", "PT-A02-05", "PT-API7-01"):
      self.assertEqual(got[sid], ["reason=anonymous_read_only"], sid)
    for sid in ("PT-A02-07", "PT-A02-17", "PT-A07-04", "PT-A07-01", "PT-A05-01", "PT-OAPI2-03"):
      self.assertEqual(got[sid], ["reason=login_probe_suppressed_by_roe"], sid)
    self.assertEqual(got["PT-A01-01"], ["reason=requires_auth"])
    self.assertEqual(got["PT-OAPI1-01"], ["reason=requires_auth"])
    with patch.object(ar, "ANONYMOUS_READ_ONLY", ar.ANONYMOUS_READ_ONLY | {"PT-A02-07"}):
      self.assertEqual(self._reasons()["PT-A02-07"], ["reason=login_probe_suppressed_by_roe"])

  def test_one_row_per_id_and_called_ids_have_none(self):
    rows = ar.not_run_rows(None, set(), CALLED)
    ids = [r.scenario_id for r in rows]
    self.assertEqual(len(ids), len(set(ids)))
    self.assertEqual(ids.count("PT-API7-01"), 1)
    self.assertFalse({r.scenario_id for r in ar.ANONYMOUS_RUNNER_TABLE} & set(ids))
    self.assertTrue(all(r.status == "inconclusive" for r in rows))

  def test_exclusions_and_assignment_decide_enabled(self):
    self.assertEqual(ar.not_run_rows(None, {"graybox"}, CALLED), [])
    got = self._reasons(excluded={"_graybox_access_control", "_graybox_api_auth"})
    self.assertNotIn("PT-A01-01", got)
    self.assertNotIn("PT-OAPI2-03", got)
    self.assertIn("PT-A02-04", got)
    # SLICE worker without the first manifest id: no legacy ids; only its own manifest ids
    got = self._reasons(assigned=["PT-OAPI8-02"])
    self.assertEqual(set(got), {"PT-OAPI8-02"})

  def test_unreached_table_ids_are_interrupted(self):
    got = {r.scenario_id: r.evidence for r in ar.not_run_rows(None, set(), set())}
    self.assertEqual(got["PT-A02-02"], ["reason=interrupted"])

  def test_inventory_covers_every_id_the_legacy_families_emit(self):
    import re
    from pathlib import Path
    probes = Path(ar.__file__).parent / "probes"
    files = {"_graybox_access_control": "access_control", "_graybox_misconfig": "misconfig",
             "_graybox_injection": "injection", "_graybox_business_logic": "business_logic"}
    manifest = set(runtime_scenario_ids())
    for key, name in files.items():
      emitted = set(re.findall(r'"(PT-[A-Z0-9]+-\d+)"', (probes / f"{name}.py").read_text())) - manifest
      self.assertLessEqual(emitted - set(ar.LEGACY_IDS[key]) - {"PT-OAPI4-03", "PT-OAPI6-01"}, set(), key)

  def test_inventory_ids_exist_in_the_catalogue_and_cover_the_manifest(self):
    legacy = {sid for ids in ar.LEGACY_IDS.values() for sid in ids}
    self.assertLessEqual(legacy, graybox_scenario_ids())
    self.assertFalse(legacy & set(runtime_scenario_ids()))
    enabled = ar.enabled_ids(None, set())
    self.assertTrue(set(runtime_scenario_ids()) <= enabled)
    self.assertTrue({r.scenario_id for r in ar.ANONYMOUS_RUNNER_TABLE} <= enabled)


class TestWorkerWiring(unittest.TestCase):
  def _run(self, worker):
    worker.http_client = MagicMock(auth_mode="none")
    worker.http_client.record.return_value = {"refusals": [], "cuts": [], "crawl_refused": 0}
    _FakeProbe.calls, _FakeProbe.fail_on = [], None
    with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
      worker._run_probe_phase(DiscoveryResult())
    worker._store_not_run()
    return worker.state["graybox_results"].get(worker._port_key, {})

  def test_map_rewrites_family_rows_and_stores_not_run_once(self):
    worker = _none_worker()
    worker.http_client = MagicMock(auth_mode="none")
    worker.http_client.record.side_effect = lambda: {"refusals": [REFUSAL], "cuts": [], "crawl_refused": 0}
    _FakeProbe.calls, _FakeProbe.fail_on = [], None
    with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
      worker._run_probe_phase(DiscoveryResult())
    stored = worker.state["graybox_results"][worker._port_key]["_graybox_misconfig"]["findings"]
    self.assertEqual([(f["scenario_id"], f["status"]) for f in stored if f["scenario_id"] == "PT-A02-01"],
                     [("PT-A02-01", "vulnerable"), ("PT-A02-01", "inconclusive")])

  def test_every_enabled_id_has_a_row_and_not_run_ids_are_stored_once(self):
    stored = self._run(_none_worker())
    ids = [f["scenario_id"] for key, v in stored.items() for f in v["findings"]]
    self.assertEqual(set(ids), ar.enabled_ids(None, set()))
    self.assertEqual(len(ids), len(set(ids)))
    self.assertIn("_graybox_not_run", stored)

  def _job(self, fail=None, stop_after_discovery=False):
    worker = _none_worker()
    worker.auth.make_anonymous_session.return_value = MagicMock(
      head=MagicMock(return_value=MagicMock(status_code=200, headers={})))
    if stop_after_discovery:
      worker._run_probe_phase = MagicMock(side_effect=lambda d: worker.state.update(canceled=True))
      worker._check_stopped = lambda: worker.state["canceled"]
    _FakeProbe.calls, _FakeProbe.fail_on = [], None
    orig = _FakeProbe._test_cors
    if fail:
      _FakeProbe._test_cors = lambda self: (_ for _ in ()).throw(fail)
    try:
      with patch.object(type(worker), "_import_probe", staticmethod(lambda path: _FakeProbe)):
        worker.execute_job()
    finally:
      _FakeProbe._test_cors = orig
    return worker, worker.state["graybox_results"].get(worker._port_key, {})

  def test_not_run_rows_are_stored_on_a_stop(self):
    worker, stored = self._job(stop_after_discovery=True)
    self.assertTrue(worker.state["canceled"])
    rows = {f["scenario_id"]: f["evidence"] for f in stored["_graybox_not_run"]["findings"]}
    self.assertEqual(rows["PT-A02-02"], ["reason=interrupted"])  # a table id the stop never reached
    self.assertEqual(rows["PT-A01-01"], ["reason=requires_auth"])

  def test_not_run_rows_are_stored_once_on_an_abort_in_the_table(self):
    worker, stored = self._job(fail=GrayboxAbort("halt"))
    self.assertTrue(worker.state["aborted"])
    not_run = [f["scenario_id"] for f in stored["_graybox_not_run"]["findings"]]
    self.assertEqual(len(not_run), len(set(not_run)))
    called = {"PT-A02-01", "PT-A02-02"}  # the row before the abort and the interrupted one
    self.assertFalse(called & set(not_run))
    for sid in called | {"PT-A02-03"}:  # exactly one outcome across all store keys
      self.assertEqual(sum(f["scenario_id"] == sid for v in stored.values() for f in v["findings"]), 1, sid)
    rows = {f["scenario_id"]: f["evidence"] for f in stored["_graybox_not_run"]["findings"]}
    self.assertEqual(rows["PT-A02-03"], ["reason=interrupted"])
    self.assertEqual(rows["PT-A07-02"], ["reason=anonymous_read_only"])
    cors = [f for f in stored["_graybox_misconfig"]["findings"] if f["scenario_id"] == "PT-A02-02"]
    self.assertEqual([f["evidence"] for f in cors], [["reason=interrupted"]])  # the interrupted row

  def test_excluded_graybox_stores_no_not_run_key(self):
    worker = _none_worker()
    worker.job_config.excluded_features = ["graybox"]
    self.assertNotIn("_graybox_not_run", self._run(worker))

  def test_row_not_enabled_for_this_worker_is_not_called(self):
    worker = _none_worker()
    worker.job_config.assigned_scenario_ids = ["PT-OAPI9-01"]
    self._run(worker)
    self.assertEqual(_FakeProbe.calls, ["PT-OAPI9-01"])

  def test_required_job_stores_no_not_run_rows(self):
    from .test_worker import _make_worker
    worker = _make_worker()
    worker._store_not_run()
    self.assertEqual(worker.state["graybox_results"], {})


if __name__ == "__main__":
  unittest.main()
