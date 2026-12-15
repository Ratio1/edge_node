"""RM-169 step 2c-ii-a: `build_cve_view` listing, rollup, possible rows and conservation."""

import tempfile
import unittest

from extensions.business.cybersec.red_mesh import cve_db
from extensions.business.cybersec.red_mesh.findings import _finding_to_jsonable
from extensions.business.cybersec.red_mesh.cve_view import MAX_SUMMARY_ROWS, build_cve_view, filter_listed, summarize_view, view_members
from extensions.business.cybersec.red_mesh.llm_input_builder import _sanitize_finding, build_llm_input
from extensions.business.cybersec.red_mesh.mixins.risk import _RiskScoringMixin
from extensions.business.cybersec.red_mesh.vulndb.reader import load_vulndb

from .test_finalization_aggregation import _AggHost
from .test_vulndb_findings import CVE, build

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def fnd(n, *, confidence="firm", kev=False, score=9.8, vector=NET, version="3.1", constraint="<2.0", reason="nvd_range",
        port=80, product="apache", ver="1.5", epss=0.1, build_id="b1", cvss=None):
  cve = "CVE-2030-%04d" % n
  return {
    "finding_id": "id%04d" % n, "cve": [cve], "port": port, "confidence": confidence, "confidence_reason": reason,
    "kev": kev, "cvss_score": score, "cvss_version": version, "cvss_source": "nvd", "epss_score": epss,
    "vulndb_build_id": build_id,
    "cvss": [{"version": version, "vector": vector, "score": score, "source": "nvd"}] if cvss is None else cvss,
    "evidence": "Detected version: %s, affected: %s" % (ver, constraint),
    "description": "%s %s is vulnerable to %s. x" % (product, ver, cve),
  }


def conserved(test, view):
  c = view["counts"]
  test.assertEqual(c["listed"] + c["rolled_up"] + c["possible"] + c["folded"] + c["closed"] + c["dropped"], c["raw"])


class CveViewTests(unittest.TestCase):
  def one(self, findings, **kw):
    view = build_cve_view(findings, **kw)
    conserved(self, view)
    return view, view["services"][0]

  def test_only_generated_cve_findings_make_a_view(self):
    static = fnd(1, build_id=None)
    self.assertIsNone(build_cve_view([static, {"title": "no cve", "finding_id": "x"}]))
    view, service = self.one([static, fnd(2, kev=True)])
    self.assertEqual((view["counts"]["raw"], service["listed"]), (1, ["id0002"]))

  def test_listing_cut(self):
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    findings = [
      fnd(1, kev=True, score=5.0, vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"),  # KEV
      fnd(2),                                                           # AV:N PR:N 9.x
      fnd(3, vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),   # PR:L
      fnd(4, vector="AV:N/AC:L/Au:N/C:C/I:C/A:C", version="2.0", score=10.0),  # v2.0 never counts
      fnd(5, vector=v4, version="4.0", score=9.3),
      fnd(6, score=8.9),
    ]
    view, service = self.one(findings)
    self.assertEqual(set(service["listed"]), {"id0001", "id0002", "id0005"})
    self.assertEqual(service["listed"][0], "id0001")  # KEV first
    self.assertEqual(sorted(service["rollup"]["member_finding_ids"]), ["id0003", "id0004", "id0006"])
    self.assertEqual(view["counts"], {"raw": 6, "listed": 3, "rolled_up": 3, "possible": 0, "folded": 0, "closed": 0, "dropped": 0})

  def test_v2_entry_with_network_text_never_lists(self):
    entry = [{"version": "2.0", "vector": "AV:N/PR:N/AV:N/PR:N", "score": 10.0, "source": "nvd"}]
    view, service = self.one([fnd(1, cvss=entry, score=5.0)])
    self.assertEqual(service["listed"], [])
    self.assertEqual(service["rollup"]["max_cvss"]["version"], "3.1")

  def test_order_epss_then_cve_id_and_missing_score_last(self):
    findings = [fnd(3, epss=0.5), fnd(2, epss=0.5), fnd(1, epss=0.9), fnd(4, score=None, cvss=[
      {"version": "3.1", "vector": NET, "score": 9.5, "source": "cna"}])]
    _, service = self.one(findings)
    self.assertEqual(service["listed"], ["id0001", "id0002", "id0003", "id0004"])

  def test_no_score_gives_an_empty_max_cvss(self):
    _, service = self.one([fnd(1, score=None, cvss=[], version="")])
    self.assertEqual(service["rollup"]["max_cvss"], {"score": None, "version": None, "source": None})

  def test_review_at_equal_to_now_is_reopened(self):
    view, service = self.one([fnd(1)], triage={"id0001": {"status": "accepted_risk", "review_at": 1000}}, now=1000)
    self.assertEqual((view["counts"]["closed"], service["listed"]), (0, ["id0001"]))

  def test_possible_reasons_and_input_order(self):
    findings = [fnd(1, confidence="tentative", reason="nvd_exact"), fnd(2, confidence="tentative", reason="banner_only"),
                fnd(3, confidence="tentative", reason="banner_only", kev=True), fnd(4, score=5.0), fnd(5, score=4.0),
                fnd(6, port=None), fnd(7, port=8080), fnd(8, port=443, product="nginx", ver="1.0")]
    view, service = self.one(findings)
    self.assertEqual(service["possible"]["reasons"], {"banner_only": 2, "nvd_exact": 1})
    self.assertEqual([s["port"] for s in view["services"]], [80, 443, 8080, None])
    self.assertEqual(view, build_cve_view(list(reversed(findings))))
    self.assertEqual(build_cve_view(findings[:5])["services"][0]["version"], "1.5")

  def test_the_cut_reads_the_cvss_entry_not_the_label(self):
    other = [{"version": "3.1", "vector": NET, "score": 9.8, "source": "cna"}]
    _, service = self.one([fnd(1, score=7.5, cvss=other)])  # label 7.5, the CNA entry makes the cut
    self.assertEqual(service["listed"], ["id0001"])

  def test_at_most_ten_listed_overflow_goes_to_the_rollup(self):
    findings = [fnd(n, score=9.0 + n / 100) for n in range(1, 14)]
    _, service = self.one(findings)
    self.assertEqual(len(service["listed"]), 10)
    self.assertEqual(service["listed"][0], "id0013")  # highest score first
    self.assertEqual(sorted(service["rollup"]["member_finding_ids"]), ["id0001", "id0002", "id0003"])

  def test_rollup_fix_version_and_totals(self):
    findings = [
      fnd(1, score=5.0, constraint=">=1.0,<1.9"), fnd(2, score=6.0, constraint="<1.10", kev=True),
      fnd(3, score=4.0, constraint="<=1.8,<1.2"),
    ]
    _, service = self.one(findings)
    rollup = service["rollup"]
    self.assertEqual((rollup["fix_version"], rollup["cve_count"], rollup["kev_count"]), ("1.9", 2, 0))  # `<1.10` is the listed KEV member's
    self.assertEqual(rollup["max_cvss"], {"score": 5.0, "version": "3.1", "source": "nvd"})
    self.assertEqual(service["listed"], ["id0002"])
    self.assertEqual(rollup["member_finding_ids"], ["id0001", "id0003"])

  def test_no_fixed_version_when_a_member_has_no_upper_bound(self):
    _, service = self.one([fnd(n, score=5.0, constraint=c) for n, c in ((1, "<1.9"), (2, "<=1.8"), (3, "==1.5"))])
    self.assertIsNone(service["rollup"]["fix_version"])
    self.assertEqual(service["rollup"]["cve_count"], 3)

  def test_services_are_split_by_port_and_product(self):
    view, _ = self.one([fnd(1, port=80), fnd(2, port=443), fnd(3, port=80, product="nginx")])
    self.assertEqual({(s["port"], s["product"]) for s in view["services"]},
                     {(80, "apache"), (443, "apache"), (80, "nginx")})
    self.assertEqual({s["version"] for s in view["services"]}, {"1.5"})

  def test_possible_section_caps_on_a_weblogic_sized_version(self):
    # 186 exact-only rows give tentative findings on one version, 8 of them in KEV.
    findings = [fnd(n, confidence="tentative", reason="nvd_exact", kev=n <= 8, score=float(n % 10), product="weblogic")
                for n in range(1, 187)]
    findings.append(fnd(500, product="weblogic", kev=True))
    view, service = self.one(findings)
    possible = service["possible"]
    self.assertEqual((possible["count"], possible["reasons"], len(possible["top"])), (186, {"nvd_exact": 186}, 3))
    self.assertEqual(len(possible["member_finding_ids"]), 186)
    self.assertEqual(len(service["possible_kev"]), 8)
    self.assertTrue(set(service["possible_kev"]) <= set(possible["member_finding_ids"]))
    self.assertTrue(all(t["cve_id"] in ("CVE-2030-%04d" % n for n in range(1, 9)) for t in possible["top"]))  # KEV first
    self.assertEqual(view["counts"], {"raw": 187, "listed": 1, "rolled_up": 0, "possible": 186, "folded": 0, "closed": 0, "dropped": 0})
    self.assertIsNone(service["rollup"])

  def test_banner_unverified_rows_fold_and_others_do_not(self):
    findings = [fnd(1, kev=True), fnd(2, score=5.0),
                fnd(3, confidence="tentative", reason="banner_unverified", port=25, product="postfix", score=9.9),
                fnd(4, confidence="tentative", reason="banner_unverified", port=25, product="postfix"),
                fnd(5, confidence="tentative", reason="banner_only", port=25, product="postfix"),
                fnd(6, confidence="tentative", reason=None, port=25, product="postfix"),
                fnd(7, confidence="firm", reason="banner_unverified", port=25, product="postfix")]
    view = build_cve_view(findings)
    conserved(self, view)
    mail, web = view["services"]
    self.assertIsNone(web["folded"])
    self.assertEqual(mail["folded"], {"count": 2, "reasons": {"banner_unverified": 2},
                                      "member_finding_ids": ["id0003", "id0004"]})
    self.assertEqual(mail["possible"]["member_finding_ids"], ["id0005", "id0006"])  # None and banner_only stay possible
    self.assertEqual(mail["listed"], ["id0007"])  # a firm row never folds
    self.assertEqual(view["counts"], {"raw": 7, "listed": 2, "rolled_up": 1, "possible": 2, "folded": 2,
                                      "closed": 0, "dropped": 0})
    self.assertLessEqual({"id0003", "id0004"}, view_members(view)[1])
    self.assertEqual([f["finding_id"] for f in filter_listed(findings)], ["id0001", "id0007"])

  def test_eol_unassessed_folds_only_under_the_unsupported_finding_and_not_kev(self):
    eol = {"finding_id": "eol1", "port": 2700, "vulndb_build_id": "b1", "tags": ["vulndb_eol", "mongodb"]}
    rows = [fnd(1, confidence="tentative", reason="eol_unassessed", port=2700, product="mongodb"),
            fnd(2, confidence="tentative", reason="eol_unassessed", port=2700, product="mongodb"),
            fnd(3, confidence="tentative", reason="banner_unverified", port=2700, product="mongodb"),
            fnd(4, confidence="tentative", reason="eol_unassessed", port=2700, product="mongodb", kev=True),
            fnd(5, confidence="tentative", reason="eol_unassessed", port=9, product="other")]
    view = build_cve_view(rows + [eol])
    conserved(self, view)
    other, mongo = sorted(view["services"], key=lambda s: s["port"])
    self.assertEqual(mongo["unsupported"], "eol1")
    self.assertEqual(mongo["folded"], {"count": 3, "reasons": {"banner_unverified": 1, "eol_unassessed": 2},
                                       "member_finding_ids": ["id0001", "id0002", "id0003"]})
    self.assertEqual(summarize_view(view)["folded"], [{"port": 2700, "product": "mongodb", "version": "1.5", "count": 3,
                                                       "reasons": {"banner_unverified": 1, "eol_unassessed": 2}}])
    self.assertEqual(mongo["possible"]["member_finding_ids"], ["id0004"])  # KEV stays possible
    self.assertEqual(mongo["possible_kev"], ["id0004"])
    self.assertIsNone(other["unsupported"])  # no pointer: stays possible
    self.assertEqual((other["possible"]["reasons"], other["folded"]), ({"eol_unassessed": 1}, None))
    self.assertEqual(view["counts"], {"raw": 5, "listed": 0, "rolled_up": 0, "possible": 2, "folded": 3,
                                      "closed": 0, "dropped": 0})
    closed = build_cve_view(rows + [eol], triage={"id0001": "false_positive"})
    conserved(self, closed)
    self.assertEqual((closed["counts"]["folded"], closed["counts"]["closed"]), (2, 1))
    eol_closed = build_cve_view(rows + [eol], triage={"eol1": "false_positive"})  # a closed pointer folds nothing
    conserved(self, eol_closed)
    self.assertEqual(eol_closed["counts"]["folded"], 1)  # the banner_unverified row only

  def test_a_service_with_only_folded_rows_and_closed_wins(self):
    findings = [fnd(1, confidence="tentative", reason="banner_unverified"),
                fnd(2, confidence="tentative", reason="banner_unverified")]
    view = build_cve_view(findings, triage={"id0002": "false_positive"})
    conserved(self, view)
    service = view["services"][0]
    self.assertEqual((service["folded"]["count"], service["possible"], service["rollup"], service["listed"]),
                     (1, None, None, []))
    self.assertEqual((view["counts"]["folded"], view["counts"]["closed"]), (1, 1))

  def test_summary_counts_folded_per_port_and_is_capped(self):
    findings = [fnd(1, confidence="tentative", reason="banner_unverified", port=22, product="openssh", ver="7.4"),
                fnd(2, confidence="tentative", reason="banner_unverified", port=22, product="openssh", ver="7.4")]
    summary = summarize_view(build_cve_view(findings))
    self.assertEqual(summary["folded"], [{"port": 22, "product": "openssh", "version": "7.4", "count": 2,
                                          "reasons": {"banner_unverified": 2}}])
    self.assertEqual((summary["possible"], summary["omitted_folded"], summary["counts"]["folded"]), ([], 0, 2))
    unequal = [fnd(1, confidence="tentative", reason="banner_unverified", port=22, product="openssh", ver="7.4"),
               fnd(2, confidence="tentative", reason="banner_unverified", port=443, product="nginx", ver="1.0"),
               fnd(3, confidence="tentative", reason="banner_unverified", port=443, product="nginx", ver="1.0")]
    self.assertEqual([(g["port"], g["count"]) for g in summarize_view(build_cve_view(unequal))["folded"]],
                     [(443, 2), (22, 1)])  # count first, then port order
    many = [fnd(n, confidence="tentative", reason="banner_unverified", port=n) for n in range(1, 31)]
    capped = summarize_view(build_cve_view(many))
    self.assertEqual((len(capped["folded"]), capped["omitted_folded"]), (MAX_SUMMARY_ROWS, 30 - MAX_SUMMARY_ROWS))

  def test_folded_rows_stay_out_of_the_llm_findings(self):
    base = [fnd(1, kev=True), fnd(2, score=5.0)]
    tentative = fnd(3, confidence="tentative", reason="banner_unverified")
    out = build_llm_input(findings=base + [tentative], aggregated_report={})
    self.assertEqual([f["cve"] for f in out.findings], [["CVE-2030-0001"]])

  def test_closed_and_dropped_are_counted_once(self):
    findings = [fnd(1, kev=True), fnd(2), fnd(3, confidence="tentative"), fnd(4), fnd(5), fnd(6)]
    triage = {"id0001": "false_positive", "id0003": {"status": "remediated"},
              "id0004": {"status": "accepted_risk", "review_at": 2000}, "id0005": {"status": "accepted_risk", "review_at": 500},
              "id0006": "open"}
    view, service = self.one(findings, triage=triage, now=1000, not_applicable=[{"cve_id": "a"}, {"cve_id": "b"}])
    self.assertEqual(view["counts"], {"raw": 8, "listed": 3, "rolled_up": 0, "possible": 0, "folded": 0, "closed": 3, "dropped": 2})
    self.assertEqual(sorted(service["listed"]), ["id0002", "id0005", "id0006"])
    self.assertNotIn("id0001", service["listed"])
    self.assertIsNone(service["possible"])

  def test_the_evidence_and_description_format_is_pinned(self):
    """The view reads the matched constraint and the product from the text `check_cves` writes."""
    static = cve_db.check_cves("openssh", "4.0")
    self.assertTrue(static)
    with tempfile.TemporaryDirectory() as tmp:
      reader, keys = load_vulndb("generated", *build(tmp))
      self.assertIsNone(keys["vulndb_load_error"])
      cve_db.set_vulndb_reader(reader)
      self.addCleanup(cve_db.set_vulndb_reader, None)
      generated = cve_db.check_cves("openssh", "4.0")
    for source, found in (("static", static), ("generated", generated)):
      for f in found:
        with self.subTest(source=source, cve=f.cve[0]):
          self.assertRegex(f.evidence, r"^Detected version: 4\.0, affected: \S+$")
          self.assertTrue(f.description.startswith("openssh 4.0 is vulnerable to CVE-"))
    flat = [dict(_finding_to_jsonable(f), confidence="firm", cvss_score=5.0, cvss=[]) for f in generated]
    service = build_cve_view(flat)["services"][0]
    self.assertEqual((service["product"], service["version"]), ("openssh", "4.0"))
    self.assertEqual(service["rollup"]["fix_version"], "9.8")  # the matched `<9.8` row of the tiny database
    self.assertEqual(CVE, generated[0].cve[0])


class _Host(_RiskScoringMixin):
  pass


def raw(n, severity="HIGH", **kw):
  """`fnd` plus the fields a probe finding carries into the risk walk."""
  f = fnd(n, **kw)
  f.update(severity=severity, title="CVE-2030-%04d: t (apache 1.5)" % n, probe="p", category="x", finding_signature="s%d" % n)
  return f


def risk_of(findings, extra=None):
  report = {"target": "t", "port_protocols": {"80": "http"},
            "service_info": {"80": {"_service_info_http": {"findings": findings}}}, **(extra or {})}
  return _Host()._compute_risk_and_findings(report)[0]["breakdown"]


class RiskAndConsumerTests(unittest.TestCase):
  def test_a_tentative_cve_is_possible_under_generated_counted_under_static_and_never_scored(self):
    tentative = dict(raw(1, "CRITICAL", confidence="tentative", reason="banner_only"))
    generated = risk_of([tentative])
    self.assertEqual((generated["finding_counts"]["CRITICAL"], generated["possible_cves"]), (0, 1))
    self.assertIsNone(generated["worst_severity"])
    static = risk_of([dict(tentative, vulndb_build_id=None)])
    self.assertEqual((static["finding_counts"]["CRITICAL"], static["tentative_findings"]), (1, 1))
    self.assertIsNone(static["worst_severity"])  # RM-317: tentative never scores
    self.assertNotIn("possible_cves", static)

  def test_a_non_cve_tentative_is_counted_not_scored(self):
    probe = {"severity": "HIGH", "title": "weak thing", "probe": "p", "category": "x", "confidence": "tentative",
             "finding_signature": "z1"}
    plain = risk_of([probe])
    mixed = risk_of([probe, dict(raw(1, confidence="tentative"))])
    self.assertEqual((plain["tentative_findings"], plain["worst_severity"]), (1, None))
    self.assertEqual(mixed["issue_counts"], plain["issue_counts"])
    self.assertEqual(mixed["finding_counts"]["HIGH"], 1)

  def test_every_rollup_member_scores_as_its_own_issue(self):
    # RM-317 F5 supersedes D-04: the listing cap decides what is shown, not what is scored.
    one = risk_of([raw(1, "CRITICAL", score=5.0)])
    many = risk_of([raw(1, "CRITICAL", score=5.0), raw(2, "LOW", score=5.0), raw(3, "MEDIUM", score=5.0)])
    self.assertEqual(many["issue_counts"], {**one["issue_counts"], "MEDIUM": 1, "LOW": 1})
    self.assertGreater(many["band_fill"], one["band_fill"])
    self.assertEqual(many["finding_counts"], one["finding_counts"])  # counts follow the report's rollup top
    listed = risk_of([raw(1, "CRITICAL", score=5.0), raw(2, "LOW")])  # one listed, one rollup
    self.assertEqual(listed["finding_counts"]["LOW"], 1)
    self.assertEqual(listed["cve_view_counts"]["listed"], 1)

  def test_dropped_records_reach_the_counts(self):
    breakdown = risk_of([raw(1)], {"cves_not_applicable": {"80/CVE-2030-0099": {}}})
    counts = breakdown["cve_view_counts"]
    self.assertEqual((counts["dropped"], counts["raw"]), (1, 2))

  def test_filter_listed_hides_folded_findings_only(self):
    plain = {"finding_id": "n1", "title": "x"}
    findings = [raw(1, kev=True), raw(2, score=5.0), raw(3, confidence="tentative"), plain, raw(4, build_id=None)]
    kept = [f["finding_id"] for f in filter_listed(findings)]
    self.assertEqual(kept, ["id0001", "n1", "id0004"])
    self.assertEqual(filter_listed([plain, raw(4, build_id=None)]), [plain, raw(4, build_id=None)])

  def test_closed_members_leave_score_top_findings_and_llm_input(self):
    findings = [raw(1, "CRITICAL", kev=True), raw(2, "HIGH"), raw(3, "LOW", score=5.0), raw(4, "MEDIUM", score=5.0)]
    triage = {"id0002": "false_positive", "id0003": "remediated"}  # a listed and a rolled-up member
    base = risk_of(findings)
    closed = _Host()._compute_risk_and_findings(
      {"target": "t", "port_protocols": {"80": "http"},
       "service_info": {"80": {"_service_info_http": {"findings": findings}}}}, triage=triage)[0]["breakdown"]
    self.assertEqual((base["finding_counts"]["HIGH"], base["finding_counts"]["MEDIUM"]), (1, 1))
    self.assertEqual((closed["finding_counts"]["HIGH"], closed["finding_counts"]["MEDIUM"]), (0, 1))
    self.assertEqual(closed["cve_view_counts"]["closed"], 2)
    self.assertLess(closed["band_fill"], base["band_fill"])
    kept = [f["finding_id"] for f in filter_listed(findings, triage=triage)]
    self.assertEqual(kept, ["id0001"])

  def test_rollup_tie_on_severity_is_broken_by_confidence(self):
    # A non-CVE CRITICAL sets the band, so the rollup's weight shows in the fill.
    anchor = {"severity": "CRITICAL", "title": "anchor", "probe": "p", "category": "x",
              "confidence": "certain", "finding_signature": "a1"}
    firm = risk_of([anchor, raw(1, "HIGH", score=5.0), raw(2, "HIGH", score=5.0)])["band_fill"]
    certain = risk_of([anchor, raw(1, "HIGH", score=5.0), raw(2, "HIGH", score=5.0, confidence="certain")])["band_fill"]
    self.assertGreater(certain, firm)  # the rollup takes the certain member (multiplier 1.0, not 0.8)

  def test_mixed_job_static_and_generated_collapse_and_keep_the_generated_view(self):
    static = dict(raw(1, kev=True), vulndb_build_id=None)
    generated = raw(1, kev=True)
    breakdown = risk_of([static, generated, raw(2, confidence="tentative")])
    self.assertEqual(breakdown["finding_counts"]["HIGH"], 1)  # one finding for the CVE, dedup picked one
    self.assertEqual(breakdown["possible_cves"], 1)

  def test_top_findings_through_ui_aggregate_list_only_listed_cves(self):
    findings = [raw(1, "CRITICAL", kev=True), raw(2, "HIGH", score=5.0), raw(3, "CRITICAL", confidence="tentative"),
                {"finding_id": "n1", "title": "plain", "severity": "HIGH", "confidence": "firm"}]
    ui = _AggHost()._compute_ui_aggregate([{"pass_nr": 1, "findings": findings}], {"open_ports": [], "service_info": {}})
    self.assertEqual([f["finding_id"] for f in ui.top_findings], ["id0001", "n1"])
    # RM-200: the tentative CVE row is outside the total and counted apart (the raw findings stay in the archive).
    self.assertEqual((ui.total_findings, ui.unconfirmed_version_matches), (3, 1))

  def _top(self, findings, triage=None):
    passes = [{"pass_nr": 1, "findings": findings}]
    ui = _AggHost()._compute_ui_aggregate(passes, {"open_ports": [], "service_info": {}}, triage=triage)
    return [f["finding_id"] for f in ui.top_findings or []], ui

  def test_top_findings_confirmed_possible_cve_reaches_the_rerun(self):
    findings = [raw(1, "CRITICAL", kev=True, confidence="tentative", reason="banner_only")]
    self.assertEqual(self._top(findings)[0], [])
    top, ui = self._top(findings, {"id0001": {"status": "open", "confirmed": True, "confirmed_by": "a"}})
    self.assertEqual(top, ["id0001"])
    self.assertNotIn("triage", ui.top_findings[0])  # the record is not kept on the stored row
    self.assertNotIn("triage", findings[0])  # stored findings stay unstamped

  def test_top_findings_closed_cve_takes_no_slot_and_folds_no_sibling(self):
    findings = [raw(1, "CRITICAL", kev=True), raw(2, "HIGH", kev=True), raw(3, "HIGH", kev=True)]
    top, _ = self._top(findings, {"id0001": {"status": "false_positive"}})
    self.assertEqual(sorted(top), ["id0002", "id0003"])

  def test_top_findings_empty_map_is_identical(self):
    findings = [raw(1, "CRITICAL", kev=True), raw(2, "HIGH", score=5.0), {"finding_id": "n1", "severity": "HIGH"}]
    self.assertEqual(self._top(findings, {})[1].to_dict(), self._top(findings)[1].to_dict())

  def test_llm_input_carries_the_view_summary_under_generated_only(self):
    findings = [raw(1, kev=True), raw(2, score=5.0), raw(3, confidence="tentative", reason="banner_only")]
    out = build_llm_input(findings=findings, aggregated_report={})
    summary = out.scan_summary["cve_view"]
    self.assertEqual([f["cve"] for f in out.findings], [["CVE-2030-0001"]])
    self.assertEqual((summary["rollups"][0]["cve_count"], summary["possible"][0]["count"]), (1, 1))
    self.assertEqual(summary["possible"][0]["reasons"], {"banner_only": 1})
    self.assertEqual(summary["counts"]["raw"], 3)
    static = build_llm_input(findings=[dict(f, vulndb_build_id=None) for f in findings], aggregated_report={})
    self.assertNotIn("cve_view", static.scan_summary)
    self.assertEqual(len(static.findings), 3)

  def test_llm_view_summary_is_bounded_across_services(self):
    # 100 services, each with a listed, a rolled-up and a possible CVE. The summary keeps MAX_SUMMARY_ROWS rows of
    # each kind, the KEV and highest-CVSS ones first, and counts the rows it left out.
    findings = []
    for port in range(1, 101):
      n = 3 * port
      findings += [raw(n, kev=True, port=port), raw(n + 1, score=5.0 if port != 70 else 6.0, port=port),
                   raw(n + 2, confidence="tentative", reason="banner_only", port=port, score=9.0 if port == 90 else 4.0)]
    summary = build_llm_input(findings=findings, aggregated_report={}, max_findings=1).scan_summary["cve_view"]
    self.assertEqual((len(summary["rollups"]), summary["omitted_rollups"]), (MAX_SUMMARY_ROWS, 100 - MAX_SUMMARY_ROWS))
    self.assertEqual((len(summary["possible"]), summary["omitted_possible"]), (MAX_SUMMARY_ROWS, 100 - MAX_SUMMARY_ROWS))
    self.assertEqual(summary["rollups"][0]["port"], 70)
    self.assertEqual(summary["possible"][0]["port"], 90)
    self.assertEqual(summary["counts"]["possible"], 100)

  def test_llm_view_summary_ranks_a_non_numeric_score_as_no_score(self):
    # A worker-supplied numeric string ranks like a missing score, as the finding path's _safe_float reads it.
    findings = [raw(1, confidence="tentative", reason="banner_only", port=22, score="7.5"),
                raw(2, confidence="tentative", reason="banner_only", port=80, score=5.0)]
    summary = build_llm_input(findings=findings, aggregated_report={}, max_findings=1).scan_summary["cve_view"]
    self.assertEqual([p["port"] for p in summary["possible"]], [80, 22])
    self.assertIsNone(summary["possible"][1]["top"][0]["score"])

  def test_llm_kev_follows_the_generated_tri_state(self):
    out = lambda **kw: _sanitize_finding(dict(raw(1), cvss_data_freshness="", **kw))
    self.assertIs(out(kev=1)["kev"], True)
    self.assertEqual((out(kev=True)["kev"], out(kev=True)["kev_evaluated"]), (True, True))
    self.assertEqual((out(kev=False)["kev"], out(kev=False)["kev_evaluated"]), (False, True))
    self.assertEqual((out(kev=None)["kev"], out(kev=None)["kev_evaluated"]), (None, False))
    static = _sanitize_finding(dict(raw(1, build_id=None), kev=False, cvss_data_freshness=""))
    self.assertEqual((static["kev"], static["kev_evaluated"]), (None, False))


if __name__ == "__main__":
  unittest.main()
