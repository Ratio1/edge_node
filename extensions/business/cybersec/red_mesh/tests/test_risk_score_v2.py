"""RM-317: risk score version 2, tier bands with top-decay fill.

The worst confirmed issue sets the band (CRITICAL 80-100, HIGH 60-80, MEDIUM 40-60,
LOW 20-40); the other confirmed issues fill it, sorted high to low, the i-th counted
0.95^i, fill = S / (S + 100). Tentative findings are dropped before grouping.
"""

import json
import pathlib
import random
import time
import unittest
import unittest.mock

from extensions.business.cybersec.red_mesh.mixins import risk as risk_module
from extensions.business.cybersec.red_mesh.mixins.risk import _RiskScoringMixin, _issue_key, score_risk
from extensions.business.cybersec.red_mesh.models.shared import RiskBreakdown
from extensions.business.cybersec.red_mesh.tests.test_cve_view import raw

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
EXAMPLE = json.loads((FIXTURES / "risk_breakdown_v2_example.json").read_text())
RETIRED = {
  "findings_score", "open_ports_score", "breadth_score", "credentials_penalty",
  "raw_total", "credential_floor_applied",
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
# The console tier table (Navigator): tier = worst confirmed severity.
TIER_LABEL = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "ELEVATED", "LOW": "MODERATE"}


def tier(score):
  if score >= 80:
    return "CRITICAL"
  if score >= 60:
    return "HIGH"
  if score >= 40:
    return "ELEVATED"
  if score >= 20:
    return "MODERATE"
  return "LOW"


def f(fid, severity, confidence="certain", port=80, title=None):
  return {"finding_id": fid, "severity": severity, "confidence": confidence,
          "port": port, "title": title or f"finding {fid}"}


def score(findings):
  return score_risk(findings)[0]


class TestInterfaceExample(unittest.TestCase):

  def test_the_example_findings_give_the_example_breakdown(self):
    findings = [
      f("c1", "CRITICAL"), f("h1", "HIGH"), f("h2", "HIGH"), f("l1", "LOW"),
      f("i1", "INFO", "tentative"), f("i2", "INFO", "tentative"), f("i3", "INFO", "tentative"),
      f("i4", "INFO", "firm"),
    ] + [dict(f(f"nv{i}", "INFO"), status="not_vulnerable") for i in range(9)] + [
      dict(f("inc", "HIGH"), status="inconclusive"),
    ]
    result, breakdown = score_risk(findings)
    self.assertEqual(result, 87)
    for key, value in breakdown.items():
      self.assertEqual(value, EXAMPLE[key], key)
    self.assertEqual(set(breakdown), {
      "scoring_version", "issue_counts", "tentative_findings", "worst_severity", "band_base",
      "band_top", "band_fill", "fill_score", "constants", "finding_counts", "coverage_counts",
    })


class TestTierIsWorstConfirmedSeverity(unittest.TestCase):

  def test_each_worst_severity_lands_in_its_tier_alone_and_with_many_issues(self):
    for severity in SEVERITIES:
      with self.subTest(severity=severity):
        alone = score([f("a", severity)])
        crowded = score([f(f"x{i}", s) for s in SEVERITIES[SEVERITIES.index(severity):]
                         for i in range(200)])
        self.assertEqual(tier(alone), TIER_LABEL[severity])
        self.assertEqual(tier(crowded), TIER_LABEL[severity])
        self.assertEqual(score_risk([f("a", severity)])[1]["worst_severity"], severity)

  def test_a_firm_critical_still_sets_the_critical_tier(self):
    self.assertEqual(tier(score([f("a", "CRITICAL", "firm"), f("b", "HIGH")])), "CRITICAL")

  def test_info_alone_scores_zero(self):
    self.assertEqual(score([f("a", "INFO")]), 0)

  def test_a_missing_severity_counts_as_info_and_scores_zero(self):
    result, breakdown = score_risk([dict(f("a", "HIGH"), severity=None)])
    self.assertEqual((result, breakdown["finding_counts"]["INFO"]), (0, 1))

  def test_an_unknown_confidence_adds_no_issue_and_no_tentative_count(self):
    result, breakdown = score_risk([f("a", "HIGH", "high")])
    self.assertEqual((result, breakdown["tentative_findings"]), (0, 0))
    self.assertEqual(sum(breakdown["issue_counts"].values()), 0)

  def test_a_none_confidence_is_tentative_as_in_the_walk(self):
    """The walk normalises an explicit None to tentative; an absent key is firm."""
    for result, breakdown in (score_risk([f("a", "MEDIUM", None)]),
                              _RiskScoringMixin()._compute_risk_and_findings({
                                "target": "t", "port_protocols": {"80": "http"},
                                "service_info": {"80": {"_p": {"findings": [
                                  {"title": "t", "severity": "MEDIUM", "confidence": None}]}}}})[0].values()):
      self.assertEqual((result, breakdown["tentative_findings"]), (0, 1))
    absent = {k: v for k, v in f("a", "MEDIUM").items() if k != "confidence"}
    self.assertEqual(score([absent]), 40)

  def test_band_fill_rounds_the_exact_half_up(self):
    # Exact S = 40 * (1 + .95 + .9025 + .857375) = 148.395; the float sum is 148.39499999999998.
    self.assertEqual(score_risk([f(f"c{i}", "CRITICAL") for i in range(5)])[1]["band_fill"], 148.4)


class TestTentativeNeverChangesTheScore(unittest.TestCase):

  BASE = [f("c1", "CRITICAL", "firm"), f("h1", "HIGH"), f("m1", "MEDIUM", "firm"), f("l1", "LOW")]

  def test_a_new_tentative_finding_changes_nothing(self):
    for severity in SEVERITIES:
      with self.subTest(severity=severity):
        before = score_risk(self.BASE)
        after = score_risk(self.BASE + [f("t", severity, "tentative")])
        self.assertEqual(after[0], before[0])
        self.assertEqual(after[1]["issue_counts"], before[1]["issue_counts"])
        self.assertEqual(after[1]["tentative_findings"], 1)

  def test_a_tentative_member_of_a_confirmed_issue_changes_nothing(self):
    """Higher severity inside the issue (same finding_id), and the same CVE on one port."""
    cve = [f("v1", "MEDIUM", "firm", port=22, title="CVE-2024-0001 in sshd")]
    for extra in (f("m1", "CRITICAL", "tentative"),
                  f("v2", "CRITICAL", "tentative", port=22, title="cve-2024-0001 again")):
      with self.subTest(extra=extra["finding_id"]):
        self.assertEqual(score(self.BASE + cve + [extra]), score(self.BASE + cve))

  def test_a_tentative_cve_does_not_evict_a_confirmed_one_from_the_score(self):
    """Walk-level CVE dedup ranks a confirmed finding first, so the report keeps the
    confirmed HIGH and the score counts it."""
    def walk(findings):
      report = {"target": "t", "port_protocols": {"443": "https"},
                "service_info": {"443": {"_service_info_https": {"findings": findings}}}}
      return _RiskScoringMixin()._compute_risk_and_findings(report)
    firm = {"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm"}
    tentative = {"title": "CVE-2024-1234 rce", "severity": "CRITICAL", "confidence": "tentative"}
    alone, _ = walk([dict(firm)])
    both, flat = walk([dict(firm), dict(tentative)])
    self.assertEqual(alone["score"], 60)
    self.assertEqual(both["score"], 60)
    self.assertEqual([x["severity"] for x in flat], ["HIGH"])  # the persisted survivor is the confirmed one
    self.assertEqual(both["breakdown"]["issue_counts"]["HIGH"], 1)
    self.assertEqual(both["breakdown"]["tentative_findings"], 0)  # counts follow the report

  def _walk_score(self, findings, triage=None):
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
    return _RiskScoringMixin()._compute_risk_and_findings(report, triage)[0]["score"]

  def test_score_and_view_read_one_clock_when_review_at_falls_between(self):
    clock = iter([99, 101])  # a second read would see the acceptance reopened
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": [raw(1, "HIGH", confidence="certain")]}}}}
    triage = {"id0001": {"status": "accepted_risk", "review_at": 100}}
    with unittest.mock.patch("time.time", side_effect=lambda: next(clock, 101)):
      risk = _RiskScoringMixin()._compute_risk_and_findings(report, triage)[0]
    counts = risk["breakdown"]["cve_view_counts"]
    self.assertEqual((risk["score"], counts["closed"], counts["listed"]), (0, 1, 0))  # both see it accepted

  def test_mixed_type_signatures_on_one_cve_do_not_abort_the_walk(self):
    findings = [{"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm", "finding_id": "id1",
                 "finding_signature": sig} for sig in (7, "7")]
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
    self.assertEqual(_RiskScoringMixin()._compute_risk_and_findings(report)[0]["score"], 60)

  def test_mixed_type_nested_dict_keys_do_not_abort_the_walk(self):
    findings = [{"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm",
                 "details": {200: n, "other": "unknown"}} for n in "ab"]  # one issue, two members: the duplicate sort runs
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    self.assertEqual((risk["score"], len(flat)), (60, 1))

  def test_one_cve_on_two_endpoints_is_one_issue_that_scores_through_its_open_copy(self):
    findings = [{"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm", "url": "http://t/a"},
                {"title": "CVE-2024-1234 rce", "severity": "MEDIUM", "confidence": "firm", "url": "http://t/b"}]
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    self.assertEqual((risk["score"], len(flat)), (60, 2))  # both endpoints stay reported
    kept = next(x for x in flat if x["severity"] == "HIGH")
    closed = {kept["finding_id"]: {"status": "remediated", "actor": "a"}}
    self.assertEqual(_RiskScoringMixin()._compute_risk_and_findings(report, closed)[0]["score"], 40)  # the open MEDIUM copy

  def test_a_non_cve_placeholder_in_cve_never_merges_unrelated_findings(self):
    for placeholder in ("N/A", "", "  ", "CVE-2024-1234 extra", "none"):
      with self.subTest(placeholder=placeholder):
        a = dict(f("a", "HIGH", "firm"), cve=[placeholder], finding_signature="sig-a")
        b = dict(f("b", "HIGH", "firm"), cve=[placeholder], finding_signature="sig-b")
        self.assertNotEqual(_issue_key(a), _issue_key(b))
    real = dict(f("a", "HIGH", "firm"), cve=["cve-2024-1234"], finding_signature="sig-a")
    self.assertEqual(_issue_key(real)[:3], ("cve", "CVE-2024-1234", 80))

  def test_a_repeated_or_recased_cve_id_in_cve_is_one_id_and_keeps_the_issue_whole(self):
    base = dict(f("a", "HIGH", "firm"), cve=["CVE-2024-1234"], finding_signature="sig-a")
    for cves in (["CVE-2024-1234"] * 2, ["CVE-2024-1234", "cve-2024-1234"], ["CVE-2024-1234", "N/A"]):
      with self.subTest(cves=cves):
        dup = dict(f("b", "HIGH", "firm"), cve=cves, finding_signature="sig-b")
        self.assertEqual(_issue_key(dup)[:3], _issue_key(base)[:3])
        self.assertEqual(score([base, dup]), score([base]))
    two = dict(f("c", "HIGH", "firm"), cve=["CVE-2024-1234", "CVE-2024-9999"], finding_signature="sig-c")
    self.assertEqual(_issue_key(two)[0], "sig")  # two distinct ids stay on the signature

  def test_a_triage_confirmed_tentative_issue_member_stays_scored_when_the_firm_one_is_gone(self):
    firm = {"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm", "url": "http://t/a"}
    tent = {"title": "CVE-2024-1234 rce", "severity": "CRITICAL", "confidence": "tentative", "url": "http://t/b"}
    report = lambda fs: {"target": "t", "port_protocols": {"80": "http"},
                         "service_info": {"80": {"_service_info_http": {"findings": fs}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report([dict(firm), dict(tent)]))
    self.assertEqual(risk["score"], 60)
    victim = next(x for x in flat if x["severity"] == "CRITICAL")
    confirmed = {victim["finding_id"]: {"confirmed": True, "confirmed_by": "a"}}
    self.assertEqual(_RiskScoringMixin()._compute_risk_and_findings(report([dict(tent)]))[1][0]["finding_id"],
                     victim["finding_id"])  # the id does not depend on the firm sibling
    with_firm = _RiskScoringMixin()._compute_risk_and_findings(report([dict(firm), dict(tent)]), confirmed)[0]["score"]
    without = _RiskScoringMixin()._compute_risk_and_findings(report([dict(tent)]), confirmed)[0]["score"]
    self.assertEqual((with_firm, without), (80, 80))  # remediation alone never raises the score

  def test_one_generated_cve_on_two_vhosts_is_one_issue_that_scores_through_its_open_copy(self):
    high, medium = raw(1, "HIGH"), dict(raw(1, "MEDIUM", product="nginx", score=5.0), finding_id="id9001", finding_signature="s9001")
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": [high]}},
                               "80/b.example": {"_service_info_http": {"findings": [medium]}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    self.assertEqual((risk["score"], len(flat)), (60, 2))  # both copies stay reported
    kept = next(x for x in flat if x["severity"] == "HIGH")
    closed = {kept["finding_id"]: {"status": "remediated", "actor": "a"}}
    self.assertEqual(_RiskScoringMixin()._compute_risk_and_findings(report, closed)[0]["score"], 40)  # the open MEDIUM copy

  def test_a_single_closure_never_raises_a_walk_score_over_cve_findings(self):
    rng = random.Random(317)
    for _ in range(60):
      findings = [{"title": f"CVE-2024-{rng.randint(1, 3)} x", "severity": rng.choice(SEVERITIES),
                   "confidence": rng.choice(("firm", "tentative", "certain")), "url": f"http://t/{rng.randint(1, 3)}"}
                  for _ in range(rng.randint(1, 6))]
      report = {"target": "t", "port_protocols": {"80": "http"},
                "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
      risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
      for x in flat:
        closed = {x["finding_id"]: {"status": "remediated", "actor": "a"}}
        after = _RiskScoringMixin()._compute_risk_and_findings(report, closed)[0]["score"]
        self.assertLessEqual(after, risk["score"], findings)

  def _closure_scores(self, findings, victim, vhost_findings=()):
    """`(before, after)` walk scores when `victim` is closed. `vhost_findings` sit on a second vhost of
    port 80. The walk restamps `finding_id`, so the id is read off the first pass."""
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}},
                               "80/b.example": {"_service_info_http": {"findings": list(vhost_findings)}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    match = next(x for x in flat if x["description"] == victim["description"])
    closed = {match["finding_id"]: {"status": "remediated", "actor": "a"}}
    return risk["score"], _RiskScoringMixin()._compute_risk_and_findings(report, closed)[0]["score"]

  def test_closing_a_rollup_top_sharing_an_issue_with_a_listed_copy_never_raises_the_score(self):
    # RM-317 F5(a): the same CVE on two vhosts; the rollup top shares the listed copy's issue key.
    listed = raw(1, "HIGH", kev=True, product="apache")
    twin = dict(raw(2, "HIGH", product="nginx", score=7.0), title="CVE-2030-0001: t (nginx 1.5)")
    medium = raw(3, "MEDIUM", product="nginx", score=5.0)
    before, after = self._closure_scores([listed], twin, vhost_findings=[twin, medium])
    self.assertLessEqual(after, before)

  def test_closing_a_listed_finding_never_promotes_an_overflow_one_over_the_score(self):
    # RM-317 F5(b): a listed KEV MEDIUM closes, a CRITICAL from past the listing cap is promoted.
    kev = raw(1, "MEDIUM", kev=True, score=5.0)
    low = [raw(n, "LOW", kev=True, score=8.0) for n in range(2, 11)]
    overflow = [raw(11, "CRITICAL", score=9.9), raw(12, "HIGH", score=9.8)]
    findings = [kev] + low + overflow
    before, after = self._closure_scores(findings, kev)
    self.assertLessEqual(after, before)

  def test_closing_a_tentative_duplicate_keeps_the_confirmed_finding_scored(self):
    confirmed = [raw(3, "MEDIUM")]
    duplicate = dict(raw(3, "CRITICAL", confidence="tentative"), finding_id="id9003", finding_signature="s9003")
    closed = {"id9003": {"status": "false_positive", "actor": "a"}}
    self.assertEqual(self._walk_score(confirmed), 40)
    self.assertEqual(self._walk_score(confirmed + [duplicate], closed), 40)

  def test_an_evicted_duplicate_never_scores_so_every_scoring_copy_is_closable(self):
    """Only persisted copies score (leaf rule 10): the evicted open duplicate adds nothing, and a closure never raises."""
    findings = [raw(1, "HIGH", score=5.0), raw(2, "MEDIUM", confidence="certain", score=5.0),
                dict(raw(2, "MEDIUM", confidence="firm", score=5.0),
                     finding_id="id9002", finding_signature="s9002", vulndb_build_id=None)]
    report = lambda fs: {"target": "t", "port_protocols": {"80": "http"},
                         "service_info": {"80": {"_service_info_http": {"findings": [dict(x) for x in fs]}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report(findings))
    self.assertEqual(sorted(x["finding_id"] for x in flat), ["id0001", "id0002"])
    self.assertEqual(risk["score"], self._walk_score(findings[:2]))
    # The closed id0002 no longer outranks its open twin; the twin scores and is itself in the persisted list.
    closed_risk, closed_flat = _RiskScoringMixin()._compute_risk_and_findings(
      report(findings), {"id0002": {"status": "remediated", "actor": "a"}})
    self.assertEqual(sorted(x["finding_id"] for x in closed_flat), ["id0001", "id9002"])
    self.assertLessEqual(closed_risk["score"], risk["score"])

  def test_triage_confirmation_decides_which_duplicate_is_kept_and_closure_never_raises_the_score(self):
    """Dedup ranks the triaged copy: a confirmed tentative outranks a firm duplicate, an open copy a closed one."""
    findings = [raw(1, "HIGH", confidence="tentative", score=5.0), raw(2, "HIGH", score=5.0),
                dict(raw(1, "MEDIUM", confidence="firm", score=5.0),
                     finding_id="id9001", finding_signature="s9001", vulndb_build_id=None)]
    cases = (({"status": "open", "confirmed": True, "confirmed_by": "a"}, 63, ["id0001", "id0002"]),
             ({"status": "remediated", "confirmed": True, "confirmed_by": "a"}, 61, ["id0002", "id9001"]),
             ({"status": "false_positive", "actor": "a"}, 61, ["id0002", "id9001"]),
             ({"status": "open", "actor": "a"}, 61, ["id0002", "id9001"]))
    for state, expected, kept in cases:
      with self.subTest(state=state):
        report = {"target": "t", "port_protocols": {"80": "http"},
                  "service_info": {"80": {"_service_info_http": {"findings": [dict(x) for x in findings]}}}}
        risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report, {"id0001": state})
        self.assertEqual((risk["score"], sorted(x["finding_id"] for x in flat)), (expected, kept))

  def test_dedup_matches_the_cve_id_case_insensitively_like_the_issue_key(self):
    findings = [{"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm"},
                {"title": "cve-2024-1234 rce", "severity": "MEDIUM", "confidence": "firm"}]
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    self.assertEqual((risk["score"], [x["severity"] for x in flat]), (60, ["HIGH"]))
    closed = {flat[0]["finding_id"]: {"status": "remediated", "actor": "a"}}
    self.assertEqual(_RiskScoringMixin()._compute_risk_and_findings(report, closed)[0]["score"], 0)

  def _set_score(self, specs, triage, order=None):
    """Walk score of a finding set; a spec is `(n, kind, severity, confidence, cve, vhost, url)`."""
    views = {"80": [], "80/b.example": [], "443": [], "443/b.example": []}
    for n, kind, severity, confidence, cve, vhost, url in specs:
      x = dict(raw(n, severity), title=f"CVE-2031-{cve:04d} t" if cve else f"weak {n}", url=f"http://t/{url}",
               port=int(vhost.split("/")[0]))
      if not cve:
        x.pop("cve")
      if kind == "static":
        x["vulndb_build_id"] = None
      if confidence is None:
        x.pop("confidence")
      else:
        x["confidence"] = confidence
      views[vhost].append(x)
    if order is not None:
      for v in views.values():
        order.shuffle(v)
    report = {"target": "t", "port_protocols": {"80": "http", "443": "https"},
              "service_info": {k: {"_service_info_http": {"findings": v}} for k, v in views.items() if v}}
    seen = []
    real = risk_module.score_risk
    with unittest.mock.patch.object(risk_module, "score_risk", lambda scored, **kw: (seen.append((scored, kw)), real(scored, **kw))[1]):
      risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report, triage)
    # Every copy that scores is in the persisted list, so the analyst can close it.
    persisted = {x["finding_id"] for x in flat}
    for scored, kw in seen:
      self.assertLessEqual({x["finding_id"] for x in scored + kw["confirmed_findings"]}, persisted, (specs, triage))
    return risk["score"]

  def test_the_score_is_a_set_function_that_closing_or_removing_never_raises(self):
    """Seeded property: any input order gives one score; closing or removing one finding never raises it.

    Up to 20 findings over two ports and four views, INFO included, repeated `n` (shared `finding_id` and
    signature), string-form and dict triage, accepted_risk before and after its `review_at`."""
    rng = random.Random(4317)
    states = (None, {"confirmed": True, "confirmed_by": "a"}, {"status": "remediated", "actor": "a"},
              {"status": "false_positive", "actor": "a"}, {"status": "accepted_risk", "actor": "a"},
              {"status": "accepted_risk", "actor": "a", "review_at": time.time() + 1e6},
              {"status": "accepted_risk", "actor": "a", "review_at": 1}, "remediated", "false_positive", "open")
    closers = states[2:6] + states[7:9]  # the states that read closed now; a lapsed review_at and "open" do not
    for _ in range(60):
      specs = [(rng.randint(1, 12), rng.choice(("static", "generated")), rng.choice(SEVERITIES + ("INFO",)),
                rng.choice(("certain", "firm", "tentative", None)), rng.choice((0, 1, 2, 3)),
                rng.choice(("80", "80/b.example", "443", "443/b.example")), rng.randint(1, 2))
               for _n in range(rng.randint(2, 20))]
      triage = {f"id{n:04d}": state for n in {n for n, *_ in specs} if (state := rng.choice(states))}
      base = self._set_score(specs, triage)
      for _shuffle in range(2):
        self.assertEqual(self._set_score(specs, triage, random.Random(rng.random())), base, (specs, triage))
      for spec in rng.sample(specs, min(4, len(specs))):
        fid = f"id{spec[0]:04d}"
        for state in rng.sample(closers, 3):
          self.assertLessEqual(self._set_score(specs, {**triage, fid: state}), base, (specs, triage, fid, state))
        self.assertLessEqual(self._set_score([x for x in specs if x is not spec], triage), base, (specs, triage, fid))

  def _canon_walk(self, findings, triage=None, views=("80",), host=None):
    """Walk over plain dicts; `views` is the service_info key order. Returns `(risk, flat, scored ids)`."""
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {k: {"_service_info_http": {"findings": [dict(x) for x in findings if x.get("_view", "80") == k]}}
                               for k in views}}
    seen = []
    real = risk_module.score_risk
    with unittest.mock.patch.object(risk_module, "score_risk", lambda scored, **kw: (seen.append(scored + kw["confirmed_findings"]), real(scored, **kw))[1]):
      risk, flat = (host or _RiskScoringMixin())._compute_risk_and_findings(report, triage)
    return risk, flat, [x for scored in seen for x in scored]

  def test_an_issue_is_a_component_so_input_order_changes_neither_the_list_nor_the_score(self):
    """RM-317 C1: A and B share a signature, C shares A's CVE at another endpoint."""
    a = {"finding_id": "idA", "finding_signature": "sAB", "title": "CVE-2024-1 rce", "severity": "HIGH",
         "confidence": "certain", "url": "http://t/a"}
    b = {"finding_id": "idB", "finding_signature": "sAB", "title": "weak b", "severity": "HIGH",
         "confidence": "certain", "url": "http://t/b"}
    c = {"finding_id": "idC", "finding_signature": "sC", "title": "CVE-2024-1 rce", "severity": "HIGH",
         "confidence": "certain", "url": "http://t/c"}
    first = self._canon_walk([a, b, c])
    second = self._canon_walk([b, a, c])
    ids = lambda flat: sorted(x["finding_id"] for x in flat)
    self.assertEqual((first[0]["score"], ids(first[1])), (second[0]["score"], ids(second[1])))
    for risk, _flat, _scored in (first, second):  # A and C are one CVE issue, B its own: no finding bridges the two
      self.assertEqual(risk["breakdown"]["issue_counts"]["HIGH"], 2)
    for victim in ids(first[1]):
      closed = self._canon_walk([a, b, c], {victim: {"status": "remediated", "actor": "a"}})[0]["score"]
      self.assertLessEqual(closed, first[0]["score"], victim)

  def test_a_row_whose_finding_id_triage_would_reject_is_not_persisted_or_scored(self):
    """RM-317 C2: the analyst could not close it, so it neither persists nor scores; the count is logged."""
    host = _RiskScoringMixin()
    host.P = unittest.mock.Mock()
    ok = {"finding_id": "idOK", "title": "weak ok", "severity": "MEDIUM", "confidence": "certain"}
    for bad in (" ", "a\x1fb"):
      host.P.reset_mock()
      risk, flat, scored = self._canon_walk(
        [ok, {"finding_id": bad, "title": "weak bad", "severity": "HIGH", "confidence": "certain"}], host=host)
      self.assertEqual((risk["score"], [x["finding_id"] for x in flat]), (40, ["idOK"]), repr(bad))
      self.assertEqual(host.P.call_count, 1, repr(bad))
      self.assertIn("1 finding", host.P.call_args[0][0])
    # An empty id is regenerated by the walk's fallback, never kept empty.
    flat = self._canon_walk([{"finding_id": "", "title": "weak e", "severity": "HIGH", "confidence": "certain"}])[1]
    self.assertTrue(all(x["finding_id"].strip() for x in flat) and len(flat) == 1)

  def _two_signature_groups(self):
    """Two HIGH signature groups (no CVE); `idA` is the certain copy of both, firm siblings behind it."""
    row = lambda fid, sig, conf: {"finding_id": fid, "finding_signature": sig, "title": f"weak {sig}",
                                  "severity": "HIGH", "confidence": conf, "url": f"http://t/{sig}"}
    return [row("idA", "s1", "certain"), row("idB", "s1", "firm"), row("idC", "s1", "firm"),
            row("idA", "s2", "certain"), row("idD", "s2", "firm"), row("idE", "s2", "firm")]

  def test_one_id_on_two_signatures_is_two_issues_and_closing_it_never_raises_the_score(self):
    """RM-317 C1: scoring must not regroup the kept copies by `finding_id`."""
    rows = self._two_signature_groups()
    risk = self._canon_walk(rows)[0]
    self.assertEqual(risk["breakdown"]["issue_counts"]["HIGH"], 2)
    closed = self._canon_walk(rows, {"idA": {"status": "remediated", "actor": "a"}})[0]["score"]
    self.assertLessEqual(closed, risk["score"])

  def test_removing_one_row_of_an_id_on_two_signatures_never_raises_the_score(self):
    rows = self._two_signature_groups()
    base = self._canon_walk(rows)[0]["score"]
    for i in (0, 3):
      self.assertLessEqual(self._canon_walk(rows[:i] + rows[i + 1:])[0]["score"], base, i)

  def test_the_wide_property_order_free_set_function_over_independent_ids_signatures_and_cves(self):
    """Seeded: finding_id, signature and CVE drawn independently (signatures shared across CVEs, blank ids);
    score and persisted list are one under shuffled input and view order; no closure, false positive or removal
    raises the score; every scoring copy is persisted and closable."""
    rng = random.Random(8317)
    ids = ("id1", "id2", "id3", "id4", " ", "a\x1fb", "")  # few ids: one id lands on several signatures and CVEs
    closers = ({"status": "remediated", "actor": "a"}, {"status": "false_positive", "actor": "a"})
    for _ in range(300):
      findings = []
      for n in range(rng.randint(2, 12)):
        # Many signatures without a CVE (several ids per signature) and few CVEs (several ids per CVE).
        x = {"finding_id": rng.choice(ids), "finding_signature": rng.choice(("s1", "s2", "s3", "s4", "s5", "s6")),
             "title": f"CVE-2024-{rng.randint(1, 2)} x" if rng.random() < 0.35 else f"weak {n}",
             "severity": rng.choice(("HIGH", "HIGH", "MEDIUM", "LOW")), "confidence": rng.choice(("certain", "firm", "firm", "tentative")),
             "url": f"http://t/{rng.randint(1, 3)}", "_view": rng.choice(("80", "80/b.example"))}
        if not x["finding_id"]:
          x.pop("finding_id")
        findings.append(x)
      views = ["80", "80/b.example"]
      key = lambda flat: sorted(x["finding_id"] for x in flat)
      risk, flat, _scored = self._canon_walk(findings, views=views)
      for _shuffle in range(3):
        mixed, views2 = list(findings), list(views)
        rng.shuffle(mixed)
        rng.shuffle(views2)
        again = self._canon_walk(mixed, views=views2)
        self.assertEqual((again[0]["score"], key(again[1])), (risk["score"], key(flat)), findings)
        rows = lambda flat: sorted(json.dumps(x, sort_keys=True, default=str) for x in flat)
        self.assertEqual(rows(again[1]), rows(flat), findings)  # the kept copy's title and url too
      persisted = set(key(flat))
      self.assertTrue(all(isinstance(i, str) and i.strip() and "\x1f" not in i for i in persisted), findings)
      for victim in persisted:
        for state in closers:
          closed = self._canon_walk(findings, {victim: state}, views=views)
          self.assertLessEqual(closed[0]["score"], risk["score"], (findings, victim, state))
          self.assertLessEqual({x["finding_id"] for x in closed[2]}, set(key(closed[1])), findings)
      for i in range(len(findings)):
        less = self._canon_walk(findings[:i] + findings[i + 1:], views=views)
        self.assertLessEqual(less[0]["score"], risk["score"], (findings, i))

  def test_removing_a_firm_high_never_raises_over_a_triage_confirmed_tentative_critical(self):
    high = {"title": "CVE-2024-1234 rce", "severity": "HIGH", "confidence": "firm"}
    crit = {"title": "CVE-2024-1234 rce", "severity": "CRITICAL", "confidence": "tentative"}
    walk = lambda fs, triage=None: _RiskScoringMixin()._compute_risk_and_findings(
      {"target": "t", "port_protocols": {"80": "http"},
       "service_info": {"80": {"_service_info_http": {"findings": [dict(x) for x in fs]}}}}, triage)
    victim = walk([crit])[1][0]["finding_id"]  # the id does not depend on the sibling
    confirmed = {victim: {"confirmed": True, "confirmed_by": "a"}}
    self.assertEqual((walk([high, crit], confirmed)[0]["score"], walk([crit], confirmed)[0]["score"]), (80, 80))

  def test_an_issue_scores_through_its_open_copy_whatever_closed_the_other(self):
    crit = raw(1, "CRITICAL", confidence="certain")
    high = dict(raw(1, "HIGH", confidence="firm"), finding_id="id9001", finding_signature="s9001")
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": [crit]}},
                               "80/b.example": {"_service_info_http": {"findings": [high]}}}}
    walk = lambda triage=None: _RiskScoringMixin()._compute_risk_and_findings(report, triage)[0]["score"]
    self.assertEqual(walk(), 80)
    for status in ("remediated", "false_positive"):
      self.assertEqual(walk({"id0001": {"status": status, "actor": "a"}}), 60, status)

  def test_tentative_only_scores_zero(self):
    self.assertEqual(score([f("t", "CRITICAL", "tentative")]), 0)


class TestRepeatedInstancesCountOnce(unittest.TestCase):

  def test_one_finding_id_or_one_cve_per_port_is_one_issue(self):
    one = [f("h1", "HIGH"), f("v1", "MEDIUM", port=443, title="CVE-2023-1111 x")]
    repeated = one + [f("h1", "HIGH")] * 4 + [
      f("v2", "MEDIUM", port=443, title="cve-2023-1111 reworded"),
      f("v3", "LOW", port=443, title="CVE-2023-1111 banner"),
    ]
    self.assertEqual(score(repeated), score(one))
    self.assertEqual(score_risk(repeated)[1]["issue_counts"], {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 0})

  def test_a_single_cve_field_is_the_issue_id_when_the_title_omits_it(self):
    def scored(title2):
      rows = [{"finding_id": f"f{i}", "cve": ["CVE-2030-0001"], "port": 80, "confidence": "firm", "severity": "HIGH",
               "title": t, "finding_signature": f"s{i}", "probe": "p", "category": "x", "evidence": f"e{i}",
               "description": f"d{i}"} for i, t in ((1, "CVE-2030-0001: t (apache 1.5)"), (2, title2))]
      report = {"target": "t", "port_protocols": {"80": "http"},
                "service_info": {"80": {"_service_info_http": {"findings": rows}}}}
      return _RiskScoringMixin()._compute_risk_and_findings(report, {})[0]
    both, one = scored("CVE-2030-0001: t (apache 1.5)"), scored("t (apache 1.5)")
    self.assertEqual((one["score"], one["breakdown"]["issue_counts"]), (both["score"], both["breakdown"]["issue_counts"]))
    self.assertEqual(one["breakdown"]["issue_counts"]["HIGH"], 1)

  def test_one_cve_on_two_ports_is_two_issues(self):
    two = score_risk([f("v1", "HIGH", port=443, title="CVE-2023-1111"),
                      f("v2", "HIGH", port=8443, title="CVE-2023-1111")])[1]
    self.assertEqual(two["issue_counts"]["HIGH"], 2)

  def test_an_issue_takes_its_highest_severity_then_confidence(self):
    # A CRITICAL anchor sets the band, so the HIGH issue's weight lands in the fill.
    mixed = [f("c", "CRITICAL"), f("a", "MEDIUM", "certain"), f("a", "HIGH", "firm"), f("a", "HIGH", "certain")]
    self.assertEqual(score_risk(mixed)[1]["band_fill"], 25.0)  # certain HIGH, not firm (20)

  def test_repeated_instances_stay_in_the_report(self):
    finding = {"title": "Unsafe CDN script", "severity": "HIGH", "confidence": "certain",
               "finding_id": "sri0000000000001"}
    report = {"target": "app.test", "open_ports": [443], "port_protocols": {"443": "https"},
              "service_info": {"443": {"_web_sri": {"findings": [
                dict(finding, finding_signature=f"sig{i}", evidence=f"script {i}") for i in range(3)
              ]}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    self.assertEqual(len(flat), 3)
    self.assertEqual(risk["breakdown"]["finding_counts"]["HIGH"], 3)
    self.assertEqual(risk["breakdown"]["issue_counts"]["HIGH"], 3)  # D-11: three signatures are three issues, not one by shared id
    self.assertEqual(risk["score"], score([f("x", "HIGH"), f("y", "HIGH"), f("z", "HIGH")]))


class TestFixesNeverRaiseTheScore(unittest.TestCase):

  def test_removing_any_finding_never_raises_the_score(self):
    rng = random.Random(317)
    for _ in range(300):
      findings = [
        f(f"id{rng.randrange(12)}", rng.choice(SEVERITIES + ("INFO",)),
          rng.choice(("certain", "firm", "tentative")), port=rng.choice((22, 80)),
          title=rng.choice(("plain", "CVE-2020-0001", "CVE-2020-0002")))
        for _ in range(rng.randrange(1, 15))
      ]
      before = score(findings)
      for i in range(len(findings)):
        self.assertLessEqual(score(findings[:i] + findings[i + 1:]), before, findings)

  def test_fixing_the_last_worst_issue_drops_a_tier(self):
    rest = [f(f"h{i}", "HIGH") for i in range(30)] + [f(f"m{i}", "MEDIUM") for i in range(30)]
    with_critical = score(rest + [f("c", "CRITICAL", "firm")])
    self.assertEqual(tier(with_critical), "CRITICAL")
    self.assertEqual(tier(score(rest)), "HIGH")
    self.assertEqual(tier(score([f(f"m{i}", "MEDIUM") for i in range(30)])), "ELEVATED")


class TestEmptyPasses(unittest.TestCase):

  EMPTY = {
    "scoring_version": 2,
    "issue_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
    "tentative_findings": 0,
    "worst_severity": None,
    "band_base": 0,
    "band_top": 0,
    "band_fill": 0.0,
    "fill_score": 0.0,
  }

  def test_empty_and_coverage_only_give_zero_and_the_empty_breakdown(self):
    coverage = [dict(f("a", "HIGH"), status="not_vulnerable"), dict(f("b", "HIGH"), status="inconclusive")]
    for findings in ([], coverage):
      with self.subTest(n=len(findings)):
        result, breakdown = score_risk(findings)
        self.assertEqual(result, 0)
        self.assertEqual({k: breakdown[k] for k in self.EMPTY}, self.EMPTY)

  def test_an_empty_walk_stores_the_v2_breakdown(self):
    risk, _flat = _RiskScoringMixin()._compute_risk_and_findings({})
    self.assertEqual(risk["score"], 0)
    self.assertEqual({k: risk["breakdown"][k] for k in self.EMPTY}, self.EMPTY)
    # null survives the contract, so Navigator can tell "nothing confirmed" from a v1 archive.
    self.assertIsNone(RiskBreakdown.from_dict(risk["breakdown"]).to_dict()["worst_severity"])


class TestBreakdownContract(unittest.TestCase):

  def test_the_interface_example_round_trips_unchanged(self):
    self.assertEqual(RiskBreakdown.from_dict(EXAMPLE).to_dict(), EXAMPLE)

  def test_a_version_1_breakdown_round_trips_unchanged(self):
    v1 = {
      "findings_score": 57.2, "open_ports_score": 3.5, "breadth_score": 2.2,
      "credentials_penalty": 15, "raw_total": 77.9, "credential_floor_applied": True,
      "constants": {"severity_weights": {"CRITICAL": 40}, "raw_total_ceiling": 20000.0,
                    "credential_score_floor": 80},
      "finding_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
      "coverage_counts": {"not_vulnerable": 0, "inconclusive": 0},
      "identity_collisions": {"count": 0, "probes": []},
      "reference_data_enabled": False,
      "schema_violations": {"count": 0, "errors": []},
    }
    self.assertEqual(RiskBreakdown.from_dict(v1).to_dict(), v1)

  def test_a_version_2_walk_carries_no_retired_field(self):
    report = {"target": "t", "open_ports": [22, 80], "port_protocols": {"22": "ssh", "80": "http"},
              "service_info": {"22": {"_service_info_ssh": {"findings": [
                {"title": "Default credential accepted: root", "severity": "CRITICAL", "confidence": "certain"},
              ]}}}}
    risk, _flat = _RiskScoringMixin()._compute_risk_and_findings(report)
    breakdown = risk["breakdown"]
    self.assertEqual(breakdown["scoring_version"], 2)
    self.assertFalse(RETIRED & set(breakdown))
    self.assertFalse(RETIRED & set(RiskBreakdown.from_dict(breakdown).to_dict()))
    self.assertEqual(set(breakdown), set(EXAMPLE) - {"possible_cves", "cve_view_counts"})
    # A confirmed default credential is CRITICAL on its own; no floor, no penalty.
    self.assertEqual(risk["score"], 80)


class TestReplayMatchesWorkbook(unittest.TestCase):
  """Findings cut from RM-316 corpus targets (redacted); expected = workbook bands_decay(r=0.95, k=100)."""

  def test_score_equals_the_workbook_shape(self):
    replay = json.loads((FIXTURES / "risk_score_replay.json").read_text())
    self.assertEqual({p["name"] for p in replay["passes"]},
                     {"network-critical", "network-high", "webapp-medium", "webapp-low"})
    for case in replay["passes"]:
      with self.subTest(case=case["name"]):
        self.assertEqual(score(case["findings"]), case["expected_score"])


class TestScoringIndependentOfCallerState(unittest.TestCase):

  def test_a_triage_record_with_a_list_status_never_closes_or_raises(self):
    findings = [f("a", "HIGH", "firm", title="CVE-2023-1111 x"), f("b", "LOW", "firm", title="CVE-2023-1111 x")]
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": findings}}}}
    risk, flat = _RiskScoringMixin()._compute_risk_and_findings(report, {"b": {"status": []}})
    self.assertEqual(len(flat), 1)
    self.assertEqual(risk["breakdown"]["issue_counts"]["HIGH"], 1)

  def test_a_malformed_field_on_a_cve_row_or_triage_record_never_raises(self):
    """Every field `cve_view` reads from a row or a triage record, with each odd type: none raises."""
    odd = ([], {}, {"a": 1}, ["x"], 7, "s", None, True)
    row_fields = ("cve", "cvss", "cvss_score", "epss_score", "kev", "confidence_reason", "tags", "product", "version",
                  "description", "evidence", "cvss_version", "cvss_source", "finding_id")
    record_fields = ("status", "review_at", "confirmed", "confirmed_by")
    for field in row_fields + record_fields:
      for value in odd:
        with self.subTest(field=field, value=value):
          rows = [raw(1, "HIGH", score=5.0), raw(2, "LOW", score=5.0)]
          triage = {"id0001": {"status": "remediated", "actor": "a"}, "id0002": {"status": "open"}}
          if field in row_fields:
            rows[1][field] = value
          else:
            triage["id0002"][field] = value
          report = {"target": "t", "port_protocols": {"80": "http"},
                    "service_info": {"80": {"_service_info_http": {"findings": rows}}}}
          _RiskScoringMixin()._compute_risk_and_findings(report, triage)

  def test_a_tentative_kev_duplicate_that_survives_a_remediated_copy_never_raises(self):
    firm = raw(1, "HIGH")
    tentative = dict(raw(2, "HIGH", confidence="tentative", kev=True), confidence_reason=["banner_unverified"])
    tentative["title"] = firm["title"]  # one CVE issue: the closed firm copy yields to the open tentative one
    report = {"target": "t", "port_protocols": {"80": "http"},
              "service_info": {"80": {"_service_info_http": {"findings": [firm, tentative]}}}}
    risk, _ = _RiskScoringMixin()._compute_risk_and_findings(report, {"id0001": {"status": "remediated"}})
    self.assertEqual(risk["score"], 0)

  def test_random_malformed_rows_and_triage_records_never_raise(self):
    """Duplicates of one CVE, every confidence, KEV or not, odd triage statuses, odd types in every field read."""
    odd = ([], {}, {"a": 1}, ["x"], [["y"]], [{"version": "3.1", "vector": 1, "score": "x"}], 7, 1.5, "s", "", None, True)
    fields = ("cve", "cvss", "cvss_score", "epss_score", "kev", "confidence", "confidence_reason", "tags", "product",
              "version", "description", "evidence", "cvss_version", "cvss_source", "finding_id", "severity", "title",
              "finding_signature", "affected_assets", "cvss_data_freshness", "url", "vulndb_build_id")
    for seed in range(1500):
      rnd = random.Random(seed)
      rows = []
      for _ in range(rnd.randint(1, 4)):
        row = raw(rnd.randint(1, 2), rnd.choice(("CRITICAL", "HIGH", "MEDIUM", "LOW")), kev=rnd.random() < .5,
                  confidence=rnd.choice(("firm", "tentative", "certain")),
                  reason=rnd.choice(("nvd_range", "banner_unverified", "platform_dependent", "eol_unassessed")))
        row["finding_id"] = "id%04d" % rnd.randint(1, 4)
        row["finding_signature"] = "s%d" % rnd.randint(1, 5)
        for _ in range(rnd.choice((0, 0, 1, 1, 2, 3))):
          row[rnd.choice(fields)] = rnd.choice(odd)
        rows.append(row)
      triage = {"id%04d" % i: {"status": rnd.choice(("open", "remediated", "false_positive", "accepted_risk", None, "x", [])),
                               rnd.choice(("review_at", "confirmed", "confirmed_by")): rnd.choice(odd)}
                for i in range(1, 5) if rnd.random() < .6}
      report = {"target": "t", "port_protocols": {"80": "http"},
                "service_info": {"80": {"_service_info_http": {"findings": rows}}}}
      with self.subTest(seed=seed):
        _RiskScoringMixin()._compute_risk_and_findings(report, triage)

  def test_scoring_ignores_a_caller_decimal_context_that_traps_inexact(self):
    import decimal
    expected = score([f("x", "HIGH", "firm"), f("y", "HIGH", "firm")])
    with decimal.localcontext() as ctx:
      ctx.traps[decimal.Inexact] = True
      self.assertEqual(score([f("x", "HIGH", "firm"), f("y", "HIGH", "firm")]), expected)

  def test_scoring_ignores_a_process_default_decimal_context_that_traps_inexact(self):
    import decimal
    expected = score([f("x", "HIGH", "firm"), f("y", "HIGH", "firm")])
    self.addCleanup(decimal.DefaultContext.traps.__setitem__, decimal.Inexact, decimal.DefaultContext.traps[decimal.Inexact])
    decimal.DefaultContext.traps[decimal.Inexact] = True
    self.assertEqual(score([f("x", "HIGH", "firm"), f("y", "HIGH", "firm")]), expected)


if __name__ == "__main__":
  unittest.main()
