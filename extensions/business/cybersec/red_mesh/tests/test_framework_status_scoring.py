"""Production status scorer contract and deterministic counts."""
import copy
import json
import unittest
from pathlib import Path
from extensions.business.cybersec.red_mesh.services import framework_status_scoring as status
from extensions.business.cybersec.red_mesh.services.framework_scoring import AssessmentInvalid, scorer_for
from extensions.business.cybersec.red_mesh.references.framework_packs import load_framework_pack, load_framework_text, manifest_pack, pack_rules

PACK = "eu.ec.ir-2024-2690"
SOC2 = "us.aicpa.tsc-2017-r2022"
SOC2_IDS = [
    'CC1.1', 'CC1.2', 'CC1.3', 'CC1.4', 'CC1.5', 'CC2.1', 'CC2.2', 'CC2.3', 'CC3.1', 'CC3.2',
    'CC3.3', 'CC3.4', 'CC4.1', 'CC4.2', 'CC5.1', 'CC5.2', 'CC5.3', 'CC6.1', 'CC6.2', 'CC6.3',
    'CC6.4', 'CC6.5', 'CC6.6', 'CC6.7', 'CC6.8', 'CC7.1', 'CC7.2', 'CC7.3', 'CC7.4', 'CC7.5',
    'CC8.1', 'CC9.1', 'CC9.2', 'A1.1', 'A1.2', 'A1.3', 'C1.1', 'C1.2', 'PI1.1', 'PI1.2',
    'PI1.3', 'PI1.4', 'PI1.5', 'P1.1', 'P2.1', 'P3.1', 'P3.2', 'P4.1', 'P4.2', 'P4.3',
    'P5.1', 'P5.2', 'P6.1', 'P6.2', 'P6.3', 'P6.4', 'P6.5', 'P6.6', 'P6.7', 'P7.1',
    'P8.1']

class TestStatusScoring(unittest.TestCase):
  def setUp(self):
    self.pack = load_framework_pack(PACK)
    self.rules = pack_rules(self.pack)
    self.ids = [c["ref_id"] for c in self.pack["controls"]]

  def normalise(self, entries):
    return status.normalise_patch(self.pack, self.rules, entries, actor="initial", now="2026-11-16T00:00:00Z")

  @staticmethod
  def expected_scores(inputs):
    """Stored form of each input entry: status/rationale default to None/"", refs become linked refs,
    and the actor and time are stamped by the normaliser."""
    return {ref: {"status": entry.get("status"), "applicability": entry.get("applicability", "applies"), "rationale": entry.get("rationale", ""),
                  "evidence_refs": [{"ref": r, "review_state": "linked"} for r in entry.get("evidence_refs", [])],
                  "updated_by": "initial", "updated_at": "2026-11-16T00:00:00Z"}
            for ref, entry in inputs.items()}

  def test_goldens(self):
    fixture = json.loads((Path(__file__).parent / "fixtures/framework_status_goldens.json").read_text())
    for case in fixture:
      with self.subTest(case=case["name"]):
        scores = {ref: copy.deepcopy(case["default_entry"]) for ref in self.ids} if case["default_entry"] else {}
        scores.update({self.ids[int(index)]: entry for index, entry in case["entries"].items()})
        normalized = self.normalise(scores)
        self.assertEqual(normalized, self.expected_scores(scores))
        self.assertEqual(status.compute(self.pack, None, normalized), case["computed"])
        errors, computed = status.validate_for_submit(self.pack, self.rules, None, {"scores": normalized})
        self.assertEqual([e["code"] for e in errors], case["submit_error_codes"])
        self.assertEqual(computed, case["computed"])

  def test_invalid_entries_and_caps(self):
    for entry in ({"status":"unknown"}, {"documentation":3}, {"status":[]},
                  {"rationale":"x"*501}, {"evidence_refs":["contract"]*6},
                  {"applicability":"not_applicable", "rationale":"  "},
                  {"applicability":"not_applicable", "status":"criteria_met", "rationale":"why"},
                  {"applicability":"sometimes"}, {"applicability":None}, {"status":"na"}):
      with self.subTest(entry=entry), self.assertRaises(AssessmentInvalid):
        self.normalise({self.ids[0]:entry})
    good = self.normalise({self.ids[0]:{"status":"partly_met", "rationale":"x"*500, "evidence_refs":["contract"],
                                       "updated_by":"forged", "updated_at":"forged"}})[self.ids[0]]
    self.assertEqual(good["updated_by"], "initial")
    self.assertEqual(good["updated_at"], "2026-11-16T00:00:00Z")
    self.assertEqual(status.validate_stored_entry(self.pack, self.ids[0], good), [])
    for broken in ({**good,"extra":1}, {**good,"status":"wat"}, {**good,"status":"criteria_met","applicability":"not_applicable"},
                   {k:v for k,v in good.items() if k!="applicability"}, {**good,"rationale":" x "},
                   {**good,"evidence_refs":["contract"]}, {**good,"updated_by":None},
                   {k:v for k,v in good.items() if k!="updated_at"}):
      self.assertTrue(status.validate_stored_entry(self.pack,self.ids[0],broken))
    self.assertTrue(status.validate_stored_entry(self.pack,"unknown",good))
    self.assertEqual(self.normalise({self.ids[0]:None}), {self.ids[0]:None})

  def test_unencodable_rationale_is_refused_on_input_and_stored_read(self):
    ref = self.ids[0]
    for surrogate in ("\ud800", "\udfff"):
      with self.subTest(codepoint=ord(surrogate)):
        with self.assertRaises(AssessmentInvalid):
          self.normalise({ref: {"status": "partly_met", "rationale": surrogate}})
        entry = {"status": "partly_met", "applicability": "applies", "rationale": surrogate, "evidence_refs": [],
                 "updated_by": "initial", "updated_at": "2026-11-16T00:00:00Z"}
        self.assertTrue(status.validate_stored_entry(self.pack, ref, entry))

  def test_manifest_switches_and_stored_na_policy(self):
    ref = self.ids[0]
    with self.assertRaises(AssessmentInvalid):
      status.normalise_patch(self.pack, {**self.rules, "justification_required": True},
                             {ref: {"status": "partly_met"}}, actor="initial", now="now")
    scores = status.normalise_patch(self.pack, {**self.rules, "exclusion_reason_required": False},
                                    {ref: {"applicability": "not_applicable"}}, actor="initial", now="now")
    self.assertEqual(status.validate_stored_entry(self.pack, ref, scores[ref]), [])
    errors, _ = status.validate_for_submit(self.pack, self.rules, None, {"scores": scores})
    self.assertIn("exclusion_justification_missing", [e["code"] for e in errors])

  def test_registration_and_neutral_capabilities(self):
    self.assertIs(scorer_for(self.pack), status)
    self.assertEqual(status.capabilities(), {"has_levels":False,"has_verdict":False,"has_remediation":False,"axes":[]})
    self.assertEqual(status.entry_schema(self.pack)["caps"], {"rationale":500,"evidence_refs":5})
    self.assertEqual(status.verdict_summary(status.compute(self.pack,None,{})),
                     {"passed":None,"counts":{"insufficient_evidence":0,"criteria_met":0,"partly_met":0,"criteria_not_met":0,
                                 "not_applicable":0,"unanswered":161}})

  def test_submit_refuses_missing_entry(self):
    full = self.normalise({ref: {"status": "criteria_met"} for ref in self.ids})
    scores = {k: v for k, v in full.items() if k != self.ids[0]}
    errors, _ = status.validate_for_submit(self.pack, self.rules, None, {"scores": scores})
    self.assertEqual(errors, [{"code": "unscored", "ids": [self.ids[0]]}])

  def test_insufficient_evidence_is_a_gap_and_not_applicable_needs_no_status(self):
    scores = self.normalise({ref: {"status": "criteria_met"} for ref in self.ids[2:]} |
                            {self.ids[0]: {"status": "insufficient_evidence"},
                             self.ids[1]: {"applicability": "not_applicable", "rationale": "Out of scope."}})
    errors, computed = status.validate_for_submit(self.pack, self.rules, None, {"scores": scores})
    self.assertEqual(errors, [])
    self.assertEqual((computed["counts"]["insufficient_evidence"], computed["counts"]["not_applicable"]), (1, 1))
    schema = status.entry_schema(self.pack)
    self.assertEqual(schema["values"], [None, "insufficient_evidence", "criteria_met", "partly_met", "criteria_not_met"])
    self.assertEqual(schema["applicability_values"], ["applies", "not_applicable"])
    self.assertEqual(status.pack_view_extras(self.pack, "")["assessment_label"], "Annex self-assessment")  # IR keeps the default
    self.assertEqual(status.pack_view_extras(load_framework_pack(SOC2), "")["assessment_label"], "SOC 2 readiness self-assessment")
    self.assertEqual(status.pack_view_extras(self.pack, "")["applicability_values"], ["applies", "not_applicable"])

  def test_a_pack_missing_from_the_manifest_shows_the_default_label(self):
    from unittest.mock import patch
    from extensions.business.cybersec.red_mesh.references.framework_packs import FrameworkPackError
    with patch.object(status, "manifest_pack", side_effect=FrameworkPackError("unknown framework pack")):
      self.assertEqual(status.pack_view_extras(load_framework_pack(SOC2), "")["assessment_label"], "Annex self-assessment")

  def test_justification_required_only_for_applicable_controls_with_a_status(self):
    rules = {**self.rules, "justification_required": True, "exclusion_reason_required": False}
    scores = status.normalise_patch(self.pack, rules, {self.ids[0]: {"applicability": "not_applicable"},
                                                       self.ids[1]: {"evidence_refs": ["contract"]}},
                                    actor="initial", now="now")
    self.assertEqual(set(scores), {self.ids[0], self.ids[1]})
    with self.assertRaises(AssessmentInvalid):
      status.normalise_patch(self.pack, rules, {self.ids[2]: {"status": "criteria_met"}}, actor="initial", now="now")


class TestSoc2Pack(unittest.TestCase):
  def test_loads_61_criteria_with_category_counts_labels_and_no_levels(self):
    pack = load_framework_pack(SOC2)
    controls = pack["controls"]
    self.assertEqual([c["ref_id"] for c in controls], SOC2_IDS)  # TSC order, 61 ids
    self.assertEqual([c["order"] for c in controls], list(range(1, 62)))
    counts = {}
    for c in controls:
      counts[c["category"]] = counts.get(c["category"], 0) + 1
    self.assertEqual(counts, {"CC": 33, "A": 3, "C": 2, "PI": 5, "P": 18})
    self.assertEqual({c["subcategory"] for c in controls if c["category"] == "P"}, {f"P{i}" for i in range(1, 9)})
    text = load_framework_text(SOC2)
    self.assertEqual(set(text["controls"]), {c["ref_id"] for c in controls})
    self.assertTrue(all(0 < len(e["requirement"].split()) <= 14 for e in text["controls"].values()))
    self.assertIs(manifest_pack(SOC2)["licence"]["ship_text"], False)
