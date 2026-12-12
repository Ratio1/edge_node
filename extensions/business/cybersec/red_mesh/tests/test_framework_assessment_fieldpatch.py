"""RM-301 phase 6: field-level draft saves. A conflict is the same field changed on both sides to different values."""
from uuid import uuid4

from extensions.business.cybersec.red_mesh.references.framework_packs import controls_for_level, load_framework_pack
from .test_framework_assessment import FrameworkAssessmentFixture, PACK as MATURITY
from .test_framework_csf_lifecycle import PACK as CSF
from .test_framework_status_lifecycle import PACK as STATUS

E1, E2, E3 = "nis2:a:1", "nis2:a:2", "nis2:a:3"


class FieldPatchFixture(FrameworkAssessmentFixture):
  def make(self, pack=STATUS, country="DE"):
    made = self.ok(self.plugin.create_framework_assessment(self.admin, self.tenant, pack, str(uuid4()), "FP", None, None, country))
    return made["assessmentId"]

  def fp(self, aid, scores, base=None, revision=None, pack=STATUS, **header):
    return self.plugin.save_framework_assessment_draft(self.admin, self.tenant, pack, {**header, "scores": scores},
                                                       revision, aid, base={} if base is None else base, field_patch=True)

  def save_status(self, aid, body, revision):
    return self.plugin.save_framework_assessment_draft(self.admin, self.tenant, STATUS, body, revision, aid)

  def refs(self, aid, ref, pack=STATUS):
    return [e["ref"] for e in self.ok(self.plugin.get_framework_assessment(self.admin, self.tenant, pack, assessment_id=aid))["scores"][ref]["evidence_refs"]]


class TestFieldPatchStatus(FieldPatchFixture):
  def setUp(self):
    super().setUp()
    self.aid = self.make()
    self.ref = load_framework_pack(STATUS)["controls"][0]["ref_id"]

  def test_disjoint_fields_merge_even_with_a_stale_base(self):
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, {self.ref: {"status": None}}))
    saved = self.ok(self.fp(self.aid, {self.ref: {"rationale": "why"}}, {self.ref: {"rationale": None}}))
    self.assertEqual((saved["scores"][self.ref]["status"], saved["scores"][self.ref]["rationale"], saved["assessmentRevision"]), ("partly_met", "why", 3))

  def test_same_field_different_value_conflicts_and_writes_nothing(self):
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, {self.ref: {"status": None}}))
    before = self.storage.data.copy()
    result = self.fp(self.aid, {self.ref: {"status": "criteria_met", "rationale": "x"}}, {self.ref: {"status": None, "rationale": None}})
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": self.ref, "fields": ["status"]}])
    self.assertEqual(result["current_assessment_revision"], 2)
    self.assertEqual(self.storage.data, before)

  def test_same_field_same_value_is_not_a_conflict(self):
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, {self.ref: {"status": None}}))
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, {self.ref: {"status": None}}))

  def test_evidence_add_and_remove_commute_and_never_conflict(self):
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E1, E2]}}))
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E2, E3], "evidence_remove": [E1]}}))
    self.assertEqual(self.refs(self.aid, self.ref), [E2, E3])
    self.ok(self.fp(self.aid, {self.ref: {"evidence_remove": [E1, E3]}}))  # E1 already gone
    self.assertEqual(self.refs(self.aid, self.ref), [E2])

  def test_add_and_remove_of_the_same_ref_leaves_it_absent(self):
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E1]}}))
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E1, E2], "evidence_remove": [E1]}}))
    self.assertEqual(self.refs(self.aid, self.ref), [E2])
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E3], "evidence_remove": [E3]}}))
    self.assertEqual(self.refs(self.aid, self.ref), [E2])

  def test_malformed_base_is_refused_not_a_server_error(self):
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E1]}}))
    for bad in ({self.ref: {"evidence_refs": 1}}, {self.ref: {"evidence_refs": [1, "a"]}}, {self.ref: {"justification": 3}}, {self.ref: 5}):
      self.refused(self.fp(self.aid, {self.ref: None}, bad), 400, "assessment_invalid")
      self.refused(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, bad), 400, "assessment_invalid")

  def test_non_scalar_base_value_is_refused_not_a_server_error(self):
    self.ok(self.fp(self.aid, {self.ref: {"rationale": "why"}}))
    for bad in ({"rationale": {"evidence_refs": 1}}, {"rationale": [1]}, {"status": {"a": 1}}):
      self.refused(self.fp(self.aid, {self.ref: {"rationale": "x"}}, {self.ref: bad}), 400, "assessment_invalid")
      self.refused(self.fp(self.aid, {self.ref: None}, {self.ref: bad}), 400, "assessment_invalid")

  def test_empty_non_dict_base_is_refused_not_read_as_an_empty_object(self):
    for bad in ([], False, "", 0):
      self.refused(self.fp(self.aid, {self.ref: {"rationale": "x"}}, {self.ref: bad}), 400, "assessment_invalid")
      self.refused(self.fp(self.aid, {self.ref: {"rationale": "x"}}, bad), 400, "assessment_invalid")  # the whole base

  def test_evidence_is_compared_as_a_set_of_refs(self):
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [E1]}}))
    cleared = self.fp(self.aid, {self.ref: None}, {self.ref: {"evidence_refs": [E1, E1]}})
    self.ok(cleared)

  def test_an_invalid_value_beside_a_conflict_is_a_400_not_a_409(self):
    other = load_framework_pack(STATUS)["controls"][1]["ref_id"]
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, {self.ref: {"status": None}}))
    result = self.fp(self.aid, {self.ref: {"status": "criteria_met"}, other: {"documentation": 3}},
                     {self.ref: {"status": None}, other: {}})
    self.refused(result, 400, "assessment_invalid")

  def test_a_conflict_is_a_409_even_when_the_merged_entry_would_be_invalid(self):
    # Both editors start from the unanswered control: one excludes it, the other scores it; the rationale differs.
    self.ok(self.fp(self.aid, {self.ref: {"applicability": "not_applicable", "rationale": "out"}}, {self.ref: {}}))
    before = self.storage.data.copy()
    result = self.fp(self.aid, {self.ref: {"status": "criteria_met", "rationale": "met"}}, {self.ref: {}})
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": self.ref, "fields": ["rationale"]}])
    self.assertEqual(self.storage.data, before)

  def test_a_cross_field_clash_with_a_concurrent_change_is_a_409_naming_the_other_change(self):
    # Same base: editor B excludes the control; editor A, unaware, sends only a status. No field overlaps, but the merge is invalid.
    self.ok(self.fp(self.aid, {self.ref: {"applicability": "not_applicable", "rationale": "out"}}, {self.ref: {}}))
    before = self.storage.data.copy()
    result = self.fp(self.aid, {self.ref: {"status": "criteria_met"}}, {self.ref: {}})
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": self.ref, "fields": ["applicability", "rationale"]}])
    self.assertEqual(self.storage.data, before)

  def test_an_invalid_merge_without_a_concurrent_change_stays_a_400(self):
    self.ok(self.fp(self.aid, {self.ref: {"applicability": "not_applicable", "rationale": "out"}}, {self.ref: {}}))
    seen = {"status": None, "applicability": "not_applicable", "rationale": "out", "evidence_refs": []}
    self.refused(self.fp(self.aid, {self.ref: {"status": "criteria_met"}}, {self.ref: seen}), 400, "assessment_invalid")

  def test_stamps_copied_into_base_are_not_fields_so_an_own_invalid_combination_stays_a_400(self):
    # Round 9 (R4): the editor copies the whole read entry, stamps included; `updated_at`/`updated_by` never changed, so they never conflict.
    self.ok(self.fp(self.aid, {self.ref: {"rationale": "seen"}}, {self.ref: {}}))
    seen = self.ok(self.plugin.get_framework_assessment(self.admin, self.tenant, STATUS, assessment_id=self.aid))["scores"][self.ref]
    self.assertIn("updated_at", seen)
    result = self.fp(self.aid, {self.ref: {"status": "criteria_met", "applicability": "not_applicable"}}, {self.ref: seen})
    self.refused(result, 400, "assessment_invalid")

  def test_a_stamp_in_a_patch_is_refused_and_writes_nothing(self):
    # Round 10: stamps are server-managed, never patch fields (in `base` they are ignored, above).
    before = self.storage.data.copy()
    for stamp in ("updated_at", "updated_by"):
      result = self.fp(self.aid, {self.ref: {stamp: "fake"}})
      self.refused(result, 400, "assessment_invalid")
      self.assertEqual(result["errors"], [{"code": "invalid_score_value", "ids": [self.ref]}])
    self.assertEqual(self.storage.data, before)

  def test_a_field_absent_from_a_sparse_base_was_not_seen_so_an_own_invalid_merge_is_a_400(self):
    # The control is already excluded; a caller that saw only `status` sends a status. Nothing it saw moved: its own change is invalid.
    self.ok(self.fp(self.aid, {self.ref: {"applicability": "not_applicable", "rationale": "out"}}, {self.ref: {}}))
    self.refused(self.fp(self.aid, {self.ref: {"status": "criteria_met"}}, {self.ref: {"status": None}}), 400, "assessment_invalid")

  def test_a_clear_with_a_sparse_base_is_refused_as_invalid_never_a_conflict(self):
    self.ok(self.fp(self.aid, {self.ref: {"applicability": "not_applicable", "rationale": "out"}}, {self.ref: {}}))
    before = self.storage.data.copy()
    result = self.fp(self.aid, {self.ref: None}, {self.ref: {"status": None}})
    self.refused(result, 400, "assessment_invalid")
    self.assertEqual([e["code"] for e in result["errors"]], ["invalid_request"])
    self.assertEqual(self.storage.data, before)

  def test_a_conflict_beside_an_invalid_combination_on_another_control_is_a_409(self):
    other = load_framework_pack(STATUS)["controls"][1]["ref_id"]
    self.ok(self.fp(self.aid, {self.ref: {"rationale": "theirs"}}, {self.ref: {"rationale": None}}))
    clash = {other: {"status": "criteria_met", "applicability": "not_applicable"}}  # each value valid alone, invalid together
    result = self.fp(self.aid, {self.ref: {"rationale": "mine"}, **clash}, {self.ref: {"rationale": None}, other: {}})
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": self.ref, "fields": ["rationale"]}])
    self.refused(self.fp(self.aid, clash, {other: {}}), 400, "assessment_invalid")  # without the conflict, the combination is a 400

  def test_a_patched_field_absent_from_a_sparse_base_was_not_seen_and_overwrites(self):
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met", "rationale": "theirs"}}, {self.ref: {}}))
    saved = self.ok(self.fp(self.aid, {self.ref: {"rationale": "mine"}}, {self.ref: {"status": "partly_met"}}))
    self.assertEqual(saved["scores"][self.ref]["rationale"], "mine")

  def test_legacy_save_does_not_read_evidence_add(self):
    result = self.plugin.save_framework_assessment_draft(self.admin, self.tenant, STATUS,
      {"scores": {self.ref: {"evidence_add": ["job:missing:1"]}}}, 1, self.aid)
    self.refused(result, 400, "assessment_invalid")
    self.assertNotIn("evidence_ref_invalid", [e["code"] for e in result.get("errors", [])])

  def test_values_equal_after_normalising_are_not_a_conflict(self):
    self.ok(self.fp(self.aid, {self.ref: {"rationale": "reason"}}, {self.ref: {"rationale": None}}))
    self.ok(self.fp(self.aid, {self.ref: {"rationale": " reason "}}, {self.ref: {"rationale": None}}))
    self.ok(self.fp(self.aid, {self.ref: {"rationale": "reason"}}, {self.ref: {"rationale": "  reason"}}))

  def test_every_evidence_item_is_validated_even_when_added_and_removed(self):
    for op in ({"evidence_add": ["nope"], "evidence_remove": ["nope"]}, {"evidence_remove": ["nope"]},
               {"evidence_add": [E1], "evidence_remove": [5]}, {"evidence_add": [E1, {"ref": 3}]}):
      before = self.storage.data.copy()
      result = self.fp(self.aid, {self.ref: op})
      self.refused(result, 400, "assessment_invalid")
      self.assertEqual(result["errors"], [{"code": "evidence_ref_invalid", "ids": [self.ref]}])
      self.assertEqual(self.storage.data, before)

  def test_field_patch_is_refused_while_a_submit_is_pending(self):
    scores = {c["ref_id"]: {"status": "criteria_met"} for c in load_framework_pack(STATUS)["controls"]}
    saved = self.ok(self.save_status(self.aid, {"scores": scores}, 1))
    self.documents.fail = True
    self.refused(self.plugin.submit_framework_assessment(self.admin, self.tenant, STATUS, saved["assessmentRevision"], str(uuid4()), None, self.aid), 503, "unavailable")
    self.assertIsNotNone(self.stored_row()["pending"])
    before = self.storage.data.copy()
    self.refused(self.fp(self.aid, {self.ref: {"rationale": "late"}}), 409, "assessment_submit_pending")
    self.assertEqual(self.storage.data, before)

  def test_invalid_and_over_cap_evidence_is_still_refused(self):
    self.refused(self.fp(self.aid, {self.ref: {"evidence_add": ["nope"]}}), 400, "assessment_invalid")
    self.refused(self.fp(self.aid, {self.ref: {"evidence_add": [f"nis2:a:{i}" for i in range(6)]}}), 400, "assessment_invalid")
    self.refused(self.fp(self.aid, {self.ref: {"evidence_refs": [E1]}}), 400, "assessment_invalid")

  def test_merged_evidence_over_the_cap_is_a_limit_error_not_an_invalid_ref(self):
    self.ok(self.fp(self.aid, {self.ref: {"evidence_add": [f"nis2:a:{i}" for i in range(5)]}}))
    result = self.fp(self.aid, {self.ref: {"evidence_add": ["nis2:a:9"]}})
    self.refused(result, 400, "assessment_invalid")
    self.assertEqual(result["errors"], [{"code": "evidence_limit", "ids": [self.ref]}])

  def test_clear_conflicts_with_a_concurrent_edit_only(self):
    self.ok(self.fp(self.aid, {self.ref: {"status": "partly_met"}}, {self.ref: {"status": None}}))
    self.refused(self.fp(self.aid, {self.ref: None}, {self.ref: {}}), 409, "assessment_field_conflict")
    self.assertIn(self.ref, self.stored_row()["scores"])
    cleared = self.ok(self.fp(self.aid, {self.ref: None}, {self.ref: {"status": "partly_met", "applicability": "applies", "rationale": ""}}))
    self.assertEqual(cleared["scores"], {})

  def test_legacy_whole_entry_put_and_header_revision_check_are_unchanged(self):
    saved = self.ok(self.save_status(self.aid, {"scores": {self.ref: {"status": "criteria_met"}}}, 1))
    self.refused(self.save_status(self.aid, {"scores": {self.ref: {"status": "partly_met"}}}, 1), 409, "assessment_stale")
    self.refused(self.fp(self.aid, {}, name="Other", revision=1), 409, "assessment_stale")
    renamed = self.ok(self.fp(self.aid, {}, name="Other", revision=saved["assessmentRevision"]))
    self.assertEqual(renamed["name"], "Other")

  def test_guards_foreign_fields_and_archived(self):
    self.refused(self.fp(self.aid, {"XX": {"status": "criteria_met"}}), 400, "assessment_invalid")
    row = self.stored_row()
    row["archived"] = True
    self.refused(self.fp(self.aid, {self.ref: {"status": "criteria_met"}}), 409, "assessment_archived")


class TestFieldPatchOtherScorers(FieldPatchFixture):
  def test_maturity_axes_merge_and_same_axis_conflicts(self):
    ref = controls_for_level(self.pack, "basic")[0]["ref_id"]
    self.ok(self.save({"assurance_level": "basic", "level_provenance": {"kind": "risk_score", "score": 42, "declared_by": "initial"}}, 1))
    self.ok(self.fp("default", {ref: {"documentation": 3}}, {ref: {"documentation": None}}, pack=MATURITY))
    saved = self.ok(self.fp("default", {ref: {"implementation": 2, "justification": {"implementation": "ok"}}}, {ref: {}}, pack=MATURITY))
    self.assertEqual((saved["scores"][ref]["documentation"], saved["scores"][ref]["implementation"]), (3, 2))
    self.refused(self.fp("default", {ref: {"documentation": 1}}, {ref: {"documentation": None}}, pack=MATURITY), 409, "assessment_field_conflict")

  def test_ref_out_of_scope_for_the_level_conflicts_instead_of_being_dropped(self):
    self.ok(self.save({"assurance_level": "basic", "level_provenance": {"kind": "risk_score", "score": 42, "declared_by": "initial"}}, 1))
    outside = [c["ref_id"] for c in self.pack["controls"] if c["ref_id"] not in {x["ref_id"] for x in controls_for_level(self.pack, "basic")}]
    before = self.storage.data.copy()
    result = self.fp("default", {outside[0]: {"documentation": 3}}, {outside[0]: {}}, pack=MATURITY)
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": outside[0], "fields": ["assurance_level"]}])
    self.assertEqual(self.storage.data, before)

  def test_a_stale_clear_of_a_score_the_level_pruned_conflicts(self):
    provenance = {"kind": "risk_score", "score": 42, "declared_by": "initial"}
    self.ok(self.save({"assurance_level": "important", "level_provenance": provenance}, 1))
    basic = {c["ref_id"] for c in controls_for_level(self.pack, "basic")}
    outside = next(c["ref_id"] for c in controls_for_level(self.pack, "important") if c["ref_id"] not in basic)
    seen = self.ok(self.fp("default", {outside: {"documentation": 3}}, {outside: {}}, pack=MATURITY))["scores"][outside]
    pruned = self.ok(self.save({"assurance_level": "basic"}, 3))
    self.assertNotIn(outside, pruned["scores"])
    before = self.storage.data.copy()
    stale = {k: v for k, v in seen.items() if k not in ("updated_by", "updated_at")}
    result = self.fp("default", {outside: None}, {outside: stale}, pack=MATURITY)
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": outside, "fields": ["assurance_level"]}])
    self.assertEqual(self.storage.data, before)

  def test_justification_axes_merge_and_same_axis_conflicts(self):
    ref = controls_for_level(self.pack, "basic")[0]["ref_id"]
    self.ok(self.save({"assurance_level": "basic", "level_provenance": {"kind": "risk_score", "score": 42, "declared_by": "initial"}}, 1))
    self.ok(self.fp("default", {ref: {"justification": {"documentation": "doc"}}}, {ref: {}}, pack=MATURITY))
    saved = self.ok(self.fp("default", {ref: {"justification": {"implementation": "impl"}}}, {ref: {"justification": {}}}, pack=MATURITY))
    self.assertEqual(saved["scores"][ref]["justification"], {"documentation": "doc", "implementation": "impl"})
    result = self.fp("default", {ref: {"justification": {"documentation": "other"}}}, {ref: {"justification": {}}}, pack=MATURITY)
    self.refused(result, 409, "assessment_field_conflict")
    self.assertEqual(result["conflicts"], [{"ref": ref, "fields": ["justification.documentation"]}])

  def test_an_empty_justification_in_base_is_a_seen_value_not_an_empty_base(self):
    ref = controls_for_level(self.pack, "basic")[0]["ref_id"]
    self.ok(self.save({"assurance_level": "basic", "level_provenance": {"kind": "risk_score", "score": 42, "declared_by": "initial"}}, 1))
    self.ok(self.fp("default", {ref: {"documentation": 3}}, {ref: {}}, pack=MATURITY))
    saved = self.ok(self.fp("default", {ref: {"documentation": 1}}, {ref: {"justification": {}}}, pack=MATURITY))  # documentation unseen
    self.assertEqual(saved["scores"][ref]["documentation"], 1)

  def test_a_confirmed_level_reduction_prunes_an_edited_control_like_a_legacy_save(self):
    provenance = {"kind": "risk_score", "score": 42, "declared_by": "initial"}
    revision = self.ok(self.save({"assurance_level": "important", "level_provenance": provenance}, 1))["assessmentRevision"]
    basic = {c["ref_id"] for c in controls_for_level(self.pack, "basic")}
    outside = next(c["ref_id"] for c in controls_for_level(self.pack, "important") if c["ref_id"] not in basic)
    revision = self.ok(self.fp("default", {outside: {"documentation": 3}}, {outside: {}}, pack=MATURITY))["assessmentRevision"]
    # The caller's own patch lowers the level at the current revision (the header keeps the revision check): pruned, not a conflict.
    saved = self.ok(self.fp("default", {outside: {"documentation": 2}}, {outside: {"documentation": 3}}, revision=revision,
                            pack=MATURITY, assurance_level="basic"))
    self.assertEqual(saved["assuranceLevel"], "basic")
    self.assertNotIn(outside, saved["scores"])

  def test_a_confirmed_level_reduction_prunes_a_control_with_a_stale_score_basis(self):
    provenance = {"kind": "risk_score", "score": 42, "declared_by": "initial"}
    self.ok(self.save({"assurance_level": "important", "level_provenance": provenance}, 1))
    basic = {c["ref_id"] for c in controls_for_level(self.pack, "basic")}
    outside = next(c["ref_id"] for c in controls_for_level(self.pack, "important") if c["ref_id"] not in basic)
    self.ok(self.fp("default", {outside: {"documentation": 3}}, {outside: {}}, pack=MATURITY))
    # Another editor changes the same score; the caller holds the newest revision but its score basis is older.
    revision = self.ok(self.fp("default", {outside: {"documentation": 1}}, {outside: {"documentation": 3}},
                               pack=MATURITY))["assessmentRevision"]
    saved = self.ok(self.fp("default", {outside: {"documentation": 2}}, {outside: {"documentation": 3}}, revision=revision,
                            pack=MATURITY, assurance_level="basic"))
    self.assertEqual(saved["assuranceLevel"], "basic")
    self.assertNotIn(outside, saved["scores"])

  def test_a_confirmed_level_reduction_still_refuses_an_invalid_value_on_a_control_it_prunes(self):
    provenance = {"kind": "risk_score", "score": 42, "declared_by": "initial"}
    revision = self.ok(self.save({"assurance_level": "important", "level_provenance": provenance}, 1))["assessmentRevision"]
    basic = {c["ref_id"] for c in controls_for_level(self.pack, "basic")}
    outside = next(c["ref_id"] for c in controls_for_level(self.pack, "important") if c["ref_id"] not in basic)
    before = self.storage.data.copy()
    # A status field on a maturity control is a 400 on a legacy save that prunes it; the field patch refuses it the same way.
    self.refused(self.save({"assurance_level": "basic", "scores": {outside: {"status": "criteria_met"}}}, revision), 400, "assessment_invalid")
    result = self.fp("default", {outside: {"status": "criteria_met"}}, {outside: {}}, revision=revision, pack=MATURITY, assurance_level="basic")
    self.refused(result, 400, "assessment_invalid")
    self.assertEqual(self.storage.data, before)

  def test_non_dict_justification_is_refused_not_ignored(self):
    ref = controls_for_level(self.pack, "basic")[0]["ref_id"]
    self.ok(self.save({"assurance_level": "basic", "level_provenance": {"kind": "risk_score", "score": 42, "declared_by": "initial"}}, 1))
    for bad in (None, "text", ["x"]):
      result = self.fp("default", {ref: {"justification": bad}}, {ref: {}}, pack=MATURITY)
      self.refused(result, 400, "assessment_invalid")
      self.assertEqual(result["errors"], [{"code": "invalid_request"}])

  def test_unknown_justification_axis_is_refused_not_dropped(self):
    ref = controls_for_level(self.pack, "basic")[0]["ref_id"]
    self.ok(self.save({"assurance_level": "basic", "level_provenance": {"kind": "risk_score", "score": 42, "declared_by": "initial"}}, 1))
    before = self.storage.data.copy()
    result = self.fp("default", {ref: {"justification": {"documntation": "reason"}}}, {ref: {}}, pack=MATURITY)
    self.refused(result, 400, "assessment_invalid")
    self.assertEqual(result["errors"], [{"code": "invalid_request"}])
    self.assertEqual(self.storage.data, before)

  def test_csf_exclusion_is_not_erased_by_a_stale_editor(self):
    aid = self.make(CSF, "US")
    ref = load_framework_pack(CSF)["controls"][0]["ref_id"]
    self.ok(self.fp(aid, {ref: {"included": False, "rationale": "out"}}, {ref: {"included": None, "rationale": None}}, pack=CSF))
    stale = {ref: {"included": None, "rationale": None}}
    result = self.fp(aid, {ref: {"included": True}}, stale, pack=CSF)
    self.assertEqual(result["conflicts"], [{"ref": ref, "fields": ["included"]}])
    result = self.fp(aid, {ref: None}, stale, pack=CSF)
    self.assertIn("included", result["conflicts"][0]["fields"])
    self.assertEqual(self.stored_row()["scores"][ref]["included"], False)

  def test_csf_ratings_merge_and_same_rating_conflicts(self):
    aid = self.make(CSF, "US")
    ref = load_framework_pack(CSF)["controls"][0]["ref_id"]
    self.ok(self.fp(aid, {ref: {"current_rating": 2}}, {ref: {"current_rating": None}}, pack=CSF))
    saved = self.ok(self.fp(aid, {ref: {"target_rating": 4, "evidence_add": [E1]}}, {ref: {"target_rating": None}}, pack=CSF))
    self.assertEqual((saved["scores"][ref]["current_rating"], saved["scores"][ref]["target_rating"]), (2, 4))
    result = self.fp(aid, {ref: {"current_rating": 3}}, {ref: {"current_rating": None}}, pack=CSF)
    self.assertEqual(result["conflicts"], [{"ref": ref, "fields": ["current_rating"]}])
