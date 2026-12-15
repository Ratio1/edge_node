"""RM-120: framework maturity self-assessment per tenant, one row per (tenant, pack).

Contract: `project-red-mesh:docs/resources/redmesh/contracts/framework-assessment.md`.

The row lives in its own CStore key space (`adapters/cstore_compliance.py`), never in the tenancy
hkey, so tenant and engagement listings never read it. Revision snapshots are immutable document
envelopes; the row keeps their references, and no read, history entry or export carries a
reference. The operations run on the administration seam: `TenantAdministrationService` wraps the
functions below as `@_endpoint` methods, so every one of them executes under the administration
lock and never touches the document store. The plugin endpoint does the one document put between
`prepare_submit` and `record_submit`.

Scores are entered by people; nothing here derives a score.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import datetime, timezone
from contextlib import contextmanager

from ..references.framework_packs import (
  FrameworkPackError,
  controls_for_level,
  list_framework_pack_ids,
  load_framework_pack,
  load_framework_text,
  manifest_pack,
  EU_MEMBER_STATES,
  COUNTRY_CODES,
  pack_levels,
  pack_rules,
)
from ..services.framework_scoring import (  # noqa: F401 - moved with the entry hooks; re-exported
  AXES,
  CAPS,
  JOB_REF,
  AssessmentInvalid,
  _EVIDENCE_REF,
  bounded_text as _text,
  normalize_evidence_refs,
  scorer_for,
  validate_scores,
)
from ..services import framework_csf_scoring as csf
from ..references import framework_packs
from . import account_profile
from .ports import TenantStoreError

KIND = "framework_assessment"
DEFAULT_ID = "default"  # the legacy 4-element row; any other assessment is `fa_<uuid>` (5th element)
ASSESSMENT_ID = re.compile(r"fa_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
SNAPSHOT_SCHEMA = "redmesh.framework_assessment.v1"
SNAPSHOT_ENVELOPE_KIND = "redmesh_framework_assessment"
SNAPSHOT_ENVELOPE_VERSION = "1.0"
STATES = ("draft", "submitted")
ROW_FORMAT = 2  # `row_format` marker of every row RM-182 code writes; the validator refuses a row without it
_COUNTRY = re.compile(r"[A-Z]{2}\Z")
VIEW = "compliance_assessments:view"
MANAGE = "compliance_assessments:manage"
PENDING_TTL_SECONDS = 15 * 60
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
MAX_SUBMISSIONS = 50  # revisions per assessment; checked when a submit starts, never on record or clear
REMEDIATION_ITEM_MAX = 32
TEXT_MAX = 200
DNSC_ID_MAX = 64
# Draft fields only some regimes accept (manifest `rules.entity_fields`), with their length caps.
REGIME_FIELDS = {"dnsc_unique_id": DNSC_ID_MAX, "external_supplier": TEXT_MAX}
assert tuple(REGIME_FIELDS) == framework_packs.REGIME_FIELDS  # the manifest loader checks `entity_fields` against these names
NAME_MAX = 120


def normalize_name(value, *, required):
  """An assessment name: bounded text without control or format characters (bidi overrides, zero-width, BOM)."""
  name = _text(value, NAME_MAX, required=required)
  if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in name):
    raise AssessmentInvalid("invalid_request")
  return name
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")


def _denied(status_code, error, **details):
  # Imported here: administration imports this module, so the module cannot import it at load time.
  from .administration import AdministrationDenied
  return AdministrationDenied(status_code, error, **details)


def _now_iso():
  return datetime.now(timezone.utc).isoformat()


def _epoch():
  return int(datetime.now(timezone.utc).timestamp())


def _date(value, *, required=False):
  if value is None or value == "":
    if required:
      raise AssessmentInvalid("invalid_request")
    return ""
  if not isinstance(value, str) or not _DATE.match(value):
    raise AssessmentInvalid("invalid_request")
  try:
    datetime.strptime(value, "%Y-%m-%d")
  except ValueError:
    raise AssessmentInvalid("invalid_request") from None
  return value


def valid_pack_id(value):
  return isinstance(value, str) and value in list_framework_pack_ids(include_retired=True)


def _acts(pack):
  return list(pack.get("acts") or [])


def pack_for(pack_id):
  if not valid_pack_id(pack_id):
    raise _denied(404, "assessment_not_found")
  try:
    return load_framework_pack(pack_id)
  except FrameworkPackError as exc:
    raise TenantStoreError("Framework pack unavailable") from exc


# -- normalisation of caller input --------------------------------------------------------------


def normalize_level(value, pack):
  """None is the unset level; a pack with no levels accepts no other value."""
  if value is None:
    return None
  if value not in pack_levels(pack):
    raise AssessmentInvalid("invalid_level")
  return value


def normalize_level_provenance(value, *, actor, kinds):
  """`declared_by` is the acting account (trusted boundary), never a client-supplied string."""
  if value is None:
    return None
  if not isinstance(value, dict) or value.get("kind") not in kinds:
    raise AssessmentInvalid("invalid_request")
  out = {"kind": value["kind"]}
  score_value = value.get("score")
  if score_value is not None:
    if type(score_value) is not int or not 0 <= score_value <= 100000:
      raise AssessmentInvalid("invalid_request")
    out["score"] = score_value
  out["declared_by"] = actor
  return out


def normalize_signoff(value):
  if value is None:
    return None
  if not isinstance(value, dict):
    raise AssessmentInvalid("invalid_request")
  first = _text(value.get("first_name"), TEXT_MAX)
  last = _text(value.get("last_name"), TEXT_MAX)
  if first or last:
    if not (first and last):
      raise AssessmentInvalid("invalid_request")
    names = {"name": _text(f"{first} {last}", TEXT_MAX), "first_name": first, "last_name": last}
  else:
    names = {"name": _text(value.get("name"), TEXT_MAX, required=True)}
  return {**names,
          "role": _text(value.get("role"), TEXT_MAX, required=True),
          "date": _date(value.get("date"), required=True)}


def normalize_remediation(value):
  if value is None:
    return []
  if not isinstance(value, list) or len(value) > CAPS["remediation_items"]:
    raise AssessmentInvalid("invalid_request")
  items = []
  for entry in value:
    if not isinstance(entry, dict):
      raise AssessmentInvalid("invalid_request")
    items.append({"item": _text(entry.get("item"), REMEDIATION_ITEM_MAX, required=True),
                  "action": _text(entry.get("action"), CAPS["remediation_action"], required=True),
                  "deadline": _date(entry.get("deadline"), required=True)})
  return items


# `control_not_in_level` is not a shape error: rule 1 says such a score does not count, and a level
# change prunes the stored entries that fell outside the level (apply_patch).
_SHAPE_ERRORS = frozenset({"unknown_level", "unknown_control", "invalid_score_value",
                           "na_without_exclusion", "excluded_not_na"})


def apply_patch(row, patch, pack, *, actor, now):
  """The row after `patch`; raises AssessmentInvalid. `scores` merges per control, `null` removes."""
  if not isinstance(patch, dict):
    raise AssessmentInvalid("invalid_request")
  allowed = {"assurance_level", "level_provenance", "sectoral_requirements", "completion_date",
             "management_signoff", "remediation", "scores", "name", "function_tiers", *REGIME_FIELDS}
  unknown = set(patch) - allowed
  if unknown:
    raise AssessmentInvalid("invalid_request", unknown_fields=sorted(unknown))
  rules = pack_rules(pack)
  foreign = [key for key in REGIME_FIELDS if key in patch and key not in rules["entity_fields"]]
  if foreign:
    raise AssessmentInvalid("field_not_in_regime", foreign)
  out = dict(row)
  if "function_tiers" in patch:
    if pack["scoring"] != csf.SCORING_ID:
      raise AssessmentInvalid("field_not_in_regime", ["function_tiers"])
    out["function_tiers"] = csf.normalize_tiers(patch["function_tiers"])
  if "assurance_level" in patch:
    out["assurance_level"] = normalize_level(patch["assurance_level"], pack)
  if "level_provenance" in patch:
    if patch["level_provenance"] is not None and not pack_levels(pack):
      raise AssessmentInvalid("invalid_request")  # no levels, nothing to give a provenance for
    out["level_provenance"] = normalize_level_provenance(patch["level_provenance"], actor=actor,
                                                         kinds=rules["level_provenance_kinds"])
  if "sectoral_requirements" in patch:
    out["sectoral_requirements"] = _text(patch["sectoral_requirements"], CAPS["sectoral_requirements"])
  if "completion_date" in patch:
    out["completion_date"] = _date(patch["completion_date"])
  if "management_signoff" in patch:
    out["management_signoff"] = normalize_signoff(patch["management_signoff"])
  for key, limit in REGIME_FIELDS.items():
    if key in patch:
      value = _text(patch[key], limit)
      if value:
        out[key] = value
      else:
        out.pop(key, None)
  if "name" in patch:  # an `fa_*` assessment always has a name; only the legacy default may be nameless
    out["name"] = normalize_name(patch["name"], required=bool(row.get("assessment_id")))
  if "remediation" in patch:
    out["remediation"] = normalize_remediation(patch["remediation"])
  if "scores" in patch:
    incoming = patch["scores"]
    if not isinstance(incoming, dict):
      raise AssessmentInvalid("invalid_request")
    scores = dict(row.get("scores") or {})
    known = {c["ref_id"] for c in pack["controls"]}
    unknown_controls = [k for k in incoming if k not in known]
    if unknown_controls:
      raise AssessmentInvalid("unknown_control", unknown_controls)
    for ref_id, entry in scorer_for(pack).normalise_patch(pack, rules, incoming, actor=actor, now=now).items():
      if entry is None:
        scores.pop(ref_id, None)
      else:
        scores[ref_id] = entry
    out["scores"] = scores
  level = out.get("assurance_level")
  if level is not None:
    counted = {c["ref_id"] for c in controls_for_level(pack, level)}
    out["scores"] = {k: v for k, v in (out.get("scores") or {}).items() if k in counted}
    shape = [e for e in validate_scores(pack, level, out["scores"]) if e["code"] in _SHAPE_ERRORS]
    if shape:
      first = shape[0]
      raise AssessmentInvalid(first["code"], first.get("ids"))
  # A draft follows the current acts of the pack; a submission records the acts it was scored under.
  out["pack_acts"] = _acts(pack)
  return out


_STAMP = ("updated_by", "updated_at")
_EVIDENCE_OPS = ("evidence_add", "evidence_remove")


def _canon(field, value):
  """A value in the form the scorer stores (text stripped), with every empty form (and the default
  `applies`) as None, so an absent field equals its default. A shape no entry field has is refused."""
  if field == "evidence_refs":
    return frozenset(repr(r.get("ref") if isinstance(r, dict) else r) for r in value or ()) or None  # a set of refs
  if value is not None and not isinstance(value, (str, bool, int, float)):
    raise AssessmentInvalid("invalid_request")
  if isinstance(value, str):
    value = value.strip()
  # `False` is empty only for `excluded` (absent = not excluded); CSF `included: false` is an explicit exclusion
  empty = (value is None or (value is False and field == "excluded")
           or (field == "applicability" and value == "applies") or value == "")
  return None if empty else value


def _flat(entry):
  """An entry with `justification` split per axis (`justification.<axis>`), so each axis is its own field."""
  out = {k: v for k, v in entry.items() if k != "justification" or not isinstance(v, dict)}
  out.update({f"justification.{axis}": v for axis, v in (entry.get("justification") or {}).items()}
             if isinstance(entry.get("justification"), dict) else {})
  return out


def _same(field, left, right):
  return _canon(field, left) == _canon(field, right)


def _check_evidence_items(add, remove, ref_id):
  for item in (*add, *remove):  # every item is validated, also one that is added and removed again
    try:
      normalize_evidence_refs([item])
    except AssessmentInvalid:
      raise AssessmentInvalid("evidence_ref_invalid", [ref_id]) from None


def _merge_evidence(stored, add, remove, ref_id):
  remove = {r.get("ref") if isinstance(r, dict) else r for r in remove}
  keep = list(stored)
  seen = {r["ref"] for r in keep}
  for item in add:
    key = item.get("ref") if isinstance(item, dict) else item
    if key not in seen:
      seen.add(key)
      keep.append(item)
  keep = [r for r in keep if (r.get("ref") if isinstance(r, dict) else r) not in remove]  # (stored + add) - remove
  if len(keep) > CAPS["evidence_refs"]:
    raise AssessmentInvalid("evidence_limit", [ref_id])
  return keep


def _was_seen(seen, field):
  """Whether the editor saw `field` (flat): every field when its base is empty (it saw no entry), else a field its
  base names. A `justification` in the base is a seen value, an empty one included, so every axis of it was seen."""
  return not seen or field in seen or (field.startswith("justification.") and isinstance(seen.get("justification"), dict))


def _moved_since(have, seen):
  """The scorer fields the store changed since the editor's `base` (evidence aside: it never conflicts). A field
  the editor did not see (`_was_seen`) is not counted."""
  have_flat, seen_flat = _flat(have), _flat(seen)
  return sorted(f for f in {*seen_flat, *have_flat}
                if f != "evidence_refs" and _was_seen(seen, f) and not _same(f, have_flat.get(f), seen_flat.get(f)))


def _base_shape_ok(seen):
  """What the editor saw must have the shapes the stored entry has, so the comparison cannot raise."""
  refs = seen.get("evidence_refs")
  if not (refs is None or (isinstance(refs, list) and all(isinstance(r, (str, dict)) for r in refs))):
    return False
  if not (seen.get("justification") is None or isinstance(seen["justification"], dict)):
    return False
  try:
    for field, value in _flat(seen).items():
      _canon(field, value)
  except AssessmentInvalid:
    return False
  return True


def apply_field_patch(row, patch, base, pack, *, actor, now):
  """The row after a field-level scores patch: `scores[ref]` holds only the changed fields plus
  `evidence_add`/`evidence_remove` (or `null` to clear), `base[ref]` the values the editor saw.
  Merges into the stored entry; a field changed on both sides to different values (or a clear after
  any edit), or on a scores-only patch a control outside the stored assurance level, raises 409
  `assessment_field_conflict` and nothing is written. With header keys (revision-checked) a control
  outside the merged level is pruned, as on a legacy save: its values are still checked (an invalid one is a 400),
  but it never conflicts. Evidence never conflicts. Other keys of `patch` are header fields and go
  through `apply_patch` unchanged.

  Order: (1) each patched value alone (type and range, without the stored entry or the other
  values), so an invalid value is a 400 even beside a conflict; (2) conflicts and scope, a 409;
  (3) the merged entries: one the scorer refuses is a 409 naming the fields the store changed since
  `base` when there are any (a cross-field clash with another editor), else a 400.
  An empty base means the editor saw no entry; a field absent from a non-empty base was not seen and
  never conflicts (`_was_seen`); a `justification` in the base, `{}` included, is a seen value.
  A clear compares the whole entry, so its non-empty base must name every field the store holds."""
  incoming = patch.get("scores") if isinstance(patch, dict) else None
  if not isinstance(incoming, dict) or not isinstance(base, dict):
    raise AssessmentInvalid("invalid_request")
  unknown_controls = [k for k in incoming if k not in {c["ref_id"] for c in pack["controls"]}]
  if unknown_controls:
    raise AssessmentInvalid("unknown_control", unknown_controls)
  rules = pack_rules(pack)
  # The rules that tie one field to another (a rationale required by a status) are checked on the merged entry.
  alone = {**rules, "exclusion_reason_required": False, "justification_required": False}
  merged_level = row.get("assurance_level")
  if "assurance_level" in patch:
    merged_level = normalize_level(patch["assurance_level"], pack)  # an invalid level is a 400 before any conflict
  # A header key keeps the whole-revision check, so the caller saw the stored level: a control outside the merged level
  # (its own level change, or the level it saw) is pruned, as on a legacy save. Its values are validated as on that save
  # (an invalid one is a 400), but it skips the conflict checks: its stored entry goes with the level.
  # A scores-only patch carries no revision, so the level may have moved since the caller's view: a control outside it conflicts.
  header = bool(set(patch) - {"scores"})
  level = None if header else row.get("assurance_level")
  in_scope = {c["ref_id"] for c in controls_for_level(pack, level)} if level is not None else None
  pruned = ({c["ref_id"] for c in pack["controls"]} - {c["ref_id"] for c in controls_for_level(pack, merged_level)}
            if header and merged_level is not None else set())
  stored_scores = row.get("scores") or {}
  ops, conflicts = {}, []
  for ref_id, op in incoming.items():
    seen = {} if base.get(ref_id) is None else base[ref_id]  # absent or null = the editor saw nothing
    if not isinstance(seen, dict) or not (op is None or isinstance(op, dict)) or not _base_shape_ok(seen):
      raise AssessmentInvalid("invalid_request")
    seen = {k: v for k, v in seen.items() if k not in _STAMP}  # server-managed stamps are not fields: a copied read entry compares as its fields
    have = {k: v for k, v in (stored_scores.get(ref_id) or {}).items() if k not in _STAMP}
    moved = _moved_since(have, seen)
    if op is None:
      if ref_id not in pruned and any(not _was_seen(seen, f) and _canon(f, v) is not None for f, v in _flat(have).items()):
        raise AssessmentInvalid("invalid_request")  # a clear needs the whole entry the editor saw, else no edit since it can be ruled out
      fields = [f for f, v in _flat(have).items() if not _same(f, v, _flat(seen).get(f))]
      ops[ref_id] = None
    else:
      add, remove = op.get("evidence_add", []), op.get("evidence_remove", [])
      if {"evidence_refs", *_STAMP} & set(op) or not isinstance(add, list) or not isinstance(remove, list):
        raise AssessmentInvalid("invalid_score_value", [ref_id])  # stamps are server-managed, never patched
      changes = {k: v for k, v in op.items() if k not in _EVIDENCE_OPS}
      if "justification" in changes and (not isinstance(changes["justification"], dict)
                                         or set(changes["justification"]) - set(AXES)):
        raise AssessmentInvalid("invalid_request")  # an unknown axis would be dropped by the scorer
      for field, value in changes.items():  # one value at a time: a combination is checked on the merged entry, after conflicts
        scorer_for(pack).normalise_patch(pack, alone, {ref_id: {field: value}}, actor=actor, now=now)
      _check_evidence_items(add, remove, ref_id)
      have_flat, seen_flat = _flat(have), _flat(seen)
      fields = [f for f, v in _flat(changes).items() if _was_seen(seen, f)
                and not _same(f, have_flat.get(f), seen_flat.get(f)) and not _same(f, have_flat.get(f), v)]
      ops[ref_id] = (have, changes, add, remove, moved)
    if in_scope is not None and ref_id not in in_scope:
      fields = ["assurance_level"]  # a clear included: the level pruned what the editor saw, never a silent success
    if fields and ref_id not in pruned:
      conflicts.append({"ref": ref_id, "fields": sorted(fields)})
  if conflicts:
    raise _denied(409, "assessment_field_conflict", conflicts=conflicts,
                  current_assessment_revision=row["assessment_revision"])
  merged = {}
  for ref_id, op in ops.items():
    if op is None:
      merged[ref_id] = None
      continue
    have, changes, add, remove, moved = op
    merged[ref_id] = {**have, **changes}
    if "justification" in changes:  # merged per axis: the other editor's axes stay
      merged[ref_id]["justification"] = {**(have.get("justification") or {}), **(changes["justification"] or {})}
    if add or remove:
      merged[ref_id]["evidence_refs"] = _merge_evidence(have.get("evidence_refs") or [], add, remove, ref_id)
    try:
      scorer_for(pack).normalise_patch(pack, rules, {ref_id: merged[ref_id]}, actor=actor, now=now)
    except AssessmentInvalid:
      if not moved:
        raise  # the editor's own change made the entry invalid
      if ref_id not in pruned:  # a clash with another editor on a pruned control is a conflict, skipped with the others
        conflicts.append({"ref": ref_id, "fields": moved})
  if conflicts:
    raise _denied(409, "assessment_field_conflict", conflicts=conflicts,
                  current_assessment_revision=row["assessment_revision"])
  merged = {ref_id: entry for ref_id, entry in merged.items() if ref_id not in pruned}  # apply_patch drops their stored entries with the level
  try:
    return apply_patch(row, {**patch, "scores": merged}, pack, actor=actor, now=now)
  except AssessmentInvalid as exc:  # a shape rule at the level (a cross-field rule of the scorer) on entries another editor changed
    clashes = [{"ref": r, "fields": ops[r][4]} for r in exc.ids or () if ops.get(r) and ops[r][4]]
    if exc.code in ("evidence_limit", "evidence_ref_invalid") or not clashes or len(clashes) != len(exc.ids):
      raise
    raise _denied(409, "assessment_field_conflict", conflicts=clashes,
                  current_assessment_revision=row["assessment_revision"]) from None


# -- the stored row ------------------------------------------------------------------------------


def require_active(pack):
  """A retired pack opens its existing rows and starts no new one."""
  if manifest_pack(pack["pack_id"])["status"] != "active":
    raise _denied(404, "assessment_not_found")


def resolve_country(pack_id, value):
  """The assessment's country label: an ISO 3166-1 alpha-2 code the pack's entries name (an EU entry
  covers member states, WORLDWIDE covers valid ISO labels); None resolves to the country of a pack whose entries name exactly one."""
  entries = manifest_pack(pack_id)["entries"]
  named = {e["country"] for e in entries if e["country"]}
  if value is None:
    return next(iter(named)) if len(named) == 1 and not any(e["jurisdiction"] for e in entries) else None
  if (not isinstance(value, str) or not _COUNTRY.match(value)
      or not (value in named
              or (value in COUNTRY_CODES and any(e["jurisdiction"] == "WORLDWIDE" for e in entries))
              or (value in EU_MEMBER_STATES and any(e["jurisdiction"] == "EU" for e in entries)))):
    raise AssessmentInvalid("invalid_request")
  return value


def new_row(tenant_id, pack, *, actor, now, country=None):
  require_active(pack)
  return {
    **({"function_tiers": {}} if pack["scoring"] == csf.SCORING_ID else {}),
    "row_format": ROW_FORMAT, "country": resolve_country(pack["pack_id"], country),
    "tenant_id": tenant_id, "pack_id": pack["pack_id"], "pack_acts": _acts(pack),
    "assurance_level": None, "level_provenance": None, "sectoral_requirements": "",
    "completion_date": "", "management_signoff": None, "remediation": [],
    "state": "draft", "assessment_revision": 1, "reopened_from": None, "pending": None,
    "scores": {}, "submissions": [], "created_by": actor, "created_at": now,
    "updated_by": actor, "updated_at": now,
  }


def _valid_ref(value):
  return (isinstance(value, dict) and isinstance(value.get("store"), str) and value["store"]
          and isinstance(value.get("ref"), str) and value["ref"])


def _levels_of(pack_id):
  return pack_levels(load_framework_pack(pack_id))


def _canonical_tiers(tiers):
  if not isinstance(tiers, dict):
    return False
  try:
    return csf.normalize_tiers(tiers) == tiers
  except AssessmentInvalid:
    return False


def validate_framework_assessment(row, ids):
  """Refuse a stored row the operations could not have written. Unknown fields are kept."""
  if (not isinstance(row, dict) or len(ids) not in (2, 3) or row.get("tenant_id") != ids[0]
      or row.get("assessment_id") != (ids[2] if len(ids) == 3 else None)
      or ("assessment_id" in row and len(ids) == 2)
      or row.get("pack_id") != ids[1] or not valid_pack_id(ids[1])
      or type(row.get("row_format")) is not int or row["row_format"] != ROW_FORMAT
      or not (row.get("country") is None or (isinstance(row["country"], str) and _COUNTRY.match(row["country"])))
      or not isinstance(row.get("pack_acts"), list)
      or (row.get("assurance_level") is not None and row["assurance_level"] not in _levels_of(ids[1]))
      or row.get("state") not in STATES
      or type(row.get("assessment_revision")) is not int or row["assessment_revision"] < 1
      or not (row.get("reopened_from") is None or type(row["reopened_from"]) is int)
      or not isinstance(row.get("scores"), dict)
      or not isinstance(row.get("submissions"), list)
      or not isinstance(row.get("remediation"), list)
      or not (row.get("pending") is None or isinstance(row["pending"], dict))
      or not all(isinstance(row.get(key), str) for key in ("created_by", "created_at", "updated_by", "updated_at"))):
    raise ValueError("Invalid framework assessment record")
  pack = load_framework_pack(ids[1])
  if row.get("country") is not None and row["country"] not in COUNTRY_CODES:  # shape only: `resolve_country` runs on create
    raise ValueError("Invalid stored country")
  if pack["scoring"] == csf.SCORING_ID:
    if not _canonical_tiers(row.get("function_tiers")):
      raise ValueError("Invalid stored Function tiers")
  elif "function_tiers" in row:
    raise ValueError("Function tiers not in regime")
  for ref_id, entry in row["scores"].items():
    if scorer_for(pack).validate_stored_entry(pack, ref_id, entry):
      raise ValueError("Invalid framework assessment score")
  revisions = []
  for sub in row["submissions"]:
    if (not isinstance(sub, dict) or type(sub.get("revision")) is not int or sub["revision"] < 1
        or not _valid_ref(sub.get("ref")) or not isinstance(sub.get("request_id"), str)
        or not isinstance(sub.get("fingerprint"), str) or not isinstance(sub.get("verdict"), dict)
        or not isinstance(sub.get("actor"), str) or not isinstance(sub.get("submitted_at"), str)
        or not isinstance(sub.get("pack_acts"), list) or sub.get("assurance_level") not in (_levels_of(ids[1]) or (None,))
        or ("context_sha256" in sub) != ("assessable_ids" in sub)
        or ("context_sha256" in sub and (not _SHA256_HEX.fullmatch(sub["context_sha256"] if isinstance(sub["context_sha256"], str) else "")
                                         or not isinstance(sub["assessable_ids"], list)
                                         or not all(isinstance(ref_id, str) for ref_id in sub["assessable_ids"])))):
      raise ValueError("Invalid framework assessment submission")
    revisions.append(sub["revision"])
  if revisions != list(range(1, len(revisions) + 1)):
    raise ValueError("Invalid framework assessment submission order")
  pending = row["pending"]
  if pending is not None and (not isinstance(pending.get("request_id"), str)
                              or not isinstance(pending.get("actor"), str)
                              or not isinstance(pending.get("intent_digest"), str)
                              or not isinstance(pending.get("submitted_at"), str)
                              or type(pending.get("revision")) is not int
                              or type(pending.get("started_at")) is not int
                              or ("claimant_digest" in pending
                                  and not _SHA256_HEX.fullmatch(pending["claimant_digest"] if isinstance(pending["claimant_digest"], str) else ""))):
    raise ValueError("Invalid framework assessment pending marker")
  if row["state"] == "submitted" and pending is not None:
    raise ValueError("Invalid framework assessment state")
  return row


def latest_revision(row):
  return row["submissions"][-1]["revision"] if row["submissions"] else 0


def _draft_fields(row):
  fields = {key: row.get(key) for key in ("tenant_id", "pack_id", "pack_acts", "assurance_level", "level_provenance",
                                          "sectoral_requirements", "completion_date", "management_signoff",
                                          "remediation", "scores")}
  if "function_tiers" in row:
    fields["function_tiers"] = row["function_tiers"]
  # Entity fields, name, assessment id and country join the digest only when set.
  fields.update({key: row[key] for key in ("dnsc_unique_id", "external_supplier", "name", "assessment_id", "country")
                 if row.get(key)})
  return fields


def intent_digest(row):
  """Binds the stored draft, which is frozen while a submit is pending, plus the row format."""
  blob = json.dumps({**_draft_fields(row), "row_format": row.get("row_format")}, sort_keys=True,
                    separators=(",", ":"), ensure_ascii=False)
  return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def context_digest(context):
  """Digest of a frozen context: the assessment row keeps this, the snapshot document keeps the context."""
  blob = json.dumps(context, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
  return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def claimant_for(tenant):
  legal = tenant.get("legal") if isinstance(tenant, dict) else None
  if not isinstance(legal, dict):
    return None
  return {"legal_name": legal.get("name"), "registration_id": legal.get("registration_id"),
          "signer_name": legal.get("signer_name"), "signer_role": legal.get("signer_role")}


def claimant_digest(tenant):
  """Digest of the claimant a snapshot would carry; `pending` holds it so a resume can tell the claimant changed."""
  blob = json.dumps(claimant_for(tenant), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
  return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _view_claimant(tenant):
  """The view's claimant: the two public identity fields only, never the signer."""
  claimant = claimant_for(tenant)
  if claimant is None:
    return None
  return {"legal_name": claimant["legal_name"], "registration_id": claimant["registration_id"]}


def frozen_context(row, pack):
  """Whitelist display provenance; never freeze operator verification identities or file paths."""
  from .compliance_review import CONTEXT_BYTES_MAX
  manifest = manifest_pack(row["pack_id"])
  frozen_language = pack["language"]
  context = {"assessable_ids": [control["ref_id"] for control in
               (controls_for_level(pack, row["assurance_level"]) if row["assurance_level"] else pack["controls"])],
    "pack": pack_view(pack, load_framework_text(row["pack_id"], frozen_language) or {}, row["assurance_level"]),
    "manifest_version": framework_packs.load_manifest()["manifest_version"],
    "manifest": {key: manifest[key] for key in ("title", "pack_sha256", "text_sha256", "licence", "version",
                  "pack_version", "text_version", "scoring", "pack_schema", "text_schema", "languages") if key in manifest}}
  context["manifest"]["text_sha256"] = ({frozen_language: manifest["text_sha256"][frozen_language]}
                                          if frozen_language in manifest["text_sha256"] else {})
  context["manifest"]["languages"] = [frozen_language]
  context["manifest"]["exports"] = list(manifest["rules"]["exports"])
  context["manifest"]["entries"] = [
    {key: entry[key] for key in ("country", "jurisdiction", "sectors", "legal_force", "accepted_alternatives",
                                "source_url", "legal_reference") if key in entry}
    for entry in manifest.get("entries", [])]
  if len(json.dumps(context, ensure_ascii=False).encode("utf-8")) > CONTEXT_BYTES_MAX:
    raise _denied(409, "review_capacity")
  return context


def build_snapshot(row, tenant, computed, pending):
  context = pending.get("historical_context")
  entity_fields = context["pack"]["rules"]["entity_fields"] if context else manifest_pack(row["pack_id"])["rules"]["entity_fields"]
  snapshot = {
    "schema": SNAPSHOT_SCHEMA, "artifact_kind": "self_assessment",
    **_draft_fields(row),
    **{key: row.get(key) or "" for key in entity_fields},  # a pack emits only the fields it takes
    "country": row.get("country"), "manifest_version": None, "pack_hash": None,
    "claimant": claimant_for(tenant),
    "computed": computed,
    "submission": {"revision": pending["revision"], "submitted_at": pending["submitted_at"],
                   "actor": pending["actor"], "request_id": pending["request_id"],
                   "fingerprint": pending["intent_digest"], "pack_acts": list(row["pack_acts"])},
  }
  if "historical_context" in pending:
    snapshot["historical_context"] = pending["historical_context"]
    snapshot["manifest_version"] = pending["historical_context"]["manifest_version"]
    snapshot["pack_hash"] = pending["historical_context"]["manifest"]["pack_sha256"]
  else:
    snapshot["missing_historical_provenance"] = True
  envelope = {"kind": SNAPSHOT_ENVELOPE_KIND, "schema_version": SNAPSHOT_ENVELOPE_VERSION,
              "schema": SNAPSHOT_SCHEMA, "tenant_id": row["tenant_id"], "pack_id": row["pack_id"],
              "revision": pending["revision"], "snapshot": snapshot}
  if row.get("assessment_id"):  # top level on `fa_*` envelopes only; the default stays byte-identical
    envelope["assessment_id"] = row["assessment_id"]
  return envelope


def verify_snapshot_envelope(envelope, *, tenant_id, pack_id, revision, assessment_id=DEFAULT_ID):
  """The stored snapshot, only while it is the one the row names."""
  if (not isinstance(envelope, dict) or envelope.get("kind") != SNAPSHOT_ENVELOPE_KIND
      or envelope.get("schema") != SNAPSHOT_SCHEMA or envelope.get("tenant_id") != tenant_id
      or envelope.get("pack_id") != pack_id or envelope.get("revision") != revision
      or envelope.get("assessment_id") != (None if assessment_id == DEFAULT_ID else assessment_id)
      or not isinstance(envelope.get("snapshot"), dict)):
    return None
  return envelope["snapshot"]


def name_resolver(service):
  """Account id -> the person's full name, read at view time and never stored (a renamed person
  shows the new name). One lookup per distinct id. None when the account or its profile is missing,
  the name is empty, or the store fails: a name is a courtesy and never fails a read."""
  cache = {}

  def resolve(account_id):
    if account_id not in cache:
      name = None
      try:
        account = service.accounts.get_account(account_id)
        if account is not None:
          profile = account_profile.row_for(service.store.get(account_profile.KIND, account_id), account.created_at)
          name = (profile or {}).get("full_name") or None
      except Exception:  # noqa: BLE001 - any lookup failure leaves the id as the only label
        name = None
      cache[account_id] = name
    return cache[account_id]
  return resolve


def _no_names(account_id):
  return None


def _history(row, names):
  return [{"revision": sub["revision"], "submittedAt": sub["submitted_at"], "actor": sub["actor"],
           "actorName": names(sub["actor"]), "assuranceLevel": sub["assurance_level"], "verdict": sub["verdict"],
           "packActs": sub["pack_acts"],
           # RM-290: the digest stored at freeze time, read as stored; absent for a revision frozen before it was kept.
           **({"contextSha256": sub["context_sha256"]} if "context_sha256" in sub else {})}
          for sub in reversed(row["submissions"])]


def _pending_view(pending, names=_no_names):
  if pending is None:
    return None
  return {"requestId": pending["request_id"], "actor": pending["actor"], "actorName": names(pending["actor"]),
          "ageSeconds": max(0, _epoch() - pending["started_at"]), "revision": pending["revision"]}


def pack_view(pack, text, level):
  """The controls the form renders (the chosen level, or the whole catalogue before one is chosen)
  with the selected text, plus the titles and the five maturity definitions. Only `get` carries it:
  a save or reopen answer leaves it out, the client keeps the copy it loaded."""
  controls = controls_for_level(pack, level) if level else pack["controls"]
  texts = text.get("controls") or {}  # a pack's text is optional, per control too
  view = {
    "controls": [{
      "refId": c["ref_id"], "order": c["order"], "category": c.get("category"), "subcategory": c.get("subcategory"),
      "entryLevel": c.get("entry_level"), "keyMeasure": c.get("key_measure"),
      "managementAspect": c.get("management_aspect"),
      "requirement": texts.get(c["ref_id"], {}).get("requirement"),
      "guidance": texts.get(c["ref_id"], {}).get("guidance"),
    } for c in controls],
    "functions": dict(text.get("functions") or {}),
    "categories": {k: dict(v) for k, v in (text.get("categories") or {}).items()},
    "subcategories": {k: dict(v) for k, v in (text.get("subcategories") or {}).items()},
    "maturityLevels": [dict(m) for m in text.get("maturity_levels") or []],
    "language": text.get("language") or pack["language"],
    "catalogue": pack["catalogue"],
    "title": manifest_pack(pack["pack_id"])["title"],  # the display name; `catalogue` names the source framework and is never shown
    # RM-194: what the form needs to pick itself, as the pack list gives it (the rule block without `exports`, snake_case inside)
    "scoring": manifest_pack(pack["pack_id"])["scoring"], "levels": list(pack_levels(pack)),
    "rules": {key: value for key, value in pack_rules(pack).items() if key != "exports"},
  }
  if "hierarchy" in text:  # the generic hierarchy of any depth (contract §Pack and text schema)
    view["hierarchy"] = [dict(n) for n in text["hierarchy"]]
  view["extras"] = scorer_for(pack).pack_view_extras(pack, text)
  if "tiers" in view["extras"] and text.get("tiers"):
    labels = {tier["value"]: tier["label"] for tier in text["tiers"]}
    for tier in view["extras"]["tiers"]:
      tier["label"] = labels.get(tier["value"], tier["label"])
  return view


_ENTITY_VIEW_KEYS = {"dnsc_unique_id": "dnscUniqueId", "external_supplier": "externalSupplier"}


def _entity_fields_view(row, pack):
  """RM-194: an entity field is in the view only when the pack's rule block lists it (a console feature-detects on the key)."""
  listed = pack_rules(pack).get("entity_fields") or []
  return {view_key: row.get(field) or "" for field, view_key in _ENTITY_VIEW_KEYS.items() if field in listed}


def _compute_context(row):
  return {"function_tiers": row["function_tiers"]} if "function_tiers" in row else None


def assessment_view(row, pack, *, can_manage, text=None, names=_no_names, tenant=None, persisted=True):
  """The DTO. Never a document reference. With `text`, the pack view rides along (reads only)."""
  level = row.get("assurance_level")
  scorer, ready = scorer_for(pack), bool(level) or not pack_levels(pack)  # no level is fine for a tier-less pack only
  computed = scorer.compute(pack, level, row.get("scores") or {}, context=_compute_context(row)) if ready else None
  submit_errors = scorer.validate_for_submit(pack, pack_rules(pack), level, row)[0] if ready else [{"code": "level_missing"}]
  return {
    "pack": pack_view(pack, text, level) if text is not None else None,
    "tenantId": row["tenant_id"], "packId": row["pack_id"], "assessmentId": row.get("assessment_id") or DEFAULT_ID,
    "name": row.get("name") or "", "archived": bool(row.get("archived")), "packActs": list(row["pack_acts"]),
    "currentPackActs": _acts(pack), "stale": {"newerPackActs": list(row["pack_acts"]) != _acts(pack)},
    "assuranceLevel": level, "levelProvenance": row.get("level_provenance"),
    "sectoralRequirements": row.get("sectoral_requirements", ""),
    "completionDate": row.get("completion_date", ""), "managementSignoff": row.get("management_signoff"),
    **_entity_fields_view(row, pack),
    "claimant": _view_claimant(tenant),
    "remediation": list(row.get("remediation") or []),
    "state": row["state"], "assessmentRevision": row["assessment_revision"],
    "reopenedFrom": row.get("reopened_from"), "latestRevision": latest_revision(row),
    "pending": _pending_view(row.get("pending"), names),
    **({"function_tiers": row["function_tiers"]} if "function_tiers" in row else {}),
    "scores": row.get("scores") or {},
    "computed": computed, "submitErrors": submit_errors,
    "history": _history(row, names),
    "canManage": can_manage, "persisted": persisted,
    "updatedBy": row["updated_by"], "updatedByName": names(row["updated_by"]), "updatedAt": row["updated_at"],
  }


# -- operations (wrapped by TenantAdministrationService under its lock) --------------------------


def _store(service):
  store = getattr(service, "compliance", None)
  if store is None:
    raise TenantStoreError("Compliance storage is not configured")
  return store


def _ids(tenant_id, pack_id, assessment_id):
  if assessment_id == DEFAULT_ID:
    return (tenant_id, pack_id)
  if not isinstance(assessment_id, str) or not ASSESSMENT_ID.match(assessment_id):
    raise _denied(404, "assessment_not_found")
  return (tenant_id, pack_id, assessment_id)


def read_row(store, ids):
  """`(row, None)`; `(None, None)` when absent; `(None, reason)` for a row the validator refuses, with the
  list's `unavailable_reason`: `pack_unknown`, `row_format_old` (no marker) or `row_invalid`. One read, then
  the validator; a failed read raises: only a refused record is "unavailable"."""
  raw = store.raw_record(KIND, *ids)
  if raw is None:
    return None, None
  try:
    return store.validate_record(raw, KIND, *ids), None
  except TenantStoreError:
    if not valid_pack_id(ids[1]):
      return None, "pack_unknown"
    return None, "row_format_old" if raw.get("row_format") != ROW_FORMAT else "row_invalid"


def _row(service, tenant_id, pack_id, assessment_id=DEFAULT_ID):
  """The stored row; None only for the default (lazy first save). A missing `fa_*` row, and a row the
  validator refuses (unavailable in the list), is a 404. Never repairs a review row: only the review
  and the submit and return paths do."""
  row, reason = read_row(_store(service), _ids(tenant_id, pack_id, assessment_id))
  if reason:
    raise _denied(404, "assessment_not_found")
  if row is None and assessment_id != DEFAULT_ID:
    raise _denied(404, "assessment_not_found")
  return row


def _put(service, row):
  # The adapter verifies the write by reading it back and returns that row: no third read.
  return _store(service).put(KIND, *_ids(row["tenant_id"], row["pack_id"], row.get("assessment_id") or DEFAULT_ID),
                             record=row)


def _stamp(row, actor):
  return {**row, "updated_by": actor, "updated_at": _now_iso()}


def _expected_revision(row, expected):
  if type(expected) is not int or expected != row["assessment_revision"]:
    raise _denied(409, "assessment_stale", current_assessment_revision=row["assessment_revision"])


def _not_archived(row):
  if row.get("archived"):
    raise _denied(409, "assessment_archived")


def get_assessment(service, actor, tenant_id, pack_id, include_pack=True, assessment_id=DEFAULT_ID, language=None):
  """The current row as the DTO; a read may select display text without changing the row."""
  tenant, account = service._authorized_tenant(actor, tenant_id, VIEW)
  pack = pack_for(pack_id)
  if language is not None and (not isinstance(language, str) or language not in ("", "ro", "en")):
    raise _denied(400, "language_invalid")
  text = None
  served = pack["language"]
  fallback = False
  if include_pack:
    try:
      entry = manifest_pack(pack_id)
      if language and language != served:
        if language in entry["languages"] and load_framework_text(pack_id, language) is not None:
          served = language
        else:
          fallback = True
      text = load_framework_text(pack_id, served) or {}
    except FrameworkPackError as exc:
      raise TenantStoreError("Framework pack text unavailable") from exc
  stored = _row(service, tenant_id, pack_id, assessment_id)
  row = stored if stored is not None else new_row(tenant_id, pack, actor=account.account_id, now=_now_iso())
  view = assessment_view(row, pack, can_manage=service._permission(account, tenant, MANAGE), text=text,
                         names=name_resolver(service), tenant=tenant, persisted=stored is not None)
  if include_pack:
    view["pack"].update(languageServed=served, fallback=fallback,
                        textSha256=entry["text_sha256"].get(served) if text else None)
    # RM-290 P10: the unofficial-translation label's source and date; absent for an official or frozen text.
    translation = ((text or {}).get("provenance") or {}).get("translation")
    if translation and served not in entry["official"]:
      view["pack"]["translation"] = {"source": translation["source"], "translatedOn": translation["translated_on"]}
  return view


def authorize_manage(service, actor, tenant_id, pack_id):
  """The manage decision alone, for the plugin's pre-checks that read jobs outside the lock."""
  tenant, account = service._authorized_tenant(actor, tenant_id, MANAGE)
  pack_for(pack_id)
  return {"accountId": account.account_id}


def _assessment_decision(audit, event, account, tenant_id, pack_id, assessment_id, payload, **details):
  if audit:
    audit.before("framework_assessment_" + event, account, "assessment", f"{pack_id}:{assessment_id}",
                 {"tenant_id": tenant_id, "pack_id": pack_id, "assessment_id": assessment_id, **details},
                 tenant_id=tenant_id, payload={"pack_id": pack_id, **payload})


def _saved_changes(row, updated):
  # apply_patch has already normalized input, merged scores and pruned controls outside the level.
  changes = {key: updated.get(key) for key in row.keys() | updated.keys()
             if key != "scores" and row.get(key) != updated.get(key)}
  if row["scores"] != updated["scores"]:
    def values(entry):
      if entry is None:
        return None
      return {key: value for key, value in entry.items() if key not in ("updated_by", "updated_at")}

    scores = {}
    for ref in row["scores"].keys() | updated["scores"].keys():
      previous = values(row["scores"].get(ref))
      current = values(updated["scores"].get(ref))
      if previous != current:
        scores[ref] = current
    if scores:
      changes["scores"] = scores
  return changes


def save_draft(service, actor, tenant_id, pack_id, patch, expected_assessment_revision, assessment_id=DEFAULT_ID,
               audit=None, base=None, field_patch=False):
  """`field_patch`: `patch.scores` holds field-level changes (`apply_field_patch`); a scores-only one
  skips the whole-revision check, header keys beside it keep it."""
  tenant, account = service._authorized_tenant(actor, tenant_id, MANAGE)
  pack = pack_for(pack_id)
  now = _now_iso()
  row = _row(service, tenant_id, pack_id, assessment_id)
  if row is None:
    row = new_row(tenant_id, pack, actor=account.account_id, now=now)
  _not_archived(row)
  if not field_patch or not isinstance(patch, dict) or set(patch) - {"scores"}:
    _expected_revision(row, expected_assessment_revision)
  if row["state"] != "draft":
    raise _denied(409, "conflict")
  if row.get("pending") is not None:
    raise _denied(409, "assessment_submit_pending", pending=_pending_view(row["pending"], name_resolver(service)))
  try:
    updated = (apply_field_patch(row, patch, base, pack, actor=account.account_id, now=now) if field_patch
               else apply_patch(row, patch, pack, actor=account.account_id, now=now))
  except AssessmentInvalid as exc:
    raise _denied(400, "assessment_invalid", errors=[exc.as_error()]) from None
  if "name" in patch:
    from .compliance_catalogue import name_taken
    name_taken(service, tenant_id, pack_id, updated["name"], exclude_id=assessment_id)
  next_revision = row["assessment_revision"] + 1
  if audit:
    _assessment_decision(audit, "saved", account, tenant_id, pack_id, assessment_id,
                         {"patch": _saved_changes(row, updated), "expected_revision": expected_assessment_revision},
                         assessment_revision=next_revision)
  updated = _stamp({**updated, "assessment_revision": next_revision}, account.account_id)
  stored = _put(service, updated)
  return assessment_view(stored, pack, can_manage=True, names=name_resolver(service), tenant=tenant)


def _reconcile_submit_replay(service, row, sub, before_write):
  """A healthy receipt is read-only. Decide only if reconciliation actually needs to store a repair."""
  from .compliance_review import reconcile
  @contextmanager
  def decide(_receipt):
    before_write()
    yield True

  return reconcile(service, row, sub, before_repair=decide if before_write else None)


def prepare_submit(service, actor, tenant_id, pack_id, expected_assessment_revision, request_id,
                   assessment_id=DEFAULT_ID, audit=None):
  """Step 1 of a submit: replay check first, then compare-and-set, validation and the pending mark.

  Returns `outcome` `replayed` (with the recorded revision), `resume` or `prepared` (both with the
  snapshot envelope the plugin writes outside the lock, and the `assessment_revision` the record
  step compares against).
  """
  from .administration import _request_id
  tenant, account = service._authorized_tenant(actor, tenant_id, MANAGE)
  pack = pack_for(pack_id)
  request_id = _request_id(request_id)
  row = _row(service, tenant_id, pack_id, assessment_id)
  if row is None:
    raise _denied(404, "assessment_not_found")
  _not_archived(row)
  digest = intent_digest(row)

  def decide(revision, verdict):
    _assessment_decision(audit, "submitted", account, tenant_id, pack_id, assessment_id,
                         {"request_id": request_id, "revision": revision, "fingerprint": digest},
                         revision=revision, passed=verdict["passed"])

  for sub in row["submissions"]:
    if sub["request_id"] == request_id:
      if (sub["revision"] == latest_revision(row) and row["state"] == "submitted"
          and sub["fingerprint"] == digest and sub["actor"] == account.account_id):
        _reconcile_submit_replay(service, row, sub, (lambda: decide(sub["revision"], sub["verdict"])) if audit else None)
        return {"outcome": "replayed", "revision": sub["revision"], "verdict": sub["verdict"]}
      raise _denied(409, "conflict")
  pending = row.get("pending")
  if pending is not None and pending["request_id"] == request_id:
    if pending["actor"] != account.account_id or pending["intent_digest"] != digest:
      raise _denied(409, "conflict")
    # A pending written before the key existed resumes as it always did.
    if "claimant_digest" in pending and pending["claimant_digest"] != claimant_digest(tenant):
      raise _denied(409, "conflict")
    computed = pending["computed"] if "computed" in pending else scorer_for(pack).compute(pack, row["assurance_level"], row["scores"], context=_compute_context(row))
    verdict = pending.get("verdict") or scorer_for(pack).verdict_summary(computed)
    decide(pending["revision"], verdict)
    return {"outcome": "resume", "revision": pending["revision"],
            "assessment_revision": row["assessment_revision"],
            "envelope": build_snapshot(row, tenant, computed, pending)}
  if row["state"] != "draft":
    raise _denied(409, "conflict")
  _expected_revision(row, expected_assessment_revision)
  if pending is not None:
    raise _denied(409, "assessment_submit_pending", pending=_pending_view(pending, name_resolver(service)))
  if len(row["submissions"]) >= MAX_SUBMISSIONS:
    raise _denied(409, "submission_limit")
  level = row.get("assurance_level")
  if level is None and pack_levels(pack):
    raise _denied(400, "assessment_invalid", errors=[{"code": "level_missing"}])
  errors, computed = scorer_for(pack).validate_for_submit(pack, pack_rules(pack), level, row)
  if errors:
    raise _denied(400, "assessment_invalid", errors=errors)
  if list(row["pack_acts"]) != _acts(pack):
    raise _denied(409, "assessment_pack_stale", current_pack_acts=_acts(pack))
  pending = {"request_id": request_id, "actor": account.account_id, "intent_digest": digest,
             "revision": latest_revision(row) + 1, "submitted_at": _now_iso(), "started_at": _epoch(),
             "claimant_digest": claimant_digest(tenant), "historical_context": frozen_context(row, pack),
             "computed": computed, "verdict": scorer_for(pack).verdict_summary(computed)}
  updated = _stamp({**row, "pending": pending, "assessment_revision": row["assessment_revision"] + 1},
                   account.account_id)
  decide(pending["revision"], pending["verdict"])
  stored = _put(service, updated)
  return {"outcome": "prepared", "revision": pending["revision"],
          "assessment_revision": stored["assessment_revision"],
          "envelope": build_snapshot(stored, tenant, computed, pending)}


def _authorized_unless_deleting(service, actor, tenant_id):
  """The manage authorization of the record step, with one twist: a tenant carrying the delete
  marker (`begin_tenant_delete` sets it before the documents go; the compliance row is untouched
  until `finish_tenant_delete`) answers 409 `assessment_submit_superseded`, where the ordinary
  authorization would answer 404 for an inactive tenant."""
  from .policy import resolve_tenant_roles
  account = service._actor(actor)
  _, denial = resolve_tenant_roles(account, tenant_id)
  if not denial:
    tenant = service.store.get("tenant", tenant_id)
    if isinstance(tenant, dict) and isinstance(tenant.get("deleting"), dict):
      raise _denied(409, "assessment_submit_superseded")
  return service.authorize_tenant_for_account(account, tenant_id, MANAGE)


def record_submit(service, actor, tenant_id, pack_id, request_id, ref, expected_assessment_revision,
                  assessment_id=DEFAULT_ID):
  """Step 3 of a submit: bind the written snapshot to revision N, or 409 `assessment_submit_superseded`."""
  from .administration import _request_id
  _, account = _authorized_unless_deleting(service, actor, tenant_id)
  pack = pack_for(pack_id)
  request_id = _request_id(request_id)
  if not _valid_ref(ref):
    raise _denied(400, "invalid_request")
  row = _row(service, tenant_id, pack_id, assessment_id)
  if row is None:
    raise _denied(404, "assessment_not_found")
  pending = row.get("pending")
  if (pending is None or pending["request_id"] != request_id or pending["actor"] != account.account_id
      or row["assessment_revision"] != expected_assessment_revision or row["state"] != "draft"):
    raise _denied(409, "assessment_submit_superseded")
  computed = pending["computed"] if "computed" in pending else scorer_for(pack).compute(pack, row["assurance_level"], row["scores"], context=_compute_context(row))
  submission = {
    "revision": pending["revision"], "ref": {"store": ref["store"], "ref": ref["ref"]},
    "submitted_at": pending["submitted_at"], "actor": account.account_id,
    "pack_acts": list(row["pack_acts"]), "assurance_level": row["assurance_level"],
    "fingerprint": pending["intent_digest"], "request_id": request_id, "reopen_request_id": None,
    "verdict": pending["verdict"] if "verdict" in pending else scorer_for(pack).verdict_summary(computed),
  }
  if "historical_context" in pending:
    context = pending["historical_context"]  # the full context rides in the snapshot document, never in the row
    submission["context_sha256"] = context_digest(context)
    submission["assessable_ids"] = list(context["assessable_ids"])
  updated = _stamp({**row, "state": "submitted", "pending": None,
                    "submissions": [*row["submissions"], submission]}, account.account_id)
  stored = _put(service, updated)
  from .compliance_review import reconcile
  reconcile(service, stored, stored["submissions"][-1])
  return {"revision": submission["revision"], "verdict": submission["verdict"], "replayed": False,
          "assessmentRevision": stored["assessment_revision"], "actor": account.account_id}


def clear_pending(service, actor, tenant_id, pack_id, assessment_id=DEFAULT_ID, audit=None):
  """Any manager may remove a pending marker older than PENDING_TTL_SECONDS."""
  _, account = service._authorized_tenant(actor, tenant_id, MANAGE)
  pack_for(pack_id)
  row = _row(service, tenant_id, pack_id, assessment_id)
  if row is None:
    raise _denied(404, "assessment_not_found")
  pending = row.get("pending")
  if pending is None:
    return {"cleared": False, "assessmentRevision": row["assessment_revision"]}
  age = _epoch() - pending["started_at"]
  if age < PENDING_TTL_SECONDS:
    raise _denied(409, "assessment_submit_pending", pending=_pending_view(pending, name_resolver(service)))
  _assessment_decision(audit, "pending_cleared", account, tenant_id, pack_id, assessment_id,
                       {"request_id": pending["request_id"]}, cleared_request_id=pending["request_id"],
                       cleared_actor=pending["actor"])
  stored = _put(service, _stamp({**row, "pending": None}, account.account_id))
  return {"cleared": True, "clearedRequestId": pending["request_id"], "clearedActor": pending["actor"],
          "assessmentRevision": stored["assessment_revision"], "actor": account.account_id}


def reopen(service, actor, tenant_id, pack_id, expected_assessment_revision, request_id, assessment_id=DEFAULT_ID, audit=None):
  """Only the latest submitted revision reopens: a state flip with `reopened_from`, sign-off and
  completion date cleared; `reopen_request_id` on the submission answers a replay."""
  from .administration import _request_id
  tenant, account = service._authorized_tenant(actor, tenant_id, MANAGE)
  pack = pack_for(pack_id)
  request_id = _request_id(request_id)
  row = _row(service, tenant_id, pack_id, assessment_id)
  if row is None or not row["submissions"]:
    raise _denied(404, "assessment_not_found")
  _not_archived(row)
  last = row["submissions"][-1]
  if last.get("reopen_request_id") == request_id and row["state"] == "draft" and row["reopened_from"] == last["revision"]:
    return {**assessment_view(row, pack, can_manage=True, names=name_resolver(service), tenant=tenant), "replayed": True}
  if row["state"] != "submitted":
    raise _denied(409, "conflict")
  _expected_revision(row, expected_assessment_revision)
  submissions = [*row["submissions"][:-1], {**last, "reopen_request_id": request_id}]
  updated = _stamp({**row, "state": "draft", "reopened_from": last["revision"],
                    "management_signoff": None, "completion_date": "",
                    "assessment_revision": row["assessment_revision"] + 1, "submissions": submissions},
                   account.account_id)
  _assessment_decision(audit, "reopened", account, tenant_id, pack_id, assessment_id,
                       {"request_id": request_id, "expected_revision": expected_assessment_revision},
                       reopened_from=last["revision"])
  stored = _put(service, updated)
  return {**assessment_view(stored, pack, can_manage=True, names=name_resolver(service), tenant=tenant), "replayed": False}


def artifact_ref(service, actor, tenant_id, pack_id, revision, assessment_id=DEFAULT_ID):
  """The stored reference of revision N, resolved under the lock after the policy check, for the
  plugin to read outside it. Never returned to a caller."""
  service._authorized_tenant(actor, tenant_id, VIEW)
  pack_for(pack_id)
  row = _row(service, tenant_id, pack_id, assessment_id)
  if row is None or type(revision) is not int:
    raise _denied(404, "assessment_not_found")
  for sub in row["submissions"]:
    if sub["revision"] == revision:
      return {"ref": dict(sub["ref"]), "revision": revision}
  raise _denied(404, "assessment_not_found")


# -- purge hooks ---------------------------------------------------------------------------------


def document_refs(service, tenant_id):
  """Every snapshot reference the tenant's assessment rows name, read raw (a delete must clear rows
  the current validator refuses). Orphans from a crashed submit are not here: they are unlinked."""
  store = getattr(service, "compliance", None)
  if store is None:
    return []
  refs = []
  for ids in store.tenant_record_ids(KIND, tenant_id):
    row = store.raw_record(KIND, *ids) or {}
    for sub in row.get("submissions") if isinstance(row.get("submissions"), list) else []:
      if isinstance(sub, dict) and isinstance(sub.get("ref"), dict):
        refs.append(sub["ref"])
  return refs


def delete_rows(service, tenant_id):
  store = getattr(service, "compliance", None)
  if store is None:
    return 0
  from .compliance_review import KIND as REVIEW_KIND
  count = 0
  from .compliance_profile import KIND as PROFILE_KIND
  for kind in (KIND, REVIEW_KIND, PROFILE_KIND):
    ids = store.tenant_record_ids(kind, tenant_id)
    for record_ids in ids:
      store.delete(kind, *record_ids)
    if kind == KIND:
      count += len(ids)
  return count
