"""RM-111: the records of the document content check and their one reader. No storage I/O beyond the port.

`document_check`, keyed `(scope, sha256, document kind)`: the items found in one exact file read as that kind,
and its manual confirmations by owner. `document_scope_check`, keyed `(scope, owner, sha256)`: the targets that file names for one owner, and how that
owner's generated pack compared with it.
`scope` is the tenant, or the engagement draft before its activation; `owner` is the engagement or the draft.
"""
from datetime import datetime, timezone
import re

from .assets import normalize_name
from .drafts import _nonempty_text
from .engagement_drafts import (BASELINE_PREFIX, SIGNED_PACK_TITLE, SNAPSHOT_PREFIX, valid_engagement_draft_id,
                                valid_tenant_id)
from .engagements import DOCUMENT_KINDS, valid_engagement_id

CHECK = "document_check"
SCOPE_CHECK = "document_scope_check"
REASONS = ("not_pdf", "encrypted", "unreadable", "no_text", "too_large", "too_many_pages", "too_much_text",
           "annotations", "timeout", "unavailable")
# A failure of this run, not of the bytes.
_PASSING = ("timeout", "unavailable")
STATUSES = ("checked", "not_checkable", "unchecked")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHECK_KEYS = ("tenant_id", "sha256", "document_kind", "profile", "status", "reason", "found", "missing", "checked_at", "confirmations")


def valid_sha256(value):
  return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _valid_scope(value):
  return valid_tenant_id(value) or valid_engagement_draft_id(value)


def valid_owner(value):
  return valid_engagement_id(value) or valid_engagement_draft_id(value)


def _strings(value):
  return isinstance(value, list) and all(_nonempty_text(item) for item in value) and len(set(value)) == len(value)


def _valid_confirmation(value):
  return (isinstance(value, dict) and set(value) == {"by", "at", "reason", "text_sha256"}
          and all(_nonempty_text(value[key]) for key in ("by", "at", "reason"))
          and (value["text_sha256"] is None or valid_sha256(value["text_sha256"])))


def _valid_baseline(value):
  return value is None or (isinstance(value, dict)
                           and set(value) == {"sha256", "snapshot_sha256", "matches", "added_lines"}
                           and valid_sha256(value["sha256"]) and valid_sha256(value["snapshot_sha256"])
                           and type(value["matches"]) is bool and type(value["added_lines"]) is int
                           and value["added_lines"] >= 0)


def _items():
  # Lazy: the `services` package imports the storage adapter, which imports this module.
  from ..services.document_content_check import ITEMS
  return ITEMS


def validate_document_check(row, ids):
  items = _items()
  if (len(ids) != 3 or not _valid_scope(ids[0]) or not valid_sha256(ids[1]) or ids[2] not in DOCUMENT_KINDS
      or (row.get("tenant_id"), row.get("sha256"), row.get("document_kind")) != tuple(ids)
      or not set(_CHECK_KEYS) <= set(row)
      or row["status"] not in STATUSES
      or (row["reason"] not in REASONS if row["status"] == "not_checkable" else row["reason"] is not None)
      or not (row["profile"] is None or row["profile"] in items)
      or (row["status"] == "checked" and row["profile"] is None)
      or not _strings(row["found"]) or not _strings(row["missing"])
      or not set(row["found"]) | set(row["missing"]) <= set(items.get(row["profile"], ()))
      or not _nonempty_text(row["checked_at"])
      or not isinstance(row["confirmations"], dict)
      or not all(valid_owner(owner) and _valid_confirmation(value) for owner, value in row["confirmations"].items())):
    raise ValueError("Invalid document check record")
  return row


def validate_document_scope_check(row, ids):
  if (len(ids) != 3 or not _valid_scope(ids[0]) or not valid_owner(ids[1]) or not valid_sha256(ids[2])
      or (row.get("tenant_id"), row.get("engagement_id"), row.get("sha256")) != tuple(ids)
      or not _strings(row.get("found_targets")) or not _strings(row.get("missing_targets"))
      or "baseline" not in row or not _valid_baseline(row["baseline"]) or not _nonempty_text(row.get("checked_at"))):
    raise ValueError("Invalid document scope check record")
  return row


def _now():
  return datetime.now(timezone.utc).isoformat()


def owner_row(store, tenant_id, owner_id):
  """The stored engagement or engagement draft, or None."""
  if valid_engagement_draft_id(owner_id):
    return store.get("engagement_draft", owner_id)
  return store.get("engagement", tenant_id, owner_id)


def targets_of(row):
  from ..services.document_content_check import target_of
  return list(dict.fromkeys(filter(None, (target_of(asset) for asset in row["assets"]))))


def generated_packs(documents):
  """The sha256 of the generated pack(s) activation wrote next to the signed one: named by the hash in its comment."""
  return {document["comment"].rpartition(" ")[2] for document in documents
          if document["title"] == SIGNED_PACK_TITLE and document["comment"].startswith(BASELINE_PREFIX)}


def owner_files(store, tenant_id, owner_id, row, supporting=None):
  """`{sha256: file}` of the files of an owner that the check covers (never the generated pack):
  `{ref, sha256, kind, signed_pack, mime, baseline}`; `ref` is the stored reference, `kind` the document kind.
  `supporting`: the owner's supporting rows, when the caller has read them already."""
  files = {}

  def add(ref, kind, **extra):
    held = files.get(ref["sha256"])
    # The same bytes held twice by one owner read with the stricter list.
    if held is None or held["kind"] == "third_party_consent" != kind:
      files[ref["sha256"]] = {"ref": ref["ref"], "sha256": ref["sha256"], "mime": ref["mime"], "kind": kind,
                              "signed_pack": False, "baseline": None, **extra}

  if valid_engagement_draft_id(owner_id):
    slot = row["document"]
    if slot["document"] is not None:
      add(slot["document"], "agreement", signed_pack=True, baseline=slot["generated"])
    for document in row.get("carried_documents", []):
      add(document, document["kind"])
    return files
  documents = row["documents"]
  generated = generated_packs(documents)
  baselines = {}
  for document in documents:
    if document["kind"] == "other" and document["sha256"] in generated:
      baselines[document["sha256"]] = {"ref": document["ref"], "sha256": document["sha256"],
                                       "snapshot_sha256": document["comment"].removeprefix(SNAPSHOT_PREFIX)}
  for document in documents:
    if document["sha256"] not in baselines or document["kind"] != "other":
      signed = document["title"] == SIGNED_PACK_TITLE
      add(document, document["kind"], signed_pack=signed,
          baseline=baselines.get(document["comment"].rpartition(" ")[2]) if signed else None)
  for document in store.list_supporting_documents(tenant_id, owner_id) if supporting is None else supporting:
    if document["withdrawn"] is None:
      add(document, document["document_kind"])
  return files


def _scope_of(store, tenant_id, owner_id, sha256, targets):
  """The scope check of this file for the targets the owner holds now, or None."""
  scope = store.get(SCOPE_CHECK, tenant_id, owner_id, sha256)
  if scope is None or set(scope["found_targets"]) | set(scope["missing_targets"]) != set(targets):
    return None
  return scope


def _outdated(owner_id, row, sha256, scope):
  """True when a draft's signed file was compared with a generated pack the draft no longer holds."""
  if not valid_engagement_draft_id(owner_id) or scope is None or scope["baseline"] is None:
    return False
  slot = row["document"]
  return (slot["document"] is not None and slot["document"]["sha256"] == sha256
          and scope["baseline"]["sha256"] != (slot["generated"] or {}).get("sha256"))


def needs_check(store, tenant_id, owner_id, sha256, row, kind, compare=False):
  """True when the file was never checked as this kind, or its targets were not checked for this owner. With
  `compare` (it has a generated pack), also when no comparison with it is stored."""
  check = store.get(CHECK, tenant_id, sha256, kind)
  if check is None or check["status"] == "unchecked":
    return True
  if compare and check["status"] == "checked":
    scope = store.get(SCOPE_CHECK, tenant_id, owner_id, sha256)
    if scope is None or scope["baseline"] is None:
      return True
  if check["status"] == "checked" and _outdated(owner_id, row, sha256, store.get(SCOPE_CHECK, tenant_id, owner_id, sha256)):
    return True
  targets = targets_of(row) if check["status"] == "checked" and check["profile"] == "authorization" else []
  return bool(targets) and _scope_of(store, tenant_id, owner_id, sha256, targets) is None


def _confirmation_dto(value):
  return None if value is None else {"by": value["by"], "at": value["at"], "reason": value["reason"],
                                     "textSha256": value["text_sha256"]}


def document_state(store, tenant_id, owner_id, sha256, row=None, files=None):
  """What one file of an engagement or engagement draft reads (RM-116 calls this). The caller authorizes.

  `state` is `unchecked`, `not_checkable`, `no_warnings`, `warnings` or `confirmed`. `row` and `files`
  (`owner_row`, `owner_files`) spare a caller reading many files the same reads."""
  answer = {"state": "unchecked", "profile": None, "reason": None, "found": [], "missing": [], "targetsFound": [],
            "targetsMissing": [], "baseline": None, "checkedAt": None, "confirmation": None, "notCompared": False}
  row = owner_row(store, tenant_id, owner_id) if row is None else row
  if row is None:
    return answer
  files = owner_files(store, tenant_id, owner_id, row) if files is None else files
  check = store.get(CHECK, tenant_id, sha256, files[sha256]["kind"]) if sha256 in files else None
  if check is None:
    answer["notCompared"] = sha256 in files and files[sha256]["baseline"] is not None
    return answer
  held = store.get(SCOPE_CHECK, tenant_id, owner_id, sha256)
  outdated = check["status"] == "checked" and _outdated(owner_id, row, sha256, held)
  baseline = None if held is None or outdated else held["baseline"]
  answer.update(profile=check["profile"], reason=check["reason"], found=check["found"], missing=check["missing"],
                checkedAt=check["checked_at"] if check["status"] != "unchecked" else None,
                baseline=None if baseline is None else {
                  "matches": baseline["matches"], "addedLines": baseline["added_lines"], "sha256": baseline["sha256"],
                  "snapshotSha256": baseline["snapshot_sha256"]})
  stale = outdated
  # A file with a generated pack and no stored comparison with it must not read clean.
  not_compared = baseline is None and files[sha256]["baseline"] is not None
  if check["status"] == "checked" and check["profile"] == "authorization" and (targets := targets_of(row)):
    scope = _scope_of(store, tenant_id, owner_id, sha256, targets)
    # Checked against other targets than the owner holds now: that result says nothing.
    if scope is None:
      stale = True
    else:
      answer.update(targetsFound=scope["found_targets"], targetsMissing=scope["missing_targets"])
  confirmation = None if stale else check["confirmations"].get(owner_id)
  if confirmation is not None and confirmation["text_sha256"] is not None:
    if confirmation["text_sha256"] not in files:
      confirmation = None
  answer["notCompared"] = not_compared
  warned = bool(answer["missing"] or answer["targetsMissing"] or (baseline is not None and not baseline["matches"]))
  if confirmation is not None:
    answer.update(state="confirmed", confirmation=_confirmation_dto(confirmation))
  elif check["status"] == "not_checkable":
    answer["state"] = "not_checkable"
  elif check["status"] == "checked":
    answer["state"] = "warnings" if warned else "unchecked" if stale or not_compared else "no_warnings"
  return answer


def _new_check(tenant_id, sha256, kind):
  return {"tenant_id": tenant_id, "sha256": sha256, "document_kind": kind, "profile": None, "status": "unchecked",
          "reason": None, "found": [], "missing": [], "checked_at": _now(), "confirmations": {}}


def record_result(store, tenant_id, owner_id, sha256, kind, result, baseline=None):
  """Write what `run_check` answered for the file read as `kind`. `baseline` is the generated block the file was
  compared with."""
  held = store.get(CHECK, tenant_id, sha256, kind) or _new_check(tenant_id, sha256, kind)
  checked = result["status"] == "checked"
  reason = None if checked else result["reason"]
  # A passing failure says nothing about the bytes: an earlier result of this file stands.
  if reason in _PASSING and held["status"] != "unchecked" and held["reason"] not in _PASSING:
    return
  confirmations = dict(held["confirmations"])
  # A confirmation closes what it was read against.
  if (held["status"], held["reason"]) != (result["status"], reason):
    confirmations = {}
  previous = store.get(SCOPE_CHECK, tenant_id, owner_id, sha256)
  if checked:
    compared = None
    if baseline is not None and result.get("baseline_matches") is not None:
      compared = {"sha256": baseline["sha256"], "snapshot_sha256": baseline["snapshot_sha256"],
                  "matches": result["baseline_matches"], "added_lines": result["baseline_added_lines"]}
    # Other targets or another comparison than the owner's confirmation was read against need a new one.
    if previous is None or set(previous["found_targets"] + previous["missing_targets"]) != set(
        result["targets_found"] + result["targets_missing"]) or (
          compared is not None and compared != previous["baseline"]):
      confirmations.pop(owner_id, None)
  store.put(CHECK, tenant_id, sha256, kind, record={
    **held, "status": result["status"], "reason": reason, "profile": result.get("profile"),
    "found": result.get("found", []), "missing": result.get("missing", []), "checked_at": _now(),
    "confirmations": confirmations})
  if checked:
    store.put(SCOPE_CHECK, tenant_id, owner_id, sha256, record={
      "tenant_id": tenant_id, "engagement_id": owner_id, "sha256": sha256,
      "found_targets": result["targets_found"], "missing_targets": result["targets_missing"],
      # A later check without the generated pack at hand keeps this owner's comparison.
      "baseline": compared or (previous["baseline"] if previous else None), "checked_at": _now()})


def record_confirmation(store, tenant_id, owner_id, sha256, kind, account_id, reason, text_sha256):
  held = store.get(CHECK, tenant_id, sha256, kind) or _new_check(tenant_id, sha256, kind)
  confirmation = {"by": account_id, "at": _now(), "reason": normalize_name(reason, 500), "text_sha256": text_sha256}
  store.put(CHECK, tenant_id, sha256, kind,
            record={**held, "confirmations": {**held["confirmations"], owner_id: confirmation}})


def drop_draft_records(store, engagement_draft_id):
  for kind in (CHECK, SCOPE_CHECK):
    for ids in store.tenant_record_ids(kind, engagement_draft_id):
      store.delete(kind, *ids)


def move_draft_records(store, engagement_draft_id, tenant_id, engagement_id):
  """At activation: the draft's records become the tenant's and the engagement's. Safe to repeat. A comparison with
  a replaced generated pack is dropped, with the confirmation read against it."""
  draft = store.get("engagement_draft", engagement_draft_id)
  outdated = {sha256 for _, _, sha256 in store.tenant_record_ids(SCOPE_CHECK, engagement_draft_id)
              if draft is not None and _outdated(engagement_draft_id, draft, sha256, store.get(
                SCOPE_CHECK, engagement_draft_id, engagement_draft_id, sha256))}
  for _, sha256, kind in store.tenant_record_ids(CHECK, engagement_draft_id):
    row = store.get(CHECK, engagement_draft_id, sha256, kind)
    if row is None:
      continue
    held = store.get(CHECK, tenant_id, sha256, kind)
    confirmations = dict(held["confirmations"]) if held else {}
    mine = None if sha256 in outdated else row["confirmations"].get(engagement_draft_id)
    if held and (held["status"], held["reason"]) != (row["status"], row["reason"]):
      # The tenant's result stands (a passing failure says nothing about the bytes); the draft's confirmation was
      # read against another.
      if held["status"] == "checked" or (
          row["reason"] in _PASSING and held["status"] != "unchecked" and held["reason"] not in _PASSING):
        row, mine = held, None
      else:
        confirmations = {}
    if mine is not None:
      confirmations[engagement_id] = mine
    store.put(CHECK, tenant_id, sha256, kind, record={
      **row, "tenant_id": tenant_id, "ids": [tenant_id, sha256, kind], "confirmations": confirmations})
  for _, _, sha256 in store.tenant_record_ids(SCOPE_CHECK, engagement_draft_id):
    row = store.get(SCOPE_CHECK, engagement_draft_id, engagement_draft_id, sha256)
    if row is not None:
      store.put(SCOPE_CHECK, tenant_id, engagement_id, sha256, record={
        **row, "tenant_id": tenant_id, "engagement_id": engagement_id,
        "baseline": None if sha256 in outdated else row["baseline"],
        "ids": [tenant_id, engagement_id, sha256]})
  drop_draft_records(store, engagement_draft_id)
