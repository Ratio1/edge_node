"""RM-346: the tenant's attestation log, one page of every anchor row of one tenant, newest first.

Wire of `list_attestation_log` (docs/resources/redmesh/contracts/attestation-v2.md): names instead of numeric codes,
and never the salt, body, cid or account id. A row is only what the outbox row already holds (no R1FS read); the
engagement of a job's row comes from the tenant's checked job list the caller read. A row that names a file is checked
against the file its item holds now (the caller's `files`), as every other anchor read is. Rows outside the four
public categories (cra, phishops) and the erased markers are left out; an owed agreement event is listed `pending`.
The deployment-level certificate rows live under the pseudo-tenant `deployment`, not under a tenant, so no tenant's log
lists them.
"""
from datetime import datetime, timezone

from ..repositories import JobStateRepository
from ..tenancy.engagements import valid_engagement_id
from . import codes
from .body import ANCHORED_LATER, _utc
from .outbox import ANCHORED, attestation_dto, owed_event, row_file_sha256
from .scan_events import stop_view

MAX_LIMIT = 100
PENDING = "pending"  # an event recorded whose anchor row is not written yet: no hash, no tx hash
# the display keys each event shows, by (category, kind): what Navigator renders (`parseDisplay`), nothing else
_DISPLAY_KEYS = {("signed_report", "uploaded"): ("pass", "revision"), ("scan", "stopped"): ("pass", "stopType"),
                 ("scan", "completed"): ("pass",)}
_DISPLAY_ENUMS = {"stopType": ("SOFT", "HARD", "UNKNOWN")}
_NAMES = {kind: {code: name for name, code in table.items()}
          for kind, table in (("category", codes.CATEGORY), ("event", codes.EVENT_TYPE), ("item", codes.ITEM_TYPE))}
_PUBLIC_CATEGORIES = ("agreement", "signed_report", "scan", "qualification")
_PUBLIC_ITEMS = {code for name, code in codes.ITEM_TYPE.items() if code < 100}
_JOB_CATEGORIES = ("signed_report", "scan")


def valid_category(value):
  return value in _PUBLIC_CATEGORIES


def _display(value, category, kind):
  """The row's known display fields as a flat object (whole numbers, or one of the enum names), or None."""
  if not isinstance(value, dict):
    return None
  shown = {key: value[key] for key in _DISPLAY_KEYS.get((category, kind), ())
           if (value.get(key) in _DISPLAY_ENUMS[key] if key in _DISPLAY_ENUMS
               else type(value.get(key)) is int and value[key] >= 0)}
  return shown or None


def _iso(stamp):
  return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _owner_engagement(event_key):
  """The engagement an agreement file's key names (`<owner>:<document>:<event>:1`), else None."""
  owner = event_key.split(":", 1)[0]
  return owner if valid_engagement_id(owner) else None


def _public_row(owner, event_key, row, rows, jobs, files):
  """The wire row of one outbox row, or None when the row is not shown. `files` (`{event key: sha256}`) checks the
  anchor against the file its item holds now (`attestation_dto`). An attached owed agreement event (recorded, its anchor
  row not written yet) is listed `pending` from its own facts; its row replaces it in the same field, so one row each."""
  owed = owed_event(row)
  if owed is not None:
    row = {"category": codes.CATEGORY["agreement"], "event_type": codes.EVENT_TYPE.get(owed.get("event_type")),
           "item_type": codes.ITEM_TYPE.get(owed.get("item_type")), "subject_id": owed.get("subject_id"),
           "created_at": row.get("created_at"),
           "stored_at": int(_utc(owed["stored_at"]).timestamp()) if owed.get("stored_at") else row.get("created_at")}
    dto = {"status": PENDING}
  else:
    dto = attestation_dto(rows, event_key, files.get(event_key), owner)
    file_sha256 = row_file_sha256(row)
    if dto is not None and file_sha256 and file_sha256 == row.get("hash"):  # a file row attested by the file hash
      dto = {**dto, "fileSha256": file_sha256, **({"fileAlreadyAttested": True} if row.get("duplicate") else {})}
  category, event = _NAMES["category"].get(row.get("category")), _NAMES["event"].get(row.get("event_type"))
  item, created = row.get("item_type"), row.get("created_at")
  subject = row.get("subject_id")
  if (category not in _PUBLIC_CATEGORIES or event is None or item not in _PUBLIC_ITEMS or dto is None
      or not isinstance(subject, str) or not subject or type(created) is not int):
    return None
  # a signed report's subject is its report id `<job>:<pass>:<revision>` (contract §5); scan rows name the job
  job_id = subject.rsplit(":", 2)[0] if category == "signed_report" else subject
  engagement = None
  if category == "agreement":
    engagement = subject if _NAMES["item"][item] == "engagement" else _owner_engagement(event_key)
  elif category in _JOB_CATEGORIES:
    binding = (jobs.get(job_id) or {}).get("execution_binding")
    engagement = binding.get("engagement_id") if isinstance(binding, dict) else None
  shown_display = row.get("display")
  if (category, event) == ("scan", "stopped"):
    stop = stop_view(subject, event_key)  # the key's allowlisted parts only; a key in another shape is not shown
    if stop is None:
      return None
    shown_display = {"stopType": stop["stopType"], "pass": stop["pass"]}
  display = _display(shown_display, category, event)
  # RM-368: when the item was stored and when the chain attested it; a row written before these fields has neither
  dates = {"storedAt": row.get("stored_at"), "anchoredAt": row.get("anchored_at") if dto["status"] == ANCHORED else None}
  return {"eventKey": event_key, "category": category, "kind": event, "itemType": _NAMES["item"][item],
          "subjectId": subject, **({"engagementId": engagement} if valid_engagement_id(engagement) else {}),
          **({"jobId": job_id} if category in _JOB_CATEGORIES else {}),
          **({"display": display} if display else {}), **dto,
          "createdAt": _iso(created), **{name: _iso(stamp) for name, stamp in dates.items() if type(stamp) is int},
          **({"anchoredLater": True} if row.get(ANCHORED_LATER) is True else {})}


def attestation_log(owner, tenant_id, jobs, *, offset, limit, engagement_id=None, category=None, files=None):
  """`{rows, total, offset, limit}`: the matching rows of the tenant's outbox, newest first, one page of them.
  `files()` answers `{event key: sha256}`, the file each item holds now; called only when a row names a file, and
  an anchor built from another file is listed as `mismatch`."""
  rows = JobStateRepository(owner).list_attest(tenant_id)
  named = files is not None and any(isinstance(row, dict) and row.get("content_sha256")
                                    and _NAMES["category"].get(row.get("category")) in _PUBLIC_CATEGORIES
                                    for row in rows.values())
  held = files() if named else {}
  shown = [public for key, row in rows.items() if isinstance(row, dict) and isinstance(key, str)
           for public in (_public_row(owner, key, row, rows, jobs, held),)
           if public is not None and (category is None or public["category"] == category)
           and (engagement_id is None or public.get("engagementId") == engagement_id)]
  shown.sort(key=lambda public: public["eventKey"])
  shown.sort(key=lambda public: public["createdAt"], reverse=True)
  return {"rows": shown[offset:offset + limit], "total": len(shown), "offset": offset, "limit": limit}
