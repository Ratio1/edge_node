"""RM-346: the tenant's attestation log, one page of every anchor row of one tenant, newest first.

Wire of `list_attestation_log` (docs/resources/redmesh/contracts/attestation-v2.md): names instead of numeric codes,
and never the salt, body, cid or account id. A row is only what the outbox row already holds (no R1FS read); the
engagement of a job's row comes from the tenant's checked job list the caller read. Rows outside the five public
categories (cra, phishops) and the erased markers are left out. The deployment-level certificate rows live under the
pseudo-tenant `deployment`, not under a tenant, so no tenant's log lists them.
"""
from datetime import datetime, timezone

from ..repositories import JobStateRepository
from ..tenancy.engagements import valid_engagement_id
from . import codes
from .outbox import attestation_dto

MAX_LIMIT = 100
MAX_DISPLAY = 200
_NAMES = {kind: {code: name for name, code in table.items()}
          for kind, table in (("category", codes.CATEGORY), ("event", codes.EVENT_TYPE), ("item", codes.ITEM_TYPE))}
_PUBLIC_CATEGORIES = ("agreement", "signed_report", "scan", "review", "qualification")
_PUBLIC_ITEMS = {code for name, code in codes.ITEM_TYPE.items() if code < 100}
_JOB_CATEGORIES = ("signed_report", "scan", "review")


def valid_category(value):
  return value in _PUBLIC_CATEGORIES


def _display(value):
  """The row's display fields as one short text, or None."""
  if isinstance(value, dict):
    value = ", ".join(f"{key} {item}" for key, item in sorted(value.items()) if isinstance(item, (str, int)))
  return value[:MAX_DISPLAY] if isinstance(value, str) and value else None


def _owner_engagement(event_key):
  """The engagement an agreement file's key names (`<owner>:<document>:<event>:1`), else None."""
  owner = event_key.split(":", 1)[0]
  return owner if valid_engagement_id(owner) else None


def _public_row(event_key, row, rows, jobs):
  """The wire row of one outbox row, or None when the row is not shown."""
  category, event = _NAMES["category"].get(row.get("category")), _NAMES["event"].get(row.get("event_type"))
  item, dto, created = row.get("item_type"), attestation_dto(rows, event_key), row.get("created_at")
  subject = row.get("subject_id")
  if (category not in _PUBLIC_CATEGORIES or event is None or item not in _PUBLIC_ITEMS or dto is None
      or not isinstance(subject, str) or not subject or type(created) is not int):
    return None
  engagement = None
  if category == "agreement":
    engagement = subject if _NAMES["item"][item] == "engagement" else _owner_engagement(event_key)
  elif category in _JOB_CATEGORIES:
    binding = (jobs.get(subject) or {}).get("execution_binding")
    engagement = binding.get("engagement_id") if isinstance(binding, dict) else None
  display = _display(row.get("display"))
  return {"eventKey": event_key, "category": category, "kind": event, "itemType": _NAMES["item"][item],
          "subjectId": subject, **({"engagementId": engagement} if valid_engagement_id(engagement) else {}),
          **({"jobId": subject} if category in _JOB_CATEGORIES else {}),
          **({"display": display} if display else {}), **dto,
          "createdAt": datetime.fromtimestamp(created, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def attestation_log(owner, tenant_id, jobs, *, offset, limit, engagement_id=None, category=None):
  """`{rows, total, offset, limit}`: the matching rows of the tenant's outbox, newest first, one page of them."""
  rows = JobStateRepository(owner).list_attest(tenant_id)
  shown = [public for key, row in rows.items() if isinstance(row, dict) and isinstance(key, str)
           for public in (_public_row(key, row, rows, jobs),)
           if public is not None and (category is None or public["category"] == category)
           and (engagement_id is None or public.get("engagementId") == engagement_id)]
  shown.sort(key=lambda public: public["eventKey"])
  shown.sort(key=lambda public: public["createdAt"], reverse=True)
  return {"rows": shown[offset:offset + limit], "total": len(shown), "offset": offset, "limit": limit}
