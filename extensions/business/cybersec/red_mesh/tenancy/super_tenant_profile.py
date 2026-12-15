"""RM-110 phase 1: the super-tenant profile, the provider party of every generated pack.

One record per deployment (kind `super_tenant_profile`, `ids = ["deployment"]`): the provider block
of outline 01 C1/C6/C9, 03 A3 and 04 D3. Vocabulary, formats, the stored-record validator and the
DTO; no storage I/O (contract: `onboarding-drafts.md` §Super-tenant profile). Every field may be
empty here; generation (Navigator) refuses `profile_required` on the ones a pack needs.
"""
from .drafts import LEGAL_FORMATS, LEGAL_MAX, DraftInvalid, nonempty_text, text

RECORD_ID = "deployment"
FIELDS = ("legal_name", "registration_id", "vat_id", "address", "signer_name", "signer_role", "contact_email",
          "contact_phone")
DTO_FIELDS = (*FIELDS, "updated_by", "updated_at")
# RM-132: the deployment permission flags the profile read reports, with their defaults. The
# values come from `services.config.get_super_tenant_permissions` through the service's reader.
# Kept in step with `services.config.DEFAULT_SUPER_TENANT_PERMISSIONS` and the plugin `_CONFIG`
# block (the config layer cannot import tenancy); a new key lands in all three (and the Navigator's).
PERMISSIONS = {"edit_company_details": True, "edit_branding": False}


def empty_profile():
  """What a deployment without a stored row answers: every field empty, never written."""
  return {**{key: "" for key in FIELDS}, "updated_by": None, "updated_at": None}


def apply_changes(row, changes):
  """The row with the partial `changes` applied (`update_super_tenant_profile`) and the keys whose
  value changed. Formats are checked (RM-132: the contact fields' too), emptiness is allowed; an
  unknown key is refused."""
  if not isinstance(changes, dict) or any(key not in FIELDS for key in changes):
    raise DraftInvalid()
  changed = {key: LEGAL_FORMATS[key](value) if key in LEGAL_FORMATS else text(value, LEGAL_MAX)
             for key, value in changes.items()}
  return {**row, **changed}, sorted(key for key, value in changed.items() if row[key] != value)


def profile_dto(row):
  return {key: row[key] for key in DTO_FIELDS}


def provider_dto(row):
  """The provider block every active account reads for its reports: the eight fields only, never
  the attribution (`updated_by`, `updated_at`) or the deployment's permission flags."""
  return {key: row[key] for key in FIELDS}


def _same(value):
  try:
    return text(value, LEGAL_MAX) == value
  except DraftInvalid:
    return False


def validate_super_tenant_profile(row, ids):
  """Refuse a stored profile the operations could not have written. Unknown fields are kept."""
  if (list(ids) != [RECORD_ID] or any(not _same(row.get(key)) for key in FIELDS)
      or not all(nonempty_text(row.get(key)) for key in ("updated_by", "updated_at"))):
    raise ValueError("Invalid super-tenant profile record")
  return row
