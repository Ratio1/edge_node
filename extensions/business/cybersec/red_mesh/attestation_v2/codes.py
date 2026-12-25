"""Code tables of docs/resources/redmesh/contracts/attestation-v2.md section 4.
A code is never reused or renumbered; 0 is invalid and never sent.
Retired, never reuse: category 4 (review), event type 10 (verdict), item types 12 (approved) and 13 (rejected)."""

CATEGORY = {
  "agreement": 1, "signed_report": 2, "scan": 3, "qualification": 5,
  "cra": 100, "phishops": 101,
}
EVENT_TYPE = {
  "activated": 1, "uploaded": 2, "revoked": 3, "suspended": 4, "resumed": 5,
  "withdrawn": 6, "launched": 7, "stopped": 8, "completed": 9,
}
ITEM_TYPE = {
  "contract": 1, "engagement": 2, "framework_agreement": 3, "data_handling_schedule": 4,
  "contract_amendment": 5, "third_party_consent": 6, "other": 7, "assessment_report": 8,
  "blackbox": 9, "greybox": 10, "qualification_certificate": 11,
  "cra_report": 100, "phishops_report": 101, "cra_scan": 102, "phishops_scan": 103,
}


def resolve(table, value):
  """A table name or its numeric code to the code; anything else raises ValueError."""
  code = table.get(value) if isinstance(value, str) else value
  if isinstance(code, bool) or code not in table.values():
    raise ValueError(f"Unknown attestation code: {value!r}")
  return code
