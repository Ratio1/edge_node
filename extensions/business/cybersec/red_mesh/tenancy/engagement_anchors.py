"""RM-105 phase 2: the engagement anchor records (`engagement_anchor`, `engagement_revoke_anchor`).

One row per `(tenant_id, engagement_id)` and kind. No row means `pending`. The row never rewrites the
engagement row (contracts/engagements.md): a revoke and an anchor write different keys, so a last-writer-wins
write cannot undo one with the other. Only hashes and chain facts live here; the salt of the engagement id
hash stays on the node and is never in a DTO.
"""
import re
from datetime import datetime, timezone

from .identity import canonical_account_id

ANCHOR_KINDS = ("engagement_anchor", "engagement_revoke_anchor")
ANCHOR_FUNCTIONS = {"engagement_anchor": "anchorEngagement", "engagement_revoke_anchor": "revokeEngagement"}
# `pending` as a row: the salt is stored before the first broadcast (registry README); no row also reads `pending`.
ANCHOR_STATES = ("pending", "submitted", "verified", "failed", "mismatched")
RESUBMITTABLE_STATES = ("failed", "mismatched")

_HEX32 = re.compile(r"[a-f0-9]{64}")
TX_HASH = re.compile(r"0x[a-f0-9]{64}")
_ADDRESS = re.compile(r"0x[a-fA-F0-9]{40}")
_TIME_KEYS = ("submitted_at", "verified_at", "checked_at", "resubmit_requested_at")


def _instant(value):
  try:
    return isinstance(value, str) and datetime.fromisoformat(value).tzinfo == timezone.utc
  except ValueError:
    return False


def validate_engagement_anchor(row, ids):
  """Refuse a stored anchor that the sweep and the resubmit operation could not have written."""
  if (len(ids) != 2 or row.get("tenant_id") != ids[0] or row.get("engagement_id") != ids[1]
      or row.get("function") != ANCHOR_FUNCTIONS.get(row.get("kind"))
      or not isinstance(row.get("engagement_hash"), str) or not _HEX32.fullmatch(row["engagement_hash"])
      or not isinstance(row.get("salt"), str) or not _HEX32.fullmatch(row["salt"])
      or type(row.get("chain_id")) is not int):
    raise ValueError("Invalid engagement anchor")
  validate_anchor_state(row, "Invalid engagement anchor")


def validate_anchor_state(row, message):
  """The chain facts and the state machine every anchor record shares (RM-105 engagement anchors and the RM-291
  audit checkpoints): status, network, registry, attester, attempts, times, transaction, reason, resubmit flag."""
  if (row.get("status") not in ANCHOR_STATES
      or not isinstance(row.get("network"), str) or not row["network"]
      or not isinstance(row.get("registry"), str) or not _ADDRESS.fullmatch(row["registry"])
      or not isinstance(row.get("attester"), str) or not _ADDRESS.fullmatch(row["attester"])
      or type(row.get("attempts")) is not int or row["attempts"] < 0
      or not all(key not in row or _instant(row[key]) for key in _TIME_KEYS)
      or not ("tx_hash" not in row or (isinstance(row["tx_hash"], str) and TX_HASH.fullmatch(row["tx_hash"])))
      or not ("nonce" not in row or (type(row["nonce"]) is int and row["nonce"] >= 0))
      or not ("block" not in row or (type(row["block"]) is int and row["block"] >= 0))
      or not ("final" not in row or type(row["final"]) is bool)  # RM-308: a flag, never text; the sweep writes it True, with the `block_hash` it was final at
      or not ("block_hash" not in row or (isinstance(row["block_hash"], str) and _HEX32.fullmatch(row["block_hash"])))
      or not ("reason" not in row or (isinstance(row["reason"], str) and len(row["reason"]) <= 200))
      or ("resubmit_requested_by" in row) != ("resubmit_requested_at" in row)):
    raise ValueError(message)
  status = row["status"]
  # A pending row has no transaction; a submitted one has the transaction it waits on; a verified one was read
  # back from a block. A set resubmit flag names who set it.
  if (status == "pending" and "tx_hash" in row) or (status in ("submitted", "verified") and "tx_hash" not in row):
    raise ValueError(message)
  if status == "submitted" and "submitted_at" not in row:
    raise ValueError(message)
  if status in ("submitted", "verified") and row["attempts"] < 1:
    raise ValueError(message)
  if status == "verified" and not ("block" in row and "verified_at" in row):
    raise ValueError(message)
  if status in ("failed", "mismatched") and "reason" not in row:
    raise ValueError(message)
  if "resubmit_requested_at" in row and (
      status not in RESUBMITTABLE_STATES
      or not isinstance(row["resubmit_requested_by"], str)
      or canonical_account_id(row["resubmit_requested_by"]) != row["resubmit_requested_by"]):
    raise ValueError(message)


def anchor_view(row):
  """The DTO block of one anchor row (`None` row is `pending`). The salt, attester and chain id stay off it."""
  if row is None:
    return {"status": "pending"}
  return {"status": row["status"],
          **({"txHash": row["tx_hash"]} if "tx_hash" in row else {}),
          "network": row["network"],
          **({"verifiedAt": row["verified_at"]} if "verified_at" in row else {}),
          **({"reason": row["reason"]} if "reason" in row else {})}
