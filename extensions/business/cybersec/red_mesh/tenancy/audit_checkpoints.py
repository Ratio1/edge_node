"""RM-291 phase 2: the `audit_checkpoint` record.

One row per `(chain_id, seq_to)`: a checkpoint of the deployment audit chain and the state of its anchor on the
RedMesh registry (contract multi-tenant-workspaces.md §Audit anchoring). The states are the RM-105 anchor states.
The row never rewrites an audit entry; it holds hashes and chain facts only.

The rows live in their own CStore hkey (`cstore_administration._location`), apart from the tenancy rows: a
checkpoint is cut for every 100 entries and never pruned, so a count that grows with the audit volume must not
share the enumeration limit of the tenant, engagement and anchor rows.
"""
from .engagement_anchors import _HEX32, _instant, validate_anchor_state

AUDIT_CHECKPOINT_KIND = "audit_checkpoint"
AUDIT_CHECKPOINT_FUNCTION = "anchorAuditCheckpoint"
# A protocol ceiling, not the cadence: a stored row up to this long is valid whatever `AUDIT_CHECKPOINT_ENTRIES` is now,
# so changing the cadence never invalidates a row (and its coverage). The setting itself may not exceed it.
MAX_CHECKPOINT_RANGE = 1000


def checkpoint_ids(chain_id, seq_to):
  """The storage ids of a checkpoint: the sequence zero-padded as the audit store pads it, so keys sort."""
  return chain_id, f"{seq_to:012d}"


def validate_audit_checkpoint(row, ids, namespace):
  """Refuse a stored checkpoint that the cutter and the sweep could not have written. The chain is this deployment's
  (`namespace`), and its hash is the one of that chain id: a row that names another commitment is never signed. A
  range longer than `MAX_CHECKPOINT_RANGE` is refused: the cutter never cuts one."""
  from ..services.redmesh_registry import audit_chain_id_hash  # not at load: the services package imports this adapter
  if (len(ids) != 2 or not isinstance(row.get("chain_id"), str) or row["chain_id"] != ids[0] or row["chain_id"] != namespace
      or type(row.get("seq_from")) is not int or type(row.get("seq_to")) is not int
      or not 1 <= row["seq_from"] <= row["seq_to"] or ids[1] != f"{row['seq_to']:012d}"
      or row["seq_to"] - row["seq_from"] + 1 > MAX_CHECKPOINT_RANGE
      or row.get("function") != AUDIT_CHECKPOINT_FUNCTION
      or not isinstance(row.get("chain_id_hash"), str) or not _HEX32.fullmatch(row["chain_id_hash"])
      or row["chain_id_hash"] != audit_chain_id_hash(row["chain_id"]).hex()
      or not isinstance(row.get("root_hash"), str) or not _HEX32.fullmatch(row["root_hash"])
      or type(row.get("chain_id_evm")) is not int
      or not _instant(row.get("cut_at"))
      or type(row.get("boundary")) is not int or row["boundary"] < 0):
    raise ValueError("Invalid audit checkpoint")
  validate_anchor_state(row, "Invalid audit checkpoint")


def checkpoint_anchor(row):
  """The `anchor` block a listed audit entry carries: the checkpoint that covers it and its state. `chain_id_evm` is
  the EVM chain the checkpoint was anchored on, so a client builds an explorer link only from a chain id it knows."""
  return {"seq_from": row["seq_from"], "seq_to": row["seq_to"], "status": row["status"],
          **({"tx_hash": row["tx_hash"]} if "tx_hash" in row else {}),
          "network": row["network"], "chain_id_evm": row["chain_id_evm"],
          **({"block": row["block"]} if "block" in row else {}),
          **({"verified_at": row["verified_at"]} if "verified_at" in row else {}),
          **({"reason": row["reason"]} if "reason" in row else {})}


def entry_anchor(seq, rows):
  """The `anchor` of the entry at `seq`: the first checkpoint (`rows` in `seq_to` order) whose `seq_to` is at or above
  it, or None, which reads "not yet anchored"."""
  row = next((row for row in rows if row["seq_to"] >= seq), None)
  return None if row is None else checkpoint_anchor(row)
