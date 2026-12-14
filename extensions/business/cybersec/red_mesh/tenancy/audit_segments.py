"""RM-291 phase 5: audit segments, the compacted ranges of the deployment audit chain.

A segment is one R1FS document holding the stored entries `seq_from..seq_to` unchanged and in seq order. CStore keeps
one segment record per segment, in its own hkey, keyed by `seq_to` zero-padded as the chain pads seqs. The record
holds the CID, the hash that links the segment to the entry before it (`prev_hash`) and its last entry's hash, the
`occurred_at` of its first entry (the cutter's time grid starts at entry 1), the key of the last checkpoint it ends
on, the checkpoint rows it covers, folded in, and the id and version of the key that encrypts the document (never the
key; a read with another key reads the segment `unavailable`), and the address of the node that uploaded the document (absent from a record written before RM-291 final repair) (contract multi-tenant-workspaces.md §Audit, Storage).

Pure: the stores read the hkey and hand its fields to `parse_records`.
"""
import json
import re

from .audit import validate_entry
from .audit_checkpoints import validate_audit_checkpoint
from .ports import AuditStoreError

SEGMENT_FORMAT = "redmesh.audit-segment"
SEGMENT_VERSION = 1
# A code constant, never a per-node setting: every node must cut the same segments, or two nodes would publish
# overlapping ranges under different end keys. A segment is whole checkpoint ranges, at least this many entries (5 x 100).
SEGMENT_ENTRIES = 500
# Nothing derived from a record (entry removal, checkpoint-row fold, tenant-index pointers) happens until the record has
# settled: it has read back identical in sweeps at least this far apart. CStore replicas converge late and it has no
# compare-and-set, so a competing record or a late write shows up inside this window or not at all.
SEGMENT_SETTLE_SECONDS = 24 * 3600
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_FIELD = re.compile(r"[0-9]{12}\Z")
_KEYS = frozenset({"chain_id", "seq_from", "seq_to", "cid", "prev_hash", "last_entry_hash", "first_occurred_at",
                   "checkpoint_key", "checkpoints", "compacted_at", "key_id", "key_version"})
# Optional: a record written before RM-291 final repair names no uploader; it stays valid, and cleanup removes nothing for it.
_OPTIONAL_KEYS = frozenset({"uploader"})


def segment_hkey(namespace):
  """The segment records' own hkey, apart from the chain and from the tenancy rows, named as the checkpoint hkey is
  (`cstore_administration._location`): both stores read it, and the administration store knows no instance id."""
  return json.dumps(["redmesh", "audit-segments", 1, namespace], separators=(",", ":"))


def same(first, second):
  """Type-strict equality of two stored values (a record, a checkpoint row, a document): equal serializations, so `10` and
  `10.0`, or `1` and `True`, differ, which Python `==` would not tell apart. A value that cannot be serialized is never equal."""
  try:
    return (json.dumps(first, sort_keys=True, separators=(",", ":"), allow_nan=False)
            == json.dumps(second, sort_keys=True, separators=(",", ":"), allow_nan=False))
  except (TypeError, ValueError, RecursionError):
    return False


# The fields of a live checkpoint row that must equal the copy a segment record folded in before the row is dropped: its
# range, root, chain and anchor identity, status and receipt. The rest is bookkeeping the anchor sweep rewrites on a
# healthy row (`checked_at` at every re-read, an `event_pending` reason), so a difference there is no conflict.
FOLDED_CHECKPOINT_FIELDS = ("chain_id", "chain_id_hash", "chain_id_evm", "function", "seq_from", "seq_to", "boundary", "cut_at",
                            "root_hash", "status", "network", "registry", "attester", "tx_hash", "block")


def same_folded_checkpoint(live, folded):
  """Whether a live checkpoint row is still the folded copy: `same` over `FOLDED_CHECKPOINT_FIELDS` only."""
  return same(*({key: row[key] for key in FOLDED_CHECKPOINT_FIELDS if key in row} for row in (live, folded)))


def segment_field(seq_to):
  return f"{seq_to:012d}"


def validate_record(record, namespace, field):
  """Refuse a stored segment record that the compactor could not have written; ValueError. The folded checkpoint rows
  are the rows of the checkpoint store: valid, `verified`, contiguous from `seq_from` and ending on `seq_to`."""
  if (not isinstance(record, dict) or record.keys() - _OPTIONAL_KEYS != _KEYS or record["chain_id"] != namespace
      or type(record["seq_from"]) is not int or type(record["seq_to"]) is not int
      or not 1 <= record["seq_from"] <= record["seq_to"] or field != segment_field(record["seq_to"])
      or not isinstance(record["cid"], str) or not record["cid"]
      or not (record["prev_hash"] is None and record["seq_from"] == 1 or isinstance(record["prev_hash"], str) and _HEX.fullmatch(record["prev_hash"]))
      or not isinstance(record["last_entry_hash"], str) or not _HEX.fullmatch(record["last_entry_hash"])
      or type(record["first_occurred_at"]) is not int or record["first_occurred_at"] < 0
      or record["checkpoint_key"] != field or not isinstance(record["compacted_at"], str)
      or not isinstance(record["key_id"], str) or not record["key_id"]
      or not isinstance(record["key_version"], str) or not record["key_version"]
      or "uploader" in record and (not isinstance(record["uploader"], str) or not record["uploader"])
      or not isinstance(record["checkpoints"], list) or not record["checkpoints"]):
    raise ValueError("Invalid audit segment record")
  expected = record["seq_from"]
  for row in record["checkpoints"]:
    if (not isinstance(row, dict) or type(row.get("seq_from")) is not int or row["seq_from"] != expected
        or type(row.get("seq_to")) is not int):
      raise ValueError("Invalid audit segment record")
    validate_audit_checkpoint(row, (namespace, f"{row['seq_to']:012d}"), namespace)
    if row["status"] != "verified":
      raise ValueError("Invalid audit segment record")
    expected = row["seq_to"] + 1
  if expected != record["seq_to"] + 1 or record["checkpoints"][-1]["root_hash"] != record["last_entry_hash"]:
    raise ValueError("Invalid audit segment record")


def fields_of(raw):
  """The `seq_to` of every segment record in `raw` (`{field: value}` of the hkey), sorted; a tombstone is none."""
  return sorted(int(field) for field, value in raw.items() if value is not None and isinstance(field, str) and _FIELD.fullmatch(field))


def parse_records(raw, namespace, start=1):
  """`(records, invalid)`: the validated segment records of `raw` in seq order, and the fields that do not validate."""
  records, invalid = [], []
  expected = start  # the chain's first slot (a caller that holds the records before `start` passes where they end): a leading gap makes every later range invalid (it is removed from nothing)
  for seq_to in fields_of(raw):
    field = segment_field(seq_to)
    try:
      record = raw[field]
      record = json.loads(record) if isinstance(record, (str, bytes, bytearray)) else record
      validate_record(record, namespace, field)
      if record["seq_from"] != expected:
        raise ValueError("Audit segments are not contiguous")
      records.append(record)
      expected = record["seq_to"] + 1
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
      invalid.append(field)
  return records, invalid


def document(namespace, seq_from, seq_to, entries):
  return {"format": SEGMENT_FORMAT, "version": SEGMENT_VERSION, "chain_id": namespace,
          "seq_from": seq_from, "seq_to": seq_to, "entries": entries}


def matches(doc, record):
  """Whether a document read from R1FS is the segment its record names: its header, one entry per seq, each entry
  valid and in its slot, the links unbroken from the record's `prev_hash`, and the last entry the record's hash."""
  try:
    if (not isinstance(doc, dict) or doc.keys() != {"format", "version", "chain_id", "seq_from", "seq_to", "entries"}
        or doc["format"] != SEGMENT_FORMAT or type(doc["version"]) is not int or doc["version"] != SEGMENT_VERSION
        or doc["chain_id"] != record["chain_id"]
        or type(doc["seq_from"]) is not int or doc["seq_from"] != record["seq_from"]
        or type(doc["seq_to"]) is not int or doc["seq_to"] != record["seq_to"]
        or not isinstance(doc["entries"], list) or len(doc["entries"]) != record["seq_to"] - record["seq_from"] + 1):
      return False
    prev = record["prev_hash"]
    for offset, entry in enumerate(doc["entries"]):
      validate_entry(entry, record["chain_id"])
      if entry["seq"] != record["seq_from"] + offset or entry["prev_hash"] != prev:
        return False
      prev = entry["entry_hash"]
    return prev == record["last_entry_hash"]
  except (AuditStoreError, KeyError, TypeError, AttributeError, ValueError, RecursionError):
    return False
