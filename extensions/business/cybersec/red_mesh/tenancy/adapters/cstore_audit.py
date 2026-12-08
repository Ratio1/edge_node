"""One deployment audit chain in CStore; indexes are derived from immutable entries."""
import hashlib
import json

from ..audit import AUDIT_LOCK, canonical, entry_hash, new_body, validate_body, validate_entry
from ..ports import AuditRequestConflict, AuditStoreError


class AuditReadUnavailable(AuditStoreError):
  """CStore could not be read. Raised only by the read wrapper: any other `AuditStoreError` on a value that was read is
  a validation failure."""


class CstoreAuditStore:
  PAGE_SCAN = 1000  # candidate entries one page reads, matching or not (above the 500 page limit)

  def __init__(self, owner, namespace):
    if (not isinstance(namespace, str) or not namespace.strip()
        or not isinstance(getattr(owner, "cfg_instance_id", None), str)
        or not owner.cfg_instance_id):
      raise AuditStoreError("Audit namespace unavailable")
    self.owner = owner
    self.namespace = namespace
    self.last_append_replayed = False
    self.chain_key = f"{owner.cfg_instance_id}:audit:{namespace}"
    self.request_key = f"{owner.cfg_instance_id}:audit-req:{namespace}"
    self.quarantine_key = f"{owner.cfg_instance_id}:audit-quarantine:{namespace}"

  def _tenant_key(self, tenant_id):
    return f"{self.owner.cfg_instance_id}:audit-idx:{self.namespace}:{tenant_id}"

  def _get(self, hkey, key):
    try:
      value = self.owner.chainstore_hget(hkey=hkey, key=key)
    except Exception as exc:
      raise AuditReadUnavailable("Audit read unavailable") from exc  # only the CStore call itself
    try:
      return json.loads(value) if isinstance(value, (str, bytes)) else value
    except Exception as exc:
      raise AuditStoreError("Audit read unavailable") from exc  # it read, and the value does not decode

  def _put(self, hkey, key, value):
    try:
      written = self.owner.chainstore_hset(hkey=hkey, key=key, value=value)
      if written is not True or self._get(hkey, key) != value:
        raise AuditStoreError("Audit write not verified")
    except AuditStoreError:
      raise
    except Exception as exc:
      raise AuditStoreError("Audit write unavailable") from exc

  def _entry(self, seq):
    value = self._get(self.chain_key, f"{seq:012d}")
    if value is not None:
      validate_entry(value, self.namespace)
      if value["seq"] != seq:
        raise AuditStoreError("Audit sequence mismatch")
    return value

  def _head(self):
    return self.validate_head(self._get(self.chain_key, "head"))

  def validate_head(self, value):
    """RM-291: the check `head()` applies, on a head pointer already read (`raw_head()`): `(seq, entry_hash)`, or
    `(0, None)` for none; raises AuditStoreError when it does not validate."""
    if value is None:
      return 0, None
    if (not isinstance(value, dict) or value.keys() != {"seq", "entry_hash"}
        or type(value["seq"]) is not int or value["seq"] < 1
        or not isinstance(value["entry_hash"], str)):
      raise AuditStoreError("Invalid audit head")
    linked = self._entry(value["seq"])
    if linked is None or linked["entry_hash"] != value["entry_hash"]:
      raise AuditStoreError("Audit head mismatch")
    if value["seq"] > 1:
      predecessor = self._entry(value["seq"] - 1)
      if predecessor is None or linked["prev_hash"] != predecessor["entry_hash"]:
        raise AuditStoreError("Audit head link mismatch")
    return value["seq"], value["entry_hash"]

  def head(self):
    """RM-291: `(seq, entry_hash)` of the committed head, `(0, None)` for an empty chain. Reads only: no lock and no
    recovery, so the checkpoint cutter never holds up an append."""
    return self._head()

  def entry(self, seq):
    """RM-291: the validated entry at `seq`, or None; an entry that fails its own hash check raises."""
    return self._entry(seq)

  def _stored(self, hkey, key):
    """The value as CStore holds it. A string that does not decode (bad JSON, nesting too deep) comes back as that
    string, for the verifier to name; only a failing read of CStore raises."""
    try:
      value = self.owner.chainstore_hget(hkey=hkey, key=key)
    except Exception as exc:
      raise AuditStoreError("Audit read unavailable") from exc
    if isinstance(value, (str, bytes)):
      try:
        return json.loads(value)
      except (ValueError, RecursionError):
        return value
    return value

  def raw_head(self):
    """RM-291: the head pointer exactly as CStore holds it, with no check of the entry it names; None when there is
    none. The verifier judges its shape and walks the chain itself, so a damaged head is named, not an error."""
    return self._stored(self.chain_key, "head")

  def raw_entry(self, seq):
    """RM-291: the stored entry at `seq` exactly as CStore holds it, without validation, for the verifier, which
    must see a tampered or undecodable entry instead of an error; None when the slot is empty."""
    return self._stored(self.chain_key, f"{seq:012d}")

  def _indexes(self, value):
    seq = value["seq"]
    if value["tenant_id"] is not None:
      self._put_index(self._tenant_key(value["tenant_id"]), f"{seq:012d}", seq)
    self._put_index(self.request_key, value["request_id"], seq)
    if self._matches_failure(value, seq - 1):
      self._put_index(self.request_key, f"ref:{value['ref_seq']}", seq)

  @staticmethod
  def _is_failure(value):
    return value["outcome"] == "failed" and value["action"].endswith("_failed")

  def _matches_failure(self, child, committed):
    reference = child.get("ref_seq")
    if not self._is_failure(child) or reference is None or reference > committed:
      return False
    parent = self._entry(reference)
    if (parent is None or child["action"] != parent["action"] + "_failed"
        or child["tenant_id"] != parent["tenant_id"]):
      return False
    if child["actor"]["source"] == "console":
      # A Navigator failure follows only its own write-ahead decision (RM-115 phase 4): marked, allowed,
      # same object. Other emitters' links keep the older rule.
      # The signature rides on the decision, so a failure is also the same actor's (RM-292 phase 4b).
      return (parent.get("decision") is True and parent["outcome"] == "allowed" and child["object"] == parent["object"]
              and child["actor"]["account_id"] == parent["actor"]["account_id"])
    return True

  def failed_request(self, request_id, action, tenant_id):
    """Check linked failure evidence after recovering interrupted indexes."""
    with AUDIT_LOCK:
      latest, _ = self._recover_head()
      parent = self._request_entry(request_id, latest)
      return (parent is not None and parent["action"] == action and parent["tenant_id"] == tenant_id
              and self._indexed_failure(parent["seq"], self._get(self.request_key, f"ref:{parent['seq']}"), latest))

  def _request_entry(self, request_id, latest):
    indexed = self._get(self.request_key, request_id)
    if indexed is None:
      return None
    if type(indexed) is not int or not 1 <= indexed <= latest:
      raise AuditStoreError("Invalid audit request index")
    parent = self._entry(indexed)
    if parent is None or parent["request_id"] != request_id:
      raise AuditStoreError("Audit request index mismatch")
    return parent

  def _matching_request(self, body, latest):
    existing = self._request_entry(body["request_id"], latest)
    if existing is not None:
      seq = existing["seq"]
      comparable = ("tenant_id", "actor", "action", "object", "payload_hash")
      if any(existing[key] != body[key] for key in comparable) or self._indexed_failure(
          seq, self._get(self.request_key, f"ref:{seq}"), latest):
        raise AuditRequestConflict("Audit request conflict")
    return existing

  def lookup_decision(self, body):
    """Recover interrupted indexes before comparing; never create a new decision."""
    with AUDIT_LOCK:
      latest, _ = self._recover_head()
      existing = self._matching_request(body, latest)
      if existing is not None and existing["outcome"] != "allowed":
        raise AuditRequestConflict("Audit request conflict")
      return existing

  def _indexed_failure(self, parent, indexed, latest):
    if indexed is None:
      return False
    if type(indexed) is not int or not parent < indexed <= latest:
      raise AuditStoreError("Invalid audit reference index")
    child = self._entry(indexed)
    if child is None or child.get("ref_seq") != parent:
      raise AuditStoreError("Invalid audit reference index")
    return self._matches_failure(child, indexed - 1)

  def _put_index(self, hkey, key, seq):
    existing = self._get(hkey, key)
    if existing is not None and (type(existing) is not int or existing != seq):
      raise AuditStoreError("Audit index conflict")
    if existing is None:
      self._put(hkey, key, seq)

  def _recover_head(self):
    seq, previous = self._head()
    while True:
      orphan = self._entry(seq + 1)
      if orphan is None:
        break
      if orphan["prev_hash"] != previous:
        raise AuditStoreError("audit_chain_conflict")
      self._indexes(orphan)
      self._put(self.chain_key, "head", {"seq": seq + 1, "entry_hash": orphan["entry_hash"]})
      seq, previous = self._head()
      if (seq, previous) != (orphan["seq"], orphan["entry_hash"]):
        raise AuditStoreError("Audit head mismatch")
    return seq, previous

  def _append_once(self, body):
    seq, previous = self._recover_head()
    existing = self._matching_request(body, seq)
    if existing is not None:
      self.last_append_replayed = True
      return existing
    if self._is_failure(body) and "ref_seq" in body:
      reference = body["ref_seq"]
      if not self._matches_failure(body, seq):
        raise AuditStoreError("Invalid audit failure reference")
      if self._get(self.request_key, f"ref:{reference}") is not None:  # one failure per parent; refuse before any slot write
        raise AuditRequestConflict("Audit request conflict")
    value = {**body, "seq": seq + 1, "chain_id": self.namespace, "node": self.owner.ee_addr,
             "prev_hash": previous}
    value["entry_hash"] = entry_hash({key: item for key, item in value.items() if key != "prev_hash"}, previous)
    if self._entry(seq + 1) is not None:
      raise AuditStoreError("Audit slot occupied")
    self._put(self.chain_key, f"{seq + 1:012d}", value)
    self._indexes(value)
    self._put(self.chain_key, "head", {"seq": seq + 1, "entry_hash": value["entry_hash"]})
    if self._entry(seq + 1) != value or self._head() != (seq + 1, value["entry_hash"]):
      raise AuditStoreError("Audit readback mismatch")
    self.last_append_replayed = False
    return value

  def append(self, entry):
    validate_body(entry)
    if any(key in entry for key in ("seq", "chain_id", "node")):
      raise AuditStoreError("Caller supplied audit chain field")
    with AUDIT_LOCK:
      for attempt in range(2):
        try:
          return self._append_once(entry)
        except AuditStoreError:
          if attempt:
            raise

  def own_seqs(self, tenant_id):
    """The seqs the tenant's index names, sorted (the index only: no entry is read)."""
    try:
      fields = self.owner.chainstore_hkeys(hkey=self._tenant_key(tenant_id)) or []
    except Exception as exc:
      raise AuditStoreError("Audit listing unavailable") from exc
    return sorted(int(field) for field in fields if isinstance(field, str) and len(field) == 12 and field.isdecimal())

  def list(self, *, tenant_id=None, actor=None, action=None, from_ms=None, to_ms=None,
           cursor=0, limit=100):
    if (tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id)
        or actor is not None and not isinstance(actor, str)
        or action is not None and not isinstance(action, str)
        or type(cursor) is not int or cursor < 0 or type(limit) is not int or not 1 <= limit <= 500
        or from_ms is not None and (type(from_ms) is not int or from_ms < 0)
        or to_ms is not None and (type(to_ms) is not int or to_ms < 0)):
      raise AuditStoreError("Invalid audit filter")
    committed, _ = self._head()
    hkey = self.chain_key if tenant_id is None else self._tenant_key(tenant_id)
    try:
      fields = self.owner.chainstore_hkeys(hkey=hkey) or []
    except Exception as exc:
      raise AuditStoreError("Audit listing unavailable") from exc
    seqs = sorted(int(field) for field in fields if isinstance(field, str) and len(field) == 12 and field.isdecimal()
                  and cursor < int(field) <= committed)
    entries = []
    next_cursor = None
    scanned = 0
    for seq in seqs:
      if scanned == self.PAGE_SCAN:  # a long run of non-matching entries ends the page; the cursor resumes after it
        next_cursor = seqs[scanned - 1]
        break
      scanned += 1
      if tenant_id is not None and self._get(hkey, f"{seq:012d}") != seq:
        continue
      value = self._entry(seq)
      if value is None or tenant_id is not None and value["tenant_id"] != tenant_id:
        continue
      if (actor is not None and value["actor"]["account_id"] != actor
          or action is not None and value["action"] != action
          or from_ms is not None and value["occurred_at"] < from_ms
          or to_ms is not None and value["occurred_at"] > to_ms):
        continue
      if len(entries) == limit:
        next_cursor = entries[-1]["seq"]
        break
      entries.append(value)
    return {"entries": entries, "next_cursor": next_cursor}

  def list_quarantine(self):
    try:
      fields = self.owner.chainstore_hkeys(hkey=self.quarantine_key) or []
    except Exception as exc:
      raise AuditStoreError("Audit quarantine unavailable") from exc
    return [self._get(self.quarantine_key, field) for field in sorted(fields)]

  def repair(self, actor):
    """Move an unlinked next slot to durable quarantine; resolve recheck races."""
    with AUDIT_LOCK:
      seq, previous = self._head()
      orphan = self._entry(seq + 1)
      if orphan is None or orphan["prev_hash"] == previous:
        raise AuditStoreError("audit_chain_conflict")
      field = f"{seq + 1:012d}"
      self._put(self.quarantine_key, orphan["entry_hash"], orphan)
      try:
        removed = self.owner.chainstore_hset(hkey=self.chain_key, key=field, value=None)
      except Exception as exc:
        raise AuditStoreError("Audit repair unavailable") from exc
      if removed is False:
        raise AuditStoreError("Audit repair unavailable")
      current = self._entry(seq + 1)
      head = self._get(self.chain_key, "head")
      if current is None and head == ({"seq": seq, "entry_hash": previous} if seq else None):
        repaired = new_body(tenant_id=None, actor=actor, action="audit_chain_repaired",
                            object_kind="deployment", object_id="deployment")
        repaired["quarantined_body_hash"] = hashlib.sha256(canonical({key: value for key, value in orphan.items()
          if key not in ("prev_hash", "entry_hash")}).encode("utf-8")).hexdigest()
        repaired["quarantined_entry_hash"] = orphan["entry_hash"]
        return self.append(repaired)
      if current is None and isinstance(head, dict) and head.get("entry_hash") == orphan["entry_hash"]:
        self._put(self.chain_key, field, orphan)
        return None
      if current is not None and isinstance(head, dict) and head.get("seq") == current["seq"] and head.get("entry_hash") == current["entry_hash"]:
        return None
      raise AuditStoreError("audit_chain_conflict")
