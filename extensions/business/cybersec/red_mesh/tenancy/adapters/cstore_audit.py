"""One deployment audit chain in CStore; indexes are derived from immutable entries."""
from bisect import bisect_left, bisect_right
from itertools import chain
import hashlib
import json
import time

from ...repositories.artifacts import ArtifactRepository
from .. import audit_segments
from ..audit import AUDIT_LOCK, canonical, entry_hash, new_body, validate_body, validate_entry, validate_stored_shape
from ..ports import AuditRequestConflict, AuditStoreError


_monotonic = time.monotonic
READ_BUDGET_SECONDS = 10.0  # what the segment reads of one store object may take together, unless the caller sets another


def segment_key(owner):
  """`(key, metadata)` of the deployment key that encrypts audit segments: the secret-store key RedMesh uses for its other
  protected R1FS documents. The metadata has `unsafe_fallback` True when only the built-in plugin key exists."""
  from ...services.secrets import R1fsSecretStore  # lazy: the services layer imports this one

  return R1fsSecretStore(owner).resolve_secret_store_key()


class _ParentCompacted(Exception):
  """A failure's parent is in a segment and was not read before the lock was taken (the compactor moved it in between): the
  append leaves `AUDIT_LOCK`, reads the parent from the archive and tries once more."""


_UNSET = object()


class AuditReadUnavailable(AuditStoreError):
  """CStore could not be read. Raised only by the read wrapper: any other `AuditStoreError` on a value that was read is
  a validation failure."""


class AuditBudgetSpent(Exception):
  """The compactor's budget is gone while it reads the segment records: not a store failure, the next sweep goes on."""


class AuditConflict(AuditStoreError):
  """Stored data disagrees with what compaction expects (an entry that differs from its archive, a pointer or index that is
  not the segment's, a record that overlaps or does not validate, a value that does not decode, a head that does not
  match): the compactor stops the whole sweep for the namespace. Unavailability (R1FS down, a budget, a CStore transport
  failure) is a plain `AuditStoreError` or `AuditReadUnavailable`: it skips one step."""


class AuditPointerConflict(AuditConflict):
  """A tenant-index field holds something other than the segment's pointer: cleanup stops there, for it and every later segment."""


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
    self.before_slot_write = None  # RM-313: a callable `(entry)` run once the hash is known and the slot is free, before the slot write
    self.chain_key = f"{owner.cfg_instance_id}:audit:{namespace}"
    self.request_key = f"{owner.cfg_instance_id}:audit-req:{namespace}"
    self.quarantine_key = f"{owner.cfg_instance_id}:audit-quarantine:{namespace}"
    self.segment_key = audit_segments.segment_hkey(namespace)
    self._invalid = []
    self.reuse = (0, [])  # the compactor's: (seq_to, records) of the leading segments it has seen cleaned; not read again
    self._live = None  # the live seqs of the chain hkey, read once per store object (`forget_segments` rereads)
    self._tried = set()  # the compacted parents an append has already gone to the archive for
    self._parents = {}  # seq -> the entry of a compacted decision, read from its segment before an append takes the lock
    self._segments = None  # RM-291 phase 5: the segment records, read once per store object (`forget_segments` rereads)
    self._documents = {}  # seq_to of a segment -> (status, {seq: entry}), read once per store object
    self.read_spent = None  # the compactor sets a callable: True once its budget is gone (a record read then raises `AuditBudgetSpent`)
    self.partial = None  # the compactor's {field: value}: the records read so far by sweeps the budget cut short, not read again
    self.read_timeout = None  # the compactor sets a callable: seconds left of its own budget
    self.read_budget = READ_BUDGET_SECONDS  # every other reader: the segment reads of this object share this budget
    self._read_deadline = None  # set at the first segment read

  def _tenant_key(self, tenant_id):
    return f"{self.owner.cfg_instance_id}:audit-idx:{self.namespace}:{tenant_id}"

  def _get(self, hkey, key, listed=False):
    """The decoded value; None when the field holds nothing. A raw value that is there and decodes to JSON `null` is a conflict
    (nothing here writes `null`). `listed`: the caller took the key from the field listing, so a raw `None` is the host's failed
    read, not an absent field: unavailable."""
    try:
      value = self.owner.chainstore_hget(hkey=hkey, key=key)
    except Exception as exc:
      raise AuditReadUnavailable("Audit read unavailable") from exc  # only the CStore call itself
    if value is None and listed:
      raise AuditReadUnavailable("Audit field is listed but reads nothing")
    try:
      decoded = json.loads(value) if isinstance(value, (str, bytes)) else value
    except Exception as exc:
      raise AuditConflict("Audit read unavailable") from exc  # it read, and the value does not decode
    if decoded is None and value is not None:
      raise AuditConflict("Audit field holds null")
    return decoded

  def _put(self, hkey, key, value, *, before=_UNSET):
    """Write and read back. Confirmed and equal (strictly): done. A write the host did not confirm (it returns `False` on a
    timeout) is unavailable, unless `before` (what the field held, `None` for none) is given and the read-back is neither
    that nor the value: another value is there, which is a conflict. A confirmed write that reads back as another value is
    a conflict too."""
    try:
      written = self.owner.chainstore_hset(hkey=hkey, key=key, value=value)
      observed = self._get(hkey, key)
      if written is True and audit_segments.same(observed, value):  # strict: `20.0` is not `20`
        return
      differs = observed is not None and not audit_segments.same(observed, value)
      if differs and (written is True or (before is not _UNSET and not (before is not None and audit_segments.same(observed, before)))):
        raise AuditConflict("Audit write not verified")  # another value is there: the data disagrees
      raise AuditStoreError("Audit write not verified")  # unconfirmed, and nothing else is stored
    except AuditStoreError:
      raise
    except Exception as exc:
      raise AuditStoreError("Audit write unavailable") from exc

  def _absent(self, hkey, key, listed=True):
    """Whether the field is not in CStore. A raw value that is there (even the string `"null"`, or one that does not decode)
    is present. A raw `None` is absent only when the field listing does not hold the key as well: the host also returns `None`
    when its backend fails, so a listed field that reads `None` is unavailable (`AuditReadUnavailable`). `listed=False`
    skips the listing (the append path, where a listing of the whole hkey per append is too dear and nothing is removed).
    """
    try:
      if self.owner.chainstore_hget(hkey=hkey, key=key) is not None:
        return False
      if listed and key in (self.owner.chainstore_hkeys(hkey=hkey) or []):
        raise AuditReadUnavailable("Audit field is listed but reads nothing")
    except AuditReadUnavailable:
      raise
    except Exception as exc:
      raise AuditReadUnavailable("Audit read unavailable") from exc
    return True

  def _entry(self, seq, segments=True, listed=False):
    """The validated entry at `seq`: from CStore, else from the segment that holds it. `segments=False`: CStore only
    (a slot above the head is never in a segment, so the append path does not look). `listed`: as `_get`."""
    value = self._get(self.chain_key, f"{seq:012d}", listed)
    if value is None and segments:
      value = self._segment_entry(seq)
    if value is not None:
      try:
        validate_entry(value, self.namespace)
      except Exception as exc:  # a stored entry that does not validate is a conflict (stored data disagrees)
        raise AuditConflict(str(exc) or "Invalid stored audit entry") from exc
      if value["seq"] != seq:
        raise AuditConflict("Audit sequence mismatch")
    return value

  def _head(self, segments=True, present=False):
    return self.validate_head(self._get(self.chain_key, "head"), segments=segments, present=present)

  def validate_head(self, value, segments=True, present=False):
    """RM-291: the check `head()` applies, on a head pointer already read (`raw_head()`): `(seq, entry_hash)`, or
    `(0, None)` for none; raises AuditStoreError when it does not validate. `present`: the head entry and its predecessor
    are read from CStore as fields that are there (removal never comes within two entries of the head), so a raw `None`
    for either is the host's failed read (`AuditReadUnavailable`), not a mismatch."""
    if value is None:
      return 0, None
    if (not isinstance(value, dict) or value.keys() != {"seq", "entry_hash"}
        or type(value["seq"]) is not int or value["seq"] < 1
        or not isinstance(value["entry_hash"], str)):
      raise AuditConflict("Invalid audit head")
    # CStore only under the lock (`segments=False`) and for `present`
    read = self._entry if segments and not present else (lambda seq: self._entry(seq, segments=False, listed=present))
    linked = read(value["seq"])
    if linked is None or linked["entry_hash"] != value["entry_hash"]:
      raise AuditConflict("Audit head mismatch")
    if value["seq"] > 1:
      predecessor = read(value["seq"] - 1)
      if predecessor is None or linked["prev_hash"] != predecessor["entry_hash"]:
        raise AuditConflict("Audit head link mismatch")
    return value["seq"], value["entry_hash"]

  def head(self):
    """RM-291: `(seq, entry_hash)` of the committed head, `(0, None)` for an empty chain. Reads only: no lock and no
    recovery, so the checkpoint cutter never holds up an append."""
    return self._head()

  def entry(self, seq, segments=True):
    """RM-291: the validated entry at `seq`, or None; an entry that fails its own hash check raises. `segments=False`:
    CStore only (the compactor reads what it is about to move from there)."""
    return self._entry(seq, segments=segments)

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

  def raw_entry(self, seq, segments=True):
    """RM-291: the stored entry at `seq` exactly as CStore holds it, without validation, for the verifier, which
    must see a tampered or undecodable entry instead of an error; None when the slot is empty. A compacted seq reads
    from its segment (none when the segment cannot be read or does not match its record). `segments=False`: CStore
    only (the anchor sweep runs before a launch and never reads R1FS)."""
    value = self._stored(self.chain_key, f"{seq:012d}")
    return self._segment_entry(seq) if value is None and segments else value

  # --- RM-291 phase 5: segments -----------------------------------------------------------------------------------

  def segments(self):
    """The segment records in seq order (validated, contiguous from the first). Read once per store object."""
    if self._segments is None:
      try:
        fields = self.owner.chainstore_hkeys(hkey=self.segment_key) or []
      except Exception as exc:
        raise AuditStoreError("Audit segments unavailable") from exc
      cursor, known = self.reuse
      listed = audit_segments.fields_of({field: True for field in fields})
      if known and [seq for seq in listed if seq <= cursor] == [record["seq_to"] for record in known]:
        fields = [audit_segments.segment_field(seq) for seq in listed if seq > cursor]  # the known prefix is not read again
        records, self._invalid = audit_segments.parse_records(self._read_records(fields), self.namespace, start=cursor + 1)
        self._segments = list(known) + records
      else:
        self._segments, self._invalid = audit_segments.parse_records(self._read_records(fields), self.namespace)
      self._ends = [record["seq_to"] for record in self._segments]
    return self._segments

  def _read_records(self, fields):
    """`{field: value}` of the record keys. The compactor's reads stop when its budget is gone (`AuditBudgetSpent`) and keep
    what they read in `partial`, so the next sweep goes on from there: a long suffix never starves the steps after it.
    simplicity: a value kept in `partial` is not read again until the compactor's sweep ends for a reason other than its
    budget; revisit when a sweep cut short by its budget could keep a value for longer than a settle window."""
    raw = {}
    for field in fields:
      if self.partial is not None and field in self.partial:
        raw[field] = self.partial[field]
        continue
      if self.read_spent is not None and self.read_spent():
        raise AuditBudgetSpent()
      raw[field] = self._get(self.segment_key, field, listed=True)
      if self.partial is not None:
        self.partial[field] = raw[field]
    return raw

  def _any_segment_field(self):
    try:
      fields = self.owner.chainstore_hkeys(hkey=self.segment_key) or []
    except Exception as exc:
      raise AuditStoreError("Audit segments unavailable") from exc
    return bool(audit_segments.fields_of({field: True for field in fields}))

  def segment_record_of(self, seq):
    """The one segment record that covers `seq`, or None: a listing of the record keys and one read, validated alone (no other
    record is read). For the append that races the compactor, under `AUDIT_LOCK`."""
    try:
      fields = self.owner.chainstore_hkeys(hkey=self.segment_key) or []
    except Exception as exc:
      raise AuditStoreError("Audit segments unavailable") from exc
    ends = [end for end in audit_segments.fields_of({field: True for field in fields}) if end >= seq]
    if not ends:
      return None
    field = audit_segments.segment_field(ends[0])
    record = self._get(self.segment_key, field, listed=True)
    try:
      audit_segments.validate_record(record, self.namespace, field)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
      return None
    return record if record["seq_from"] <= seq else None

  def record_unchanged(self, record):
    """Whether the stored record at the key of `record` is still exactly it: one fresh read (the compactor's revalidation of a
    cleaned record, which a same-key overwrite would otherwise leave unseen)."""
    field = audit_segments.segment_field(record["seq_to"])
    try:
      fresh = self._get(self.segment_key, field, listed=True)  # a record is never deleted: the key is a field
    except AuditReadUnavailable:
      raise
    except AuditStoreError:
      return False  # it reads, and the value does not decode: not the record
    try:
      audit_segments.validate_record(fresh, self.namespace, field)  # the fresh value is judged as a cold read judges it
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
      return False
    return audit_segments.same(fresh, record)

  def has_record(self, seq_to):
    """Whether a record exists at the key of the segment ending at `seq_to` (a probe of the key, before an upload)."""
    return not self._absent(self.segment_key, audit_segments.segment_field(seq_to))

  def invalid_segments(self):
    """The fields of the segment hkey that do not validate as records, or do not follow the one before (an overlap, a
    gap): a conflict, so the compactor removes nothing while there is one."""
    self.segments()
    return self._invalid

  def forget_segments(self):
    """Reread the records and documents at the next read: another node, or this one, wrote a segment."""
    self._segments, self._documents, self._live, self._read_deadline = None, {}, None, None

  def live_slots(self):
    """The seqs that are CStore fields of the chain hkey (the field list, one call per store object): which slots of a
    compacted range are still live, whatever order the deletions reached this replica in."""
    if self._live is None:
      try:
        fields = self.owner.chainstore_hkeys(hkey=self.chain_key) or []
      except Exception as exc:
        raise AuditStoreError("Audit slots unavailable") from exc
      records = self.segments()
      done = records[-1]["seq_to"] if records else 0  # only the compacted ranges matter: the tail is not listed
      self._live = sorted(int(field) for field in fields if isinstance(field, str) and len(field) == 12 and field.isdecimal()
                          and int(field) <= done)
    return self._live

  def live_in(self, record):
    """The live slots of the record's range, in seq order."""
    live = self.live_slots()
    return live[bisect_left(live, record["seq_from"]):bisect_right(live, record["seq_to"])]

  def removed_runs(self, record):
    """`[(first, last)]` of the maximal runs of the record's range that are no longer CStore fields."""
    runs, expected = [], record["seq_from"]
    for seq in self.live_in(record) + [record["seq_to"] + 1]:
      if seq > expected:
        runs.append((expected, seq - 1))
      expected = seq + 1
    return runs

  def live_digest(self):
    """A digest of every live slot inside a compacted range (its seq and value): the cache key of a verification, so a slot
    that changes under an unchanged head and unchanged records is another key."""
    digest = hashlib.sha256()
    for record in self.segments():
      for seq in self.live_in(record):
        try:
          raw = self.owner.chainstore_hget(hkey=self.chain_key, key=f"{seq:012d}")
        except Exception as exc:
          raise AuditReadUnavailable("Audit read unavailable") from exc
        digest.update(f"{seq}:{raw!r}\n".encode())  # the raw value, whatever its shape: a malformed one is a key too
    return digest.hexdigest()

  def segment_of(self, seq):
    """The record of the segment that holds `seq`, or None."""
    records = self.segments()
    index = bisect_left(self._ends, seq)
    return records[index] if index < len(records) and records[index]["seq_from"] <= seq else None

  def _read_document(self, record):
    """The segment document as R1FS returns it, or None. The read is the one RedMesh uses for its other JSON artifacts
    (`ArtifactRepository.get_json`); unparseable content and a miss both read None, which is `unavailable` and never
    `ok`. The SDK read writes its output under a path from the artifact's own metadata (it does this for every R1FS JSON
    read, job configs and reports included): this store adds no path of its own."""
    key, meta = segment_key(self.owner)
    if (meta or {}).get("key_id") != record["key_id"] or (meta or {}).get("key_version") != record["key_version"]:
      return None  # the key that wrote the segment is not the one in force: `unavailable`, never `ok`
    if callable(self.read_timeout):
      timeout = self.read_timeout()
    else:
      now = _monotonic()
      if self._read_deadline is None:
        self._read_deadline = now + self.read_budget
      timeout = self._read_deadline - now
      if timeout <= 0:
        return None  # the budget is spent: every segment not read yet reads `unavailable`, never `ok`
      timeout = max(1, timeout)
    return ArtifactRepository(self.owner).get_json(record["cid"], secret=key, timeout=timeout)

  def segment_entries(self, record):
    """`(status, {seq: entry})` of one segment: `ok`, `unavailable` (R1FS cannot return it, or returns what is not JSON)
    or `mismatch` (it returns a document that is not the segment the record names). Read once per store object."""
    cached = self._documents.get(record["seq_to"])
    if cached is None:
      try:
        doc = self._read_document(record)
      except Exception:
        doc = None
      if doc is None:
        cached = ("unavailable", {})
      elif audit_segments.matches(doc, record):
        cached = ("ok", {entry["seq"]: entry for entry in doc["entries"]})
      else:
        cached = ("mismatch", {})
      self._documents[record["seq_to"]] = cached
    return cached

  def _segment_entry(self, seq):
    record = self.segment_of(seq)
    return None if record is None else self.segment_entries(record)[1].get(seq)

  def live_start(self, record):
    """The first seq of the segment that is still a CStore field, or None when every slot is gone."""
    live = self.live_in(record)
    return live[0] if live else None

  @staticmethod
  def _same(live, archived):
    """Type-strict equality: the canonical serialization the entry hash is computed over, so `5` and `5.0` (or `True` and
    `1`) differ. A value that cannot be serialized (a float) is never the archive's."""
    try:
      return canonical(live) == canonical(archived)
    except Exception:
      return False

  def _live_values(self, record):
    """`({seq: value}, [seq])` of the live slots of the record's range: the values that read as an entry of their slot, and the
    slots that do not (invalid JSON, a float, the wrong shape, another seq): those are malformed."""
    values, malformed = {}, []
    for seq in self.live_in(record):
      try:
        value = self._get(self.chain_key, f"{seq:012d}")
      except AuditReadUnavailable:
        raise
      except AuditStoreError:
        malformed.append(seq)  # it reads, and the value does not decode
        continue
      try:
        validate_stored_shape(value, self.namespace)
        if type(value["seq"]) is not int or value["seq"] != seq:
          raise AuditStoreError("Invalid stored audit entry")
        # the hash fields the body check leaves out: a digest, and a link that is a digest or (the first entry) null
        if not isinstance(value["entry_hash"], str) or not audit_segments._HEX.fullmatch(value["entry_hash"]):
          raise AuditStoreError("Invalid stored audit entry")
        if value["prev_hash"] is not None and (not isinstance(value["prev_hash"], str)
                                               or not audit_segments._HEX.fullmatch(value["prev_hash"])):
          raise AuditStoreError("Invalid stored audit entry")
      except Exception:
        malformed.append(seq)
        continue
      values[seq] = value
    return values, malformed

  def malformed_slots(self, record):
    """The live slots of the range that are not an entry of their slot, whether or not the archive reads."""
    return self._live_values(record)[1]

  def differs(self, record):
    """The lowest live slot that is an entry other than the archive's (type-strict), when the archive reads; else None."""
    values, _ = self._live_values(record)
    if not values:
      return None
    status, entries = self.segment_entries(record)
    return next((seq for seq, value in sorted(values.items()) if not self._same(value, entries[seq])), None) if status == "ok" else None

  def diverged(self, record):
    """Whether a slot still in CStore is not the archive's entry or is not an entry at all: the live value is kept and verify
    reports a `segment_mismatch` break."""
    return bool(self.malformed_slots(record)) or self.differs(record)

  def bad_segments(self, seq_from, seq_to):
    """The records of the segments in `seq_from..seq_to` that cannot be read and hold a slot of the range that is no
    longer in CStore, or whose live slots differ from the archive: each with its status (`unavailable` or `mismatch`)."""
    found = []
    for record in self.segments():
      if record["seq_to"] >= seq_from and record["seq_from"] <= seq_to:
        status = self.segment_entries(record)[0]
        if status != "ok" and any(first <= min(seq_to, record["seq_to"]) and last >= max(seq_from, record["seq_from"])
                                  for first, last in self.removed_runs(record)):
          found.append((record, status))
        elif status == "ok" and self.diverged(record):
          found.append((record, "mismatch"))
    return found

  def first_occurred_at(self):
    """The `occurred_at` of entry 1, which the checkpoint time grid starts from: from its segment record once entry 1
    has left CStore (no R1FS read)."""
    entry = self._entry(1, segments=False)  # a live entry 1 is the source; the record answers once it has left CStore
    records = self.segments()
    if entry is None and records and records[0]["seq_from"] == 1:
      return records[0]["first_occurred_at"]
    if entry is None:
      raise RuntimeError("the audit chain has no entry at seq 1")
    return entry["occurred_at"]

  def put_segment(self, record, spent=lambda: False):
    """Write a segment record unless one exists for that range; the record in force either way, which the caller reads
    back and uses (its CID, not the caller's). A record that overlaps another range under another key is refused: nodes
    cut one layout, so it is a conflict, never merged. CStore has no compare-and-set: a node that stalls between the read and
    the write can still overwrite a record, which is why the caller uses what reads back. `spent()` is checked after the
    lookup, right before the write: when the budget is gone nothing is written and the result is None."""
    field = audit_segments.segment_field(record["seq_to"])
    self.forget_segments()
    for other in self.segments():
      if other["seq_to"] >= record["seq_from"] and other["seq_from"] <= record["seq_to"] and (
          (other["seq_from"], other["seq_to"]) != (record["seq_from"], record["seq_to"])):
        raise AuditConflict("Audit segment overlaps another")
    before = max((other["seq_to"] for other in self.segments() if other["seq_to"] < record["seq_from"]), default=0)
    if record["seq_from"] != before + 1:
      raise AuditConflict("Audit segment does not follow the last one")  # a segment starts right after the previous
    absent = self._absent(self.segment_key, field)
    existing = None if absent else self._get(self.segment_key, field)
    if absent:
      if spent():
        return None
      self._put(self.segment_key, field, record, before=None)
      existing = self._get(self.segment_key, field)
    self.forget_segments()
    try:
      audit_segments.validate_record(existing, self.namespace, field)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
      raise AuditConflict("Invalid audit segment record") from exc
    return existing

  @staticmethod
  def _unreadable(status):
    """The error for a segment that did not read `ok`: `mismatch` (R1FS returned another document) is a conflict, `unavailable` only a skip."""
    return AuditConflict("Audit segment does not match its record") if status == "mismatch" else AuditStoreError("Audit segment unavailable")

  def point_index(self, record, spent=lambda: False):
    """Point the tenant index of every entry of the segment at the segment. False when `spent()` stopped it."""
    status, entries = self.segment_entries(record)
    if status != "ok":
      raise self._unreadable(status)
    pointer = {"segment": record["seq_to"]}
    for seq in sorted(entries):
      tenant = entries[seq]["tenant_id"]
      if tenant is None:
        continue
      hkey, field = self._tenant_key(tenant), f"{seq:012d}"
      if self._absent(hkey, field):
        continue  # no index row for the tenant: nothing to point (a stored `"null"` is a row, and malformed)
      current = self._get(hkey, field)
      if audit_segments.same(current, pointer):
        continue  # no index row for the tenant, or already pointed (strictly: `{"segment": 20.0}` is not the pointer)
      if type(current) is not int or current != seq:
        raise AuditPointerConflict("Audit index pointer is not the segment's")  # another value stays, and no entry is removed after it
      if spent():
        return False
      self._put(hkey, field, pointer, before=seq)
    return True

  def entries_in_cstore(self, record):
    """Whether any slot of the segment's range is still a CStore field (a deletion may have reached this replica out of order)."""
    return bool(self.live_in(record))

  def remove_entries(self, record, spent=lambda: False):
    """Remove the segment's entry fields from the chain hkey, in seq order; False when `spent()` stopped it. Only after
    the caller has read the segment back and only a field that equals the archive's entry: one that differs is kept, the
    removal stops there (`AuditStoreError`) and verify reports the slot. Never within two entries of the head, so the
    head, its predecessor and the next append read CStore alone. `AUDIT_LOCK` is held for one field removal at a time,
    the comparison and the removal both inside it."""
    status, entries = self.segment_entries(record)
    if status != "ok":
      raise self._unreadable(status)
    for attempt in range(2):  # one failed host read (a raw `None`) of the head entry or its predecessor is read again, as append
      try:                    # does; a value that is there and wrong (a stored `null` included) is a conflict at once
        head = self._head(present=not attempt)[0]
        break
      except AuditReadUnavailable:
        if attempt:
          raise
    if head < record["seq_to"] + 2:
      raise AuditStoreError("Audit segment too close to the head")
    for seq in list(self.live_in(record)):  # the field listing decides what is there; a listed field that reads None is unavailable
      field = f"{seq:012d}"
      if spent():
        return False
      with AUDIT_LOCK:
        stored = self._get(self.chain_key, field)
        if stored is None:
          raise AuditReadUnavailable("Audit field is listed but reads nothing")
        if not self._same(stored, entries[seq]):
          raise AuditConflict("Audit entry differs from its segment")
        try:
          removed = self.owner.chainstore_hset(hkey=self.chain_key, key=field, value=None)
        except Exception as exc:
          raise AuditStoreError("Audit compaction unavailable") from exc
        if removed is False:
          raise AuditStoreError("Audit compaction unavailable")
        self._live = None
    return True

  def _indexes(self, value):
    """A failure entry's reference index is rebuilt here on recovery; the entry was linked to its parent when it was
    appended, so a parent that has since moved to a segment is trusted (its body is not read under the lock)."""
    seq = value["seq"]
    if value["tenant_id"] is not None:
      self._put_index(self._tenant_key(value["tenant_id"]), f"{seq:012d}", seq)
    self._put_index(self.request_key, value["request_id"], seq)
    if self._matches_failure(value, seq - 1, trusted=True):
      self._put_index(self.request_key, f"ref:{value['ref_seq']}", seq)

  @staticmethod
  def _is_failure(value):
    return value["outcome"] == "failed" and value["action"].endswith("_failed")

  def _matches_failure(self, child, committed, trusted=False):
    """Whether `child` is a failure entry linked to its parent. Only CStore is read (this runs under `AUDIT_LOCK`): a
    parent that has moved to a segment has no body here, so a new failure naming it is refused as before phase 5 (a
    missing parent), and an entry already in the chain (`trusted`: recovery, the index check) keeps its link."""
    reference = child.get("ref_seq")
    if not self._is_failure(child) or reference is None or reference > committed:
      return False
    parent = self._entry(reference, segments=False)
    if parent is None and not trusted:
      parent = self._parents.get(reference)  # a compacted decision, read from its segment before the lock was taken
      if parent is None and reference not in self._tried and self.segment_record_of(reference) is not None:
        raise _ParentCompacted(reference)  # one record read, not the whole list: this runs under the lock
    if parent is None and trusted and self.segment_of(reference) is not None:
      return True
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
    parent = self._entry(indexed, segments=False)  # CStore only: no R1FS read under `AUDIT_LOCK`
    if parent is None and self.segment_of(indexed) is not None:
      # Positively decided, content unknown: a request conflict (concealed), never an outage and never a second entry.
      raise AuditRequestConflict("Audit request is in a compacted segment")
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
    child = self._entry(indexed, segments=False)
    if child is None or child.get("ref_seq") != parent:
      raise AuditStoreError("Invalid audit reference index")
    return self._matches_failure(child, indexed - 1, trusted=True)

  def _put_index(self, hkey, key, seq):
    if self._absent(hkey, key, listed=False):
      self._put(hkey, key, seq)
      return
    existing = self._get(hkey, key)
    if type(existing) is not int or existing != seq:
      raise AuditConflict("Audit index conflict")

  def _recover_head(self):
    seq, previous = self._head(segments=False)
    if seq == 0 and self._any_segment_field():
      # A compacted chain has a head: a head that reads None is the host's failed read, never an empty chain. Any record
      # key counts, valid or not: a first record that does not validate must not let the chain restart at 1.
      raise AuditReadUnavailable("Audit head reads nothing after compaction")
    while True:
      orphan = self._entry(seq + 1, segments=False)
      if orphan is None:
        break
      if orphan["prev_hash"] != previous:
        raise AuditStoreError("audit_chain_conflict")
      self._indexes(orphan)
      self._put(self.chain_key, "head", {"seq": seq + 1, "entry_hash": orphan["entry_hash"]})
      seq, previous = self._head(segments=False)
      if (seq, previous) != (orphan["seq"], orphan["entry_hash"]):
        raise AuditConflict("Audit head mismatch")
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
      if not self._absent(self.request_key, f"ref:{reference}", listed=False):  # one failure per parent; refuse before any slot write
        raise AuditRequestConflict("Audit request conflict")
    value = {**body, "seq": seq + 1, "chain_id": self.namespace, "node": self.owner.ee_addr,
             "prev_hash": previous}
    value["entry_hash"] = entry_hash({key: item for key, item in value.items() if key != "prev_hash"}, previous)
    if self._entry(seq + 1, segments=False) is not None:
      raise AuditStoreError("Audit slot occupied")
    if self.before_slot_write is not None:
      try:
        self.before_slot_write(value)  # the chain reference's intent row: a few store writes, nothing is read or waited for here
      except Exception:
        pass  # the hook logs and counts its own failures; the chain never fails or holds up an append
    self._put(self.chain_key, f"{seq + 1:012d}", value)
    self._indexes(value)
    self._put(self.chain_key, "head", {"seq": seq + 1, "entry_hash": value["entry_hash"]})
    if not self._same(self._entry(seq + 1, segments=False), value) or self._head(segments=False) != (seq + 1, value["entry_hash"]):
      raise AuditStoreError("Audit readback mismatch")
    self.last_append_replayed = False
    return value

  def append(self, entry):
    validate_body(entry)
    if any(key in entry for key in ("seq", "chain_id", "node")):
      raise AuditStoreError("Caller supplied audit chain field")
    self._parents, self._tried = {}, set()
    reference = entry.get("ref_seq")
    if self._is_failure(entry) and type(reference) is int and reference >= 1:
      # A failure for a decision that has moved to a segment: the decision is read from the archive here, outside
      # `AUDIT_LOCK` (no R1FS read under it), and the link is checked against that copy. An unreadable archive refuses it.
      self.forget_segments()
      if self._absent(self.chain_key, f"{reference:012d}", listed=False):
        self._archive_parent(reference)
    try:
      while True:
        try:
          with AUDIT_LOCK:
            for attempt in range(2):
              try:
                return self._append_once(entry)
              except AuditStoreError:
                if attempt:
                  raise
        except _ParentCompacted as moved:
          # The parent left CStore between the probe and the lock: read it from its segment, without the lock, once.
          self.forget_segments()  # the record is newer than this object's copy
          self._archive_parent(moved.args[0])
          if moved.args[0] not in self._parents:
            raise AuditStoreError("Invalid audit failure reference")
    finally:
      self._parents, self._tried = {}, set()

  def _archive_parent(self, reference):
    self._tried.add(reference)
    if self.segment_of(reference) is not None:
      parent = self._segment_entry(reference)
      if parent is not None:
        self._parents[reference] = parent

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
    records = self.segments()
    if tenant_id is None and records:
      # The chain hkey holds the tail only; the compacted seqs come from the segments' ranges, read lazily.
      done = records[-1]["seq_to"]
      seqs = chain(chain.from_iterable(range(max(cursor, record["seq_from"] - 1) + 1, min(record["seq_to"], committed) + 1)
                                       for record in records if record["seq_to"] > cursor),
                   (seq for seq in seqs if seq > done))
    entries = []
    next_cursor = None
    scanned = 0
    last = None
    unavailable = {}  # seq_to of a segment that cannot be read -> its range, or the tenant's own seqs in it
    for seq in seqs:
      if scanned == self.PAGE_SCAN:  # a long run of non-matching entries ends the page; the cursor resumes after it
        next_cursor = last
        break
      record = self.segment_of(seq) if records else None
      if (record is not None and self.segment_entries(record)[0] != "ok"
          and self._absent(self.chain_key, f"{seq:012d}", listed=False)):  # a slot still in CStore is read from CStore
        gone = unavailable.setdefault(record["seq_to"], [record, []])
        if tenant_id is None or audit_segments.same(self._get(hkey, f"{seq:012d}"), {"segment": record["seq_to"]}):
          gone[1].append(seq)  # the removed slots (a tenant's: the index keys that name this segment)
        scanned += 1  # a removed slot counts against the page like any other candidate
        last = seq
        continue  # the range reads `unavailable`; its entries are not scanned one by one
      scanned += 1
      last = seq
      if tenant_id is not None:
        pointer = self._get(hkey, f"{seq:012d}")
        if not (type(pointer) is int and pointer == seq or record and audit_segments.same(pointer, {"segment": record["seq_to"]})):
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
    page = {"entries": entries, "next_cursor": next_cursor}
    if unavailable:  # a tenant reader gets its own seqs' span, never the segment's range
      page["unavailable"] = [
        {"seq_from": min(own), "seq_to": max(own),
         "reason": "segment_unavailable" if self.segment_entries(record)[0] == "unavailable" else "segment_mismatch"}
        for record, own in unavailable.values() if own]
    return page

  def list_quarantine(self):
    try:
      fields = self.owner.chainstore_hkeys(hkey=self.quarantine_key) or []
    except Exception as exc:
      raise AuditStoreError("Audit quarantine unavailable") from exc
    return [self._get(self.quarantine_key, field) for field in sorted(fields)]

  def repair(self, actor):
    """Move an unlinked next slot to durable quarantine; resolve recheck races."""
    with AUDIT_LOCK:
      seq, previous = self._head(segments=False)
      orphan = self._entry(seq + 1, segments=False)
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
      current = self._entry(seq + 1, segments=False)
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
