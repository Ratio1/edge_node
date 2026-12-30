"""Namespace-bound administration records with observable write verification.

Verification is a local read-back, not a distributed transaction or freshness guarantee.
"""
import json

from ..ports import TenantStoreError, TenantStoreUnavailable
from ..nodes import validate_node_assignment
from ..engagements import validate_engagement
from ..drafts import DraftInvalid, validate_tenant_draft
from ..engagement_drafts import validate_engagement_draft
from ..account_profile import validate_account_profile
from ..super_tenant_branding import validate_super_tenant_branding
from ..super_tenant_integrations import validate_super_tenant_integration
from ..super_tenant_profile import validate_super_tenant_profile
from ..tenant_assets import validate_tenant_asset
from ..tenant_contracts import validate_tenant_contract_draft
from ..supporting_documents import validate_supporting_document
from ..document_checks import validate_document_check, validate_document_scope_check
from ..node_operators import validate_node_operator

MAX_ENUMERATED_RECORDS = 10000
# RM-107 retired the tenant `asset` kind (the engagement owns its targets): a kind outside this list
# is never read or written, so a leftover row cannot come back through a new code path.
# RM-109: `tenant_draft` is keyed by its draft id alone; a draft has no tenant. `engagement_draft`
# is keyed by its own id too; its parent (a tenant draft or a tenant) is a field of the row.
# RM-110: `super_tenant_profile` is one row per deployment, keyed by the fixed id `deployment`.
# RM-125: `tenant_asset` is keyed by its own id, its parent a field of the row (as `engagement_draft`).
# RM-133: `tenant_contract_draft` is keyed `(tenant_id, contract_id)`, a further contract of an active tenant.
# RM-134: `super_tenant_branding` is one row per deployment, keyed `deployment` (as the profile).
# RM-139: `super_tenant_integration` is the STA override of one deployment integration, keyed by its id.
# RM-155: `account_profile` is the person behind an account, keyed by the account id.
# RM-111: `document_check` is keyed `(tenant_id, sha256, document_kind)`, `document_scope_check` `(tenant_id, engagement_id,
# sha256)`; before activation the engagement draft id stands for both ids.
# RM-261: `supporting_document` is keyed `(tenant_id, owner_id, sd_<uuid>)`; its owner is an engagement or a contract.
_KINDS = frozenset({"tenant", "receipt", "domain", "tenant_node", "integration", "engagement", "tenant_draft",
                    "engagement_draft", "super_tenant_profile", "tenant_asset", "tenant_contract_draft",
                    "super_tenant_branding", "super_tenant_integration", "account_profile", "supporting_document",
                    "document_check", "document_scope_check",
                     "node_operator"})
# RM-111: the check records grow with every checked file, so they have their own hash: they never count against
# the cap of the hash that tenant reads and deletes load.
_CHECK_KINDS = frozenset({"document_check", "document_scope_check"})


class CstoreTenantAdministrationStore:
  """`lenient` (the background anchor pass and the backfill only): `list_tenants`, `list_engagements` and
  `list_supporting_documents` skip a row they refuse, or that is listed but reads None, instead of failing the read,
  and `list_tenants` also lists the tenants marked `deleting`. Every other reader, a delete included, fails closed.
  `refused` holds the `(kind, ids)` of each row skipped so far. A store that answers None for every row is down."""

  def __init__(self, owner, namespace, lenient=False):
    self._owner = owner
    self._namespace = namespace
    self._lenient = lenient
    self.refused = []

  def _rows(self, kind, fields, decode):
    for ids, raw in fields:
      try:
        row = decode(raw, kind, ids)
      except TenantStoreError as exc:
        if not self._lenient:
          raise
        self.refused.append((kind, ids))
        self._owner.P(f"[TENANT] refused {kind} row skipped by the anchor pass: {exc}", color='y')
        continue
      if row is not None:
        yield row

  @property
  def namespace(self):
    return self._namespace

  def _location(self, kind, ids):
    if (not isinstance(self._namespace, str) or not self._namespace.strip()
        or kind not in _KINDS or not ids
        or any(not isinstance(value, str) or not value.strip() for value in ids)):
      raise TenantStoreError("Invalid tenant storage binding")
    hkey = json.dumps(["redmesh", "tenancy-checks" if kind in _CHECK_KINDS else "tenancy", 1, self._namespace],
                      separators=(",", ":"))
    key = json.dumps([kind, self._namespace, *ids], separators=(",", ":"))
    return hkey, key

  def get(self, kind, *ids):
    hkey, key = self._location(kind, ids)
    try:
      raw = self._owner.chainstore_hget(hkey=hkey, key=key)
    except Exception as exc:
      raise TenantStoreUnavailable("Tenant storage cannot be read") from exc
    if raw is None:
      return None
    return self._validate(raw, kind, ids)

  def _validate(self, raw, kind, ids):
    self._location(kind, ids)
    try:
      if isinstance(raw, (str, bytes, bytearray)):
        raw = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError) as exc:
      raise TenantStoreError("Invalid tenant storage record") from exc
    if (not isinstance(raw, dict) or type(raw.get("schemaVersion")) is not int
        or raw["schemaVersion"] != 1 or raw.get("namespace") != self._namespace
        or raw.get("kind") != kind or raw.get("ids") != list(ids)
        or (kind == "tenant" and (len(ids) != 1 or raw.get("tenant_id") != ids[0]))):
      raise TenantStoreError("Invalid tenant storage record")
    if kind == "tenant_node":
      validate_node_assignment(raw, ids)
    if kind == "integration":
      # RM-139: the tenant integration kind is retired. It stays in `_KINDS` only so the start-up
      # cleanup can address its rows; no row of it is read or written.
      raise TenantStoreError("Retired tenant storage record")
    if kind == "engagement":
      try:
        validate_engagement(raw, ids)
      except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise TenantStoreError("Invalid engagement storage record") from exc
    if kind == "tenant_draft":
      try:
        # The validator completes a row written before the `generated` slot existed, on a copy.
        raw = validate_tenant_draft(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid tenant draft storage record") from exc
    if kind == "engagement_draft":
      try:
        # RM-277: answers the row with an RM-251 engagement-level scope derived onto its assets.
        raw = validate_engagement_draft(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid engagement draft storage record") from exc
    if kind == "tenant_asset":
      try:
        validate_tenant_asset(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid tenant asset storage record") from exc
    if kind == "super_tenant_profile":
      try:
        validate_super_tenant_profile(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid super-tenant profile storage record") from exc
    if kind == "super_tenant_branding":
      try:
        validate_super_tenant_branding(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid super-tenant branding storage record") from exc
    if kind == "super_tenant_integration":
      try:
        validate_super_tenant_integration(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid super-tenant integration storage record") from exc
    if kind == "account_profile":
      try:
        validate_account_profile(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid account profile storage record") from exc
    if kind == "tenant_contract_draft":
      try:
        validate_tenant_contract_draft(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid tenant contract draft storage record") from exc
    if kind == "supporting_document":
      try:
        validate_supporting_document(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid supporting document storage record") from exc
    if kind in ("document_check", "document_scope_check"):
      try:
        (validate_document_check if kind == "document_check" else validate_document_scope_check)(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid document check storage record") from exc
    if kind == "node_operator":
      try:
        validate_node_operator(raw, ids)
      except (DraftInvalid, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid node operator storage record") from exc
    return raw

  def put(self, kind, *ids, record):
    hkey, key = self._location(kind, ids)
    if not isinstance(record, dict):
      raise TenantStoreError("Invalid tenant storage record")
    envelope = {"schemaVersion": 1, "namespace": self._namespace,
                "kind": kind, "ids": list(ids)}
    for name, value in envelope.items():
      if name in record and (record[name] != value
                             or (name == "schemaVersion" and type(record[name]) is not int)):
        raise TenantStoreError("Conflicting tenant storage binding")
    row = self._validate({**record, **envelope}, kind, ids)
    try:
      expected = json.dumps(row, sort_keys=True, allow_nan=False)
      row = json.loads(expected)
      written = self._owner.chainstore_hset(hkey=hkey, key=key, value=row)
    except Exception as exc:
      raise TenantStoreError("Tenant storage write could not be verified") from exc
    if written is not True:
      raise TenantStoreError("Tenant storage write could not be verified")
    try:
      observed = json.dumps(self.get(kind, *ids), sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
      raise TenantStoreError("Tenant storage write could not be verified") from exc
    if observed != expected:
      raise TenantStoreError("Tenant storage write could not be verified")

  def delete(self, kind, *ids):
    """RM-107. Remove one record (a CStore tombstone) and verify it reads back as absent."""
    hkey, key = self._location(kind, ids)
    try:
      self._owner.chainstore_hset(hkey=hkey, key=key, value=None)
      remaining = self._owner.chainstore_hget(hkey=hkey, key=key)
    except Exception as exc:
      raise TenantStoreError("Tenant storage delete could not be verified") from exc
    if remaining is not None:
      raise TenantStoreError("Tenant storage delete could not be verified")

  def tenant_record_ids(self, kind, tenant_id):
    """RM-107. The ids of a tenant's rows of one kind, without validating them: a delete must clear
    rows the current validator refuses (an engagement written by an older release)."""
    self._location(kind, (tenant_id,))
    return [ids for ids, _ in self._fields(kind, tenant_id)]

  def record_ids(self, kind):
    """RM-139. The ids of every row of one kind in the namespace, without validating them, so a
    cleanup reaches the rows of deleted tenants too."""
    self._location(kind, ("enumeration",))
    return [ids for ids, _ in self._fields(kind)]

  def raw_record(self, kind, *ids):
    """RM-107. One row decoded but not validated, for the same reason; None when absent or unreadable."""
    hkey, key = self._location(kind, ids)
    try:
      raw = self._owner.chainstore_hget(hkey=hkey, key=key)
      raw = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
    except Exception as exc:
      raise TenantStoreError("Tenant storage cannot be read") from exc
    return raw if isinstance(raw, dict) else None

  def raw_rows(self, kind):
    """RM-109. Every row of one kind, decoded but not validated (as `raw_record`), for the
    `contract_in_use` scan. Past the enumeration cap, or with a row it cannot decode, it fails
    closed: a row it cannot read may hold the reference it looks for."""
    rows = []
    for _, raw in self._fields(kind):
      try:
        decoded = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
      except (ValueError, UnicodeError, RecursionError) as exc:
        raise TenantStoreError("Invalid tenant storage record") from exc
      if isinstance(decoded, dict):
        rows.append(decoded)
    return rows

  def _records(self, kind="tenant"):
    hkey, _ = self._location(kind, ("enumeration",))
    try:
      records = self._owner.chainstore_hgetall(hkey=hkey)
    except Exception as exc:
      raise TenantStoreUnavailable("Tenant storage cannot be enumerated") from exc
    # Deleted fields (None) do not count against the cap.
    # The check hash is not capped: only delete, activation and maintenance read it whole, and they need every row.
    if not isinstance(records, dict) or (kind not in _CHECK_KINDS
        and sum(raw is not None for raw in records.values()) > MAX_ENUMERATED_RECORDS):
      raise TenantStoreUnavailable("Tenant storage enumeration is unavailable")
    if self._lenient and None in records.values():
      listed = self._listed(kind)  # a field deleted since is not listed any more; one still listed failed to read
      records = {key: raw for key, raw in records.items() if raw is not None or key in listed}
      if records and all(raw is None for raw in records.values()):
        raise TenantStoreUnavailable("Tenant storage cannot be read")
    return records

  def _listed(self, kind="tenant"):
    try:
      return set(self._owner.chainstore_hkeys(hkey=self._location(kind, ("enumeration",))[0]))
    except Exception as exc:
      raise TenantStoreUnavailable("Tenant storage cannot be enumerated") from exc

  def unread(self, kind, *ids):
    """True when a row `get` answered None for is still listed: its read failed."""
    return self._location(kind, ids)[1] in self._listed(kind)

  def _fields(self, kind, tenant_id=None, node_address=None):
    for key, raw in self._records(kind).items():
      # A deleted record (RM-107 `delete`) is a tombstone, not a row.
      if raw is None and not self._lenient:
        continue
      try:
        field = json.loads(key) if isinstance(key, str) else None
      except (ValueError, RecursionError):
        continue
      # A short core hash collision must not expose or corrupt another namespace's rows.
      if (isinstance(field, list) and len(field) >= 3
          and field[:2] == [kind, self._namespace]):
        if tenant_id is not None and field[2] != tenant_id:
          continue
        # RM-102: the cross-tenant read for one node skips rows naming another node, so their
        # corruption cannot block an unrelated assignment.
        if node_address is not None and (len(field) < 4 or field[3] != node_address):
          continue
        try:
          if key != self._location(kind, field[2:])[1]:
            raise TenantStoreError("Invalid tenant storage field")
        except TenantStoreError:
          if not self._lenient:
            raise
          raw = None  # skipped, as a row that cannot be read
        if raw is None:
          self.refused.append((kind, field[2:]))
          continue
        yield field[2:], raw

  def list_node_assignments(self, tenant_id):
    self._location("tenant_node", (tenant_id,))
    return [self._validate(raw, "tenant_node", ids)
            for ids, raw in self._fields("tenant_node", tenant_id)]

  def list_node_assignments_for_node(self, node_address):
    """RM-102: every tenant's row for one node, for the write validator's cross-tenant conflict
    check. Rows are selected by the node in their field key; a malformed row naming this node
    fails the read closed, one naming another node is never decoded."""
    self._location("tenant_node", (node_address,))
    return [self._validate(raw, "tenant_node", ids)
            for ids, raw in self._fields("tenant_node", node_address=node_address)]

  def list_engagements(self, tenant_id):
    self._location("engagement", (tenant_id,))
    return list(self._rows("engagement", self._fields("engagement", tenant_id), self._validate))

  def list_supporting_documents(self, tenant_id, owner_id=None):
    """RM-261. One owner's supporting documents, oldest first; a malformed one fails the read closed. RM-116:
    without `owner_id`, every owner's of the tenant, in one read."""
    if owner_id is not None:
      self._location("supporting_document", (tenant_id, owner_id))
    rows = list(self._rows("supporting_document", ((ids, raw) for ids, raw in self._fields("supporting_document", tenant_id)
                                                   if owner_id is None or ids[0:2] == [tenant_id, owner_id]), self._validate))
    return sorted(rows, key=lambda row: (row["uploaded_at"], row["document_id"]))

  def list_node_operators(self):
    """RM-407. Every node's declaration; a malformed one fails the read closed."""
    return [self._validate(raw, "node_operator", ids) for ids, raw in self._fields("node_operator")]

  def list_tenant_drafts(self):
    """RM-109. Every draft of the namespace; a malformed one fails the read closed."""
    return [self._validate(raw, "tenant_draft", ids) for ids, raw in self._fields("tenant_draft")]

  def list_engagement_drafts(self):
    """RM-109 phase 4. Every engagement draft of the namespace (the parent is a field, not a key),
    the same way."""
    return [self._validate(raw, "engagement_draft", ids) for ids, raw in self._fields("engagement_draft")]

  def list_tenant_assets(self):
    """RM-125. Every tenant asset of the namespace (the parent is a field), as the engagement drafts."""
    return [self._validate(raw, "tenant_asset", ids) for ids, raw in self._fields("tenant_asset")]

  def list_tenant_contract_drafts(self, tenant_id=None):
    """RM-133. The contract drafts of one tenant (or of the namespace, for the private-hold scan),
    keyed by the tenant in the field; a malformed one fails the read closed."""
    if tenant_id is not None:
      self._location("tenant_contract_draft", (tenant_id,))
    return [self._validate(raw, "tenant_contract_draft", ids)
            for ids, raw in self._fields("tenant_contract_draft", tenant_id)]

  def child_record_ids(self, kind, parent):
    """RM-125. The ids of the rows of one kind whose `parent` field equals `parent`, without
    validating them, so a tenant delete also clears a row the current validator refuses."""
    found = []
    for ids, raw in self._fields(kind):
      try:
        decoded = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
      except (ValueError, UnicodeError, RecursionError) as exc:
        raise TenantStoreError("Invalid tenant storage record") from exc
      if isinstance(decoded, dict) and decoded.get("parent") == parent:
        found.append(ids)
    return found

  def list_tenants(self):
    """The active tenants; lenient (the anchor pass), those marked `deleting` too."""
    return [row for row in self._rows("tenant", self._fields("tenant"), self._tenant_row)
            if row["active"] or (self._lenient and isinstance(row.get("deleting"), dict))]

  def _tenant_row(self, raw, kind, ids):
    try:
      decoded = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
    except (ValueError, UnicodeError, RecursionError) as exc:
      raise TenantStoreError("Invalid tenant storage record") from exc
    # Foundation projections have no administration DTO fields and were never published here.
    if isinstance(decoded, dict) and "kind" not in decoded and "ids" not in decoded:
      if (len(ids) == 1 and type(decoded.get("schemaVersion")) is int
          and decoded["schemaVersion"] == 1 and decoded.get("namespace") == self._namespace
          and decoded.get("tenant_id") == ids[0] and type(decoded.get("active")) is bool
          and type(decoded.get("allow_pentester")) is bool):
        return None
      raise TenantStoreError("Invalid tenant storage record")
    row = self._validate(decoded, kind, ids)
    if type(row.get("active")) is not bool or type(row.get("allow_pentester")) is not bool:
      raise TenantStoreError("Invalid tenant storage record")
    return row

