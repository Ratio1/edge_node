"""Namespace-bound administration records with observable write verification.

Verification is a local read-back, not a distributed transaction or freshness guarantee.
"""
import json

from ..ports import TenantStoreError
from ..nodes import validate_node_assignment
from ..engagements import validate_engagement
from ..drafts import validate_tenant_draft
from ..engagement_drafts import validate_engagement_draft
from ..account_profile import validate_account_profile
from ..super_tenant_branding import validate_super_tenant_branding
from ..super_tenant_integrations import validate_super_tenant_integration
from ..super_tenant_profile import validate_super_tenant_profile
from ..tenant_assets import validate_tenant_asset
from ..tenant_contracts import validate_tenant_contract_draft
from ..supporting_documents import validate_supporting_document
from ..engagement_anchors import validate_engagement_anchor
from ..audit_checkpoints import AUDIT_CHECKPOINT_KIND, validate_audit_checkpoint

MAX_ENUMERATED_RECORDS = 10000
CHECKPOINT_ROWS_WARNING = 8000  # RM-291: the checkpoint hkey is listed whole; warn well before the limit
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
# RM-261: `supporting_document` is keyed `(tenant_id, owner_id, sd_<uuid>)`; its owner is an engagement or a contract.
# RM-292 phase 4a: `signing_policy_default` is one row per deployment, keyed `deployment`; the service reads it.
# RM-105 phase 2: `engagement_anchor` and `engagement_revoke_anchor` are keyed `(tenant_id, engagement_id)`, one row
# each, written by the anchor sweep; no row means pending, and the engagement row is never rewritten for them.
# RM-291 phase 2: `audit_checkpoint` is keyed `(chain_id, seq_to padded to 12 digits)`; the cutter writes it `pending`.
# Its rows live in their own hkey (`_location`): their count follows the audit volume and is never pruned.
_KINDS = frozenset({"tenant", "receipt", "domain", "tenant_node", "integration", "engagement", "tenant_draft",
                    "engagement_draft", "super_tenant_profile", "tenant_asset", "tenant_contract_draft",
                    "super_tenant_branding", "super_tenant_integration", "account_profile", "supporting_document",
                    "signing_policy_default", "engagement_anchor", "engagement_revoke_anchor",
                    AUDIT_CHECKPOINT_KIND})


class CstoreTenantAdministrationStore:
  def __init__(self, owner, namespace):
    self._owner = owner
    self._namespace = namespace

  @property
  def namespace(self):
    return self._namespace

  def _location(self, kind, ids):
    if (not isinstance(self._namespace, str) or not self._namespace.strip()
        or kind not in _KINDS or not ids
        or any(not isinstance(value, str) or not value.strip() for value in ids)):
      raise TenantStoreError("Invalid tenant storage binding")
    scope = ["redmesh", "audit-checkpoints", 1] if kind == AUDIT_CHECKPOINT_KIND else ["redmesh", "tenancy", 1]
    hkey = json.dumps([*scope, self._namespace], separators=(",", ":"))
    key = json.dumps([kind, self._namespace, *ids], separators=(",", ":"))
    return hkey, key

  def get(self, kind, *ids):
    hkey, key = self._location(kind, ids)
    try:
      raw = self._owner.chainstore_hget(hkey=hkey, key=key)
    except Exception as exc:
      raise TenantStoreError("Tenant storage cannot be read") from exc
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
    if kind in ("engagement_anchor", "engagement_revoke_anchor"):
      try:
        validate_engagement_anchor(raw, ids)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid engagement anchor storage record") from exc
    if kind == AUDIT_CHECKPOINT_KIND:
      try:
        validate_audit_checkpoint(raw, ids, self._namespace)
      except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise TenantStoreError("Invalid audit checkpoint storage record") from exc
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

  def _records(self, kind):
    hkey, _ = self._location(kind, ("enumeration",))
    try:
      records = self._owner.chainstore_hgetall(hkey=hkey)
    except Exception as exc:
      raise TenantStoreError("Tenant storage cannot be enumerated") from exc
    if not isinstance(records, dict) or len(records) > MAX_ENUMERATED_RECORDS:
      raise TenantStoreError("Tenant storage enumeration is unavailable")
    return records

  def _fields(self, kind, tenant_id=None, node_address=None, on_invalid_field=None, unreadable_invalid=False):
    for key, raw in self._records(kind).items():
      # A deleted record (RM-107 `delete`) is a tombstone, not a row. `unreadable_invalid`: a kind that is never deleted
      # reports such a key as invalid instead (the real CStore keeps keys whose value reads as None).
      if raw is None and not unreadable_invalid:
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
          if on_invalid_field is None:
            raise
          on_invalid_field(field[2:])  # the caller makes it that row's failure and the scan goes on
          continue
        if raw is None:
          on_invalid_field(field[2:])  # `unreadable_invalid`: an enumerated key with no readable value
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
    return [self._validate(raw, "engagement", ids) for ids, raw in self._fields("engagement", tenant_id)]

  def list_all_engagements(self):
    """RM-105 phase 2: `(rows, unreadable)`: every validated engagement of the namespace, and the ids of the rows
    that do not validate, so one corrupt row costs only itself in the anchor sweep (as `list_tenant_records`)."""
    rows, unreadable = [], []
    for ids, raw in self._fields("engagement", on_invalid_field=unreadable.append):
      try:
        rows.append(self._validate(raw, "engagement", ids))
      except TenantStoreError:
        unreadable.append(ids)
    return rows, unreadable

  def list_engagement_anchors(self, kind):
    """RM-105 phase 2: every anchor row of one kind (`engagement_anchor` or `engagement_revoke_anchor`) as
    `{(tenant_id, engagement_id): row}`; a row that does not validate is left out, so the sweep treats it as
    absent and the chain read decides (the registry anchors a key once)."""
    if kind not in ("engagement_anchor", "engagement_revoke_anchor"):
      raise TenantStoreError("Invalid tenant storage binding")
    found = {}
    for ids, raw in self._fields(kind, on_invalid_field=lambda ids: None):  # a malformed key skips only its row
      try:
        found[tuple(ids)] = self._validate(raw, kind, ids)
      except TenantStoreError:
        continue
    return found

  def list_audit_checkpoints(self, chain_id, recent=None):
    """RM-291 phase 2: `(rows, invalid)`: the checkpoints of one audit chain as `{(chain_id, padded seq_to): row}` in
    `seq_to` order, and the ids of the rows that do not validate (as `list_all_engagements`), so a corrupt row costs
    only itself and the caller still counts it. The rows have their own hkey, so their number never touches the
    tenancy enumeration. `recent`: keep the rows not yet `verified` and the newest `recent` ones, which is all the
    sweep reads; the verifier passes None and reads every row."""
    self._location(AUDIT_CHECKPOINT_KIND, (chain_id,))
    found, invalid = {}, []
    for ids, raw in sorted(self._fields(AUDIT_CHECKPOINT_KIND, chain_id, on_invalid_field=lambda ids: invalid.append(tuple(ids)),
                                 unreadable_invalid=True),
                           key=lambda item: item[0]):
      try:
        found[tuple(ids)] = self._validate(raw, AUDIT_CHECKPOINT_KIND, ids)
      except TenantStoreError:
        invalid.append(tuple(ids))
    # simplicity: every checkpoint row is read and validated per call, and the hkey fails past MAX_ENUMERATED_RECORDS
    # rows (about 1M audit entries at 100 per checkpoint, far above the expected volume); revisit with bucketed
    # hkeys (one per range of seqs) when a deployment's checkpoint count nears CHECKPOINT_ROWS_WARNING.
    over = len(found) + len(invalid) > CHECKPOINT_ROWS_WARNING
    if over != self._owner.__dict__.get("_audit_checkpoint_rows_over", False):
      self._owner._audit_checkpoint_rows_over = over  # one log line per change of state
      if over:
        self._owner.P(f"[AUDIT] The audit checkpoint store holds more than {CHECKPOINT_ROWS_WARNING} rows; "
                      f"listing stops at {MAX_ENUMERATED_RECORDS}.", color='y')
    if recent is not None:
      newest = set(list(found)[-recent:]) if recent else set()
      found = {ids: row for ids, row in found.items() if ids in newest or row["status"] != "verified"}
    return found, invalid

  def list_supporting_documents(self, tenant_id, owner_id):
    """RM-261. One owner's supporting documents, oldest first; a malformed one fails the read closed."""
    self._location("supporting_document", (tenant_id, owner_id))
    rows = [self._validate(raw, "supporting_document", ids)
            for ids, raw in self._fields("supporting_document", tenant_id) if ids[0:2] == [tenant_id, owner_id]]
    return sorted(rows, key=lambda row: (row["uploaded_at"], row["document_id"]))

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

  def _is_foundation_projection(self, decoded, ids):
    return (isinstance(decoded, dict) and "kind" not in decoded and "ids" not in decoded
            and len(ids) == 1 and type(decoded.get("schemaVersion")) is int
            and decoded["schemaVersion"] == 1 and decoded.get("namespace") == self._namespace
            and decoded.get("tenant_id") == ids[0] and type(decoded.get("active")) is bool
            and type(decoded.get("allow_pentester")) is bool)

  def list_tenant_records(self):
    """RM-292 phase 4a: `(rows, unreadable)`: every validated tenant row, active or not (a prepared tenant and
    one being deleted included), and the ids of the rows that do not validate, so one corrupt row costs only
    itself. `list_tenants` lists the active ones only."""
    rows, unreadable = [], []
    for ids, raw in self._fields("tenant", on_invalid_field=lambda ids: unreadable.append(str(ids[0]))):
      try:
        decoded = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
        if self._is_foundation_projection(decoded, ids):
          continue  # never published here (as `list_tenants`); any other object fails validation below
        rows.append(self._validate(decoded, "tenant", ids))
      except (ValueError, UnicodeError, RecursionError, TenantStoreError):
        unreadable.append(str(ids[0]))
    # A corrupt duplicate key of a tenant that also has a valid row is not that tenant's failure.
    valid = {row["tenant_id"] for row in rows}
    return rows, sorted({tenant_id for tenant_id in unreadable if tenant_id not in valid})

  def list_tenants(self):
    rows = []
    for ids, raw in self._fields("tenant"):
      try:
        decoded = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
      except (ValueError, UnicodeError, RecursionError) as exc:
        raise TenantStoreError("Invalid tenant storage record") from exc
      # Foundation projections have no administration DTO fields and were never published here.
      if isinstance(decoded, dict) and "kind" not in decoded and "ids" not in decoded:
        if self._is_foundation_projection(decoded, ids):
          continue
        raise TenantStoreError("Invalid tenant storage record")
      row = self._validate(decoded, "tenant", ids)
      if type(row.get("active")) is not bool or type(row.get("allow_pentester")) is not bool:
        raise TenantStoreError("Invalid tenant storage record")
      if row["active"]:
        rows.append(row)
    return rows

