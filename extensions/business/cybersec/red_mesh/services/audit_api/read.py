"""Audit reads: the job audit log, the persistent entry list and the quarantine list (RM-313 WP-34).

Moved from `pentester_api_01.py` without a change of behaviour. The plugin keeps one-line delegating methods.
A name a test patches on the plugin module is read from it at call time (`host`), so the patch still reaches this code.
"""
from ...services import query as read_query
from ...services.config import get_attestation_config
from . import chain as chain_view
from ...services.demo_audit import is_demo_tenant_id
from ...services.resilience import _safe_log
from ...tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from ...tenancy.administration import AdministrationDenied
from ...tenancy.audit import mask_node_facts
from ...tenancy.audit_checkpoints import entry_anchor
from ...tenancy.identity import resolve_actor
from ...tenancy.ports import AuditStoreError, TenantStoreError
from ._host import host


def get_audit_log(self, limit: int = 100, request_actor: dict = None, tenant_id: str = None):
  """The body of the `get_audit_log` endpoint; the plugin method delegates here."""
  return host.PentesterApi01Plugin._read_operation(self, request_actor, tenant_id,
    # `_read_operation` has admitted `audit:view` on this tenant before the projection runs, which
    # is what lets the read return the tenant's own `launch_refused` rows from the shared log.
    lambda jobs, mode: read_query.get_job_audit(self, limit, checked_jobs=jobs, snapshot_mode=mode,
                                                tenant_id=tenant_id.strip() if isinstance(tenant_id, str) else None),
    list_jobs=True, operation="audit:view")


def list_audit_events(self, request_actor: dict = None, tenant_id: str = None,
                      actor: str = None, action: str = None, from_ms: int = None,
                      to_ms: int = None, cursor: int = 0, limit: int = 100):
  """The body of the `list_audit_events` endpoint; the plugin method delegates here."""
  try:
    service = host.PentesterApi01Plugin._execution_service(self)
    account, denial = resolve_actor(request_actor, service.accounts)
    if denial:
      return {"success": False, "error": denial["error"], "status_code": denial["status_code"]}
    admin = host.holds_platform_role(account)
    if tenant_id is None and not admin:
      raise AdministrationDenied(404, "not_found")
    if tenant_id is not None and not admin:
      service.authorize_tenant_for_account(account, tenant_id, "audit:view")
    if tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id.strip() or is_demo_tenant_id(tenant_id)):
      raise AdministrationDenied(404, "not_found")  # a Demo tenant's trail is the Demo exit's (RM-308), never a Live route's
    audit = host.PentesterApi01Plugin._audit_store(self)
    data = audit.list(tenant_id=tenant_id, actor=actor, action=action, from_ms=from_ms, to_ms=to_ms,
                      cursor=cursor, limit=limit)
    # RM-291: the checkpoint that covers each entry and its state (`None`: not yet anchored). The checkpoint
    # range is deployment-wide and holds no foreign content, so a tenant reader gets it for its own entries too.
    # With on-chain proof disabled no entry shows an anchor, whatever an earlier configuration anchored; when the
    # checkpoints cannot be listed the page still answers, with the anchor `unknown`.
    data["proof"] = get_attestation_config(self)["PROOF"]  # "disabled": the console says so instead of "not yet anchored"
    if data["proof"] == "disabled":
      anchor_of = lambda seq: None
    else:
      try:
        rows = list(CstoreTenantAdministrationStore(self, audit.namespace).list_audit_checkpoints(audit.namespace)[0].values())
        anchor_of = lambda seq: entry_anchor(seq, rows)
      except Exception as exc:
        _safe_log(self, f"Audit checkpoints could not be listed: {type(exc).__name__}", color="y")
        anchor_of = lambda seq: "unknown"
    shown = (lambda entry: entry) if admin else mask_node_facts  # the full node IP is for the platform admin only (RM-313 design 7)
    entries = [{**shown(entry), "anchor": anchor_of(entry["seq"])} for entry in data["entries"]]
    # RM-313 Thin V2: each entry's chain row, the chain status and what needs attention (the page is already the caller's own entries).
    data["entries"], data["chain_status"], data["attention"] = chain_view.decorate(self, audit.namespace, entries, admin, tenant_id)
    return {"success": True, "data": data}
  except AdministrationDenied as exc:
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except (TenantStoreError, AuditStoreError) as exc:
    _safe_log(self, f"Audit list failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}
  except Exception as exc:
    _safe_log(self, f"Audit list failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}


def list_audit_quarantine(self, request_actor: dict = None):
  """The body of the `list_audit_quarantine` endpoint; the plugin method delegates here."""
  try:
    service = host.PentesterApi01Plugin._execution_service(self)
    account, denial = resolve_actor(request_actor, service.accounts)
    if denial:
      return {"success": False, "error": denial["error"], "status_code": denial["status_code"]}
    if not host.holds_platform_role(account):
      return {"success": False, "error": "not_found", "status_code": 404}
    return {"success": True, "data": {"entries": host.PentesterApi01Plugin._audit_store(self).list_quarantine()}}
  except (TenantStoreError, AuditStoreError):
    return {"success": False, "error": "unavailable", "status_code": 503}


def get_audit_entry(self, seq, request_actor: dict = None, tenant_id: str = None):
  """The body of the `get_audit_entry` endpoint: one entry with its chain row and the node's own chain check. Same admission and tenant
  filter as the list; an entry that is not the tenant's is not found."""
  try:
    account = host.PentesterApi01Plugin._audit_chain_caller(self, request_actor, tenant_id)
    if type(seq) is not int or seq < 1:
      raise AdministrationDenied(400, "invalid_request")
    audit = host.PentesterApi01Plugin._audit_store(self)
    detail = chain_view.entry_detail(self, audit, seq, tenant_id, host.holds_platform_role(account))
    if detail is None:
      raise AdministrationDenied(404, "not_found")
    return {"success": True, "data": detail}
  except AdministrationDenied as exc:
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except Exception as exc:
    _safe_log(self, f"Audit entry read failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}


def get_audit_chain_status(self, request_actor: dict = None, tenant_id: str = None):
  """The chain status alone, for a banner that must not wait for a list: `{chain_status}` (tenant reader: `delayed` only)."""
  try:
    account = host.PentesterApi01Plugin._audit_chain_caller(self, request_actor, tenant_id)
    audit = host.PentesterApi01Plugin._audit_store(self)
    status = chain_view.status_of(self, chain_view._refs(self, audit.namespace), host.holds_platform_role(account))
    return {"success": True, "data": {"chain_status": status}}
  except AdministrationDenied as exc:
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except Exception as exc:
    _safe_log(self, f"Audit chain status failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}
