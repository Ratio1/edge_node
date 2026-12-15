"""Audit verification: the chain check, the export and the caller admission they share (RM-313 WP-34).

Moved from `pentester_api_01.py` without a change of behaviour. The plugin keeps one-line delegating methods.
A name a test patches on the plugin module is read from it at call time (`host`), so the patch still reaches this code.
"""
from ...services.audit_chain_verify import verify_chain as verify_audit_chain_service
from ...services.audit_export import ExportRefused, MAX_EXPORT_ENTRIES, check_export, export_chain, take_call, verify_export
from ...services.demo_audit import is_demo_tenant_id
from ...services.resilience import _safe_log
from ...tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from ...tenancy.administration import AdministrationDenied
from ...tenancy.identity import resolve_actor
from . import chain as chain_view
from ._host import host


def audit_chain_caller(self, request_actor, tenant_id):
  """The account of an audit-chain read, admitted for `tenant_id` (None: the deployment-wide check, platform role
  only). A caller without the right gets not found, as the audit reads do."""
  service = host.PentesterApi01Plugin._execution_service(self)
  account, denial = resolve_actor(request_actor, service.accounts)
  if denial:
    raise AdministrationDenied(denial["status_code"], denial["error"])
  admin = host.holds_platform_role(account)
  if tenant_id is None and not admin:
    raise AdministrationDenied(404, "not_found")
  if tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id.strip()):
    raise AdministrationDenied(404, "not_found")
  if tenant_id is not None and is_demo_tenant_id(tenant_id):
    raise AdministrationDenied(404, "not_found")  # a Demo tenant's trail is the Demo exit's (RM-308), never a Live route's
  if tenant_id is not None and not admin:
    service.authorize_tenant_for_account(account, tenant_id, "audit:view")
  return account


def verify_audit_chain(self, request_actor: dict = None, tenant_id: str = None, chain_id: str = None,
                       export: dict = None):
  """The body of the `verify_audit_chain` endpoint; the plugin method delegates here."""
  try:
    if export is not None:
      if not isinstance(export, dict):
        raise ExportRefused(400, "export_unsupported")
      # The right is checked on the document's own mode and tenant before anything else reads or serializes it.
      account = host.PentesterApi01Plugin._audit_chain_caller(
        self, request_actor, export.get("tenant_id") if export.get("mode") == "tenant" else None)
      # Cheap checks first (the quota, then the entry count), then the Demo refusal, which scans the entries and costs
      # the caller no call; `check_export` measures the size after `take_call`.
      take_call(self, account.account_id, count=False)
      entries = export.get("entries")
      if (not isinstance(entries, list) or len(entries) <= MAX_EXPORT_ENTRIES) and host.is_demo_document(export):
        raise AdministrationDenied(404, "not_found")  # a Demo document is the Demo exit's (RM-308), never a Live route's
      take_call(self, account.account_id)
      check_export(self, export)
      return {"success": True, "data": verify_export(self, export)}
    host.PentesterApi01Plugin._audit_chain_caller(self, request_actor, tenant_id)
    audit = host.PentesterApi01Plugin._audit_store(self)
    if chain_id is not None and chain_id != audit.namespace:
      raise AdministrationDenied(404, "not_found")
    return {"success": True, "data": verify_audit_chain_service(
      self, CstoreTenantAdministrationStore(self, audit.namespace), audit, tenant_id=tenant_id)}
  except (AdministrationDenied, ExportRefused) as exc:
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except Exception as exc:
    _safe_log(self, f"Audit verify failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}


def export_audit_chain(self, request_actor: dict = None, tenant_id: str = None, chain_id: str = None,
                       seq_from: object = None, seq_to: object = None):
  """The body of the `export_audit_chain` endpoint; the plugin method delegates here."""
  try:
    account = host.PentesterApi01Plugin._audit_chain_caller(self, request_actor, tenant_id)
    take_call(self, account.account_id)
    audit = host.PentesterApi01Plugin._audit_store(self)
    if chain_id is not None and chain_id != audit.namespace:
      raise AdministrationDenied(404, "not_found")
    document = export_chain(self, CstoreTenantAdministrationStore(self, audit.namespace), audit,
                            tenant_id=tenant_id, seq_from=seq_from, seq_to=seq_to,
                            mask=not host.holds_platform_role(account))
    host.PentesterApi01Plugin._log_audit_event(self, "audit_exported", {
      "actor": account.account_id, "tenant_id": tenant_id, "object_kind": "audit_chain",
      "object_id": f"{document['mode']}:{document['seq_from']}-{document['seq_to']}",
      "actor_role": ("super_tenant_admin" if host.holds_platform_role(account) else
                     next((m.role for m in account.tenant_memberships if m.tenant_id == tenant_id), "unknown")),
      "change_payload": {"mode": document["mode"], "seq_from": document["seq_from"], "seq_to": document["seq_to"],
                         "tenant_id": tenant_id}}, required=True)
    # RM-313 WP-5: the export rows' chain state, beside the document (the document is what a verifier reads back and stays as it is).
    # Only entries the caller sees in full: a foreign entry given as hashes carries no state.
    return {"success": True, "data": document, "chain": chain_view.export_rows(self, audit.namespace, document["entries"])}
  except (AdministrationDenied, ExportRefused) as exc:
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except Exception as exc:
    _safe_log(self, f"Audit export failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}
