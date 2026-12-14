"""Audit administration: the audited administration wrapper, the checkpoint sweep, repair and resubmit (RM-313 WP-34).

Moved from `pentester_api_01.py` without a change of behaviour. The plugin keeps one-line delegating methods.
A name a test patches on the plugin module is read from it at call time (`host`), so the patch still reaches this code.
"""
from ...services import audit_chainref, chain_service
from ...services.audit_checkpoint import ResubmitRefused, request_resubmit as request_audit_checkpoint_resubmit
from ...services.audit_compaction import compact_if_due as compact_audit_segments_if_due
from ...services.resilience import _safe_log
from ...tenancy import tenancy_namespace
from ...tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from ...tenancy.administration import AdministrationAuditDenied, AdministrationDenied, administration_unavailable
from ...tenancy.identity import resolve_actor
from ...tenancy.policy import TenantPolicyContext, resolve_operation_roles
from ...tenancy.ports import AuditStoreError, TenantStoreError
from ._host import host


def maybe_compact_audit_segments(self):
  """RM-291 phase 5: the throttled audit segment compaction. Last in the tick, after launches, so its R1FS calls
  never wait in front of a job launch; nothing here may stop a tick."""
  namespace = tenancy_namespace(self)
  if namespace is None:
    return
  try:
    audit = host.PentesterApi01Plugin._audit_store(self)
    compact_audit_segments_if_due(self, CstoreTenantAdministrationStore(self, namespace), audit)
  except Exception as exc:  # AuditStoreError (no chain identity) included: the entries stay in CStore
    self.P(f"[AUDIT] Segment compaction failed ({type(exc).__name__}); retried at the next interval.", color='y')


def audited_administration(self, operation, actor, event, *, tenant_id=None, object_id=None,
                            object_kind="tenant", authority=None, **kwargs):
  """Append inside the administration lock, after its validation and conflict checks."""
  decision = None
  replayed = []
  try:
    service = self._execution_service()
    account, denial = resolve_actor(actor, service.accounts)
    if denial:
      return {"success": False, "error": denial["error"], "status_code": denial["status_code"]}
    if tenant_id is None:
      role = "super_tenant_admin"
      authorizer = getattr(service, "authorize_platform", None)
      if callable(authorizer):
        authorized = authorizer(actor)
        if not authorized.get("success"):
          return authorized
      elif not host.holds_platform_role(account):
        return {"success": False, "error": "forbidden", "status_code": 403}
    else:
      tenant, _ = service.authorize_tenant_for_account(account, tenant_id, authority)
      roles, _ = resolve_operation_roles(account, authority, TenantPolicyContext(
        tenant_id, tenant["active"], tenant["allow_pentester"]))
      role = "super_tenant_admin" if "super_tenant_admin" in roles else min(roles)
    if operation == "update_tenant_allow_pentester" and type(kwargs.get("allow_pentester")) is not bool:
      raise AdministrationDenied(400, "invalid_request")
    if operation == "update_tenant_node_failure_policy" and kwargs.get("node_failure_policy") not in ("stop", "continue"):
      raise AdministrationDenied(400, "invalid_request")
    audit_details = {
      "tenant_id": tenant_id, "actor": account.account_id, "actor_role": role,
      "object_kind": object_kind, "object_id": object_id, "change_payload": kwargs,
      **({"audit_request_id": kwargs["request_id"]}
         if operation == "prepare_tenant" and "request_id" in kwargs else {}),
    }
    def on_replay(change, account_id):
      audit_details["actor"] = account_id
      audit_details["change_payload"] = change
      found = self._lookup_decision(event, audit_details, audit_details["audit_request_id"], account_id) is not None
      replayed.append(found)
      return found

    def before_change():
      nonlocal decision
      decision = self._log_audit_event(event, audit_details)
      if decision is not None and decision.get("_already_decided"):
        raise AdministrationDenied(404, "not_found")
    result = getattr(service, operation)(actor,
      **({"tenant_id": tenant_id} if tenant_id is not None else {}),
      **kwargs, before_change=before_change, **({"on_replay": on_replay} if operation == "prepare_tenant" else {}))
  except AdministrationDenied as exc:
    if replayed and replayed[-1] and isinstance(exc, AdministrationAuditDenied):
      self._log_local_refusal(event, audit_details["audit_request_id"], audit_details["actor"], "request_decided")
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except AuditStoreError:
    return {"success": False, "error": "not_found", "status_code": 404}
  except TenantStoreError:
    return administration_unavailable()
  if not result.get("success") and decision is not None and not decision.get("_already_decided"):
    self._log_audit_event(event + "_failed", {"tenant_id": tenant_id,
      "actor": audit_details["actor"], "actor_role": role, "outcome": "failed",
      "reason": result.get("error"), "ref_seq": decision["seq"]}, required=False)
  return result


def resubmit_audit_checkpoint(self, request_actor: dict = None, chain_id: str = None, seq_to: object = None):
  """The body of the `resubmit_audit_checkpoint` endpoint; the plugin method delegates here."""
  decision = None
  try:
    service = host.PentesterApi01Plugin._execution_service(self)
    account, denial = resolve_actor(request_actor, service.accounts)
    if denial:
      raise AdministrationDenied(denial["status_code"], denial["error"])
    if not host.holds_platform_role(account):
      raise AdministrationDenied(404, "not_found")
    audit = host.PentesterApi01Plugin._audit_store(self)
    if chain_id is not None and chain_id != audit.namespace:
      raise AdministrationDenied(404, "not_found")

    def before(row):
      nonlocal decision
      decision = host.PentesterApi01Plugin._log_audit_event(self, "audit_checkpoint_resubmit_requested", {
        "actor": account.account_id, "actor_role": "super_tenant_admin", "object_kind": "audit_checkpoint",
        "object_id": f"{audit.namespace}:{row['seq_to']}",
        "change_payload": {"chain_id": audit.namespace, "seq_from": row["seq_from"], "seq_to": row["seq_to"],
                           "root_hash": row["root_hash"], "status": row["status"], "reason": row.get("reason")}}, required=True)

    try:
      row, replayed = request_audit_checkpoint_resubmit(
        CstoreTenantAdministrationStore(self, audit.namespace), audit.namespace, seq_to, account.account_id, before)
      return {"success": True, "data": host.audit_checkpoint_resubmit_view(row, replayed)}
    except Exception:
      if decision is not None:  # the decision is on the chain; link any failure after it (refusal, store, view) to it
        host.PentesterApi01Plugin._log_audit_event(self, "audit_checkpoint_resubmit_requested_failed", {
          "actor": account.account_id, "actor_role": "super_tenant_admin", "object_kind": "audit_checkpoint",
          "object_id": decision["object"]["id"], "outcome": "failed", "ref_seq": decision["seq"]}, required=False)
      raise
  except (AdministrationDenied, ResubmitRefused) as exc:
    return {"success": False, "error": exc.error, "status_code": exc.status_code}
  except (TenantStoreError, AuditStoreError):
    return {"success": False, "error": "unavailable", "status_code": 503}
  except Exception as exc:
    _safe_log(self, f"Audit checkpoint resubmit failed: {type(exc).__name__}", color="r")
    return {"success": False, "error": "unavailable", "status_code": 503}


def repair_audit_chain(self, request_actor: dict = None):
  """The body of the `repair_audit_chain` endpoint; the plugin method delegates here."""
  try:
    service = host.PentesterApi01Plugin._execution_service(self)
    account, denial = resolve_actor(request_actor, service.accounts)
    if denial:
      return {"success": False, "error": denial["error"], "status_code": denial["status_code"]}
    if not host.holds_platform_role(account):
      return {"success": False, "error": "not_found", "status_code": 404}
    store = host.PentesterApi01Plugin._audit_store(self)
    recording = audit_chainref.recording_on(self)
    if recording:
      audit_chainref.attach(store)  # the repair entry is a trail entry like any other: its row is written the way `log_audit_event` writes it
    entry = store.repair({"account_id": account.account_id, "role": "super_tenant_admin", "source": "api"})
    if recording and isinstance(entry, dict):
      chain_service.enqueue(self, audit_chainref.EVENT_TYPE, entry)  # idempotent; never raises, never waits for the chain
    return {"success": True, "data": {"entry": entry}}
  except (TenantStoreError, AuditStoreError):
    return {"success": False, "error": "unavailable", "status_code": 503}
