"""Audit writes: the V1 append helpers and the `record_audit_event` endpoint body (RM-313 WP-34).

Moved from `pentester_api_01.py` without a change of behaviour. The plugin keeps one-line delegating methods.
A name a test patches on the plugin module is read from it at call time (`host`), so the patch still reaches this code.
"""
import json
import re
from ...services import action_wallet_signature as action_wallet, report_wallet_signature as report_wallet
from ...services import audit_chainref, chain_service
from ...services.demo_audit import is_demo_tenant_id
from ...services.resilience import _safe_log
from ...tenancy import tenancy_namespace
from ...tenancy.adapters.cstore_audit import CstoreAuditStore
from ...tenancy.administration import AdministrationDenied
from ...tenancy.audit import AUDIT_LOCK, JOB_FIELDS, new_body
from ...tenancy.audit_emitter import EmitterInvalid, is_access_decision, validate_emitted
from ...tenancy.identity import IdentityStoreError
from ...tenancy.ports import AuditRequestConflict, AuditStoreError, TenantStoreError
from datetime import datetime, timezone
from ._host import host


def audit_store(self):
  return CstoreAuditStore(self, tenancy_namespace(self))


def log_local_audit_event(self, event_type, details):
  """Append to the process log and the bounded in-memory deque only; never to the chain."""
  entry = {
    "timestamp": host.time.time(),
    "event": event_type,
    "node": getattr(self, "ee_addr", "unknown"),
    "node_alias": getattr(self, "ee_id", "unknown"),
    **{key: value for key, value in details.items() if key in host.PentesterApi01Plugin.LOCAL_AUDIT_FIELDS},
  }
  # `reason` is a code here; an operator's free text stays in the hashed payload only.
  if not (isinstance(entry.get("reason"), str) and re.fullmatch(r"[a-z0-9_]{1,128}", entry["reason"])):
    entry.pop("reason", None)
  if callable(getattr(self, "P", None)):
    self.P(f"[AUDIT] {event_type}: {json.dumps(entry, default=str)}")
  if getattr(self, "_audit_log", None) is not None:
    self._audit_log.append(entry)


def log_local_refusal(self, event_type, request_id, actor, reason):
  """Writer step 3: a concealed refusal of a durable request leaves no chain entry, only this local record."""
  host.PentesterApi01Plugin._log_local_audit_event(self, f"{event_type}_refused", {
    "audit_request_id": request_id, "actor": actor, "outcome": "refused", "reason": reason})


def log_audit_event(self, event_type, details, *, required=False, projection=None):
  """
  Append a structured event to the in-memory log and the deployment chain.

  Parameters
  ----------
  event_type : str
    Event category (e.g. ``"scan_launched"``, ``"scan_completed"``).
  details : dict
    Event metadata for the in-memory log.
  projection : dict, optional
    Server-resolved durable fields and change parameters. Never copied to the in-memory log.
  required : bool
    RM-308 first version: a failed append (outage, head mismatch) never blocks the caller; it logs one error line
    (action, actor, reason) and returns None. Only the audit's own endpoints pass True. A request-id conflict is not
    a failed append: it always raises, so the caller conceals the replay.

  Returns
  -------
  Durable entry on success; None when the append fails.
  """
  try:
    body = host.PentesterApi01Plugin._audit_body(self, event_type, details, projection)
    if is_demo_tenant_id(body.get("tenant_id")):
      # The one append to the deployment chain: a Demo tenant's trail is the Demo exit's (RM-308), never this chain's.
      raise AuditStoreError("Demo tenant id on the deployment chain")
    store = self._audit_store()
    recording = audit_chainref.recording_on(self)
    if recording:
      audit_chainref.attach(store)  # RM-313: the intent row, written before the slot write
    stored = store.append(body)
    replayed = getattr(store, "last_append_replayed", False)
    if not replayed:  # a replay is refused by its endpoint, which records that refusal instead
      host.PentesterApi01Plugin._log_local_audit_event(self, event_type, details)
      if recording:
        chain_service.enqueue(self, audit_chainref.EVENT_TYPE, stored)  # idempotent; never raises, never waits for the chain
    return {**stored, "_already_decided": replayed}
  except Exception as exc:
    if isinstance(exc, AuditRequestConflict):
      # A decided request id with other content: concealed by the caller, kept here as the local refusal.
      host.PentesterApi01Plugin._log_local_refusal(
        self, event_type, details.get("audit_request_id"), details.get("actor"), "request_conflict")
      raise AuditRequestConflict("Audit append unavailable") from exc
    host.PentesterApi01Plugin._log_local_audit_event(self, event_type, details)
    host.PentesterApi01Plugin._audit_alert(self, exc, event_type, details.get("actor") or "system")  # the body's own default
    if required:
      raise AuditStoreError("Audit append unavailable") from exc
  return


def audit_alert(self, exc, event_type=None, actor=None):
  """The bounded process and in-memory alert for a failed audit append or lookup; never the cause's text."""
  alert = "audit_chain_conflict" if isinstance(exc, AuditStoreError) and str(exc) == "audit_chain_conflict" else "audit_append_failed"
  actor = re.sub(r"\s", "?", str(actor))[:128]  # one line, bounded, whatever spelling the caller used
  where = f" action={event_type} actor={actor} reason={type(exc).__name__}" if event_type else ""
  _safe_log(self, f"Audit append failed: {alert}{where}", color="r")
  if getattr(self, "_audit_log", None) is not None:
    self._audit_log.append({"timestamp": host.time.time(), "event": alert})


def lookup_decision(self, event, details, request_id, actor, *, strict=False):
  """The durable decision of a request id, for a replay check. A conflict is a concealed refusal with a
  local record. Any other store error is an outage: RM-308 treats it as "not decided" and logs it (the
  request proceeds); `strict` (the audit's own endpoints) raises a 503 instead."""
  try:
    return self._audit_store().lookup_decision(self._audit_body(event, details))
  except AuditStoreError as exc:
    if not isinstance(exc, AuditRequestConflict):
      self._audit_alert(exc, event, actor)
      if not strict:
        return None
      raise TenantStoreError("Audit lookup unavailable") from exc
    self._log_local_refusal(event, request_id, actor, "request_conflict")
    raise


def audit_body(self, event_type, details, projection=None):
  # Existing emitters vary in detail; project only references into fixed durable schema.
  # No free-form metadata enters CStore, including document text, names or credentials.
  if projection is not None:
    details = {**details, **projection}
  identifiers = ("job_id", "engagement_id", "document_id", "object_id", "tenant_id", "draft_id", "account_id")
  object_kind, object_id = next(((key[:-3], details[key]) for key in identifiers
                                 if isinstance(details.get(key), str) and details[key]),
                                ("deployment", "deployment"))
  if projection is not None:
    object_id = projection["object_id"]
  object_kind = details.get("object_kind", object_kind)
  account_id = details.get("actor")
  if not isinstance(account_id, str) or not account_id:
    account_id = "system"
  actor = {"account_id": account_id, "role": details.get("actor_role", "system" if account_id == "system" else "unknown"),
           "source": details.get("source", "system" if account_id == "system" else "api")}
  rejected = event_type in ("job_write_owner_rejected", "terminal_write_rejected")
  outcome = details.get("outcome")
  if outcome not in ("allowed", "refused", "failed"):
    outcome = "refused" if event_type.endswith("_refused") or rejected else "allowed"
  reason = details.get("reason", event_type if rejected else None) if outcome != "allowed" else None
  tenant_id = details.get("tenant_id")
  if tenant_id is None and isinstance(details.get("job_id"), str):
    job = host.PentesterApi01Plugin._get_job_state_repository(self).get_job(details["job_id"])
    binding = job.get("execution_binding") if isinstance(job, dict) else None
    if not isinstance(binding, dict) or binding.get("namespace") != tenancy_namespace(self):
      raise AuditStoreError("Audit job tenant unavailable")
    tenant_id = binding.get("tenant_id")
  body = new_body(tenant_id=tenant_id, actor=actor, action=event_type,
                  object_kind=object_kind, object_id=object_id, outcome=outcome,
                  reason=reason if isinstance(reason, str) else None,
                  **({"requested_id": details["audit_request_id"]} if "audit_request_id" in details else {}),
                  payload=details.get("change_payload", {}))
  if type(details.get("ref_seq")) is int:
    body["ref_seq"] = details["ref_seq"]
  if details.get("decision") is True:  # a write-ahead entry: the decision taken, not the outcome (contract §Failure rule)
    body["decision"] = True
  if type(details.get("observed_generation")) is int:  # stop-all: the marker generation seen at decision time
    body["observed_generation"] = details["observed_generation"]
  # RM-292 phase 3: a wallet-signed decision commits to its signature; the validator bounds both fields.
  if isinstance(details.get("actor_signature"), str):
    body["actor_signature"] = details["actor_signature"]
  if type(details.get("wallet_signed")) is bool:
    body["wallet_signed"] = details["wallet_signed"]
  facts = details.get("entry_facts")  # RM-313: the job entries' own fields (`services/job_chain.py`); the validator allows them on those actions only
  if isinstance(facts, dict):
    body.update({key: value for key, value in facts.items() if key in JOB_FIELDS})
  return body


def log_emitter_denial(self, error_class):
  """In-memory record of a refused emitter call: the error class only, never the token. One row per
  class per minute, so an unauthenticated caller cannot push real events out of the bounded log; the
  row counts the denials suppressed since the previous row of its class. The window runs on the
  monotonic clock (a wall-clock step cannot stretch it) and the count stops at the cap."""
  now = host.time.monotonic()
  seen = self.__dict__.setdefault("_emitter_denial_logged", {})
  last, suppressed = seen.get(error_class, (None, 0))
  if last is not None and now - last < host.PentesterApi01Plugin.EMITTER_DENIAL_LOG_SECONDS:
    seen[error_class] = (last, min(suppressed + 1, host.PentesterApi01Plugin.EMITTER_DENIAL_COUNT_CAP))
    return
  seen[error_class] = (now, 0)
  if getattr(self, "_audit_log", None) is not None:
    self._audit_log.append({"timestamp": host.time.time(), "event": "audit_emitter_refused", "reason": error_class,
                            "suppressed": suppressed})


def record_audit_event(self, token: str, event: str = "", request_id: str = "", tenant_id: str = None,
                       actor: dict = None, object_ref: dict = None, outcome: str = "allowed",
                       reason: str = None, payload: dict = None, ref_seq: int = 0, decision: bool = False,
                       wallet_signature: dict = None, reviewed_intent: dict = None):
  """The body of the `record_audit_event` endpoint; the plugin method delegates here."""
  auth_error = host.validate_backend_token(token)
  if auth_error:
    host.PentesterApi01Plugin._log_emitter_denial(self, auth_error.get("error_class", "unauthorized"))
    return auth_error
  try:
    details = validate_emitted(event=event, request_id=request_id, tenant_id=tenant_id, actor=actor,
                               object_ref=object_ref, outcome=outcome, reason=reason, payload=payload,
                               ref_seq=ref_seq, decision=decision, wallet_signature=wallet_signature,
                               reviewed_intent=reviewed_intent)
  except EmitterInvalid:
    return {"success": False, "error": "invalid_request", "status_code": 400}
  if is_demo_tenant_id(details.get("tenant_id")):  # `_log_audit_event` refuses it too; this answers the caller's error
    return {"success": False, "error": "invalid_request", "status_code": 400}
  if not is_access_decision(event, decision):
    try:
      entry = host.PentesterApi01Plugin._log_audit_event(self, event, details, required=True)
    except AuditRequestConflict:
      return {"success": False, "error": "not_found", "status_code": 404}
    except AuditStoreError:
      return {"success": False, "error": "audit_append_failed", "status_code": 503}
    return {"success": True, "data": {"seq": entry["seq"], "entry_hash": entry["entry_hash"],
                                      "already_decided": bool(entry.get("_already_decided"))}}
  # An access decision reads the account (and takes the administration lock) before it takes the audit lock: the
  # one order is administration, then audit, as in the administration service's own appends. A move after this
  # read is caught by the Navigator's fence after the append.
  try:
    answer = host.PentesterApi01Plugin._access_decision(self, event, details, wallet_signature, reviewed_intent)
  except AdministrationDenied as denied:
    return {**denied.details, "success": False, "error": denied.error, "status_code": denied.status_code}
  except AuditRequestConflict:
    return {"success": False, "error": "not_found", "status_code": 404}
  except (AuditStoreError, TenantStoreError, IdentityStoreError):
    return {"success": False, "error": "audit_append_failed", "status_code": 503}
  if answer.get("replayed") is not None:
    return host.PentesterApi01Plugin._replayed_decision(answer["replayed"])
  # The request-id lookup, the signature record and the append are one step: a signed and an unsigned submission
  # of one decision cannot both miss the lookup, and the record is written just before the entry that commits to it.
  try:
    with AUDIT_LOCK:
      existing = host.PentesterApi01Plugin._lookup_decision(self, event, details, details["audit_request_id"], details["actor"],
                                                         strict=True)
      if existing is not None:
        return host.PentesterApi01Plugin._replayed_decision(existing)
      signed = host.PentesterApi01Plugin._commit_signature(self, answer["verified"], answer["marked"])
      entry = host.PentesterApi01Plugin._log_audit_event(self, event, {**answer["details"], **signed}, required=True)
  except AuditRequestConflict:
    return {"success": False, "error": "not_found", "status_code": 404}
  except (AuditStoreError, TenantStoreError):
    return {"success": False, "error": "audit_append_failed", "status_code": 503}
  data = {"seq": entry["seq"], "entry_hash": entry["entry_hash"], "already_decided": bool(entry.get("_already_decided"))}
  # A signature counts only for the entry this call appended; a replay reports what the stored entry carries.
  appended = not data["already_decided"]
  data.update(wallet_signed=(signed.get("wallet_signed") is True) if appended else "actor_signature" in entry,
              wallet_signature_committed=appended and "actor_signature" in signed)
  return {"success": True, "data": data}


def replayed_decision(existing):
  return {"success": True, "data": {"seq": existing["seq"], "entry_hash": existing["entry_hash"],
                                    "already_decided": True, "wallet_signed": "actor_signature" in existing,
                                    "wallet_signature_committed": False}}


def commit_signature(self, pending, marked):
  """Under the audit lock, just before the append: the record of a verified signature, and the entry's fields
  (`actor_signature`, `wallet_signed`). A record whose append then fails stays: when the failure came before the
  slot was written no entry commits to it, and a slot written but adopted later by recovery needs it (contract §14.4). A record the store cannot confirm leaves the decision
  unsigned (contract §14.6)."""
  signed = {}
  if pending is not None:
    verified, now = pending
    try:
      key = action_wallet.write_record(self, verified, datetime.fromtimestamp(now, timezone.utc).isoformat())
      signed = {"actor_signature": "sha256:" + key, "wallet_signed": True}
    except action_wallet.SignatureRecordError:
      pass
  if not signed and marked:
    signed = {"wallet_signed": False}
  return signed


def access_decision(self, event, details, wallet_signature, reviewed_intent):
  """RM-292 phase 4b (contract §14.4): the checks of an access decision, in order, before anything is written.

  A true replay answers with the stored entry and does nothing else (the lookup may repair indexes). Then the
  reviewed intent (`wallet_typed_data_mismatch`), the payload against the edge's own reading of the account
  (`account_changed`), and the signature (typed `wallet_*`). Returns `{replayed: entry}` or `{details, verified,
  marked}`: the checked signature (not yet recorded; the caller records it under the audit lock) and whether an
  unsigned entry is marked `wallet_signed: false`. Holds no audit lock. A signature record that cannot be confirmed
  leaves the decision unsigned (the wallet is an extra, never a gate)."""
  existing = host.PentesterApi01Plugin._lookup_decision(
    self, event, details, details["audit_request_id"], details["actor"], strict=True)
  if existing is not None:
    return {"replayed": existing}
  payload, tenant_id, actor = details["change_payload"], details["tenant_id"], details["actor"]
  service = host.PentesterApi01Plugin._execution_service(self)
  view = service.access_change_view(
    payload["operation"], payload["target_account_id"], tenant_id, payload["role"] or None, payload["state"] or None)
  if not view.get("success"):
    raise AdministrationDenied(view["status_code"], view["error"])
  view = view["data"]
  if tenant_id is None:  # a null tenant is a Super-Tenant Admin's platform change
    forwarding = service.accounts.get_account(actor)
    if forwarding is None or not host.holds_platform_role(forwarding):
      raise AdministrationDenied(400, "invalid_request")
  if view["entry_tenant_id"] != tenant_id:
    raise AdministrationDenied(400, "invalid_request")
  if reviewed_intent is not None:
    if not action_wallet.valid_intent(reviewed_intent, ("priorStateHash",)):
      raise AdministrationDenied(400, "invalid_request")
    try:
      action_wallet.check_intent(reviewed_intent, {"priorStateHash": view["prior_state_hash"]})
    except report_wallet.WalletRefusal as refusal:
      raise host.PentesterApi01Plugin._wallet_denied(refusal) from None
  expected_payload = {"before_roles": view["before_roles"], "after_roles": view["after_roles"],
                      "prior_state_hash": view["prior_state_hash"], **({"tenant_ids": view["tenant_ids"]} if view["tenant_ids"] else {})}
  if any(payload.get(key) != value for key, value in expected_payload.items()) or (
      "tenant_ids" in payload and "tenant_ids" not in expected_payload):
    raise AdministrationDenied(409, "account_changed")
  verified = None
  action_type = view["policy_type"]
  marked = view["mode"] == "user_wallet" or view["policy_unreadable"]
  if wallet_signature is not None:
    expected = action_wallet.build_message(
      action_type, deployment=tenancy_namespace(self), tenant_id=tenant_id, request_id=details["audit_request_id"],
      actor_account_id=actor, signed_at=0, operation=payload["operation"], targetAccountId=payload["target_account_id"],
      role=payload["role"], state=payload["state"], beforeRoles=view["before_roles"], afterRoles=view["after_roles"],
      priorStateHash=view["prior_state_hash"])
    verified = host.PentesterApi01Plugin._verified_signature(self, action_type, wallet_signature, expected)
  return {"details": details, "verified": verified, "marked": marked}
