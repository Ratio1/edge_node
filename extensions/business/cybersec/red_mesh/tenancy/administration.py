"""Tenant control plane; memberships remain owned by the account identity provider.

Publication is the final tenant write, not a second receipt update. A verified active tenant is
also the completion marker, so uncertain successful publication cannot cause a retry to re-grant
an initial administrator. The lock/read-backs only mitigate local races; CStore's documented
distributed consistency limitations still apply.
"""
from datetime import datetime, timedelta, timezone
from functools import wraps
from collections import namedtuple
import copy
import json
import logging
import re
from threading import RLock
from uuid import UUID, uuid4

from .identity import IdentityStoreError, TenantMembership, canonical_account_id, holds_platform_role, resolve_actor
from .policy import (PLATFORM_ROLES, TENANT_LOCAL_ROLES, TenantPolicyContext, authorize_tenant_operation, resolve_tenant_roles,
                     resolve_operation_roles, valid_account_scope)
from .execution import CurrentExecutionFacts, ExecutionBinding, ResolvedExecutionContext
from .ports import TenantStoreError
from ..attestation_v2.body import activation_key, document_key, slot_document_id
from .nodes import NODE_ASSIGNMENT_MODES, node_assignment_mode, valid_node_address
from .deployment_nodes import global_ip, ip_reason, named_entry, node_readiness
from .assets import canonical_digest, normalize_name, valid_digest
from .integrations import integration_ids, valid_integration_id
from .engagements import (MAX_ENGAGEMENT_DOCUMENTS, SUSPEND_STATE_KEYS, EngagementInvalid, document_id_for, engagement_hash,
                          engagement_id_for, normalize_asset_requests,
                          normalize_context, asset_scope, with_scope,
                          asset_allows_unauthenticated, build_engagement_assets, check_credential_attempts, credential_attempts_of, normalize_engagement_assets, signed_flag, valid_doc_ref, valid_engagement_id,
                          ROE_RECORD_KEYS, check_conditional_cleared, is_conditional, normalize_declared_source_ips, normalize_exclusions,
                          normalize_local_window, normalize_window_tz, stop_all_generation, target_excluded,
                          HOST_CREDENTIALS, WINRM_UNSUPPORTED, host_credential_of, host_credential_view,
                          normalize_host_credential_entry)
from . import (account_profile, document_checks, drafts, engagement_drafts, node_operators, super_tenant_branding,
               super_tenant_integrations, super_tenant_profile, supporting_documents, tenant_assets, tenant_contracts)


_ADMINISTRATION_LOCK = RLock()
_MEMBER_ROLES = TENANT_LOCAL_ROLES
# RM-083 (owner, 2026-09-17): only a Super-Tenant Admin grants, removes or replaces these.
_PLATFORM_RESERVED_MEMBER_ROLES = frozenset({"tenant_pentester"})
_ACTIVE_STATE = "active"
_DEACTIVATED_STATE = "deactivated"
# RM-084 P7. The two states an administrator acts on; `deleting` is terminal and hidden everywhere.
_ACCOUNT_STATES = (_ACTIVE_STATE, _DEACTIVATED_STATE)
_VISIBLE_MEMBER_STATES = frozenset(_ACCOUNT_STATES)


class AdministrationDenied(Exception):
  def __init__(self, status_code, error, **details):
    self.status_code = status_code
    self.error = error
    # RM-109: a refusal may carry what the caller needs to act on it (`missing`, `holder`).
    self.details = details


def administration_unavailable():
  return {"success": False, "status": "error", "status_code": 503, "error": "unavailable"}


def _endpoint(method):
  @wraps(method)
  def call(*args, **kwargs):
    try:
      # Shared across service instances in this process, including authorization after queueing.
      with _ADMINISTRATION_LOCK:
        data = method(*args, **kwargs)
      return {"success": True, "status_code": 200, "data": data}
    except AdministrationDenied as exc:
      # Details first: they never override the fixed keys of the refusal.
      return {**exc.details, "success": False, "status": "error", "status_code": exc.status_code,
              "error": exc.error}
    except (IdentityStoreError, TenantStoreError):
      return administration_unavailable()
  return call


def _request_id(value):
  if not isinstance(value, str):
    raise AdministrationDenied(400, "invalid_request")
  try:
    normalized = str(UUID(value))
  except ValueError:
    raise AdministrationDenied(400, "invalid_request") from None
  if normalized != value:
    raise AdministrationDenied(400, "invalid_request")
  return normalized


def _domain(value):
  if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value):
    raise AdministrationDenied(400, "invalid_domain")
  return value


# RM-095 phase 1: a tenant is created around a signed contract and its legal details. RM-110: the
# party block may carry the optional customer fields too (`drafts.LEGAL_OPTIONAL_FIELDS`, empty
# allowed); a block written before them has the four keys only and is accepted as it is.
_LEGAL_FIELDS = drafts.LEGAL_FIELDS
_LEGAL_OPTIONAL_FIELDS = drafts.LEGAL_OPTIONAL_FIELDS
_CONTRACT_TEXT_FIELDS = ("store", "ref", "filename", "mime", "uploaded_at", "uploaded_by")


def _legal(value):
  """The normalized party block: exactly the keys given (the four required ones 1-200, an optional
  one 0-200), so a stored four-key block reads back unchanged and no default is written."""
  if (not isinstance(value, dict) or not set(_LEGAL_FIELDS) <= set(value)
      or not set(value) <= set(drafts.LEGAL_ALL_FIELDS)):
    raise AdministrationDenied(400, "legal_details_required")
  legal = {}
  for key in drafts.LEGAL_ALL_FIELDS:
    if key not in value:
      continue
    text = value[key].strip() if isinstance(value[key], str) else ""
    if not (0 if key in _LEGAL_OPTIONAL_FIELDS else 1) <= len(text) <= 200:
      raise AdministrationDenied(400, "legal_details_required")
    legal[key] = text
  return legal


def _legal_input(value):
  """RM-132: the one-step `prepare_tenant` party block as the caller sent it: `_legal`, then the
  contact formats. Only here: `_legal` alone is also the stored-row check, and a block written
  before the formats existed must keep reading, activating and replaying."""
  legal = _legal(value)
  try:
    return {**legal, **{key: drafts.LEGAL_FORMATS[key](legal[key]) for key in drafts.LEGAL_FORMATS if key in legal}}
  except drafts.DraftInvalid as exc:
    raise AdministrationDenied(400, exc.code) from None


def _legal_dto(legal):
  """RM-110: a stored block answers every party field, the optional ones empty when absent."""
  return None if legal is None else {**{key: "" for key in _LEGAL_OPTIONAL_FIELDS}, **legal}


def _valid_generated_block(value):
  """RM-110 `contract_generated` on a receipt or tenant: when the key is there, a full block. RM-127:
  with the nodes the pack printed, when it was generated since."""
  return value is not None and drafts.valid_generated(value, with_nodes=True)


def _contract_blocks(tenant):
  """RM-133: the tenant's further contracts (`contracts[c_<n>]`), validated, in id order; `{}` for a
  row written before the map existed. A malformed block fails the read closed."""
  blocks = tenant.get("contracts")
  if blocks is None:
    return {}
  if (not isinstance(blocks, dict)
      or any(not tenant_contracts.valid_block(contract_id, block, _valid_contract) for contract_id, block in blocks.items())):
    raise TenantStoreError("Invalid tenant contracts record")
  return {contract_id: blocks[contract_id] for contract_id in tenant_contracts.sorted_ids(blocks)}


def _contract_in_force(tenant):
  """RM-249: the id of the tenant's contract in force; every other contract is archived."""
  return tenant_contracts.in_force(_contract_blocks(tenant))


def _contract_term(tenant, contract_id):
  """`{effective_from, effective_until}` of one contract of the tenant; `c_1` keeps it in the governance block, so a
  tenant published without one has an empty term."""
  if contract_id == tenant_contracts.FIRST_CONTRACT_ID:
    return ((tenant.get("governance") or {}).get("effective") or {}).get("contract") or {}
  block = _contract_blocks(tenant)[contract_id]
  return {key: block[key] for key in ("effective_from", "effective_until")}


def _contract_printed_terms(tenant, contract_id):
  """RM-404: the `contract_terms` one contract of the tenant printed; None for a contract without them."""
  if contract_id == tenant_contracts.FIRST_CONTRACT_ID:
    generated = tenant.get("contract_generated")
  else:
    generated = (_contract_blocks(tenant).get(contract_id) or {}).get("contract_generated")
  return (generated or {}).get("terms")


def _record_authority(tenant, contract_id):
  """RM-382: `drafts.authority` of one contract of the tenant: the tenant's basis, and the testing authorizer of
  that record (`c_1` keeps it on the tenant row)."""
  source = tenant if contract_id == tenant_contracts.FIRST_CONTRACT_ID else _contract_blocks(tenant).get(contract_id)
  return drafts.authority({"authority_basis": drafts.authority_basis(tenant),
                           "testing_authorizer": (source or {}).get("testing_authorizer")})


def _contract_nodes(tenant):
  """RM-127: the nodes the tenant's contract printed; empty for a one-step tenant and for one activated
  from a pack generated before RM-127. RM-249: the nodes of the contract in force alone (an
  archived contract's nodes are not the tenant's)."""
  in_force = _contract_in_force(tenant)
  if in_force == tenant_contracts.FIRST_CONTRACT_ID:
    return list((tenant.get("contract_generated") or {}).get("nodes") or ())
  return [dict(entry) for entry in _contract_blocks(tenant)[in_force]["nodes"]]


# RM-211: what `_engagement_launch_set` read: see its docstring.
LaunchSet = namedtuple("LaunchSet", "considered reasons fixed active peers directory node_ips")
# RM-343: the reasons a node's current IP does not match its contract's pack; the launch refusal and the
# node rows carry the contract and current IP for them.
IP_REASONS = ("ip_changed", "ip_unknown")


def _contract_sha256s(tenant):
  """RM-133: the sha256 of every contract of the tenant, `c_1` first."""
  contract = tenant.get("contract")
  return ([contract["sha256"]] if _valid_contract(contract) else []) + [
    block["contract"]["sha256"] for block in _contract_blocks(tenant).values()]


def _refuse_same_contract(tenant, document, signed_hashes):
  """RM-410. `contract_in_use` when `document` is one of the tenant's contracts: the same file, or the same signed
  part under other validation data. `signed_hashes` `{file sha256: signed-part sha256}` was read outside the lock and
  must cover all of them."""
  existing = _contract_sha256s(tenant)
  hashes = signed_hashes or {}
  if not {*existing, document["sha256"]} <= set(hashes):
    raise AdministrationDenied(409, "draft_changed")
  if {document["sha256"], hashes[document["sha256"]]} & {value for sha in existing for value in (sha, hashes[sha])}:
    raise AdministrationDenied(409, "contract_in_use")


def _valid_contract(value):
  return (isinstance(value, dict)
          and set(value) == {*_CONTRACT_TEXT_FIELDS, "sha256", "size_bytes", *signed_flag(value)}
          and all(isinstance(value[key], str) and value[key] for key in _CONTRACT_TEXT_FIELDS)
          and isinstance(value["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None
          and type(value["size_bytes"]) is int and value["size_bytes"] > 0)


# RM-109: what a draft activation adds to the receipt; the tenant copies all but the draft id.
_DRAFT_TENANT_FIELDS = ("compliance_types", "framework_agreement", "data_handling", "governance")
_DRAFT_RECEIPT_FIELDS = ("draft_id", *_DRAFT_TENANT_FIELDS)
# RM-382: on the receipt and tenant of an internal-authority activation only, both or neither; outside the set
# above so receipts written before it stay valid.
_AUTHORITY_FIELDS = ("authority_basis", "testing_authorizer")
_TENANT_DOCUMENT_KINDS = ("contract", "framework_agreement", "data_handling")


def _same_contract(stored, requested):
  # Same bytes, same contract: a re-upload of the file gets a new reference (the envelope carries its
  # upload time), and a retry after a page reload must still be the same creation. The receipt keeps
  # the reference it was first created with.
  return (isinstance(stored, dict) and isinstance(requested, dict)
          and stored.get("sha256") == requested.get("sha256"))


def _suspension_log(row, event, by, at):
  """The engagement's suspend and resume history (owner Q8): kept across a revoke, so a transition whose anchor
  could not be queued is anchored later with the time it happened. simplicity: unbounded, one entry per
  human transition; revisit when an engagement can see thousands."""
  return [*row.get("suspension_log", []), {"event": event, "at": at, "by": by}]


class TenantAdministrationService:
  def __init__(self, accounts, store, configured_peers_reader=None, tenant_node_jobs_reader=None,
               node_directory_reader=None, super_tenant_permissions_reader=None,
               integration_config_reader=None, compliance=None, eth_address_reader=None):
    self.accounts = accounts
    self.store = store
    # RM-120: the compliance key space (framework maturity self-assessments), injected like the
    # tenancy store; None in callers that never touch it, and every assessment call then answers 503.
    self.compliance = compliance
    self.configured_peers_reader = configured_peers_reader
    # RM-132: `() -> {key: bool}`, the deployment's `SUPER_TENANT_PERMISSIONS` (read-only here, set
    # by Ratio1). Injected like `configured_peers_reader`; without one, every key is `True`.
    self.super_tenant_permissions_reader = super_tenant_permissions_reader
    # RM-139: `(integration_id, override_row) -> (deployment, effective, deployment_configured,
    # configured)`, the resolved blocks without and with the STA override. Injected like
    # `super_tenant_permissions_reader`; without one the integration reads are unavailable.
    self.integration_config_reader = integration_config_reader
    # RM-126: `[address] -> {address: {"alias", "tags"}}`, the network monitor's names for the
    # configured peers. Injected like `configured_peers_reader`; it only decorates reads, so a
    # missing or failing reader names nothing and never fails a read.
    self.node_directory_reader = node_directory_reader
    # RM-404: `address -> 0x...`, the ETH address the node address's public key derives (offline, no chain read).
    self.eth_address_reader = eth_address_reader
    # RM-102: `(tenant_id, node_address) -> bool`, whether the tenant still has a running job on
    # the node. Injected like `configured_peers_reader`; a draining row is read at every point that
    # matters, never written by a background sweep.
    self.tenant_node_jobs_reader = tenant_node_jobs_reader
    # The engagement window is checked against this clock at launch (a test seam).
    self.clock = lambda: datetime.now(timezone.utc)

  def _actor(self, actor, *, creator=False):
    account, denial = resolve_actor(actor, self.accounts)
    if denial:
      raise AdministrationDenied(denial["status_code"], denial["error"])
    if creator and not holds_platform_role(account):
      raise AdministrationDenied(403, "forbidden")
    return account

  def _initial_admin(self, account_id, generation=None):
    account = self.accounts.get_account(account_id)
    if account is None or not account.active:
      raise AdministrationDenied(404, "not_found")
    if not account.account_generation or (generation is not None and account.account_generation != generation):
      raise AdministrationDenied(409, "account_changed")
    return account

  def _receipt(self, actor_id, request_id):
    receipt = self.store.get("receipt", actor_id, request_id)
    if receipt is None:
      return None
    if (receipt.get("actor_id") != actor_id or receipt.get("request_id") != request_id
        or not isinstance(receipt.get("tenant_id"), str) or not receipt["tenant_id"].startswith("tn_")
        or not isinstance(receipt.get("display_name"), str) or not receipt["display_name"].strip()
        # RM-112: a tenant activated from a draft may have no initial admin; both fields are then None.
        or "initial_admin_id" not in receipt or "initial_admin_generation" not in receipt
        or (receipt["initial_admin_id"] is None) != (receipt["initial_admin_generation"] is None)
        or (receipt["initial_admin_id"] is not None
            and (canonical_account_id(receipt["initial_admin_id"]) != receipt["initial_admin_id"]
                 or not receipt["initial_admin_id"]
                 or not isinstance(receipt["initial_admin_generation"], str)
                 or not receipt["initial_admin_generation"]))
        or not isinstance(receipt.get("created_at"), str) or not receipt["created_at"]):
      raise TenantStoreError("Invalid creation receipt")
    try:
      _domain(receipt.get("domain_id"))
      _request_id(receipt["tenant_id"][3:])
      if "legal" in receipt and _legal(receipt["legal"]) != receipt["legal"]:
        raise AdministrationDenied(400, "legal_details_required")
    except AdministrationDenied:
      raise TenantStoreError("Invalid creation receipt") from None
    if "contract" in receipt and not _valid_contract(receipt["contract"]):
      raise TenantStoreError("Invalid creation receipt")
    # RM-110: the contract's generated baseline, optional and outside the all-or-none set below, so
    # receipts written before it stay valid.
    if "contract_generated" in receipt and not _valid_generated_block(receipt["contract_generated"]):
      raise TenantStoreError("Invalid creation receipt")
    # RM-109: a receipt of a draft activation carries the draft's terms, all of them or none.
    if any(key in receipt for key in _DRAFT_RECEIPT_FIELDS):
      if (any(key not in receipt for key in _DRAFT_RECEIPT_FIELDS)
          or not drafts.valid_draft_id(receipt["draft_id"])
          or not isinstance(receipt["compliance_types"], list) or not receipt["compliance_types"]
          or drafts.normalize_compliance_types(receipt["compliance_types"]) != receipt["compliance_types"]
          or any(receipt[key] is not None and not _valid_contract(receipt[key])
                 for key in ("framework_agreement", "data_handling"))
          or not drafts.valid_governance(receipt["governance"])):
        raise TenantStoreError("Invalid creation receipt")
    if any(key in receipt for key in _AUTHORITY_FIELDS):
      if ("draft_id" not in receipt or receipt.get("authority_basis") != drafts.INTERNAL_AUTHORITY
          or not drafts._same(drafts.normalize_testing_authorizer, receipt.get("testing_authorizer"))):
        raise TenantStoreError("Invalid creation receipt")
    return receipt

  @staticmethod
  def _binding(receipt):
    return {key: receipt[key] for key in ("actor_id", "request_id", "tenant_id")}

  @staticmethod
  def _tenant_payload(receipt):
    # RM-095: `legal` and `contract` exist only on tenants created since contracts were required;
    # the tenant copies them from its receipt, so both sides match exactly or not at all. RM-109:
    # the same for the terms a draft activation adds (the draft id stays on the receipt); RM-110:
    # and for the contract's generated baseline.
    contract_terms = {key: receipt[key] for key in ("legal", "contract", *_DRAFT_TENANT_FIELDS, "contract_generated",
                                                   *_AUTHORITY_FIELDS) if key in receipt}
    return {**contract_terms,
      "tenant_id": receipt["tenant_id"], "actor_id": receipt["actor_id"],
      "request_id": receipt["request_id"], "display_name": receipt["display_name"],
      "domain_id": receipt["domain_id"], "created_by": receipt["actor_id"],
      "created_at": receipt["created_at"], "active": False, "allow_pentester": False,
      "node_failure_policy": "stop",
      # The tenant's root administrator: the account the tenant was created around. Recorded so a
      # tenant admin cannot reset the founder's credential and take the tenant over. Tenants created
      # before this field existed simply do not carry it; absence means "unknown", never "anyone".
      # RM-112: None for a tenant activated without an admin, for good.
      "root_admin_id": receipt["initial_admin_id"],
    }

  def _reserved_tenant(self, receipt):
    domain = self.store.get("domain", receipt["domain_id"])
    binding = self._binding(receipt)
    if domain is not None and any(domain.get(key) != value for key, value in binding.items()):
      raise AdministrationDenied(409, "domain_conflict")
    tenant = self.store.get("tenant", receipt["tenant_id"])
    if tenant is not None:
      self._assert_tenant_binding(tenant, receipt)
      # RM-107: a retried creation or activation must not bring back a tenant being deleted.
      if "deleting" in tenant:
        raise AdministrationDenied(409, "tenant_deleting")
      if tenant["active"] and domain is None:
        raise TenantStoreError("Active tenant has no domain reservation")
    return domain, tenant

  def _assert_tenant_binding(self, tenant, receipt):
    expected = self._tenant_payload(receipt)
    # `root_admin_id` is compared only when the stored record carries it: tenants created before the
    # field existed must stay bound to their receipt rather than reading as corrupt. A record that
    # does carry it is held to the receipt exactly, which is what makes a tampered or malformed
    # founder fail closed -- no separate validation is needed, and an earlier revision's extra check
    # here was redundant.
    mutable = ("active", "allow_pentester", "node_failure_policy")
    optional = () if "root_admin_id" in tenant else ("root_admin_id",)
    if (any(tenant.get(key) != value for key, value in expected.items()
            if key not in mutable and key not in optional)
        or any(key in tenant and key not in expected for key in (*_DRAFT_TENANT_FIELDS, "contract_generated",
                                                                *_AUTHORITY_FIELDS))
        or type(tenant.get("active")) is not bool or type(tenant.get("allow_pentester")) is not bool):
      raise TenantStoreError("Tenant receipt binding mismatch")
    if "allow_pentester_changed_by" in tenant or "allow_pentester_changed_at" in tenant:
      changed_by = tenant.get("allow_pentester_changed_by")
      if not changed_by or canonical_account_id(changed_by) != changed_by:
        raise TenantStoreError("Invalid tenant policy attribution")
      try:
        changed_at = datetime.fromisoformat(tenant.get("allow_pentester_changed_at"))
      except (TypeError, ValueError):
        raise TenantStoreError("Invalid tenant policy timestamp") from None
      if changed_at.tzinfo != timezone.utc:
        raise TenantStoreError("Invalid tenant policy timestamp")
    self._node_failure_policy(tenant)

  @staticmethod
  def _node_failure_policy(tenant):
    policy = tenant.get("node_failure_policy", "stop")
    if not isinstance(policy, str) or policy not in ("stop", "continue"):
      raise TenantStoreError("Invalid node failure policy")
    if "node_failure_policy_changed_by" in tenant or "node_failure_policy_changed_at" in tenant:
      changed_by = tenant.get("node_failure_policy_changed_by")
      if not isinstance(changed_by, str) or not changed_by or canonical_account_id(changed_by) != changed_by:
        raise TenantStoreError("Invalid node failure policy attribution")
      try:
        changed_at = datetime.fromisoformat(tenant.get("node_failure_policy_changed_at"))
      except (TypeError, ValueError):
        raise TenantStoreError("Invalid node failure policy timestamp") from None
      if changed_at.tzinfo != timezone.utc:
        raise TenantStoreError("Invalid node failure policy timestamp")
    return policy

  @_endpoint
  def prepare_tenant(self, actor, request_id, display_name=None, domain_id=None, initial_admin_id=None, legal=None,
                     contract=None, draft_id=None, draft_documents=None, authority_basis=None):
    """`contract` is the document reference `services.tenant_contract.resolve_contract` verified
    outside this lock; this method never reads the document store.

    RM-109: with `draft_id` every creation field comes from the draft and the caller's are
    ignored; `draft_documents` are the draft's refs as `resolve_draft_document` verified them.
    """
    creator = self._actor(actor, creator=True)
    request_id = _request_id(request_id)
    if draft_id is not None:
      draft, intent, legal, contract, terms = self._draft_terms(creator, request_id, draft_id, draft_documents)
    else:
      draft, terms = None, {}
      # RM-382: an internal authority record is activated from a draft only.
      if authority_basis not in (None, "", "contract"):
        raise AdministrationDenied(400, "invalid_request")
      domain_id = _domain(domain_id)
      initial_admin_id = canonical_account_id(initial_admin_id)
      if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 120 or not initial_admin_id:
        raise AdministrationDenied(400, "invalid_request")
      legal = _legal_input(legal)
      if contract is None:
        raise AdministrationDenied(400, "contract_required")
      if not _valid_contract(contract):
        raise AdministrationDenied(400, "contract_invalid")
      intent = {"display_name": display_name.strip(), "domain_id": domain_id, "initial_admin_id": initial_admin_id}
    domain_id, initial_admin_id = intent["domain_id"], intent["initial_admin_id"]
    receipt = self._receipt(creator.account_id, request_id)
    if receipt is not None:
      if (any(receipt.get(key) != value for key, value in intent.items())
          or receipt.get("legal") != legal or not _same_contract(receipt.get("contract"), contract)
          or not self._same_draft_terms(receipt, terms)):
        raise AdministrationDenied(409, "request_conflict")
      domain, tenant = self._reserved_tenant(receipt)
    else:
      if self.store.get("domain", domain_id) is not None:
        raise AdministrationDenied(409, "domain_conflict")
      # RM-112: a draft activation may name no admin; then no account is read or touched.
      admin = self._initial_admin(initial_admin_id) if initial_admin_id is not None else None
      # RM-083. The initial administrator becomes this tenant's account; one that already holds any
      # scope (platform or another tenant) cannot take a second. Only on first preparation: a retry
      # finds its own tenant_admin membership already written.
      if admin is not None and admin.tenant_memberships:
        raise AdministrationDenied(409, "scope_conflict")
      documents = {"contract": contract, **{kind: terms[kind] for kind in _TENANT_DOCUMENT_KINDS[1:] if kind in terms}}
      self._first_preparation_documents(documents)
      # RM-343: a pack IP that has drifted refuses before the marker, receipt, reservation or tenant is written;
      # `activate_tenant` checks again, since the IP can drift between the two calls.
      generated = terms.get("contract_generated") or {}
      self._refuse_third_party(generated.get("nodes") or [], bool(drafts.authority(terms)))
      self._refuse_undeclared_nodes(generated.get("nodes") or [])
      self._refuse_other_operators(generated.get("nodes") or [], generated.get("third_parties"))
      self._refuse_node_ip_drift(generated.get("nodes") or [], generated.get("node_ips") or {})
      if draft is not None and draft["activation"] is None:
        # The marker goes before the receipt, so every receipt of a draft has one.
        self.store.put("tenant_draft", draft["draft_id"], record={
          **draft, "activation": {"actor_id": creator.account_id, "request_id": request_id,
                                  "started_at": datetime.now(timezone.utc).isoformat()},
          "last_release": None})
      receipt = {**intent, "legal": legal, "contract": dict(contract), **terms,
                 "actor_id": creator.account_id, "request_id": request_id,
                 "initial_admin_generation": admin.account_generation if admin is not None else None,
                 "tenant_id": "tn_" + str(uuid4()),
                 "created_at": datetime.now(timezone.utc).isoformat()}
      self.store.put("receipt", creator.account_id, request_id, record=receipt)
      domain, tenant = None, None
    if tenant is None or not tenant["active"]:
      if initial_admin_id is not None:
        admin = self._initial_admin(initial_admin_id, receipt["initial_admin_generation"])
        if admin.tenant_memberships not in ((), (TenantMembership("tenant_admin", receipt["tenant_id"]),)):
          raise AdministrationDenied(409, "scope_conflict")
      if domain is None:
        self.store.put("domain", domain_id, record=self._binding(receipt))
      if tenant is None:
        self.store.put("tenant", receipt["tenant_id"], record=self._tenant_payload(receipt))
    return {"requestId": request_id, "tenantId": receipt["tenant_id"], "initialAdminId": initial_admin_id,
            "initialAdminGeneration": receipt["initial_admin_generation"],
            "state": "active" if tenant is not None and tenant["active"] else "pending"}

  def _draft_terms(self, creator, request_id, draft_id, draft_documents):
    """RM-109 locked step of `prepare_tenant` with a draft, in the contract's order: the refs the
    plugin resolved are still the draft's, the marker, completeness; then the creation fields."""
    draft = self._tenant_draft(draft_id)
    stored = {kind: draft["items"][kind]["document"] for kind in drafts.DOCUMENT_KINDS}
    # RM-110: the generated baseline is re-verified by the plugin too, as `activate_engagement_draft`
    # does for its pack; its stored ref is the block's document part.
    stored["contract_generated"] = self._generated_ref(draft["items"]["contract"]["generated"])
    resolved = draft_documents if isinstance(draft_documents, dict) else {}
    if set(resolved) - set(stored) or {key: resolved.get(key) for key in stored} != stored:
      raise AdministrationDenied(409, "draft_changed")
    marker = draft["activation"]
    if marker is not None and (marker["actor_id"], marker["request_id"]) != (creator.account_id, request_id):
      raise AdministrationDenied(409, "activation_in_progress",
                                 holder={"actor_id": marker["actor_id"], "started_at": marker["started_at"]})
    completeness = drafts.completeness(draft)
    if not completeness["complete"]:
      raise AdministrationDenied(409, "draft_incomplete", missing=completeness["missing"])
    # RM-112: the draft's "" (no admin) is None on the intent, the receipt and the tenant.
    intent = {"display_name": draft["display_name"], "domain_id": _domain(draft["domain_id"]),
              "initial_admin_id": draft["initial_admin_id"] or None}
    terms = {"draft_id": draft_id, "compliance_types": list(draft["compliance_types"]),
             "framework_agreement": stored["framework_agreement"], "data_handling": stored["data_handling"],
             "governance": drafts.governance(draft), **drafts.authority(draft)}
    # RM-110: the unsigned baseline outlives the draft as the tenant's `contract_generated`; a draft
    # whose pack was never generated adds nothing.
    if draft["items"]["contract"]["generated"] is not None:
      terms["contract_generated"] = copy.deepcopy(draft["items"]["contract"]["generated"])
    return draft, intent, _legal(draft["legal"]), stored["contract"], terms

  @staticmethod
  def _same_draft_terms(receipt, terms):
    """A replay carries the same draft terms as its receipt; documents compare by bytes."""
    if not terms:
      return not any(key in receipt for key in _DRAFT_RECEIPT_FIELDS)
    return (receipt.get("draft_id") == terms["draft_id"]
            and receipt.get("compliance_types") == terms["compliance_types"]
            and receipt.get("governance") == terms["governance"]
            and all(receipt.get(key) == terms.get(key) for key in _AUTHORITY_FIELDS)
            and all((receipt.get(key) is None) == (terms.get(key) is None)
                    and (terms.get(key) is None or _same_contract(receipt[key], terms[key]))
                    for key in (*_TENANT_DOCUMENT_KINDS[1:], "contract_generated")))

  def _first_preparation_documents(self, documents):
    """RM-109, both paths, first preparation only (a replay is bound by its receipt's sha256):
    every uploader holds the full-portfolio Super-Tenant Admin role now, and no file is already the
    document of a tenant or a creation receipt (`contract_in_use`)."""
    for kind, document in documents.items():
      if document is None:
        continue
      refusal = "contract_invalid" if kind == "contract" else "document_invalid"
      if not _valid_contract(document):
        raise AdministrationDenied(400, refusal)
      uploader = self.accounts.get_account(document["uploaded_by"])
      if uploader is None or not uploader.active or not holds_platform_role(uploader):
        raise AdministrationDenied(400, refusal)
    self._refuse_documents_in_use({document["ref"] for document in documents.values() if document is not None})

  def _refuse_documents_in_use(self, wanted, exclude=None):
    """RM-109 `contract_in_use` over every tenant document slot of the tenant and receipt rows;
    RM-133: and over the further contracts' blocks and every contract draft's files (`exclude`: the
    draft being activated, whose own files are wanted). Raw rows: a row the validator refuses may
    still hold the reference."""
    for kind in ("tenant", "receipt"):
      for row in self.store.raw_rows(kind):
        for slot in _TENANT_DOCUMENT_KINDS:
          bound = row.get(slot)
          if isinstance(bound, dict) and bound.get("ref") in wanted:
            raise AdministrationDenied(409, "contract_in_use")
        blocks = row.get("contracts") if isinstance(row.get("contracts"), dict) else {}
        for block in blocks.values():
          for key in ("contract", "contract_generated"):
            bound = block.get(key) if isinstance(block, dict) else None
            if isinstance(bound, dict) and bound.get("ref") in wanted:
              raise AdministrationDenied(409, "contract_in_use")
    for row in self.store.raw_rows("tenant_contract_draft"):
      if (row.get("tenant_id"), row.get("contract_id")) == exclude:
        continue
      for key in ("document", "generated"):
        bound = row.get(key)
        if isinstance(bound, dict) and bound.get("ref") in wanted:
          raise AdministrationDenied(409, "contract_in_use")

  @_endpoint
  def activate_tenant(self, actor, request_id):
    creator = self._actor(actor, creator=True)
    receipt = self._receipt(creator.account_id, _request_id(request_id))
    if receipt is None:
      raise AdministrationDenied(404, "not_found")
    domain, tenant = self._reserved_tenant(receipt)
    if domain is None or tenant is None:
      raise AdministrationDenied(409, "creation_pending")
    if not tenant["active"]:
      if receipt["initial_admin_id"] is not None:
        admin = self._initial_admin(receipt["initial_admin_id"], receipt["initial_admin_generation"])
        if TenantMembership("tenant_admin", receipt["tenant_id"]) not in admin.tenant_memberships:
          raise AdministrationDenied(409, "initial_admin_required")
      self._refuse_third_party(_contract_nodes(tenant),
                               bool(_record_authority(tenant, tenant_contracts.FIRST_CONTRACT_ID)))
      self._refuse_undeclared_nodes(_contract_nodes(tenant))
      self._refuse_other_operators(_contract_nodes(tenant), (tenant.get("contract_generated") or {}).get("third_parties"))
      self._refuse_node_ip_drift(_contract_nodes(tenant), self._contract_lineage(tenant, _contract_in_force(tenant))[3])
      self._assign_contract_nodes(creator, tenant, _contract_nodes(tenant))
      # RM-339: the clock of the commit decides whether c_1 is anchored; `created_at` (the preparation) is its time.
      tenant = {**tenant, "active": True, "committed_at": datetime.now(timezone.utc).isoformat()}
      self.store.put("tenant", receipt["tenant_id"], record=tenant)
    return self._detail(tenant, creator)

  def _refuse_undeclared_nodes(self, nodes, dated=True):
    """RM-407: `node_operator_required`, naming every planned node without a declared operator, or with a third party's
    that has no agreement date. It guards new contract packs, activations and assignments; launches and running jobs
    are not refused. Called inside the administration lock, which the declaration writes take too."""
    refused = node_operators.refusals([entry["node_address"] for entry in nodes],
                                      lambda address: self.store.get("node_operator", address))
    if not dated:  # a signed upload is not refused for a missing agreement date
      refused = [node for node in refused if node["reason"] == "undeclared"]
    if refused:
      raise AdministrationDenied(409, "node_operator_required", nodes=refused)

  def _refuse_third_party(self, nodes, internal):
    """RM-407: for a client's first contract (`contract_amendment_required`, contract 4.2 and 4.5) and for an internal
    authority record in any version (`third_party_not_allowed`, record 3.4): neither takes a third-party node."""
    reason = "internal_record" if internal else "first_contract"
    third = [{"nodeAddress": entry["node_address"], "reason": reason} for entry in nodes
             if (self.store.get("node_operator", entry["node_address"]) or {}).get("operator") == "third_party"]
    if third:
      raise AdministrationDenied(409, "third_party_not_allowed" if internal else "contract_amendment_required",
                                 nodes=third)

  def _refuse_other_operators(self, nodes, printed):
    """RM-407: `node_operator_required` for a node with no record (a pack older than the declarations), else
    `draft_changed`, naming each planned node whose recorded operator is not the one the document prints
    (`printed`: `{address: third party name}`, None or an absent address for the Provider). Never asked of an active
    contract or engagement. Inside the lock of the write it guards."""
    changed = node_operators.differences([entry["node_address"] for entry in nodes], printed or {},
                                         lambda address: self.store.get("node_operator", address))
    undeclared = [node for node in changed if node["reason"] == "undeclared"]
    if undeclared:
      raise AdministrationDenied(409, "node_operator_required", nodes=undeclared)
    if changed:
      raise AdministrationDenied(409, "draft_changed", nodes=changed)

  def _refuse_operators_outside_contract(self, tenant, contract_id, addresses):
    """RM-407: `contract_amendment_required`, naming each node whose recorded operator is not the one the contract
    names; a contract without recorded operators names the Provider. An undeclared node is the gate's to refuse."""
    if contract_id != tenant_contracts.FIRST_CONTRACT_ID and self._pending_pick(tenant["tenant_id"], contract_id):
      generated = self.store.get("tenant_contract_draft", tenant["tenant_id"], contract_id)["generated"]
    elif contract_id == tenant_contracts.FIRST_CONTRACT_ID:
      generated = tenant.get("contract_generated")
    else:
      generated = (_contract_blocks(tenant).get(contract_id) or {}).get("contract_generated")
    outside = [{**node, "reason": "operator_not_in_contract"} for node in node_operators.differences(
      addresses, (generated or {}).get("third_parties") or {}, lambda address: self.store.get("node_operator", address))
      if node["reason"] == "operator_changed"]
    if outside:
      raise AdministrationDenied(409, "contract_amendment_required", nodes=outside)

  def _refuse_engagement_operators(self, row, nodes, printed, gate=True):
    """RM-407: the operator checks of one engagement pack. `nodes` are the pack's; a contract without a node list
    launches on the tenant's live assignments, so those are checked then. `gate` is off for a signed upload, which is
    not refused for a missing agreement date. A tenant draft's child has no contract in force yet."""
    tenant_id = row["parent"].get("tenant_id")
    tenant = None if tenant_id is None else self.store.get("tenant", tenant_id)
    checked = nodes
    if not checked and tenant is not None:
      checked = [assignment for assignment in self.store.list_node_assignments(tenant_id)
                 if assignment["active"] is True and not assignment.get("draining")]
    bound = self._bound_record(row)
    internal = bool(bound and bound[1])
    if internal or tenant is None:  # a tenant draft's child is of the first contract
      self._refuse_third_party(checked, internal)
    if tenant is not None:  # before the gate: a date would not get an unnamed third party in
      self._refuse_operators_outside_contract(tenant, self._pack_source(row)[0],
                                              [entry["node_address"] for entry in checked])
    self._refuse_undeclared_nodes(checked, dated=gate)
    self._refuse_other_operators(nodes, printed)

  @staticmethod
  def _snapshot_third_parties(snapshot):
    """RM-407: `{address: name}` of the third-party operators a snapshot's nodes print; None when it prints none.
    Already shape-checked by `_snapshot_nodes`."""
    try:
      names = {entry["nodeAddress"]: node_operators.printed_name(entry.get("operator"))
               for entry in json.loads(snapshot).get("nodes", [])}
    except drafts.DraftInvalid:
      raise AdministrationDenied(400, "invalid_request") from None
    return {address: name for address, name in names.items() if name is not None} or None

  @_endpoint
  def set_node_operator(self, actor, node_address, operator=None, name=None, address=None, contact=None,
                        agreement_date=None):
    """RM-407: declare who operates a node, replacing any earlier declaration. The Provider only."""
    account = self._actor(actor, creator=True)
    try:
      declared = node_operators.declaration(node_address, operator, name, address, contact, agreement_date)
    except drafts.DraftInvalid:
      raise AdministrationDenied(400, "invalid_request") from None
    # A day of tolerance for the writer's time zone; a stored row is not re-judged by a later clock.
    if (declared["agreement_date"] or "") > (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat():
      raise AdministrationDenied(400, "invalid_request")
    self.store.put("node_operator", node_address, record={
      **declared, "declared_by": account.account_id, "declared_at": datetime.now(timezone.utc).isoformat()})
    return {"accountId": account.account_id,
            "declaration": node_operators.declaration_dto(self.store.get("node_operator", node_address))}

  @_endpoint
  def list_node_operators(self, actor):
    """RM-407: every declared node, by address. The Provider only: the rows carry a third party's contact."""
    self._actor(actor, creator=True)
    rows = sorted(self.store.list_node_operators(), key=lambda row: row["node_address"])
    return {"operators": [node_operators.declaration_dto(row) for row in rows]}

  def _refuse_node_ip_drift(self, nodes, node_ips):
    """RM-343: before any write, each planned node whose pack printed an IP must publish that IP now
    (`ip_changed`, or `ip_unknown` when nothing fresh is published). A legacy contract (no `node_ips`,
    pre-upgrade drafts too) is not refused: the console shows "IP not certified"."""
    addresses = [entry["node_address"] for entry in nodes if entry["node_address"] in node_ips]
    directory = self._node_directory(addresses)
    failures = [{"nodeAddress": address, "reason": reason, "contractIp": node_ips[address], "currentIp": current}
                for address in addresses
                if (reason := ip_reason(node_ips[address], current := named_entry(directory, address)["ip"]))]
    if failures:
      raise AdministrationDenied(409, "node_ip_mismatch", nodes=failures)

  def _refuse_ip_changed(self, tenant, row, addresses):
    """RM-343: `ip_changed` when one of `addresses` publishes an IP other than the one the engagement's contract printed."""
    node_ips = self._contract_lineage(tenant, self._engagement_contract(tenant, row["contract_sha256"])[0])[3]
    held = [address for address in addresses if address in node_ips]
    directory = self._node_directory(held)
    if any(ip_reason(node_ips[address], named_entry(directory, address)["ip"]) == "ip_changed" for address in held):
      raise AdministrationDenied(409, "ip_changed")

  def _assign_contract_nodes(self, account, tenant, nodes, check_only=False):
    """RM-127: assign every node the contract printed, before the tenant turns active. All are checked
    first (eligibility as `set_tenant_node_assignment`, conflicts as `_assign_node`; the draft's own
    private plan holds for this tenant), and any refusal writes nothing. A replay after a crash
    part-way finds its own rows assigned and fills the gaps; a release removes them. RM-133: `nodes`
    is the list to assign (the contract in force's plan), so a node the tenant
    already holds in the same mode is the existing assignment and another mode is refused."""
    if not nodes:
      return
    peers = self._configured_peers()
    failures = []
    for entry in nodes:
      address = entry["node_address"]
      error = "ineligible_node" if address not in peers else \
        self._assignment_conflict(tenant["tenant_id"], address, entry["mode"])[0]
      if error not in (None, "assigned"):
        failures.append({"nodeAddress": address, "error": error})
    if failures:
      raise AdministrationDenied(409, "contract_nodes_unavailable", nodes=failures)
    if check_only:
      return
    for entry in nodes:
      address = entry["node_address"]
      self._assign_node(account, tenant["tenant_id"], address, entry["mode"],
                        self.store.get("tenant_node", tenant["tenant_id"], address))

  def _authorized_tenant(self, actor, tenant_id, operation="reports:view"):
    account = self._actor(actor)
    return self.authorize_tenant_for_account(account, tenant_id, operation)

  def authorize_tenant_for_account(self, account, tenant_id, operation="reports:view"):
    """Internal seam for an account resolved once at this operation's trusted entry point."""
    _, denial = resolve_tenant_roles(account, tenant_id)
    if denial:
      raise AdministrationDenied(denial.status_code, denial.error)
    tenant = self.store.get("tenant", tenant_id)
    if tenant is None or tenant.get("active") is not True:
      raise AdministrationDenied(404, "not_found")
    self._validate_tenant(tenant)
    # RM-155: `reports:review` also needs the Super-Tenant Admin's designation, read here beside the matrix.
    reviewer = operation == "reports:review" and self._report_reviewer(account)
    decision = authorize_tenant_operation(account, operation, TenantPolicyContext(
      tenant_id, tenant["active"], tenant["allow_pentester"]), report_reviewer=reviewer,
      compliance_reviewer=self._compliance_reviewer(account) if operation == "compliance_assessments:review" else None)
    if not decision.allowed:
      raise AdministrationDenied(decision.status_code, decision.error)
    return tenant, account

  def _validate_tenant(self, tenant):
    if (not all(isinstance(tenant.get(key), str) and tenant[key].strip()
                for key in ("tenant_id", "display_name", "domain_id", "created_by", "created_at", "actor_id"))
        or canonical_account_id(tenant["actor_id"]) != tenant["actor_id"]
        or type(tenant.get("allow_pentester")) is not bool):
      raise TenantStoreError("Invalid administration tenant")
    try:
      request_id = _request_id(tenant.get("request_id"))
    except AdministrationDenied:
      raise TenantStoreError("Invalid tenant publication binding") from None
    receipt = self._receipt(tenant["actor_id"], request_id)
    if receipt is None:
      raise TenantStoreError("Missing tenant publication receipt")
    self._assert_tenant_binding(tenant, receipt)
    domain = self.store.get("domain", tenant["domain_id"])
    if domain is None or any(domain.get(key) != value for key, value in self._binding(receipt).items()):
      raise TenantStoreError("Invalid tenant domain reservation")

  def _members(self, tenant_id, accounts=None):
    """RM-084 P7. Deactivated members stay listed with their state; a tenant admin has to see who is
    archived to restore them. `deleting` (and any state this reader does not know) stays hidden."""
    members = []
    for account in self.accounts.list_accounts() if accounts is None else accounts:
      if account.state not in _VISIBLE_MEMBER_STATES:
        continue
      roles = {m.role for m in account.tenant_memberships if m.tenant_id == tenant_id and m.role in _MEMBER_ROLES}
      for role in sorted(roles):
        members.append({"accountId": account.account_id, "displayName": account.account_id,
                        "role": role, "state": account.state})
    return sorted(members, key=lambda member: (member["accountId"], member["role"]))

  def _active_tenant_admins(self, tenant_id, accounts=None):
    """Accounts holding an active tenant_admin membership in the tenant: what "the last admin" counts."""
    return {member["accountId"] for member in self._members(tenant_id, accounts)
            if member["role"] == "tenant_admin" and member["state"] == _ACTIVE_STATE}

  def _row(self, tenant, accounts=None):
    # Called only with an authorized published row or the verified activation result.
    members = self._members(tenant["tenant_id"], accounts)
    # RM-084 P7: an archived member is not a member for counting; the counts state present access.
    active = [m for m in members if m["state"] == _ACTIVE_STATE]
    # RM-112: live assignments, as `get_tenant_nodes` lists them (a dead-draining row is released).
    node_count = sum(1 for row in self.store.list_node_assignments(tenant["tenant_id"])
                     if self._assignment_live(tenant["tenant_id"], row))
    return {"tenantId": tenant["tenant_id"], "displayName": tenant["display_name"], "domainId": tenant["domain_id"],
            "lifecycle": "active", "memberCount": len({m["accountId"] for m in active}),
            "nodeCount": node_count,
            "adminCount": len({m["accountId"] for m in active if m["role"] == "tenant_admin"}),
            "allowPentester": tenant["allow_pentester"], "createdBy": tenant["created_by"],
            "rootAdminId": tenant.get("root_admin_id"),
            "createdAt": tenant["created_at"], "lastActivityAt": None,
            "authorityBasis": drafts.authority_basis(tenant)}

  def _detail(self, tenant, account):
    detail = {**self._row(tenant), "nodeFailurePolicy": self._node_failure_policy(tenant),
              "canUpdateNodeFailurePolicy": authorize_tenant_operation(
                account, "node_failure_policy:update", TenantPolicyContext(
                  tenant["tenant_id"], tenant["active"], tenant["allow_pentester"])).allowed,
              "canUpdateAllowPentester": authorize_tenant_operation(
                account, "allow_pentester:update", TenantPolicyContext(
                  tenant["tenant_id"], tenant["active"], tenant["allow_pentester"])).allowed,
              "canManageMembers": authorize_tenant_operation(
                account, "tenant_users:manage", TenantPolicyContext(
                  tenant["tenant_id"], tenant["active"], tenant["allow_pentester"])).allowed,
              "assignableMemberRoles": self._assignable_member_roles(account, tenant),
              # RM-133: every contract of the tenant, hashes and dates only (no file name, no ref).
              "contracts": self._contracts_dto(tenant)}
    for stored, public in (("allow_pentester_changed_by", "allowPentesterChangedBy"),
                           ("allow_pentester_changed_at", "allowPentesterChangedAt"),
                           ("node_failure_policy_changed_by", "nodeFailurePolicyChangedBy"),
                           ("node_failure_policy_changed_at", "nodeFailurePolicyChangedAt")):
      if stored in tenant:
        detail[public] = tenant[stored]
    return detail

  @_endpoint
  def list_tenants(self, actor):
    account = self._actor(actor)
    visible = []
    for tenant in self.store.list_tenants():
      roles, denial = resolve_tenant_roles(account, tenant["tenant_id"])
      if denial is None and roles:
        self._validate_tenant(tenant)
        visible.append(tenant)
    if not visible:
      return []
    accounts = self.accounts.list_accounts()
    return [self._row(tenant, accounts) for tenant in sorted(visible, key=lambda row: row["tenant_id"])]

  @_endpoint
  def get_tenant(self, actor, tenant_id):
    tenant, account = self._authorized_tenant(actor, tenant_id)
    return self._detail(tenant, account)

  @_endpoint
  def update_tenant_allow_pentester(self, actor, tenant_id, allow_pentester):
    tenant, account = self._authorized_tenant(actor, tenant_id, "allow_pentester:update")
    if type(allow_pentester) is not bool:
      raise AdministrationDenied(400, "invalid_request")
    if tenant["allow_pentester"] is allow_pentester:
      return self._detail(tenant, account)
    tenant = {**tenant, "allow_pentester": allow_pentester,
              "allow_pentester_changed_by": account.account_id,
              "allow_pentester_changed_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant", tenant_id, record=tenant)
    return self._detail(tenant, account)

  @_endpoint
  def update_tenant_node_failure_policy(self, actor, tenant_id, node_failure_policy):
    tenant, account = self._authorized_tenant(actor, tenant_id, "node_failure_policy:update")
    if not isinstance(node_failure_policy, str) or node_failure_policy not in ("stop", "continue"):
      raise AdministrationDenied(400, "invalid_request")
    if self._node_failure_policy(tenant) == node_failure_policy:
      return self._detail(tenant, account)
    tenant = {**tenant, "node_failure_policy": node_failure_policy,
              "node_failure_policy_changed_by": account.account_id,
              "node_failure_policy_changed_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant", tenant_id, record=tenant)
    return self._detail(tenant, account)

  @_endpoint
  def get_tenant_members(self, actor, tenant_id):
    self._authorized_tenant(actor, tenant_id, "tenant_users:manage")
    return self._members(tenant_id)

  def resolve_execution_admission(self, actor, tenant_id, engagement_id, engagement_asset_id,
                                  selected_peers=None):
    """Resolve current stored facts only; no endpoint, publication, DNS or execution."""
    return self._resolve_execution_admission_for_account(self._actor(actor), tenant_id, engagement_id,
      engagement_asset_id, selected_peers)

  def _execution_entry_for_account(self, account, tenant_id, engagement_id, engagement_asset_id, with_entry=True):
    """RM-107: the engagement row and the asset entry a job runs on; the entry is the target.
    RM-211: `with_entry=False` is the launch-node read, which names no asset (the entry is `None`)."""
    tenant, account = self.authorize_tenant_for_account(account, tenant_id)
    policy = TenantPolicyContext(tenant_id, tenant["active"], tenant["allow_pentester"])
    _, denial = resolve_operation_roles(account, "tasks:launch", policy)
    if denial:
      raise AdministrationDenied(denial.status_code, denial.error)
    if not account.account_generation:
      raise AdministrationDenied(409, "account_changed")
    engagement_id = self._engagement_id(engagement_id)
    if with_entry and (not isinstance(engagement_asset_id, str)
                       or not re.fullmatch(r"ea_[1-9][0-9]*", engagement_asset_id)):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None:
      raise AdministrationDenied(404, "engagement_not_found")
    decision = authorize_tenant_operation(account, "tasks:launch", policy, asset_tenant_ids=(row["tenant_id"],))
    if not decision.allowed:
      raise AdministrationDenied(decision.status_code, decision.error)
    if not with_entry:
      return tenant, account, row, None
    entry = next((item for item in row["assets"] if item["engagement_asset_id"] == engagement_asset_id), None)
    if entry is None:
      raise AdministrationDenied(400, "engagement_asset_not_locked")
    return tenant, account, row, entry

  def _tenant_node_has_jobs(self, tenant_id, node_address):
    """RM-102: whether tenant jobs still run on the node, read fresh through the injected reader.
    A missing reader or a failed read is unavailable, never "no jobs" -- a release or an
    eligibility read must not cut off a job it cannot actually see."""
    if self.tenant_node_jobs_reader is None:
      raise TenantStoreError("Node job state is unavailable")
    try:
      running = self.tenant_node_jobs_reader(tenant_id, node_address)
    except Exception as exc:
      raise TenantStoreError("Node job state is unavailable") from exc
    if type(running) is not bool:
      raise TenantStoreError("Node job state is unavailable")
    return running

  def _assignment_live(self, tenant_id, row):
    """RM-102: a draining row counts as released once its tenant's jobs are gone -- re-evaluated
    here, never written by a background sweep. The reader is called only for a draining row."""
    if row["active"] is not True:
      return False
    if not row.get("draining"):
      return True
    return self._tenant_node_has_jobs(tenant_id, row["node_address"])

  def _configured_peer_list(self):
    """The configured peers, validated, in configured order (RM-126 lists them in that order)."""
    try:
      configured = self.configured_peers_reader()
    except Exception as exc:
      raise TenantStoreError("Node eligibility is unavailable") from exc
    if not isinstance(configured, list) or any(not valid_node_address(peer) for peer in configured):
      raise TenantStoreError("Node eligibility is unavailable")
    return list(configured)

  def _configured_peers(self):
    return set(self._configured_peer_list())

  def _node_directory(self, addresses):
    """RM-126: names for `addresses` from the injected reader; nothing on a missing or failing one."""
    addresses = list(addresses)
    if self.node_directory_reader is None or not addresses:
      return {}
    try:
      directory = self.node_directory_reader(addresses)
    except Exception:
      return {}
    return directory if isinstance(directory, dict) else {}

  def _eth_address(self, address):
    """RM-404: the node's ETH address, or None when it cannot be derived; one bad address never fails a read."""
    if self.eth_address_reader is None:
      return None
    try:
      found = self.eth_address_reader(address)
    except Exception:
      return None
    return found if isinstance(found, str) and re.fullmatch("0x[0-9a-fA-F]{40}", found) else None

  def _reauth_eligible_nodes(self, tenant_id):
    """RM-102: reauthorization keeps a draining row eligible, with no job check -- a stale local
    job view must never be the reason a still-running job is cut off."""
    assignments = self.store.list_node_assignments(tenant_id)
    eligible = {row["node_address"] for row in assignments if row["active"]}
    return sorted(eligible & self._configured_peers())

  def _engagement_launch_set(self, tenant, row):
    """RM-211: the nodes an engagement may launch on: its own contract's nodes, the tenant's active
    non-draining assignments and the configured peers. The contract is the one whose sha256 the
    engagement carries (the one in force: an archived one is refused before). A contract with no node
    list (one-step tenant, pack before RM-127; only `c_1` can lack one) lends its active assignments.
    Returns a `LaunchSet`: the addresses listed, `{address: reason or None}`, whether the contract
    lists nodes, the active assignment addresses (the one assignment read), the configured peers (the one peer read),
    the node directory of the addresses listed (the one read) and the IPs the contract's pack printed.
    RM-343 reason precedence: not_assigned, draining, not_a_peer, ip_changed or ip_unknown (a recorded IP
    only), then the RM-165 egress reasons."""
    own_id = self._engagement_contract(tenant, row["contract_sha256"])[0]
    _, _, entries, node_ips = self._contract_lineage(tenant, own_id)
    listed = [entry["node_address"] for entry in entries]
    assigned = {assignment["node_address"]: assignment
                for assignment in self.store.list_node_assignments(tenant["tenant_id"])}
    peers = self._configured_peers()
    fixed = bool(listed)
    considered = listed if fixed else sorted(address for address, assignment in assigned.items() if assignment["active"])
    # RM-165: with declared source IPs, a node's published egress IP must be one of them (self-reported, O3).
    # RM-343: the one directory read also names the nodes and shows their IPs.
    declared = row.get("declared_source_ips")
    directory = self._node_directory(considered)

    def reason(address):
      assignment = assigned.get(address)
      if assignment is None or not assignment["active"]:
        return "not_assigned"
      if assignment.get("draining"):
        return "draining"
      if address not in peers:
        return "not_a_peer"
      # RM-343: before the egress reasons; the IP is the one the contract's pack printed (none: legacy, no check).
      egress = named_entry(directory, address)["ip"]
      drift = ip_reason(node_ips.get(address), egress)
      if drift:
        return drift
      if declared:
        return "egress_unknown" if egress is None else None if egress in declared else "egress_not_declared"
      return None
    return LaunchSet(considered, {address: reason(address) for address in considered}, fixed,
                     {address for address, assignment in assigned.items() if assignment["active"]}, peers,
                     directory, node_ips)

  def _launch_refusal_nodes(self, launch, refused):
    """RM-211: `[{nodeAddress, reason[, alias]}]` for the refused addresses. The alias is added only
    for an address of the engagement contract or the tenant's active assignments: a caller-supplied
    address never gets a deployment peer named (`list_deployment_nodes` is Super-Tenant Admin only)."""
    known = launch.active | set(launch.considered)
    directory = self._node_directory(address for address in refused if address in known)
    nodes = []
    for address in refused:
      node = {"nodeAddress": address, "reason": launch.reasons.get(address) or (
        "not_in_contract" if launch.fixed else "not_assigned")}
      if address in known:
        node["alias"] = named_entry(directory, address)["alias"]
      if node["reason"] in IP_REASONS:
        node.update(self._node_ip_facts(launch.node_ips, launch.directory, address))
      nodes.append(node)
    return nodes

  @staticmethod
  def _node_ip_facts(node_ips, directory, address):
    """RM-343: `{contractIp, currentIp}` of a node whose contract recorded an IP; nothing for a legacy one."""
    return ({"contractIp": node_ips[address], "currentIp": named_entry(directory, address)["ip"]}
            if address in node_ips else {})

  @_endpoint
  def get_engagement_launch_nodes(self, actor, tenant_id, engagement_id):
    """RM-211: the launch set of one engagement, for the new-task picker: its contract's nodes, each
    `{nodeAddress, alias, tags, eligible, reason, readiness}` (readiness: RM-212; RM-343: and `contractIp`,
    `currentIp` for a node whose contract recorded an IP); a node-less contract
    lists the assignments it considered. Assigned nodes outside the contract are not listed. Same
    checks as admission."""
    tenant, _, row, _ = self._execution_entry_for_account(
      self._actor(actor), tenant_id, engagement_id, None, with_entry=False)
    self._execution_engagement(tenant, row, None)
    launch = self._engagement_launch_set(tenant, row)
    considered, reasons, directory = launch.considered, launch.reasons, launch.directory
    return {"tenantId": tenant_id, "engagementId": row["engagement_id"],
            "nodes": [{"nodeAddress": address, **{key: value for key, value in named_entry(directory, address).items()
                                                  if key != "ip"},
                       **self._node_ip_facts(launch.node_ips, directory, address),
                       "readiness": node_readiness(directory, address, address in launch.peers),
                       "eligible": reasons[address] is None, "reason": reasons[address]} for address in considered]}

  def _execution_engagement(self, tenant, row, entry):
    """The launch gate's engagement facts, from the stored row (never the DTO, which has no refs).

    Refusals follow the engagements contract. RM-107/RM-255: the authorization is the contract the
    engagement is bound to, read from the tenant, and it must be the contract in force.
    """
    if row["active"] is not True:
      raise AdministrationDenied(400, "engagement_revoked", **self._replacement_details(row))
    self._refuse_replaced(row)
    # RM-248: revoked, not yet valid, expired, then suspended.
    now = self.clock()
    if now < datetime.fromisoformat(row["valid_from"]):
      raise AdministrationDenied(400, "engagement_not_yet_valid")
    if now >= datetime.fromisoformat(row["valid_until"]):
      raise AdministrationDenied(400, "engagement_expired")
    if row.get("suspended") is True:
      raise AdministrationDenied(400, "engagement_suspended")
    contract, legal = tenant.get("contract"), tenant.get("legal")
    # RM-133: the engagement was created under one of the tenant's contracts (`c_1` or a further
    # one, archived included); the contract cannot change after creation (there is no attach
    # operation), so a sha256 outside the set is a damaged record, never a reason to launch under a
    # different signed basis.
    if (not _valid_contract(contract) or not isinstance(legal, dict)
        or row["contract_sha256"] not in _contract_sha256s(tenant)):
      raise TenantStoreError("Engagement contract does not match its tenant")
    contract_id = self._engagement_contract(tenant, row["contract_sha256"])[0]
    if contract_id != _contract_in_force(tenant):
      raise AdministrationDenied(409, "contract_archived")
    # RM-358: the contract in force authorizes nothing outside its term.
    outside_term = tenant_contracts.term_refusal(_contract_term(tenant, contract_id), now)
    if outside_term:
      raise AdministrationDenied(409, outside_term)
    if contract_id != tenant_contracts.FIRST_CONTRACT_ID:
      contract = _contract_blocks(tenant)[contract_id]["contract"]
    facts = {
      "engagement_id": row["engagement_id"], "engagement_hash": row["engagement_hash"],
      "contract_sha256": row["contract_sha256"],
      "context": row["context"],
      # RM-251, RM-277: the scope of the asset the launch targets; a `/4` entry reads as "all".
      **dict(zip(("authorized_ports", "authorized_tests"), asset_scope(row, entry) if entry else ("all", "all"))),
      # RM-281: the key of the targeted asset (`allowed` when it names none).
      "credential_attempts": credential_attempts_of(entry) if entry else "allowed",
      "allow_unauthenticated": asset_allows_unauthenticated(entry) if entry else False,
      # RM-165: the engagement's exclusions and declared source IPs, each only when the row has them.
      **{key: row[key] for key in ("exclusions", "declared_source_ips") if key in row},
      # RM-165 stop-all: the generation the job is launched under; absent when the engagement was never stopped.
      **({"stop_all_generation": stop_all_generation(row)} if stop_all_generation(row) else {}),
      # RM-382: only internal authority is recorded, so reports of the job name the record; absent reads as a contract.
      **({"authority_basis": drafts.INTERNAL_AUTHORITY}
         if drafts.authority_basis(tenant) == drafts.INTERNAL_AUTHORITY else {}),
      # `AuthorizationRef` shape, so reports, exports and SIEM hooks read the job snapshot as
      # before. The signed basis is the engagement's contract, signed by the tenant's legal signer. No
      # document reference: the job is readable under `reports:view`, while the contract itself is
      # Super-Tenant Admin only (`download_tenant_contract`).
      "authorization": {
        "document_cid": "",
        "document_thumbnail_cid": "",
        "authorized_signer_name": legal["signer_name"],
        "authorized_signer_role": legal["signer_role"],
        "third_party_auth_cids": [document["title"] for document in row["documents"]
                                  if document["kind"] == "third_party_consent"],
        "document_filename": contract["filename"], "document_mime": contract["mime"],
        "document_size_bytes": contract["size_bytes"], "document_sha256": contract["sha256"],
        "document_uploaded_at": contract["uploaded_at"],
      },
    }
    return facts

  @staticmethod
  def _entry_facts(row, entry):
    return {"engagement_id": row["engagement_id"], "engagement_asset_id": entry["engagement_asset_id"],
            "engagement_hash": row["engagement_hash"], "asset_target": entry["target"],
            "asset_target_digest": entry["target_digest"]}

  def _refuse_replaced(self, row):
    """RM-359 (owner, 2026-11-21): `engagement_replaced`, naming the replacement, once an activated engagement
    replaces `row`, revoked with it or not. Either stored link counts, as in `_replaceable`: `superseded_by`, or a row
    of the tenant whose `supersedes` names it. Never an end reason: a running pass finishes."""
    replaced_by = row.get("superseded_by")
    if replaced_by is None:
      # Raw rows of this tenant only: a malformed unrelated engagement, or another tenant's undecodable row, must not
      # refuse a launch. An undecodable row of this tenant fails closed: it may be the replacement.
      rows = (self.store.raw_record("engagement", *ids) or {}
              for ids in self.store.tenant_record_ids("engagement", row["tenant_id"]))
      replacement = next((other for other in rows if other.get("supersedes") == row["engagement_id"]), None)
      if replacement is None:
        return
      replaced_by = replacement.get("engagement_id")
    # A damaged replacement row still refuses; it is named only by a valid id.
    raise AdministrationDenied(409, "engagement_replaced",
                               **({"replacedBy": replaced_by} if valid_engagement_id(replaced_by) else {}))

  def _replacement_details(self, row):
    """The details `_refuse_replaced` answers for `row`; empty when nothing replaces it or that cannot be read."""
    try:
      self._refuse_replaced(row)
    except AdministrationDenied as exc:
      return exc.details
    except TenantStoreError:
      pass
    return {}

  def _entry_environment(self, entry):
    """RM-131: the registered asset's environment for the launch policy. The asset is locked once
    the engagement names it, so the live row is the agreed one; a missing row or an unset value is
    `None`, which the launch policy holds to `prod`."""
    asset_id = entry.get("asset_id")
    row = self.store.get("tenant_asset", asset_id) if tenant_assets.valid_asset_id(asset_id) else None
    environment = row.get("environment") if row is not None else None
    return environment if environment in tenant_assets.ENVIRONMENTS else None

  def _resolve_execution_admission_for_account(self, account, tenant_id, engagement_id, engagement_asset_id,
                                               selected_peers=None):
    tenant, account, row, entry = self._execution_entry_for_account(
      account, tenant_id, engagement_id, engagement_asset_id)
    engagement = self._execution_engagement(tenant, row, entry)
    if is_conditional(entry):  # RM-165: after check 11b; a superseding engagement clears it
      raise AdministrationDenied(400, "asset_conditional")
    # RM-167 D-03: a WinRM host credential is stored but refused at launch until the Windows audit lands (Phase 5).
    if (host_credential_of(row, entry) or {}).get("kind") == "winrm":
      raise AdministrationDenied(400, WINRM_UNSUPPORTED)
    launch = self._engagement_launch_set(tenant, row)
    eligible = {address for address, reason in launch.reasons.items() if reason is None}
    if selected_peers is not None and (not isinstance(selected_peers, list)
        or any(not valid_node_address(peer) for peer in selected_peers)
        or len(set(selected_peers)) != len(selected_peers)):
      raise AdministrationDenied(400, "invalid_request")
    selected = list(selected_peers) if selected_peers else sorted(eligible)
    if not selected or not set(selected).issubset(eligible):
      # RM-211: the refusal names the nodes, so the caller can tell which one is wrong. RM-343: a default
      # launch with nothing eligible names the nodes held back by their IP.
      refused_nodes = [address for address in selected if address not in eligible] or [
        address for address in launch.considered if launch.reasons[address] in IP_REASONS]
      raise AdministrationDenied(400, "ineligible_node", nodes=self._launch_refusal_nodes(launch, refused_nodes))
    try:
      return ResolvedExecutionContext({"namespace": self.store.namespace, "tenant_id": tenant_id,
        **self._entry_facts(row, entry), "actor_id": account.account_id,
        "actor_generation": account.account_generation,
        "node_failure_policy": self._node_failure_policy(tenant), "selected_candidates": selected,
        "engagement": engagement, "asset_environment": self._entry_environment(entry)})
    except (ValueError, TypeError, RecursionError) as exc:
      raise TenantStoreError("Invalid stored execution facts") from exc

  def reauthorize_execution(self, binding, *, worker_node=None, new_pass=False):
    """Re-read original execution authority; preserve every field in the saved binding.

    RM-107: authority is the engagement entry the job was bound to, unchanged (same hash, same
    target), plus `tasks:launch` and Allow Pentester. The engagement's window and revoke are not
    checked here: the engagement-end hard stop (`engagement_end_reason`) owns them, so a stop's own
    finalization is never refused. A schema-1 binding (a tenant asset row) is never reauthorized.
    RM-248: with `new_pass`, a suspended engagement is refused (`engagement_suspended`): the job holds
    its next pass. The current pass's checks never pass it, so a running pass is not cut off.
    RM-249: with `new_pass`, an engagement bound to an archived contract is refused (`contract_archived`).
    RM-343 (owner, 2026-12-20): with `new_pass`, a job node publishing another IP than its contract printed is refused
    (`ip_changed`); the launcher stops the job. A node with no fresh IP is not drift and does not refuse.
    RM-358: with `new_pass`, a contract outside its term is refused (`contract_not_yet_effective`, `contract_expired`).
    RM-359: with `new_pass`, a replaced engagement is refused (`engagement_replaced`); the launcher stops the job.
    With `new_pass`, a contract hash that matches no contract of the tenant row is refused (`contract_unmatched`): the
    tenant row is older than the engagement (a restored backup), and the job holds its next pass until it is back.
    """
    try:
      saved = (binding if isinstance(binding, ExecutionBinding) else ExecutionBinding(binding)).to_dict()
    except (ValueError, TypeError, RecursionError):
      raise AdministrationDenied(409, "invalid_execution_binding") from None
    if saved["schema_version"] != 2:
      raise AdministrationDenied(409, "invalid_execution_binding")
    if saved["namespace"] != self.store.namespace:
      raise AdministrationDenied(404, "not_found")
    account = self._actor({"account_id": saved["actor_id"]})
    if account.account_generation != saved["actor_generation"]:
      raise AdministrationDenied(409, "account_changed")
    tenant, account, row, entry = self._execution_entry_for_account(
      account, saved["tenant_id"], saved["engagement_id"], saved["engagement_asset_id"])
    current = self._entry_facts(row, entry)
    if any(current[key] != saved[key] for key in current):
      raise AdministrationDenied(409, "invalid_execution_binding")
    if new_pass:  # RM-359: before the suspension, which would hold a replaced engagement's job for ever
      self._refuse_replaced(row)
    if new_pass and row.get("suspended") is True:
      raise AdministrationDenied(409, "engagement_suspended")
    # RM-249, RM-358: an archived contract, or one outside its term, authorizes no new pass; the running pass is never
    # refused here.
    if new_pass:
      contract_id = self._engagement_contract(tenant, row["contract_sha256"])[0]
      if contract_id is None:  # every stored engagement has a hash: the store refuses a row without one
        raise AdministrationDenied(409, "contract_unmatched")
      if contract_id != _contract_in_force(tenant):
        raise AdministrationDenied(409, "contract_archived")
      outside_term = tenant_contracts.term_refusal(_contract_term(tenant, contract_id), self.clock())
      if outside_term:
        raise AdministrationDenied(409, outside_term)
      # owner Q2: a node whose IP left the contract's pack ends the job before its next pass
      self._refuse_ip_changed(tenant, row, saved["participant_order"])
    # RM-102: eligibility here includes a draining row (no job check); a stale job view on this
    # backend node must never cut off a job that is actually still running.
    eligible = self._reauth_eligible_nodes(saved["tenant_id"])
    if worker_node is not None and (not valid_node_address(worker_node)
        or worker_node not in saved["participant_order"] or worker_node not in eligible):
      raise AdministrationDenied(403, "ineligible_node")
    try:
      return CurrentExecutionFacts({"namespace": self.store.namespace, "tenant_id": saved["tenant_id"],
        **current, "actor_id": account.account_id, "actor_generation": account.account_generation,
        "eligible_nodes": eligible})
    except (ValueError, TypeError, RecursionError) as exc:
      raise TenantStoreError("Invalid current execution facts") from exc

  def engagement_snapshot_facts(self, binding):
    """RM-165: the RoE facts a worker checks its job config against: the bound engagement row's `exclusions` and
    `declared_source_ips`, each only when the row has it. The row must still be the bound one (same hash)."""
    saved = (binding if isinstance(binding, ExecutionBinding) else ExecutionBinding(binding)).to_dict()
    row = self.store.get("engagement", saved["tenant_id"], saved["engagement_id"])
    if row is None or row["engagement_hash"] != saved["engagement_hash"]:
      raise AdministrationDenied(409, "invalid_execution_binding")
    return {key: row[key] for key in ("exclusions", "declared_source_ips") if key in row}

  def engagement_end_reason(self, tenant_id, engagement_id):
    """Why an admitted job's engagement no longer covers it, or None while it does.

    RM-095 (owner, 2026-09-28): a continuous job hard-stops when its engagement ends, at
    `valid_until`, on a revoke, when its contract is archived (RM-249) or when that contract's term has ended
    (RM-358). System-internal like `reauthorize_execution`: the launcher asks it for jobs it already admitted.
    A store it cannot read raises `TenantStoreError`, so a transient outage never reads as an ended engagement.
    """
    if not valid_engagement_id(engagement_id):
      return "engagement_not_found"
    return self._end_reason(tenant_id, self.store.get("engagement", tenant_id, engagement_id))

  def attestation_facts(self, tenant_id, written=None, written_document=None):
    """RM-339: the committed agreement rows one tenant's anchors derive from (`attestation_v2.body.agreement_events`).

    System-internal like `engagement_end_reason`, no authorization and no document read: it answers stored
    references and timestamps only. A store it cannot read raises `TenantStoreError`. A contract `c_n` is
    listed only once its block is on the tenant row, an engagement only once its row exists, so a draft
    parent has no entry. The signed engagement pack and the generated one are set apart from its documents:
    the signed pack is the engagement's own `document_sha256`, the generated one is never anchored.
    `written` (RM-335 R2a), an engagement record a request just put, stands in for that engagement's stored row;
    `written_document`, a supporting row a request is about to put, for that file's stored row.
    RM-335 R5d: a tenant marked `deleting` is listed, so its delete can settle; a missing row raises, never empty facts."""
    tenant = self.store.get("tenant", tenant_id)
    if not isinstance(tenant, dict):
      raise TenantStoreError("Tenant row not found")
    facts = {"tenantId": tenant_id, "contracts": [], "engagements": [], "supporting": []}
    listed = tenant.get("active") is True or isinstance(tenant.get("deleting"), dict)
    if not listed or tenant.get("contract") is None:
      return facts
    blocks = _contract_blocks(tenant)
    for contract_id in (tenant_contracts.FIRST_CONTRACT_ID, *blocks):
      first = contract_id == tenant_contracts.FIRST_CONTRACT_ID
      _, _, nodes, node_ips = self._contract_lineage(tenant, contract_id)
      facts["contracts"].append({
        "id": contract_id, "version": tenant_contracts.contract_no(contract_id), "nodes": nodes, "node_ips": node_ips,
        "at": tenant["created_at"] if first else blocks[contract_id]["activated_at"],
        "committed_at": (tenant if first else blocks[contract_id]).get("committed_at"),
        "contract": tenant["contract"] if first else blocks[contract_id]["contract"],
        "slots": {slot: tenant.get(slot) for slot in ("framework_agreement", "data_handling")} if first else {}})
    owners = [entry["id"] for entry in facts["contracts"]]
    rows = self.store.list_engagements(tenant_id)
    if written is not None:  # RM-335 R2a: the written record stands in for its row, even one the listing misses
      rows = [written if row["engagement_id"] == written["engagement_id"] else row for row in rows]
      rows += [] if written in rows else [written]
    for row in rows:
      contract_id, _ = self._engagement_contract(tenant, row["contract_sha256"])
      fleet = next((entry for entry in facts["contracts"] if entry["id"] == contract_id), {"nodes": [], "node_ips": {}})
      pack = engagement_drafts.signed_pack(row["documents"])
      generated = [doc for doc in row["documents"] if doc["title"] == engagement_drafts.GENERATED_PACK_TITLE]
      facts["engagements"].append({
        "id": row["engagement_id"], "at": row["created_at"], "committed_at": row.get("committed_at"),
        "pack": pack, "nodes": fleet["nodes"], "node_ips": fleet["node_ips"],
        "documents": [doc for doc in row["documents"] if doc is not pack and doc not in generated],
        "active": row["active"], "revoked_at": row.get("revoked_at"), "suspension_log": row.get("suspension_log", [])})
      owners.append(row["engagement_id"])
    for owner_id in owners:
      rows = self.store.list_supporting_documents(tenant_id, owner_id)
      if written_document is not None and written_document["owner_id"] == owner_id:
        rows = [row for row in rows if row["document_id"] != written_document["document_id"]] + [written_document]
      for row in rows:
        facts["supporting"].append({"owner_id": owner_id, "document_id": row["document_id"], "kind": row["document_kind"],
                                    "ref": supporting_documents.doc_ref(row),
                                    "uploaded_at": row["uploaded_at"], "withdrawn": row["withdrawn"],
                                    "on_draft": row.get("on_draft") is True})
    return facts

  def engagement_stop_state(self, tenant_id, engagement_id):
    """RM-165 stop-all, RM-164 (I-116): one row read for the per-node tick, `{generation, stop_all_at, ended}`.

    System-internal like `engagement_end_reason`; a store it cannot read raises `TenantStoreError`, so an
    outage is never read as a stop-all or an end.
    """
    row = self.store.get("engagement", tenant_id, engagement_id) if valid_engagement_id(engagement_id) else None
    return {"generation": stop_all_generation(row) if row is not None else 0,
            "stop_all_at": row.get("stop_all_at") if row is not None else None, "ended": self._end_reason(tenant_id, row)}

  def _end_reason(self, tenant_id, row):
    if row is None:
      return "engagement_not_found"
    if row["active"] is not True:
      return "engagement_revoked"
    if self.clock() >= datetime.fromisoformat(row["valid_until"]):
      return "engagement_expired"
    # RM-249: an archived contract authorizes nothing; the running job hard-stops, as on a revoke.
    tenant = self.store.get("tenant", tenant_id)
    contract_id = self._engagement_contract(tenant, row["contract_sha256"])[0] if isinstance(tenant, dict) else None
    if contract_id is None:
      return None
    if contract_id != _contract_in_force(tenant):
      return "contract_archived"
    # RM-358: only the end of the term ends a job; before its start a next pass is held by `reauthorize_execution`.
    term = tenant_contracts.term_refusal(_contract_term(tenant, contract_id), self.clock())
    return term if term == "contract_expired" else None

  def _tenant_node_row(self, tenant_id, row):
    """RM-102: the read DTO for one live row, or None for a released or a dead-draining one. The
    jobs reader is called only for a draining row."""
    if row["active"] is not True:
      return None
    if row.get("draining"):
      if not self._tenant_node_has_jobs(tenant_id, row["node_address"]):
        return None
      state = "draining"
    else:
      state = "assigned"
    return {"nodeAddress": row["node_address"], "mode": node_assignment_mode(row), "state": state}

  def _live_nodes(self, tenant):
    """RM-213: the tenant's live rows, sorted. A node the contract in force does not list is retired
    (RM-249): derived on read, never launch-eligible. `assigned` and `draining` rows are held."""
    tenant_id = tenant["tenant_id"]
    nodes = [self._tenant_node_row(tenant_id, row) for row in
             sorted(self.store.list_node_assignments(tenant_id), key=lambda row: row["node_address"])]
    listed = {entry["node_address"] for entry in _contract_nodes(tenant)}
    return [{**node, "state": "retired", "reason": f"not in {_contract_in_force(tenant)}"}
            if listed and node["state"] == "assigned" and node["nodeAddress"] not in listed else node
            for node in nodes if node is not None]

  @staticmethod
  def _tenant_node_ip(node, node_ips, directory):
    """RM-343: `contractIp` and `ipReason` of a held node whose contract in force recorded an IP; `reason`
    stays "retired", and the current IP is the row's existing `ip`."""
    address = node["nodeAddress"]
    if address not in node_ips or node["state"] == "retired":
      return {}
    return {"contractIp": node_ips[address], "ipReason": ip_reason(node_ips[address], named_entry(directory, address)["ip"])}

  @_endpoint
  def get_tenant_nodes(self, actor, tenant_id):
    tenant, account = self._authorized_tenant(actor, tenant_id)
    nodes = self._live_nodes(tenant)
    # RM-126: the tenant's own nodes carry their name and tags, under the read the caller already has.
    directory = self._node_directory(node["nodeAddress"] for node in nodes)
    # RM-127: a tenant whose contract lists its nodes keeps them; amendments will change them.
    fixed = bool(_contract_nodes(tenant))
    node_ips = self._contract_lineage(tenant, _contract_in_force(tenant))[3]
    # RM-212: readiness; an unreadable peer list leaves `inDeployment` null, it does not fail the read.
    try:
      peers = self._configured_peers()
    except TenantStoreError:
      peers = None
    return {"tenantId": tenant_id,
            "nodes": [{**node, **named_entry(directory, node["nodeAddress"]), "readiness": node_readiness(
              directory, node["nodeAddress"], None if peers is None else node["nodeAddress"] in peers),
                       **self._tenant_node_ip(node, node_ips, directory)}
                      for node in nodes],
            "canManageAssignments": not fixed and authorize_tenant_operation(
              account, "node_assignments:manage", TenantPolicyContext(
                tenant_id, tenant["active"], tenant["allow_pentester"])).allowed,
            "nodesFixed": fixed}

  @_endpoint
  def list_deployment_nodes(self, actor):
    """RM-126: the configured peers, in configured order, each with the network monitor's alias and
    tags (`alias` null when the node has not seen the peer). A full-portfolio Super-Tenant Admin
    read: this is the deployment's whole node list, which no tenant-scoped read or error carries.
    A malformed configuration is unavailable, as for eligibility."""
    self._actor(actor, creator=True)
    peers = self._configured_peer_list()
    directory = self._node_directory(peers)
    # RM-213: held nodes of any tenant that are not configured peers, for the operator to replace.
    held = {}
    for tenant in self.store.list_tenants():
      if tenant.get("active") is not True:  # a tenant being deleted holds nothing (get_tenant_nodes 404s)
        continue
      for node in self._live_nodes(tenant):
        if node["state"] != "retired" and node["nodeAddress"] not in peers:
          held.setdefault(node["nodeAddress"], []).append({"tenantId": tenant["tenant_id"], "state": node["state"]})
    names = self._node_directory(held)
    return {"nodes": [{"nodeAddress": peer, "eth_address": self._eth_address(peer), **named_entry(directory, peer),
                       "readiness": node_readiness(directory, peer, True)} for peer in peers],
            "notInDeployment": [{"nodeAddress": address, "alias": named_entry(names, address)["alias"],
                                 "tenants": sorted(held[address], key=lambda t: t["tenantId"])}
                                for address in sorted(held)]}

  @staticmethod
  def _permission(account, tenant, operation):
    return authorize_tenant_operation(account, operation, TenantPolicyContext(
      tenant["tenant_id"], tenant["active"], tenant["allow_pentester"])).allowed

  # RM-095 phase 2: engagements. Created by the platform roles, read by every tenant role, changed
  # only by a revoke. The DTO never carries a document or contract reference: tenant roles read it,
  # and a reference would bypass the download rules (engagement documents: STA and SP only; the
  # tenant contract: STA only).

  @staticmethod
  def _engagement_document(ref):
    return {"sha256": ref["sha256"], "filename": ref["filename"], "mime": ref["mime"],
            "sizeBytes": ref["size_bytes"], "uploadedAt": ref["uploaded_at"], **signed_flag(ref)}

  def _engagement_status(self, row):
    """RM-248: the lifecycle state on the backend clock: revoked, expired, scheduled, suspended, active."""
    now = self.clock()
    if not row["active"]:
      return "revoked"
    if now >= datetime.fromisoformat(row["valid_until"]):
      return "expired"
    if now < datetime.fromisoformat(row["valid_from"]):
      return "scheduled"
    return "suspended" if row.get("suspended") is True else "active"

  @staticmethod
  def _engagement_contract(tenant, sha256):
    """RM-248: `(contract id, its superseded_by)` of the contract with this sha256, `c_1` first."""
    contract = tenant.get("contract")
    if _valid_contract(contract) and contract["sha256"] == sha256:
      return tenant_contracts.FIRST_CONTRACT_ID, tenant.get("contract_superseded_by")
    for contract_id, block in _contract_blocks(tenant).items():
      if block["contract"]["sha256"] == sha256:
        return contract_id, block["superseded_by"]
    return None, None

  def _engagement_row(self, row, tenant=None):
    if row is None:
      raise TenantStoreError("Engagement readback is unavailable")
    tenant = tenant or self.store.get("tenant", row["tenant_id"]) or {}
    contract_id, superseded_by = self._engagement_contract(tenant, row["contract_sha256"])
    assets = [{"engagementAssetId": entry["engagement_asset_id"], "assetId": entry["asset_id"],
               "displayName": entry["display_name"], "kind": entry["kind"], "target": entry["target"],
               "targetDigest": entry["target_digest"],
               # RM-277: the asset's scope; a `/4` entry reads as "all", only a network asset has ports.
               "authorizedTests": asset_scope(row, entry)[1],
               **({"authorizedPorts": asset_scope(row, entry)[0]} if entry["kind"] == "network" else {}),
               # RM-281: a model asset takes no such key.
               **({"credentialAttempts": credential_attempts_of(entry)} if entry["kind"] != "model" else {}),
               # RM-281 Phase 2: a webapp entry prints the flag, false when absent.
               **({"allowUnauthenticated": asset_allows_unauthenticated(entry)} if entry["kind"] == "webapp" else {}),
               # RM-165: present only on a conditional entry.
               **({"conditional": True} if is_conditional(entry) else {}),
               # RM-167 Phase 2: a network asset's host credential, never its secret or secret reference.
               **({"hostCredential": host_credential_view(row, entry)} if entry["kind"] == "network" else {})}
              for entry in row["assets"]]
    return {
      "tenantId": row["tenant_id"], "engagementId": row["engagement_id"],
      "displayName": row["display_name"],
      "validFrom": row["valid_from"], "validUntil": row["valid_until"],
      "contractSha256": row["contract_sha256"],
      "documents": [{"documentId": document["document_id"], "kind": document["kind"],
                     "title": document["title"], "comment": document["comment"],
                     **self._engagement_document(document)} for document in row["documents"]],
      "supersedes": row.get("supersedes"), "supersededBy": row.get("superseded_by"), "context": row["context"],
      "assets": assets, "engagementHash": row["engagement_hash"],
      # RM-165: each only when the row has it.
      **{camel: row[key] for key, camel in (("exclusions", "exclusions"), ("window_tz", "windowTz"),
                                            ("declared_source_ips", "declaredSourceIps")) if key in row},
      # No registry function anchors an arbitrary hash yet (owner, 2026-09-28): always pending.
      "anchor": {"status": "pending"},
      "active": row["active"], "createdBy": row["created_by"], "createdAt": row["created_at"],
      "status": self._engagement_status(row), "contractId": contract_id, "contractSupersededBy": superseded_by,
      "contractArchived": contract_id is not None and contract_id != _contract_in_force(tenant),
      "suspended": row.get("suspended") is True,
      **({"suspendedBy": row["suspended_by"], "suspendedAt": row["suspended_at"],
          "suspendReason": row["suspend_reason"]} if row.get("suspended") is True else {}),
      **({"resumedBy": row["resumed_by"], "resumedAt": row["resumed_at"]} if "resumed_by" in row else {}),
      **({"revokedBy": row["revoked_by"], "revokedAt": row["revoked_at"],
          "revokeReason": row["revoke_reason"]} if not row["active"] else {}),
      # RM-165 stop-all: never the request id.
      **({"stopAllAt": row["stop_all_at"], "stopAllBy": row["stop_all_by"],
          "stopAllReason": row["stop_all_reason"]} if "stop_all_at" in row else {}),
    }

  @staticmethod
  def _engagement_id(value):
    if engagement_drafts.valid_engagement_draft_id(value):
      # RM-109 phase 4: an engagement draft id is never an engagement id.
      raise AdministrationDenied(404, "not_found")
    if not valid_engagement_id(value):
      raise AdministrationDenied(400, "invalid_request")
    return value

  @staticmethod
  def _tenant_contract_sha256(tenant, contract_id=None):
    """RM-107: the tenant contract is the basis of an engagement, so it must exist.
    Tenants created before contracts were required keep `contract: null` and create no engagement.
    RM-133: with `contract_id`, that contract of the tenant (`c_1` or a `contracts[*]` block); an id
    the tenant does not hold, or a malformed one, is `contract_unknown`."""
    contract = tenant.get("contract")
    if contract is None:
      raise AdministrationDenied(400, "contract_required")
    if not _valid_contract(contract):
      raise TenantStoreError("Invalid tenant contract record")
    if contract_id is None or contract_id == tenant_contracts.FIRST_CONTRACT_ID:
      # RM-249: only the contract in force takes a new engagement; replaced or older, it is archived.
      if _contract_in_force(tenant) != tenant_contracts.FIRST_CONTRACT_ID:
        raise AdministrationDenied(409, "contract_superseded")
      return contract["sha256"]
    if not tenant_contracts.valid_contract_id(contract_id):
      raise AdministrationDenied(400, "contract_unknown")
    block = _contract_blocks(tenant).get(contract_id)
    if block is None:
      raise AdministrationDenied(400, "contract_unknown")
    if contract_id != _contract_in_force(tenant):
      raise AdministrationDenied(409, "contract_superseded")
    return block["contract"]["sha256"]

  @staticmethod
  def _contract_lineage(tenant, contract_id):
    """RM-133 step 3: `(exists, superseded_by, nodes, node_ips)` of one contract of the set, `c_1` included.
    RM-343: `node_ips` is `{address: ip}` the pack printed; empty for a legacy contract."""
    if contract_id == tenant_contracts.FIRST_CONTRACT_ID:
      if tenant.get("contract") is None:
        return False, None, [], {}
      generated = tenant.get("contract_generated") or {}
      return True, tenant.get("contract_superseded_by"), list(generated.get("nodes") or ()), dict(generated.get("node_ips") or {})
    block = _contract_blocks(tenant).get(contract_id)
    if block is None:
      return False, None, [], {}
    return True, block["superseded_by"], list(block["nodes"]), dict((block["contract_generated"] or {}).get("node_ips") or {})

  def _contracts_dto(self, tenant):
    """RM-133: the member-visible contract list, `c_1` synthesized from the tenant's own fields,
    then the further contracts in id order; `[]` for a tenant without a contract."""
    contract = tenant.get("contract")
    if contract is None:
      return []
    in_force = _contract_in_force(tenant)
    entries = [tenant_contracts.contract_entry(
      tenant_contracts.FIRST_CONTRACT_ID, contract, tenant.get("contract_generated"),
      _contract_term(tenant, tenant_contracts.FIRST_CONTRACT_ID),
      (tenant.get("contract_generated") or {}).get("nodes") or [], None, tenant.get("contract_superseded_by"),
      in_force != tenant_contracts.FIRST_CONTRACT_ID, basis=drafts.authority_basis(tenant))]
    for contract_id, block in _contract_blocks(tenant).items():
      entries.append(tenant_contracts.contract_entry(
        contract_id, block["contract"], block["contract_generated"],
        _contract_term(tenant, contract_id), block["nodes"],
        block["supersedes"], block["superseded_by"], contract_id != in_force, basis=drafts.authority_basis(tenant)))
    return entries

  @staticmethod
  def _engagement_request(display_name, valid_from, valid_until, context, assets,
                          documents, supersedes, roe=None):
    """The draft's content, normalized without any store read: the creation intent. The documents' uploaders
    are checked for the platform role by `activate_engagement_draft`. RM-165: `roe` holds the
    engagement-level `exclusions`, `window_tz` and `declared_source_ips` as sent; each enters the intent only
    when not its default, and the window may be local time in `window_tz` (the intent holds the UTC instants)."""
    try:
      display_name = normalize_name(display_name)
    except (ValueError, TypeError):
      raise AdministrationDenied(400, "invalid_request") from None
    roe = roe or {}
    try:
      window_tz = normalize_window_tz(roe.get("window_tz"))
      valid_from, valid_until = normalize_local_window(valid_from, valid_until, window_tz)
      context = normalize_context(context)
      keys = {"exclusions": normalize_exclusions(roe.get("exclusions")), "window_tz": window_tz,
              "declared_source_ips": normalize_declared_source_ips(roe.get("declared_source_ips"))}
    except EngagementInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    # The plugin verified every document.
    # The same file twice under one kind is refused: its hash says nothing the first entry did not.
    # RM-128: across kinds it is allowed, so the generated pack (`other`) may be the signed copy.
    if (not isinstance(documents, list) or len(documents) > MAX_ENGAGEMENT_DOCUMENTS
        or any(not valid_doc_ref(document, labels=True) for document in documents)
        or len({(document["kind"], document["sha256"]) for document in documents}) != len(documents)):
      raise AdministrationDenied(400, "document_invalid")
    if supersedes is not None and not valid_engagement_id(supersedes):
      raise AdministrationDenied(400, "supersedes_invalid")
    # RM-125 phase 2b: only the request form `{asset_id}`, so the intent needs no store read.
    try:
      # RM-277: each entry's scope is the shape only; the ids are checked against its kind once the assets are copied.
      assets = normalize_asset_requests(assets)
    except EngagementInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    return {"display_name": display_name, "valid_from": valid_from, "valid_until": valid_until,
            "context": context,
            "documents": [[document[key] for key in ("kind", "sha256", "title", "comment")]
                          for document in documents],
            "supersedes": supersedes, "assets": assets,
            **{key: value for key, value in keys.items() if value is not None}}

  @_endpoint
  def create_engagement(self, actor, tenant_id):
    """RM-361: always refused. The tenant contract is the basis and the signed pack is the permission, so only
    `activate_engagement_draft` writes an engagement. A caller who may not create one keeps that refusal."""
    self._authorized_tenant(actor, tenant_id, "engagements:create")
    raise AdministrationDenied(400, "engagement_via_draft")

  def _engagement_assets(self, requests, parent, kept=()):
    """RM-125 phase 2b: the stored entries for normalized request entries, each copied from the
    registered asset of `parent`. Another parent's asset is `asset_not_found`, never revealed.
    `kept`: stored entries whose copy stands (a draft keeps its copy until the asset is re-picked)."""
    copies = {entry["asset_id"]: entry for entry in kept}
    def lookup(asset_id):
      if asset_id in copies:
        return copies[asset_id]
      row = self.store.get("tenant_asset", asset_id)
      if row is None or row["parent"] != parent:
        raise AdministrationDenied(404, "asset_not_found")
      if row["archived_at"] is not None:
        raise AdministrationDenied(409, "asset_archived")
      return row
    try:
      return build_engagement_assets(requests, lookup)
    except EngagementInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None

  @staticmethod
  def _roe_checked(raw, stored, held=()):
    """RM-281: `check_credential_attempts` as an administration refusal (`raw` is the request as sent)."""
    try:
      check_credential_attempts(raw, stored, held)
    except EngagementInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None

  @staticmethod
  def _exclusions_checked(stored, exclusions):
    """RM-165: an entry whose whole target is excluded (address, pin, vhost, URL host; every host of a CIDR)."""
    if any(target_excluded(entry["target"], exclusions) for entry in stored):
      raise AdministrationDenied(400, "asset_excluded")

  @staticmethod
  def _with_assets(record, assets):
    return {**record, "assets": assets, "engagement_hash": engagement_hash({**record, "assets": assets})}

  def _engagement_record(self, account, tenant_id, request_id, request, contract_sha256, documents, supersedes,
                         created_at):
    """The stored row of a new engagement, hashed; `request` is `_engagement_request`'s answer and
    `documents` the verified references in the order they are numbered. `created_at` is the
    draft's stored time, so two writers of one activation write one row. `committed_at` (outside the hash) is
    this writer's clock: it decides whether the activation is anchored (RM-339), the draft's time stays the
    anchor's time."""
    engagement_id = engagement_id_for(request_id)
    intent = {"namespace": self.store.namespace, "tenant_id": tenant_id, "engagement_id": engagement_id,
              "request_id": request_id, "created_by": account.account_id, "request": request}
    record = {
      "tenant_id": tenant_id, "engagement_id": engagement_id, "request_id": request_id,
      "display_name": request["display_name"],
      "valid_from": request["valid_from"], "valid_until": request["valid_until"],
      "contract_sha256": contract_sha256,
      "documents": [{"document_id": document_id_for(index), **document}
                    for index, document in enumerate(documents)],
      **({"supersedes": supersedes} if supersedes is not None else {}),
      "context": request["context"],
      "assets": request["assets"],
      **{key: request[key] for key in ROE_RECORD_KEYS if key in request},
      "active": True, "created_by": account.account_id,
      "created_at": created_at, "committed_at": datetime.now(timezone.utc).isoformat(),
      "create_intent_digest": canonical_digest(intent),
    }
    record["engagement_hash"] = engagement_hash(record)
    return record

  @_endpoint
  def list_engagements(self, actor, tenant_id, active=None):
    tenant, account = self._authorized_tenant(actor, tenant_id)
    if active is not None and type(active) is not bool:
      raise AdministrationDenied(400, "invalid_request")
    stored = self.store.list_engagements(tenant_id)
    replacements = self._replacements(stored)
    rows = [row for row in stored if active is None or row["active"] is active]
    rows.sort(key=lambda row: row["engagement_id"])
    rows.sort(key=lambda row: row["created_at"], reverse=True)
    return {"tenantId": tenant_id, "engagements": [self._replaced_row(row, tenant, replacements) for row in rows],
            "canCreateEngagements": self._permission(account, tenant, "engagements:create"),
            "canRevokeEngagements": self._permission(account, tenant, "engagements:revoke")}

  @_endpoint
  def get_engagement(self, actor, tenant_id, engagement_id):
    tenant, account = self._authorized_tenant(actor, tenant_id)
    row = self.store.get("engagement", tenant_id, self._engagement_id(engagement_id))
    if row is None:
      raise AdministrationDenied(404, "not_found")
    return {"engagement": self._replaced_row(row, tenant, self._replacements(self.store.list_engagements(tenant_id))),
            "canRevokeEngagements": self._permission(account, tenant, "engagements:revoke"),
            "canDownloadDocuments": self._permission(account, tenant, "engagements:documents")}

  @_endpoint
  def authorize_engagement_operation(self, actor, tenant_id, required):
    """Succeeds only for a caller who holds the `required` operation in the tenant (the plugin's pre-call reconcile gate)."""
    self._authorized_tenant(actor, tenant_id, required)
    return {"allowed": True}

  @_endpoint
  def revoke_engagement(self, actor, tenant_id, engagement_id, reason):
    tenant, account = self._authorized_tenant(actor, tenant_id, "engagements:revoke")
    engagement_id = self._engagement_id(engagement_id)
    try:
      reason = normalize_name(reason, 500)
    except (ValueError, TypeError):
      raise AdministrationDenied(400, "invalid_request") from None
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    if not row["active"]:
      return {**self._engagement_row(row, tenant), "replayed": True}
    # RM-248: a revoke ends the suspend state with the engagement.
    record = {**{key: value for key, value in row.items() if key not in SUSPEND_STATE_KEYS},
              "active": False, "revoked_by": account.account_id,
              "revoked_at": datetime.now(timezone.utc).isoformat(), "revoke_reason": reason}
    self.store.put("engagement", tenant_id, engagement_id, record=record)
    # R2a: `written`, the record put, is what the plugin audits and anchors; a racing write may change the read-back.
    return {**self._engagement_row(self.store.get("engagement", tenant_id, engagement_id), tenant),
            "replayed": False, "written": record}

  def _change_suspension(self, actor, tenant_id, engagement_id, reason, suspend):
    """RM-248: suspend or resume an engagement (`engagements:revoke`, a Super-Tenant Admin, D-02).

    Replay-safe: suspending a suspended engagement, or resuming one that is not, writes nothing. A
    revoked engagement is refused. The state is outside the engagement hash.
    """
    tenant, account = self._authorized_tenant(actor, tenant_id, "engagements:revoke")
    engagement_id = self._engagement_id(engagement_id)
    try:
      reason = normalize_name(reason, 500)
    except (ValueError, TypeError):
      raise AdministrationDenied(400, "invalid_request") from None
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    if not row["active"]:
      raise AdministrationDenied(400, "engagement_revoked")
    if (row.get("suspended") is True) is suspend:
      return {**self._engagement_row(row, tenant), "replayed": True}
    # Read again just before the write: a revoke from another node that landed meanwhile is not undone.
    # The rest of the window (a write that races this put) is last-writer-wins, a known limit.
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None or not row["active"]:
      raise AdministrationDenied(400, "engagement_revoked")
    now = datetime.now(timezone.utc).isoformat()
    kept = {key: value for key, value in row.items() if key not in SUSPEND_STATE_KEYS}
    kept["suspension_log"] = _suspension_log(row, "suspended" if suspend else "resumed", account.account_id, now)
    record = {**kept, **({"suspended": True, "suspended_by": account.account_id, "suspended_at": now,
                          "suspend_reason": reason} if suspend else
                         {"suspended": False, "resumed_by": account.account_id, "resumed_at": now})}
    self.store.put("engagement", tenant_id, engagement_id, record=record)
    return {**self._engagement_row(self.store.get("engagement", tenant_id, engagement_id), tenant),
            "replayed": False, "written": record}  # R2a, as `revoke_engagement`

  @_endpoint
  def suspend_engagement(self, actor, tenant_id, engagement_id, reason):
    return self._change_suspension(actor, tenant_id, engagement_id, reason, True)

  @_endpoint
  def resume_engagement(self, actor, tenant_id, engagement_id, reason):
    return self._change_suspension(actor, tenant_id, engagement_id, reason, False)

  @_endpoint
  def stop_engagement_jobs(self, actor, tenant_id, engagement_id, request_id, reason):
    """RM-165 stop-all (contracts/roe-targeting-and-reach.md): one row write sets the RM-248 suspend and the
    stop-all marker. `tasks:stop`, not `engagements:revoke`: a tester halts, only a Super-Tenant Admin resumes.

    The row is re-read just before the write and read back after it; `confirmed` only when the read-back carries
    this request id, so no suspend lands without its marker. I-290: a write or read-back that fails answers the
    marker it wrote with `confirmed: False`, so the serving node still stops its own jobs, then answers 503 for a
    retry. Replay-safe on `request_id`. A revoked engagement takes the marker without a suspend (its single-pass jobs
    are not stopped by the revoke).
    """
    _, account = self._authorized_tenant(actor, tenant_id, "tasks:stop")
    engagement_id = self._engagement_id(engagement_id)
    request_id = _request_id(request_id)
    try:
      reason = normalize_name(reason, 500)
    except (ValueError, TypeError):
      raise AdministrationDenied(400, "invalid_request") from None
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    if row.get("stop_all_request_id") != request_id:
      row = self.store.get("engagement", tenant_id, engagement_id)
      if row is None:
        raise AdministrationDenied(404, "not_found")
      now = datetime.now(timezone.utc).isoformat()
      record = dict(row)
      if row["active"] and row.get("suspended") is not True:
        record = {**{key: value for key, value in row.items() if key not in SUSPEND_STATE_KEYS},
                  "suspension_log": _suspension_log(row, "suspended", account.account_id, now),
                  "suspended": True, "suspended_by": account.account_id, "suspended_at": now, "suspend_reason": reason}
      record.update(stop_all_generation=stop_all_generation(row) + 1, stop_all_at=now,
                    stop_all_by=account.account_id, stop_all_reason=reason, stop_all_request_id=request_id)
      try:
        self.store.put("engagement", tenant_id, engagement_id, record=record)
        back = self.store.get("engagement", tenant_id, engagement_id)
      except TenantStoreError:
        back = None
      confirmed = back is not None and back.get("stop_all_request_id") == request_id
      row = back if confirmed else record
      replayed, written = False, record
    else:
      replayed, confirmed, written = True, True, None
    return {"tenantId": tenant_id, "engagementId": engagement_id, "stopAllAt": row["stop_all_at"],
            "stopAllGeneration": row["stop_all_generation"], "stopAllReason": row["stop_all_reason"],
            "requestId": request_id, "actor": account.account_id, "replayed": replayed, "confirmed": confirmed,
            "written": written}  # R2a, as `revoke_engagement`; None on a replay

  def _host_credential_target(self, actor, tenant_id, engagement_id, engagement_asset_id):
    """RM-167 Phase 2: the active engagement row and the network asset entry a host credential is set on.
    `assets:manage` (a Super-Tenant Admin, as the asset library). A revoked engagement is refused; a suspended
    one is not (the credential only takes effect at a launch, which the suspend holds)."""
    tenant, account = self._authorized_tenant(actor, tenant_id, "assets:manage")
    engagement_id = self._engagement_id(engagement_id)
    if not isinstance(engagement_asset_id, str) or not re.fullmatch(r"ea_[1-9][0-9]*", engagement_asset_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    if not row["active"]:
      raise AdministrationDenied(400, "engagement_revoked")
    entry = next((item for item in row["assets"] if item["engagement_asset_id"] == engagement_asset_id), None)
    if entry is None:
      raise AdministrationDenied(400, "engagement_asset_not_locked")
    if entry["kind"] != "network":
      raise AdministrationDenied(400, "host_credential_asset_kind")
    return tenant, account, engagement_id, row

  @_endpoint
  def authorize_host_credential(self, actor, tenant_id, engagement_id, engagement_asset_id):
    """RM-167 Phase 2: the checks before the plugin writes the secret to the secret store, outside the lock."""
    _, account, _, _ = self._host_credential_target(actor, tenant_id, engagement_id, engagement_asset_id)
    return {"accountId": account.account_id}

  @_endpoint
  def set_engagement_host_credential(self, actor, tenant_id, engagement_id, engagement_asset_id, credential):
    """RM-167 Phase 2: set, replace (`credential` = `{kind, username, host_key_sha256?, secret_ref}`, the
    reference the secret store answered) or clear (`credential` None) a network asset's host credential.

    Outside the engagement hash, like suspend. Takes no secret: any other key is `host_credential_invalid`.
    Clearing an asset without one writes nothing (`replayed`). One row read, under the administration lock.
    Answers the engagement read plus `replayed`, `actor` (the plugin audits the change) and, when a credential
    was replaced or cleared, `previousSecretRef` (the plugin deletes that file; it never reaches a caller).
    """
    if credential is not None:
      try:
        credential = normalize_host_credential_entry(credential)
      except EngagementInvalid as exc:
        raise AdministrationDenied(400, exc.code) from None
    tenant, account, engagement_id, row = self._host_credential_target(
      actor, tenant_id, engagement_id, engagement_asset_id)
    stored = dict(row.get(HOST_CREDENTIALS, {}))
    if credential is None and engagement_asset_id not in stored:
      return {**self._engagement_row(row, tenant), "replayed": True, "actor": account.account_id}
    previous = stored.pop(engagement_asset_id, None)
    if credential is not None:
      stored[engagement_asset_id] = {**credential, "set_by": account.account_id,
                                     "set_at": datetime.now(timezone.utc).isoformat()}
    record = {key: value for key, value in row.items() if key != HOST_CREDENTIALS}
    self.store.put("engagement", tenant_id, engagement_id, record={**record, **({HOST_CREDENTIALS: stored} if stored else {})})
    # `previousSecretRef` is for the plugin alone, which deletes that file and drops the key before answering.
    return {**self._engagement_row(self.store.get("engagement", tenant_id, engagement_id), tenant), "replayed": False,
            "actor": account.account_id,
            **({"previousSecretRef": previous["secret_ref"]}
               if previous is not None and previous["secret_ref"] != (credential or {}).get("secret_ref") else {})}

  @_endpoint
  def engagement_document_ref(self, actor, tenant_id, engagement_id, document_id):
    """The stored reference for a download; authorized before the engagement is looked up."""
    self._authorized_tenant(actor, tenant_id, "engagements:documents")
    engagement_id = self._engagement_id(engagement_id)
    if not isinstance(document_id, str) or not re.fullmatch(r"ed_[1-9][0-9]*", document_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("engagement", tenant_id, engagement_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    ref = next((document for document in row["documents"] if document["document_id"] == document_id), None)
    if ref is None:
      raise AdministrationDenied(404, "not_found")
    return {"store": ref["store"], "ref": ref["ref"], "sha256": ref["sha256"], "filename": ref["filename"],
            "size_bytes": ref["size_bytes"], "engagement_hash": row["engagement_hash"]}

  # RM-261: supporting documents of an engagement, a contract or a contract draft: one store row each,
  # outside every hash. Add and withdraw are the Super-Tenant Admin's; an engagement's follow the
  # engagement-document rules, a contract's the contract rule (platform-wide Super-Tenant Admin only).

  def _supporting_owner(self, actor, tenant_id, owner_id, operation):
    """`(tenant, account)` once the caller holds `operation` on the owner, authorized before it is looked up."""
    if tenant_contracts.valid_contract_id(owner_id):
      tenant, account = self._platform_tenant(actor, tenant_id)
      found = (owner_id == tenant_contracts.FIRST_CONTRACT_ID and tenant.get("contract") is not None
               or owner_id in _contract_blocks(tenant)
               or self.store.get("tenant_contract_draft", tenant_id, owner_id) is not None)
    elif valid_engagement_id(owner_id):
      tenant, account = self._authorized_tenant(actor, tenant_id, operation)
      found = self.store.get("engagement", tenant_id, owner_id) is not None
    else:
      raise AdministrationDenied(400, "invalid_request")
    if not found:
      raise AdministrationDenied(404, "not_found")
    return tenant, account

  def _supporting_row(self, tenant_id, owner_id, document_id):
    if not supporting_documents.valid_document_id(document_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("supporting_document", tenant_id, owner_id, document_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    return row

  def _supporting_refs(self, tenant_id, owner_id):
    return [row["ref"] for row in self.store.list_supporting_documents(tenant_id, owner_id)]

  @_endpoint
  def authorize_supporting_document(self, actor, tenant_id, owner_id, request_id):
    """Before the file is stored: the caller may add. `existing` is the row this request already wrote (a
    replay), so the plugin stores nothing."""
    _, account = self._supporting_owner(actor, tenant_id, owner_id, "engagements:create")
    document_id = supporting_documents.document_id_for(_request_id(request_id))
    existing = self.store.get("supporting_document", tenant_id, owner_id, document_id)
    return {"accountId": account.account_id, "existingRef": None if existing is None else existing["ref"],
            "existing": None if existing is None else supporting_documents.dto(existing, True, True)}

  @_endpoint
  def add_supporting_document(self, actor, tenant_id, owner_id, request_id, document):
    """Write the row for a stored file (`document`: its reference and labels, as `store_engagement_document`
    answers plus `store`). A replay answers the stored row; `ref` is the file the row holds, so the plugin
    discards a second file of the same request."""
    tenant, account = self._supporting_owner(actor, tenant_id, owner_id, "engagements:create")
    document_id = supporting_documents.document_id_for(_request_id(request_id))
    row = self.store.get("supporting_document", tenant_id, owner_id, document_id)
    if row is not None:
      return {"document": supporting_documents.dto(row, True, True), "replayed": True, "ref": row["ref"]}
    if not valid_doc_ref(document, labels=True) or document["uploaded_by"] != account.account_id:
      raise AdministrationDenied(400, "document_invalid")
    if len(self.store.list_supporting_documents(tenant_id, owner_id)) >= supporting_documents.MAX_PER_OWNER:
      raise AdministrationDenied(409, "document_limit")
    try:
      row = supporting_documents.new_row(tenant_id, owner_id, document_id, document)
    except ValueError:
      raise AdministrationDenied(400, "document_invalid") from None
    if (tenant_contracts.valid_contract_id(owner_id) and owner_id not in _contract_blocks(tenant)
        and self.store.get("tenant_contract_draft", tenant_id, owner_id) is not None):
      row["on_draft"] = True  # RM-339: bound to a draft, so anchored as `activated` with the contract, whatever the clock says; once the contract is on the tenant (its draft row waits for finish) it is an upload
    self.store.put("supporting_document", tenant_id, owner_id, document_id, record=row)
    return {"document": supporting_documents.dto(self.store.get("supporting_document", tenant_id, owner_id, document_id), True, True),
            "replayed": False, "ref": row["ref"]}

  @_endpoint
  def withdraw_supporting_document(self, actor, tenant_id, owner_id, document_id, reason, owe=None):
    """Withdraw once: a repeat answers the row and the plugin audits nothing. The file stays.
    RM-335 R2a: `owe(record)`, given, durably records the withdrawal's owed anchor before the row is put (it raises
    to refuse: then nothing is written) and answers `attach`, called once the put landed. So a tenant delete that
    tombstones the row after it never loses the anchor."""
    _, account = self._supporting_owner(actor, tenant_id, owner_id, "engagements:create")
    row = self._supporting_row(tenant_id, owner_id, document_id)
    replayed = row["withdrawn"] is not None
    if not replayed:
      try:
        withdrawn = supporting_documents.withdraw(row, reason, account.account_id, datetime.now(timezone.utc).isoformat())
      except (ValueError, TypeError):
        raise AdministrationDenied(400, "invalid_request") from None
      attach = owe(withdrawn) if owe is not None else None
      self.store.put("supporting_document", tenant_id, owner_id, document_id, record=withdrawn)
      if attach is not None:
        attach()
      row = self.store.get("supporting_document", tenant_id, owner_id, document_id)
    return {"document": supporting_documents.dto(row, True, True), "replayed": replayed}

  @_endpoint
  def list_supporting_documents(self, actor, tenant_id, owner_id):
    """Every tenant role reads an engagement's list, without references; the file facts and comment go to the
    engagement-documents roles, the uploader to the Super-Tenant Admin alone. A contract's list is the
    platform-wide Super-Tenant Admin's."""
    tenant, account = self._supporting_owner(actor, tenant_id, owner_id, "reports:view")
    manager = holds_platform_role(account)
    detail = manager or self._permission(account, tenant, "engagements:documents")
    return {"documents": [supporting_documents.dto(row, detail, manager)
                          for row in self.store.list_supporting_documents(tenant_id, owner_id)], "can_manage": manager}

  @_endpoint
  def supporting_document_ref(self, actor, tenant_id, owner_id, document_id):
    """The stored reference for a download (`engagements:documents`, or the contract rule), read against the row."""
    self._supporting_owner(actor, tenant_id, owner_id, "engagements:documents")
    row = self._supporting_row(tenant_id, owner_id, document_id)
    return {key: row[key] for key in ("store", "ref", "sha256", "filename", "size_bytes")}

  # RM-116: every document bound to a tenant, read from the records above. Nothing is written and no file is
  # read. A document is named by `(owner_id, document_id)`: a contract file by its contract id, a `c_1` slot by
  # `slot_document_id`, the others by their own ids.

  def _contract_documents(self, tenant):
    """`(contract id, document id, kind, stored reference)` of every activated contract file."""
    if tenant.get("contract") is None:
      return
    for contract_id in (tenant_contracts.FIRST_CONTRACT_ID, *_contract_blocks(tenant)):
      if contract_id == tenant_contracts.FIRST_CONTRACT_ID:
        refs = {kind: tenant.get(kind) for kind in _TENANT_DOCUMENT_KINDS}
      else:
        refs = {"contract": _contract_blocks(tenant)[contract_id]["contract"]}
      for kind, ref in refs.items():
        if ref is None:
          continue
        if not _valid_contract(ref):
          raise TenantStoreError("Invalid tenant contract record")
        yield contract_id, contract_id if kind == "contract" else slot_document_id(contract_id, kind), kind, ref

  @staticmethod
  def _document_row(source, owner_id, document_id, kind, title, sha256, uploaded_at, can_download, **more):
    """One row of the list; `more` holds the keys only some rows have. `proof` is filled by the caller."""
    return {"source": source, "document_id": document_id, "owner_id": owner_id, "kind": kind, "title": title,
            "sha256": sha256, "uploaded_at": uploaded_at, "can_download": can_download, **more,
            "proof": {"status": "not_anchored"}, "content_check": {"status": "unchecked"}}

  def _content_status(self, tenant_id, engagement, sha256, files):
    """RM-111's `state` of one listed file, from the stored records; no check is started. `unavailable` when this
    file's record cannot be read."""
    try:
      return document_checks.document_state(
        self.store, tenant_id, engagement["engagement_id"], sha256, engagement, files)["state"]
    except TenantStoreError:
      return "unavailable"

  @_endpoint
  def list_tenant_documents(self, actor, tenant_id):
    """`proof_keys` holds, per row, the anchor event keys that are the file's own proof; the plugin reads the
    anchors outside this lock and never answers the keys."""
    tenant, account = self._authorized_tenant(actor, tenant_id)
    admin = holds_platform_role(account)
    platform = any(membership.role in PLATFORM_ROLES for membership in account.tenant_memberships)
    documents_right = self._permission(account, tenant, "engagements:documents")
    rows, keys = [], []

    def add(proof_keys, *args, **more):
      rows.append(self._document_row(*args, **more))
      keys.append(proof_keys)

    def supporting(owner_id, detail, can_download, **parent):
      for row in stored_supporting.get(owner_id, ()):
        view = supporting_documents.dto(row, detail, admin)
        more = {snake: view[camel] for camel, snake in (("comment", "comment"), ("filename", "filename"),
                                                        ("mime", "mime"), ("sizeBytes", "size_bytes"),
                                                        ("uploadedBy", "uploaded_by")) if camel in view}
        if view["withdrawn"] is not None:
          more["withdrawn"] = view["withdrawn"]
        add([document_key(owner_id, row["document_id"], event) for event in ("activated", "uploaded")],
            "supporting_document", owner_id, row["document_id"], row["document_kind"], row["title"], row["sha256"],
            row["uploaded_at"], can_download, **more, **parent)

    # Read once for the tenant: a read per owner would scan the whole namespace under the lock each time.
    stored_supporting = {}
    for row in self.store.list_supporting_documents(tenant_id):
      stored_supporting.setdefault(row["owner_id"], []).append(row)

    def file_facts(ref):
      return {"filename": ref["filename"], "mime": ref["mime"], "size_bytes": ref["size_bytes"],
              **({"uploaded_by": ref["uploaded_by"]} if platform else {})}

    if admin:
      contracts = {}
      for contract_id, document_id, kind, ref in self._contract_documents(tenant):
        _, superseded_by, _, _ = self._contract_lineage(tenant, contract_id)
        contracts[contract_id] = {"contract_id": contract_id,
                                  **({"superseded_by": superseded_by} if superseded_by else {})}
        proof = (activation_key(tenant_id, contract_id, tenant_contracts.contract_no(contract_id))
                 if kind == "contract" else document_key(contract_id, document_id, "activated"))
        add([proof], "tenant_contract", contract_id, document_id, kind, ref["filename"], ref["sha256"],
            ref["uploaded_at"], True, contract=contracts[contract_id], **file_facts(ref))
      for contract_id, contract in contracts.items():
        supporting(contract_id, True, True, contract=contract)

    engagements = self.store.list_engagements(tenant_id)
    replacements = self._replacements(engagements)
    for engagement in engagements:
      engagement_id = engagement["engagement_id"]
      superseded_by = engagement.get("superseded_by") or replacements.get(engagement_id)
      parent = {"engagement_id": engagement_id, "display_name": engagement["display_name"],
                "active": engagement["active"],
                **({"revoked_at": engagement["revoked_at"]} if not engagement["active"] else {}),
                **({"superseded_by": superseded_by} if superseded_by else {})}
      # The activation anchor names the signed pack's hash, so it is that file's own proof (`_attest_engagement`).
      pack = engagement_drafts.signed_pack(engagement["documents"])
      first = len(rows)
      for document in engagement["documents"]:
        proof = (activation_key(tenant_id, engagement_id, 1) if document is pack
                 else document_key(engagement_id, document["document_id"], "activated"))
        add([proof], "engagement_document", engagement_id, document["document_id"], document["kind"],
            document["title"], document["sha256"], document["uploaded_at"], documents_right,
            comment=document["comment"], engagement=parent, **file_facts(document))
      supporting(engagement_id, admin or documents_right, documents_right, engagement=parent)
      # Contract files are not checked: their rows stay `unchecked`.
      files = document_checks.owner_files(self.store, tenant_id, engagement_id, engagement,
                                          stored_supporting.get(engagement_id, ()))
      # A withdrawn row stays `unchecked`: the same bytes may be a live file again, and the result is that file's.
      # RM-116: so does the generated pack's, which is never checked, even when the same bytes were also uploaded.
      generated = document_checks.generated_packs(engagement["documents"])
      for row in (row for row in rows[first:] if "withdrawn" not in row and not (
          row["source"] == "engagement_document" and row["kind"] == "other" and row["sha256"] in generated)):
        row["content_check"] = {"status": self._content_status(tenant_id, engagement, row["sha256"], files)}

    order = sorted(range(len(rows)), key=lambda index: rows[index]["uploaded_at"], reverse=True)
    return {"tenant_id": tenant_id, "documents": [rows[index] for index in order],
            "proof_keys": [keys[index] for index in order]}

  @_endpoint
  def tenant_document_ref(self, actor, tenant_id, owner_id, document_id):
    """The stored reference of one listed document, for the signature read: visible as its row is, and an
    engagement's supporting file, whose facts need `engagements:documents`, needs it here too."""
    if not isinstance(document_id, str) or not (tenant_contracts.valid_contract_id(owner_id)
                                                or valid_engagement_id(owner_id)):
      raise AdministrationDenied(400, "invalid_request")
    if supporting_documents.valid_document_id(document_id):
      self._supporting_owner(actor, tenant_id, owner_id, "engagements:documents")
      ref = self._supporting_row(tenant_id, owner_id, document_id)
    elif tenant_contracts.valid_contract_id(owner_id):
      tenant, _ = self._platform_tenant(actor, tenant_id)
      contract_id, dash, slot = document_id.partition("-")
      # Only the first contract has slot documents (`_contract_documents`).
      if not tenant_contracts.valid_contract_id(contract_id) or (
          dash and (contract_id != tenant_contracts.FIRST_CONTRACT_ID or slot not in _TENANT_DOCUMENT_KINDS[1:])):
        raise AdministrationDenied(400, "invalid_request")
      ref = next((ref for owner, named, _, ref in self._contract_documents(tenant)
                  if (owner, named) == (owner_id, document_id)), None)
    else:
      self._authorized_tenant(actor, tenant_id)
      if not re.fullmatch(r"ed_[1-9][0-9]*", document_id):
        raise AdministrationDenied(400, "invalid_request")
      row = self.store.get("engagement", tenant_id, owner_id)
      ref = None if row is None else next(
        (document for document in row["documents"] if document["document_id"] == document_id), None)
    if ref is None:
      raise AdministrationDenied(404, "not_found")
    return {key: ref[key] for key in ("store", "ref", "sha256")}

  def _assignment_conflict(self, tenant_id, node_address, mode):
    """RM-102 conflict precedence for (tenant, node, mode), over every tenant's live row for the
    node: own row draining; own live row, same mode (`assigned`, idempotent); own live row, the other
    mode; another tenant's live private row; private requested while any other live row exists;
    RM-112: a draft's private plan of the node, unless this tenant was activated from that draft.
    Answers `(error, holder)`: `(None, None)` when the node is free, `holder` only for
    `node_planned_private`. Rows are "live" per `_assignment_live` -- a dead-draining row is
    released everywhere. RM-127: shared by `_assign_node` and the contract nodes' activation check."""
    others = [other for other in self.store.list_node_assignments_for_node(node_address)
              if self._assignment_live(other["tenant_id"], other)]
    own = next((other for other in others if other["tenant_id"] == tenant_id), None)
    foreign = [other for other in others if other["tenant_id"] != tenant_id]
    if own is not None:
      if own.get("draining"):
        return "node_draining", None
      own_mode = node_assignment_mode(own)
      if own_mode == mode:
        return "assigned", None
      return "node_private_assigned" if own_mode == "private" else "node_shared_assigned", None
    if any(node_assignment_mode(other) == "private" for other in foreign):
      return "node_private_assigned", None
    if mode == "private" and foreign:
      return "node_shared_assigned", None
    holder = self._private_plan_holder(node_address, mode=mode)
    if holder is not None and not self._holder_is_own(holder, tenant_id):
      return "node_planned_private", holder
    return None, None

  def _holder_is_own(self, holder, tenant_id):
    """RM-112: a tenant activated from the holding draft is its own holder. RM-133: so is the tenant
    whose contract draft plans the node."""
    if "tenant_id" in holder:
      return holder["tenant_id"] == tenant_id
    return holder["draft_id"] == self._tenant_source_draft(tenant_id)

  def _assign_node(self, account, tenant_id, node_address, mode, row):
    """Assign (tenant, node, mode) unless `_assignment_conflict` refuses; idempotent."""
    error, holder = self._assignment_conflict(tenant_id, node_address, mode)
    if error == "assigned":
      return {"tenantId": tenant_id, "nodeAddress": node_address, "active": True, "mode": mode, "state": "assigned"}
    if error == "node_planned_private":
      raise self._planned_private(account, holder)
    if error is not None:
      raise AdministrationDenied(409, error)
    new_row = {**(row or {}), "tenant_id": tenant_id, "node_address": node_address, "active": True,
               "mode": mode, "draining": False, "changed_by": account.account_id,
               "changed_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant_node", tenant_id, node_address, record=new_row)
    return {"tenantId": tenant_id, "nodeAddress": node_address, "active": True, "mode": mode, "state": "assigned"}

  def _private_plan_holder(self, node_address, exclude=None, mode="private"):
    """RM-112: the draft whose plan holds the node privately, or None. Reads every draft. RM-133:
    a contract draft's plan holds it the same way, from the plan write; its holder names the
    tenant and the contract id. `exclude` is the holder key of the row being written
    (`("tenant_draft", draft_id)` or `("tenant_contract_draft", tenant_id, contract_id)`).
    RM-249: a contract draft whose activation is incomplete (its block is on the tenant row) also holds
    its shared nodes against a private request (`mode`), until step 2 has assigned them."""
    entry = {"node_address": node_address, "mode": "private"}
    for draft in sorted(self.store.list_tenant_drafts(), key=lambda row: row["draft_id"]):
      if ("tenant_draft", draft["draft_id"]) != exclude and entry in draft["nodes"]:
        return {"draft_id": draft["draft_id"], "display_name": draft["display_name"]}
    for row in sorted(self.store.list_tenant_contract_drafts(), key=lambda row: (row["tenant_id"], row["contract_id"])):
      if ("tenant_contract_draft", row["tenant_id"], row["contract_id"]) != exclude and (entry in row["nodes"] or (
          mode == "private" and any(held["node_address"] == node_address for held in row["nodes"])
          and row["contract_id"] in _contract_blocks(self.store.get("tenant", row["tenant_id"]) or {}))):
        return {"tenant_id": row["tenant_id"], "contract_id": row["contract_id"]}
    return None

  def _tenant_source_draft(self, tenant_id):
    """RM-112: the draft a tenant was activated from, through its receipt (the tenant row has no
    draft id); None for a tenant created in one step."""
    tenant = self.store.get("tenant", tenant_id)
    receipt = self._receipt(tenant["actor_id"], tenant["request_id"]) if tenant is not None else None
    return receipt.get("draft_id") if receipt is not None else None

  @staticmethod
  def _planned_private(account, holder):
    """`node_planned_private`, naming the draft (RM-133: or the tenant and contract draft) only to a
    full-portfolio Super-Tenant Admin (who may read drafts); anyone else learns only that the node
    is reserved."""
    details = {"holder": dict(holder)} if holds_platform_role(account) else {}
    return AdministrationDenied(409, "node_planned_private", **details)

  @staticmethod
  def _holder_key(row):
    """The holder key of a plan-carrying row: a tenant draft's or a contract draft's."""
    if "draft_id" in row:
      return ("tenant_draft", row["draft_id"])
    return ("tenant_contract_draft", row["tenant_id"], row["contract_id"])

  def _check_node_plan(self, account, previous, row):
    """RM-112: the plan entries this update adds or changes. No node held privately by another
    draft is planned; a private entry also needs the node free of every live assignment. RM-133:
    the same for a contract draft's plan."""
    for entry in row["nodes"]:
      if entry in previous["nodes"]:
        continue
      holder = self._private_plan_holder(entry["node_address"], exclude=self._holder_key(row), mode=entry["mode"])
      if holder is not None:
        raise self._planned_private(account, holder)
      if entry["mode"] == "private":
        live = [other for other in self.store.list_node_assignments_for_node(entry["node_address"])
                if self._assignment_live(other["tenant_id"], other)]
        if any(node_assignment_mode(other) == "private" for other in live):
          raise AdministrationDenied(409, "node_private_assigned")
        if live:
          raise AdministrationDenied(409, "node_shared_assigned")

  def _release_node(self, account, tenant_id, node_address, row):
    """RM-102 release: inactive is idempotent; an active row with running jobs enters (or stays)
    `draining`; one with none releases, including a draining row whose jobs just ended."""
    if row is None:
      raise AdministrationDenied(404, "not_found")
    if row["active"] is not True:
      return {"tenantId": tenant_id, "nodeAddress": node_address, "active": False,
              "mode": node_assignment_mode(row), "state": "released"}
    if self._tenant_node_has_jobs(tenant_id, node_address):
      if row.get("draining"):
        return {"tenantId": tenant_id, "nodeAddress": node_address, "active": False,
                "mode": node_assignment_mode(row), "state": "draining"}
      new_row = {**row, "active": True, "draining": True, "mode": node_assignment_mode(row),
                 "changed_by": account.account_id,
                 "changed_at": datetime.now(timezone.utc).isoformat()}
    else:
      new_row = {**row, "active": False, "draining": False, "mode": node_assignment_mode(row),
                 "changed_by": account.account_id,
                 "changed_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant_node", tenant_id, node_address, record=new_row)
    return {"tenantId": tenant_id, "nodeAddress": node_address, "active": False,
            "mode": node_assignment_mode(new_row), "state": "draining" if new_row["draining"] else "released"}

  @_endpoint
  def set_tenant_node_assignment(self, actor, tenant_id, node_address, active, mode=None):
    tenant, account = self._authorized_tenant(actor, tenant_id, "node_assignments:manage")
    if (not valid_node_address(node_address) or type(active) is not bool
        or (mode is not None and mode not in NODE_ASSIGNMENT_MODES)):
      raise AdministrationDenied(400, "invalid_request")
    # RM-127: the contract lists the tenant's nodes; a change waits for contract amendments. Asking
    # for an assignment the tenant already holds is still answered, as `_assign_node` does.
    contract_nodes = _contract_nodes(tenant)
    # RM-249: a node the contract in force does not list (retired) may be released by hand.
    if contract_nodes and not (not active and node_address not in {entry["node_address"] for entry in contract_nodes}):
      if active and self._assignment_conflict(tenant_id, node_address, mode or "shared")[0] == "assigned":
        return {"tenantId": tenant_id, "nodeAddress": node_address, "active": True, "mode": mode or "shared",
                "state": "assigned"}
      raise AdministrationDenied(409, "nodes_fixed_by_contract")
    row = self.store.get("tenant_node", tenant_id, node_address)
    if not active:
      return self._release_node(account, tenant_id, node_address, row)
    try:
      peers = self.configured_peers_reader()
    except Exception as exc:
      raise TenantStoreError("Node eligibility is unavailable") from exc
    if not isinstance(peers, list) or any(not valid_node_address(peer) for peer in peers):
      raise TenantStoreError("Node eligibility is unavailable")
    if node_address not in peers:
      raise AdministrationDenied(400, "ineligible_node")
    # RM-407: an assignment the tenant already holds is only answered.
    if self._assignment_conflict(tenant_id, node_address, mode or "shared")[0] != "assigned":
      if _record_authority(tenant, _contract_in_force(tenant)):
        self._refuse_third_party([{"node_address": node_address}], True)
      # Reached only without a node list: a third party needs an amendment that names it.
      self._refuse_operators_outside_contract(tenant, _contract_in_force(tenant), [node_address])
      self._refuse_undeclared_nodes([{"node_address": node_address}])
    return self._assign_node(account, tenant_id, node_address, mode if mode is not None else "shared", row)

  @_endpoint
  def get_tenant_contract(self, actor, tenant_id, contract_id=None):
    """RM-095. The tenant's legal details and contract record (never the file), for a full-portfolio
    Super-Tenant Admin only. Tenants created before contracts were required read as not recorded.
    RM-133: with `contract_id`, one of the further contracts (its block's record, baseline, dates
    and nodes; the pack records belong to `c_1`); absent or `c_1`, the first contract as before."""
    tenant, account = self._platform_tenant(actor, tenant_id)
    legal, contract = tenant.get("legal"), tenant.get("contract")
    # The receipt binding covers tenants whose receipt carries the terms; this covers the reverse
    # (a record that gained terms its receipt never bound). Both or neither, and well formed.
    if (legal is None) != (contract is None) or (contract is not None and not _valid_contract(contract)):
      raise TenantStoreError("Invalid tenant contract record")
    if legal is not None:
      try:
        valid_legal = _legal(legal) == legal
      except AdministrationDenied:
        valid_legal = False
      if not valid_legal:
        raise TenantStoreError("Invalid tenant contract record")
    # RM-109: the terms a draft activation added; a one-step tenant has none of them. RM-110: nor
    # the contract's generated baseline (hashes and ids, never the bytes).
    if any(tenant.get(kind) is not None and not _valid_contract(tenant[kind])
           for kind in _TENANT_DOCUMENT_KINDS[1:]):
      raise TenantStoreError("Invalid tenant contract record")
    if "contract_generated" in tenant and not _valid_generated_block(tenant["contract_generated"]):
      raise TenantStoreError("Invalid tenant contract record")
    if contract_id not in (None, "", tenant_contracts.FIRST_CONTRACT_ID):
      if not tenant_contracts.valid_contract_id(contract_id):
        raise AdministrationDenied(400, "invalid_request")
      block = _contract_blocks(tenant).get(contract_id)
      if block is None:
        raise AdministrationDenied(404, "not_found")
      return {"legal": _legal_dto(legal), "contract": block["contract"], **self._authority_dto(tenant, contract_id),
              "compliance_types": tenant.get("compliance_types"),
              "framework_agreement": None, "data_handling": None, "governance": None,
              "contract_generated": block["contract_generated"], "contract_id": contract_id,
              **{key: block[key] for key in ("effective_from", "effective_until", "nodes", "supersedes", "superseded_by")}}
    return {"legal": _legal_dto(legal), "contract": contract,
            **self._authority_dto(tenant, tenant_contracts.FIRST_CONTRACT_ID),
            **{key: tenant.get(key) for key in _DRAFT_TENANT_FIELDS},
            "contract_generated": tenant.get("contract_generated"),
            # RM-133: a tenant without a contract names none.
            "contract_id": tenant_contracts.FIRST_CONTRACT_ID if contract is not None else None, "supersedes": None,
            "superseded_by": tenant.get("contract_superseded_by")}

  @staticmethod
  def _authority_dto(tenant, contract_id):
    """RM-382: the basis and, for an internal authority record, its testing authorizer."""
    return {"authority_basis": drafts.authority_basis(tenant),
            "testing_authorizer": _record_authority(tenant, contract_id).get("testing_authorizer")}

  def _platform_tenant(self, actor, tenant_id):
    """An active tenant read by a full-portfolio Super-Tenant Admin: the tenant check first, then
    the platform role (as `get_tenant_contract` has always done)."""
    tenant, account = self._authorized_tenant(actor, tenant_id)
    if not holds_platform_role(account):
      raise AdministrationDenied(403, "forbidden")
    return tenant, account

  # RM-107: delete a tenant. Owner, 2026-09-28: it exists so tenants created before contracts can be
  # removed; it deletes the tenant's records and its stored documents, refuses while the tenant has
  # jobs or members (accounts are the Navigator's records, never deleted here), and keeps the domain
  # reserved. The plugin runs it in steps so every document read and delete is outside this lock and
  # a failed attempt can be retried: `begin_tenant_delete` (check, then mark), the job checks,
  # the document deletes (`record_tenant_documents_deleted`), `finish_tenant_delete`.
  # RM-133: the tenant's contract drafts go with it (their files are in `_tenant_document_refs`).
  # RM-139: the retired tenant `integration` rows are deleted at plugin start, not here.
  # RM-261: the supporting documents of its engagements and contracts go with it, rows and files.
  # RM-335 R5d: the supporting rows go first, while their parents still give their anchors a source.
  _DELETABLE_KINDS = ("supporting_document", "engagement", "tenant_node", "tenant_contract_draft",
                      "document_check", "document_scope_check")

  def _tenant_for_delete(self, actor, tenant_id):
    account = self._actor(actor)
    _, denial = resolve_tenant_roles(account, tenant_id)
    if denial:
      raise AdministrationDenied(denial.status_code, denial.error)
    tenant = self.store.get("tenant", tenant_id)
    deleting = isinstance(tenant, dict) and isinstance(tenant.get("deleting"), dict)
    if tenant is None or (tenant.get("active") is not True and not deleting):
      raise AdministrationDenied(404, "not_found")
    # A failed `finish_tenant_delete` can leave the marked row after its receipt is gone (the receipt
    # goes first); the marker is then the only binding left, and the retry must still finish.
    if not deleting or self.store.get("receipt", tenant.get("actor_id"), tenant.get("request_id")) is not None:
      self._validate_tenant(tenant)
    elif type(tenant.get("allow_pentester")) is not bool:
      raise TenantStoreError("Invalid administration tenant")
    # A tenant being deleted is inactive to every other operation; the delete itself is authorized
    # as on the live tenant, so a retry after a failed attempt can finish it.
    decision = authorize_tenant_operation(account, "tenants:delete", TenantPolicyContext(
      tenant_id, True, tenant["allow_pentester"]))
    if not decision.allowed:
      raise AdministrationDenied(decision.status_code, decision.error)
    if self._members(tenant_id):
      raise AdministrationDenied(409, "tenant_has_members")
    return tenant, account

  def _tenant_engagement_drafts(self, tenant_id):
    """RM-382: `(ids, file references)` of the tenant's open engagement drafts, read raw: they hold the testing
    authorizer, so they go with the tenant. Carried files are the engagement's, never the draft's."""
    found = []
    for ids in self.store.child_record_ids("engagement_draft", {"tenant_id": tenant_id}):
      row = self.store.raw_record("engagement_draft", *ids) or {}
      slot = row.get("document") if isinstance(row.get("document"), dict) else {}
      carried = row.get(engagement_drafts.CARRIED) if isinstance(row.get(engagement_drafts.CARRIED), list) else []
      found.append((ids, [slot.get("document"), slot.get("generated"),
                          *(entry for entry in carried if isinstance(entry, dict) and entry.get("added"))]))
    return found

  def _tenant_document_refs(self, tenant):
    """Every stored document the tenant's records point at, read from the raw rows. RM-110: the
    contract's generated baseline (`contract_generated.ref`) is one of them."""
    refs = [tenant[key] for key in (*_TENANT_DOCUMENT_KINDS, "contract_generated") if isinstance(tenant.get(key), dict)]
    # RM-133: the further contracts' signed copies and baselines, and every contract draft's files.
    blocks = tenant.get("contracts") if isinstance(tenant.get("contracts"), dict) else {}
    for block in blocks.values():
      if isinstance(block, dict):
        refs.extend(block.get(key) for key in ("contract", "contract_generated"))
    for ids in self.store.tenant_record_ids("tenant_contract_draft", tenant["tenant_id"]):
      row = self.store.raw_record("tenant_contract_draft", *ids) or {}
      refs.extend(row.get(key) for key in ("document", "generated"))
    for ids in self.store.tenant_record_ids("engagement", tenant["tenant_id"]):
      row = self.store.raw_record("engagement", *ids) or {}
      documents = row.get("documents") if isinstance(row.get("documents"), list) else []
      refs.extend(documents)
    for ids in self.store.tenant_record_ids("supporting_document", tenant["tenant_id"]):
      refs.append(self.store.raw_record("supporting_document", *ids) or {})
    for _, files in self._tenant_engagement_drafts(tenant["tenant_id"]):
      refs.extend(files)
    # RM-120: revision snapshots of the tenant's framework assessments, from the compliance rows.
    refs.extend(compliance.document_refs(self, tenant["tenant_id"]))
    done = set(tenant.get("deleting", {}).get("deleted_refs", []))
    unique = {}
    for ref in refs:
      if isinstance(ref, dict) and isinstance(ref.get("ref"), str) and ref["ref"] and ref["ref"] not in done:
        unique.setdefault(ref["ref"], {"store": ref.get("store"), "ref": ref["ref"]})
    return [unique[key] for key in sorted(unique)]

  @_endpoint
  def begin_tenant_delete(self, actor, tenant_id, mark=False):
    """Check the delete; with `mark`, make the tenant inactive to everything but this delete."""
    tenant, account = self._tenant_for_delete(actor, tenant_id)
    if mark and not isinstance(tenant.get("deleting"), dict):
      tenant = {**tenant, "active": False, "deleting": {
        "by": account.account_id, "at": datetime.now(timezone.utc).isoformat(), "deleted_refs": []}}
      self.store.put("tenant", tenant_id, record=tenant)
    return {"tenantId": tenant_id, "accountId": account.account_id,
            "marked": isinstance(tenant.get("deleting"), dict),
            "documentRefs": self._tenant_document_refs(tenant),
            "engagementAssets": self._tenant_engagement_assets(tenant_id)}

  def _tenant_engagement_assets(self, tenant_id):
    """RM-121: `[{engagementId, engagementAssetId}]` of every engagement row of the tenant, read raw
    like the document refs: the delete purges each asset's finding ledger before the rows go. An id
    no ledger can be keyed by (an older row) has none."""
    found = []
    for ids in self.store.tenant_record_ids("engagement", tenant_id):
      row = self.store.raw_record("engagement", *ids) or {}
      for entry in row.get("assets") if isinstance(row.get("assets"), list) else ():
        if (valid_engagement_id(ids[-1]) and isinstance(entry, dict)
            and valid_engagement_asset_id(entry.get("engagement_asset_id"))):
          found.append({"engagementId": ids[-1], "engagementAssetId": entry["engagement_asset_id"]})
    return found

  @_endpoint
  def abort_tenant_delete(self, actor, tenant_id):
    """Undo the mark when jobs appeared after it, so they can be purged; never once a document went."""
    tenant, _ = self._tenant_for_delete(actor, tenant_id)
    marker = tenant.get("deleting")
    if isinstance(marker, dict) and not marker.get("deleted_refs"):
      restored = {key: value for key, value in tenant.items() if key != "deleting"}
      self.store.put("tenant", tenant_id, record={**restored, "active": True})
    return {"tenantId": tenant_id}

  @_endpoint
  def record_tenant_documents_deleted(self, actor, tenant_id, refs):
    tenant, _ = self._tenant_for_delete(actor, tenant_id)
    marker = tenant.get("deleting")
    if not isinstance(marker, dict):
      raise AdministrationDenied(409, "conflict")
    deleted = sorted(set(marker.get("deleted_refs", [])) | set(refs))
    self.store.put("tenant", tenant_id, record={**tenant, "deleting": {**marker, "deleted_refs": deleted}})
    return {"tenantId": tenant_id, "deletedRefs": deleted}

  @_endpoint
  def finish_tenant_delete(self, actor, tenant_id, released=None):
    """Delete the records. The receipt goes before the tenant row, so a retried `prepare_tenant`
    can never re-create the tenant; the domain reservation stays (owner, 2026-09-28).
    RM-335 R3: `released(owner_id)` is True once the anchors of that contract or engagement are written; a
    withdrawn supporting row, read again just before its tombstone, stays until it is (a withdrawal another node
    committed after the delete settled its anchors)."""
    tenant, _ = self._tenant_for_delete(actor, tenant_id)
    if not isinstance(tenant.get("deleting"), dict) or self._tenant_document_refs(tenant):
      raise AdministrationDenied(409, "conflict")
    # RM-111: check records under draft ids, which the kinds below do not reach: open drafts, and the drafts of
    # engagements whose records an activation could not move. Before the engagement rows go.
    drafts_ = {ids[-1] for ids in self.store.child_record_ids("engagement_draft", {"tenant_id": tenant_id})}
    drafts_ |= {"ted_" + ids[-1][3:] for ids in self.store.tenant_record_ids("engagement", tenant_id)
                if valid_engagement_id(ids[-1])}
    for draft_id in sorted(drafts_):
      document_checks.drop_draft_records(self.store, draft_id)
    counts = {}
    for kind in self._DELETABLE_KINDS:
      ids = self.store.tenant_record_ids(kind, tenant_id)
      for record_ids in ids:
        if kind == "supporting_document" and released is not None:
          row = self.store.raw_record(kind, *record_ids)
          if isinstance(row, dict) and row.get("withdrawn") is not None and not released(record_ids[1]):
            raise TenantStoreError("Owed anchor not written")
        self.store.delete(kind, *record_ids)
      counts[kind] = len(ids)
    for record_ids, _ in self._tenant_engagement_drafts(tenant_id):
      self.store.delete("engagement_draft", *record_ids)
    # RM-125: the assets name their tenant in the row, not the key; found unvalidated, as above.
    asset_ids = self.store.child_record_ids("tenant_asset", {"tenant_id": tenant_id})
    for record_ids in asset_ids:
      self.store.delete("tenant_asset", *record_ids)
    # RM-120: the assessment rows live in the compliance key space, deleted through its adapter.
    counts["assessment"] = compliance.delete_rows(self, tenant_id)
    self.store.delete("receipt", tenant["actor_id"], tenant["request_id"])
    self.store.delete("tenant", tenant_id)
    # RM-139: `integrations` is always 0 now (the kind is retired). It stays only for the
    # compatibility window of a deployed Navigator that requires the count; drop it after that.
    return {"tenantId": tenant_id, "deleted": True, "engagements": counts["engagement"],
            "integrations": 0, "assets": len(asset_ids),
            "nodeAssignments": counts["tenant_node"], "contractDrafts": counts["tenant_contract_draft"],
            "assessments": counts["assessment"],
            "documents": len(tenant["deleting"]["deleted_refs"])}

  # RM-120: framework maturity self-assessment per tenant. The operations live in `compliance.py`;
  # these wrappers give them the lock and the response shape. The plugin's submit endpoint does the
  # one document write between `prepare` and `record`, and reads a revision's snapshot after
  # `framework_assessment_artifact_ref` resolved it under the lock.

  @_endpoint
  def get_framework_assessment_review(self, actor, tenant_id, pack_id, revision, snapshot, assessment_id="default"):
    from . import compliance_review
    return compliance_review.read(self, actor, tenant_id, pack_id, revision, snapshot, assessment_id)

  @_endpoint
  def mutate_framework_assessment_review(self, actor, tenant_id, pack_id, revision, snapshot, action,
                                         expected_review_revision, request_id, control_id=None, comment=None,
                                         assessment_id="default"):
    from . import compliance_review
    return compliance_review.mutate(self, actor, tenant_id, pack_id, revision, snapshot, action,
      expected_review_revision, request_id, control_id, comment, assessment_id)

  @_endpoint
  def get_tenant_compliance_profile(self, actor, tenant_id):
    from . import compliance_profile
    return compliance_profile.read(self, actor, tenant_id)

  @_endpoint
  def save_tenant_compliance_profile(self, actor, tenant_id, profile, expected_revision, request_id):
    from . import compliance_profile
    return compliance_profile.save(self, actor, tenant_id, profile, expected_revision, request_id)

  @_endpoint
  def get_framework_assessment(self, actor, tenant_id, pack_id, include_pack=True, assessment_id="default", language=None):
    return compliance.get_assessment(self, actor, tenant_id, pack_id, include_pack=include_pack,
                                     assessment_id=assessment_id, language=language)

  @_endpoint
  def list_framework_assessments(self, actor, tenant_id, pack_id="", include_archived=False):
    return compliance_catalogue.list_assessments(self, actor, tenant_id, pack_id, include_archived)

  @_endpoint
  def list_framework_packs(self, actor, tenant_id):
    return compliance_catalogue.list_packs(self, actor, tenant_id)

  @_endpoint
  def create_framework_assessment(self, actor, tenant_id, pack_id, request_id, name, assurance_level=None,
                                  level_provenance=None, country=None):
    return compliance_catalogue.create_assessment(self, actor, tenant_id, pack_id, request_id, name,
                                                  assurance_level, level_provenance, country)

  @_endpoint
  def archive_framework_assessment(self, actor, tenant_id, pack_id, assessment_id, archived,
                                   expected_assessment_revision):
    return compliance_catalogue.archive_assessment(self, actor, tenant_id, pack_id, assessment_id, archived,
                                                   expected_assessment_revision)

  @_endpoint
  def authorize_framework_assessment_manage(self, actor, tenant_id, pack_id):
    return compliance.authorize_manage(self, actor, tenant_id, pack_id)

  @_endpoint
  def save_framework_assessment_draft(self, actor, tenant_id, pack_id, patch, expected_assessment_revision,
                                      assessment_id="default", base=None, field_patch=False):
    return compliance.save_draft(self, actor, tenant_id, pack_id, patch, expected_assessment_revision,
                                 assessment_id=assessment_id, base=base, field_patch=field_patch)

  @_endpoint
  def prepare_framework_assessment_submit(self, actor, tenant_id, pack_id, expected_assessment_revision, request_id,
                                          assessment_id="default"):
    return compliance.prepare_submit(self, actor, tenant_id, pack_id, expected_assessment_revision, request_id,
                                     assessment_id=assessment_id)

  @_endpoint
  def record_framework_assessment_submit(self, actor, tenant_id, pack_id, request_id, ref, expected_assessment_revision,
                                         assessment_id="default"):
    return compliance.record_submit(self, actor, tenant_id, pack_id, request_id, ref, expected_assessment_revision,
                                    assessment_id=assessment_id)

  @_endpoint
  def clear_framework_assessment_pending(self, actor, tenant_id, pack_id, assessment_id="default"):
    return compliance.clear_pending(self, actor, tenant_id, pack_id, assessment_id=assessment_id)

  @_endpoint
  def reopen_framework_assessment(self, actor, tenant_id, pack_id, expected_assessment_revision, request_id,
                                  assessment_id="default"):
    return compliance.reopen(self, actor, tenant_id, pack_id, expected_assessment_revision, request_id,
                             assessment_id=assessment_id)

  @_endpoint
  def framework_assessment_artifact_ref(self, actor, tenant_id, pack_id, revision, assessment_id="default"):
    return compliance.artifact_ref(self, actor, tenant_id, pack_id, revision, assessment_id=assessment_id)

  @_endpoint
  def authorize_platform(self, actor):
    """RM-095. The caller is a full-portfolio Super-Tenant Admin; the contract calls do their
    storage I/O outside this lock after it."""
    return {"accountId": self._actor(actor, creator=True).account_id}

  @_endpoint
  def check_tenant_domain(self, actor, domain_id):
    self._actor(actor, creator=True)
    return {"available": self.store.get("domain", _domain(domain_id)) is None}

  # RM-110 phase 1: the super-tenant profile, one row per deployment, a full-portfolio Super-Tenant
  # Admin only (contract `onboarding-drafts.md` §Super-tenant profile). A deployment without the row
  # reads as the empty profile; a read never writes it.

  def _super_tenant_permissions(self):
    """RM-132: the deployment's flags, the known keys only; every key `True` without a reader."""
    reader = self.super_tenant_permissions_reader
    flags = reader() if callable(reader) else None
    flags = flags if isinstance(flags, dict) else {}
    return {key: bool(flags.get(key, default)) for key, default in super_tenant_profile.PERMISSIONS.items()}

  @_endpoint
  def get_super_tenant_profile(self, actor):
    """RM-132: the envelope `{"profile", "permissions"}`; `permissions` never enters the DTO."""
    self._actor(actor, creator=True)
    row = self.store.get("super_tenant_profile", super_tenant_profile.RECORD_ID)
    profile = super_tenant_profile.profile_dto(row if row is not None else super_tenant_profile.empty_profile())
    return {"profile": profile, "permissions": self._super_tenant_permissions()}

  @_endpoint
  def update_super_tenant_profile(self, actor, changes):
    """Partial `changes`, formats checked, emptiness allowed. Answers the profile and the keys whose
    value changed (the plugin audits those, never the values); nothing changed, nothing written.
    RM-132: refused while the deployment locks the company details, before any read of the row."""
    account = self._actor(actor, creator=True)
    if not self._super_tenant_permissions()["edit_company_details"]:
      raise AdministrationDenied(403, "company_details_locked")
    previous = self.store.get("super_tenant_profile", super_tenant_profile.RECORD_ID)
    if previous is None:
      previous = super_tenant_profile.empty_profile()
    try:
      row, changed = super_tenant_profile.apply_changes(previous, changes)
    except drafts.DraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    if changed:
      row = {**row, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat()}
      self.store.put("super_tenant_profile", super_tenant_profile.RECORD_ID, record=row)
      row = self.store.get("super_tenant_profile", super_tenant_profile.RECORD_ID)
    return {"profile": super_tenant_profile.profile_dto(row), "changed": changed, "accountId": account.account_id}

  @_endpoint
  def get_super_tenant_provider(self, actor):
    """The provider block of every report, for any active account (contract `onboarding-drafts.md`
    §Branding): the eight profile fields, the empty profile's when no row is stored. A read never
    writes the row."""
    self._actor(actor)
    row = self.store.get("super_tenant_profile", super_tenant_profile.RECORD_ID)
    return super_tenant_profile.provider_dto(row if row is not None else super_tenant_profile.empty_profile())

  # RM-155 phase 1: the account profile, one row per account (`tenancy/account_profile.py`). The
  # holder, a Super-Tenant Admin and a Tenant Admin of one of the holder's tenants may read and edit
  # it; only a Super-Tenant Admin sets `report_reviewer`. Certificate bytes never pass through
  # these methods: the plugin stores and deletes the files outside this lock.

  def _compliance_reviewer(self, account):
    row = self._own_profile_row(account)
    return row.get("compliance_reviewer") if row is not None else None

  def _report_reviewer(self, account):
    """Whether the account is designated a report reviewer: false without a row of this
    incarnation of the account (fails closed)."""
    row = account_profile.row_for(self.store.get(account_profile.KIND, account.account_id), account.created_at)
    return row is not None and row["report_reviewer"] is True

  def _can_manage_profile(self, caller, target):
    if caller.account_id == target.account_id or holds_platform_role(caller):
      return True
    admin_of = {m.tenant_id for m in caller.tenant_memberships if m.role == "tenant_admin"}
    for membership in target.tenant_memberships:
      if membership.role in _MEMBER_ROLES and membership.tenant_id in admin_of:
        try:
          self.authorize_tenant_for_account(caller, membership.tenant_id, "tenant_users:manage")
          return True
        except AdministrationDenied:
          continue
    return False

  def _profile_target(self, actor, account_id, *, states=(_ACTIVE_STATE, _DEACTIVATED_STATE)):
    """`(caller, target)`: the caller may manage the target's profile and the target is in `states`.
    Anything else is `not_found`, so a profile cannot be probed for."""
    caller = self._actor(actor)
    target_id = caller.account_id if account_id is None else canonical_account_id(account_id)
    if not target_id:
      raise AdministrationDenied(400, "invalid_request")
    target = caller if target_id == caller.account_id else self.accounts.get_account(target_id)
    if target is None or target.state not in states or not self._can_manage_profile(caller, target):
      raise AdministrationDenied(404, "not_found")
    return caller, target

  def _own_profile_row(self, target):
    return account_profile.row_for(self.store.get(account_profile.KIND, target.account_id), target.created_at)

  def _stale_profile(self, target):
    """The row left by an earlier incarnation of this account id, else None. The next write
    overwrites it, so its certificate files go back to the plugin to delete."""
    if self._own_profile_row(target) is not None:
      return None
    return self.store.get(account_profile.KIND, target.account_id)

  def _organization_default(self, target):
    """The prefill: the super-tenant company for a platform account, else the tenant's `legal.name`."""
    try:
      if any(m.role in PLATFORM_ROLES for m in target.tenant_memberships):
        row = self.store.get("super_tenant_profile", super_tenant_profile.RECORD_ID)
        return row["legal_name"] if row else ""
      for membership in target.tenant_memberships:
        legal = (self.store.raw_record("tenant", membership.tenant_id) or {}).get("legal")
        if isinstance(legal, dict) and isinstance(legal.get("name"), str):
          return legal["name"]
    except TenantStoreError:
      pass
    return ""

  def _profile_dto(self, target, row):
    row = row if row is not None else account_profile.new_row(target.created_at)
    return {"account_id": target.account_id,
            **account_profile.profile_dto(row, self.clock().date(), self._organization_default(target)),
            # the stored designation, else what policy defaults to: a deployment-wide Super-Tenant Admin
            "compliance_reviewer": row.get("compliance_reviewer", holds_platform_role(target))}

  def _write_profile(self, target, row, actor_id):
    row = {**row, "updated_by": actor_id, "updated_at": datetime.now(timezone.utc).isoformat()}
    self.store.put(account_profile.KIND, target.account_id, record=row)
    return self._own_profile_row(target)

  @_endpoint
  def get_account_profile(self, actor, account_id=None):
    """The profile of `account_id` (the caller's own when omitted); an empty one without a row."""
    _, target = self._profile_target(actor, account_id)
    return self._profile_dto(target, self._own_profile_row(target))

  @_endpoint
  def update_account_profile(self, actor, account_id=None, changes=None):
    """Partial `changes` (`account_profile.apply_changes`). Answers the profile and the keys that
    changed (the plugin audits those, never the values) and the files of removed qualifications."""
    caller, target = self._profile_target(actor, account_id)
    row = self._own_profile_row(target)
    stale = self._stale_profile(target)
    try:
      updated, changed, dropped = account_profile.apply_changes(
        row if row is not None else account_profile.new_row(target.created_at), changes)
    except drafts.DraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    if "signature" in changed and caller.account_id != target.account_id:
      raise AdministrationDenied(403, "signature_holder_only")  # owner 2026-11-09: each user signs for themself
    if changed or stale is not None:
      row = self._write_profile(target, updated, caller.account_id)
    leftovers = account_profile.certificate_refs(stale) if stale is not None else []
    return {"profile": self._profile_dto(target, row),
            "changed": changed, "accountId": caller.account_id, "targetId": target.account_id,
            "dropped": [cert["ref"] for cert in dropped] + leftovers}

  def _set_reviewer(self, actor, account_id, enabled, field):
    """Tick or untick a reviewer designation (`field`). A full-portfolio Super-Tenant Admin only, on any
    account that exists (active or archived); a change is written and reported, a repeat is not."""
    caller = self._actor(actor, creator=True)
    target_id = canonical_account_id(account_id)
    if not target_id or type(enabled) is not bool:
      raise AdministrationDenied(400, "invalid_request")
    target = caller if target_id == caller.account_id else self.accounts.get_account(target_id)
    if target is None or target.state not in (_ACTIVE_STATE, _DEACTIVATED_STATE):
      raise AdministrationDenied(404, "not_found")
    row = self._own_profile_row(target)
    if (row or account_profile.new_row(target.created_at)).get(field) is enabled:
      return {"profile": self._profile_dto(target, row), "changed": False, "accountId": caller.account_id,
              "targetId": target.account_id, "dropped": []}
    stale = self._stale_profile(target)
    row = self._write_profile(target, {**(row or account_profile.new_row(target.created_at)),
                                       field: enabled}, caller.account_id)
    return {"profile": self._profile_dto(target, row), "changed": True, "accountId": caller.account_id,
            "targetId": target.account_id,
            "dropped": account_profile.certificate_refs(stale) if stale is not None else []}

  @_endpoint
  def set_compliance_reviewer(self, actor, account_id=None, enabled=None):
    return self._set_reviewer(actor, account_id, enabled, "compliance_reviewer")

  @_endpoint
  def set_report_reviewer(self, actor, account_id=None, enabled=None):
    return self._set_reviewer(actor, account_id, enabled, "report_reviewer")

  def _qualification_row(self, target, qualification_id):
    row = self._own_profile_row(target)
    if row is None or not any(q["qualification_id"] == qualification_id for q in row["qualifications"]):
      raise AdministrationDenied(404, "not_found")
    return row

  @_endpoint
  def authorize_account_certificate(self, actor, account_id=None, qualification_id=None):
    """Before an upload: the caller may edit this profile and the qualification exists."""
    caller, target = self._profile_target(actor, account_id)
    self._qualification_row(target, qualification_id)
    return {"accountId": caller.account_id, "targetId": target.account_id}

  @_endpoint
  def attach_account_certificate(self, actor, account_id=None, qualification_id=None, certificate=None):
    """Bind the stored file to the qualification; answers the profile and the file it replaced."""
    caller, target = self._profile_target(actor, account_id)
    row = self._qualification_row(target, qualification_id)
    replaced = None
    qualifications = []
    for q in row["qualifications"]:
      if q["qualification_id"] == qualification_id:
        replaced = q["certificate"]["ref"] if q["certificate"] is not None else None
        q = {**q, "certificate": certificate}
      qualifications.append(q)
    row = self._write_profile(target, {**row, "qualifications": qualifications}, caller.account_id)
    return {"profile": self._profile_dto(target, row), "replaced": replaced, "accountId": caller.account_id,
            "targetId": target.account_id, "documentId": certificate["document_id"]}

  @_endpoint
  def account_certificate_ref(self, actor, account_id=None, document_id=None):
    """The stored reference of one certificate, for the download; the same access as the profile."""
    _, target = self._profile_target(actor, account_id)
    row = self._own_profile_row(target)
    _, certificate = account_profile.find_certificate(row, document_id) if row is not None else (None, None)
    if certificate is None:
      raise AdministrationDenied(404, "not_found")
    return dict(certificate)

  @_endpoint
  def remove_account_certificate(self, actor, account_id=None, document_id=None):
    """Detach one certificate; answers the profile and the file to delete."""
    caller, target = self._profile_target(actor, account_id)
    row = self._own_profile_row(target)
    qualification, certificate = account_profile.find_certificate(row, document_id) if row is not None else (None, None)
    if certificate is None:
      raise AdministrationDenied(404, "not_found")
    qualifications = [{**q, "certificate": None} if q is qualification else q for q in row["qualifications"]]
    row = self._write_profile(target, {**row, "qualifications": qualifications}, caller.account_id)
    return {"profile": self._profile_dto(target, row), "removed": certificate["ref"],
            "accountId": caller.account_id, "targetId": target.account_id}

  def _purge_target(self, actor, account_id):
    """The account being deleted (state `deleting`), or one already gone, which only a full-portfolio
    Super-Tenant Admin may purge: nobody else's authority over it can be shown any more."""
    caller = self._actor(actor)
    target_id = canonical_account_id(account_id)
    if not target_id:
      raise AdministrationDenied(400, "invalid_request")
    target = self.accounts.get_account(target_id)
    if target is None:
      if not holds_platform_role(caller):
        raise AdministrationDenied(404, "not_found")
    elif not self._can_manage_profile(caller, target):
      raise AdministrationDenied(404, "not_found")
    elif target.state != "deleting":
      raise AdministrationDenied(409, "account_not_deleting")
    return caller, target_id

  @_endpoint
  def begin_account_profile_purge(self, actor, account_id=None):
    """The certificate files of the account's profile row, whichever incarnation wrote it; the
    row stays until `finish_account_profile_purge`, so a failed file delete can be repeated."""
    caller, target_id = self._purge_target(actor, account_id)
    raw = self.store.raw_record(account_profile.KIND, target_id)
    refs = []
    for q in (raw or {}).get("qualifications") or []:
      cert = q.get("certificate") if isinstance(q, dict) else None
      if isinstance(cert, dict) and isinstance(cert.get("ref"), str) and cert["ref"]:
        refs.append(cert["ref"])
    return {"accountId": caller.account_id, "targetId": target_id, "refs": refs, "present": raw is not None}

  @_endpoint
  def finish_account_profile_purge(self, actor, account_id=None):
    """Remove the row (idempotent: an absent row is already purged)."""
    caller, target_id = self._purge_target(actor, account_id)
    present = self.store.raw_record(account_profile.KIND, target_id) is not None
    if present:
      self.store.delete(account_profile.KIND, target_id)
    return {"accountId": caller.account_id, "targetId": target_id, "deleted": present}

  def reviewer_snapshot(self, account_id):
    """The reviewer's name, signature line and organization as of now, for a review row: empty
    `full_name` when the account has no profile of this incarnation. Not an endpoint."""
    account = self.accounts.get_account(account_id)
    if account is None:
      return {"full_name": "", "signature": "", "organization": ""}
    row = self._own_profile_row(account)
    if row is None:
      return {"full_name": "", "signature": "", "organization": ""}
    dto = account_profile.profile_dto(row, self.clock().date(), self._organization_default(account))
    return {"full_name": dto["full_name"], "signature": dto["signature"], "organization": dto["organization"]}

  # RM-134: the super-tenant branding, one row per deployment (contract `onboarding-drafts.md`
  # §Branding). Every active account reads it; a full-portfolio Super-Tenant Admin writes it while
  # `edit_branding` allows. The logo's bytes never reach these methods: the plugin stores and deletes
  # the file outside this lock and passes the reference.

  def _branding_row(self):
    row = self.store.get("super_tenant_branding", super_tenant_branding.RECORD_ID)
    return row if row is not None else super_tenant_branding.empty_branding()

  def _branding_writer(self, actor):
    account = self._actor(actor, creator=True)
    if not self._super_tenant_permissions()["edit_branding"]:
      raise AdministrationDenied(403, "branding_locked")
    return account

  @_endpoint
  def get_super_tenant_branding(self, actor):
    self._actor(actor)
    return super_tenant_branding.branding_dto(self._branding_row(), editable=self._super_tenant_permissions()["edit_branding"])

  # The sign-in page shows the deployment's branding before anyone signs in, so these two take no
  # actor. They answer only what the actor-bound reads answer: the DTO, and the logo's reference for
  # the plugin's download.
  @_endpoint
  def public_super_tenant_branding(self):
    return super_tenant_branding.branding_dto(self._branding_row(), editable=self._super_tenant_permissions()["edit_branding"])

  @_endpoint
  def public_super_tenant_branding_logo(self, served=False):
    """`served` is the download: with `edit_branding` off no logo is served. The plugin's own
    cleanup reads the row's reference with `served` false."""
    logo = self._branding_row()["logo"]
    if logo is None or (served and not self._super_tenant_permissions()["edit_branding"]):
      raise AdministrationDenied(404, "not_found")
    return logo

  @_endpoint
  def authorize_super_tenant_branding_update(self, actor):
    """Step 1 of a logo write: refused before the plugin stores any bytes."""
    return {"accountId": self._branding_writer(actor).account_id}

  @_endpoint
  def update_super_tenant_branding(self, actor, changes):
    """`changes` = `{theme?, logo?, display_name?, name_in?, report_footer?}`, `logo` the plugin's stored reference or None. Answers the DTO,
    the keys whose value changed and the reference the write dropped (the plugin deletes its file);
    nothing changed, nothing written."""
    account = self._branding_writer(actor)
    previous = self._branding_row()
    try:
      row, changed = super_tenant_branding.apply_changes(previous, changes)
    except drafts.DraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    replaced = None
    if changed:
      row = {**row, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat()}
      self.store.put("super_tenant_branding", super_tenant_branding.RECORD_ID, record=row)
      row = self.store.get("super_tenant_branding", super_tenant_branding.RECORD_ID)
      if "logo" in changed and previous["logo"] is not None:
        replaced = previous["logo"]["ref"]
    return {"branding": super_tenant_branding.branding_dto(row, editable=True), "changed": changed, "replaced": replaced,
            "accountId": account.account_id}

  @_endpoint
  def super_tenant_branding_logo(self, actor):
    """The stored logo's reference, for the plugin's download; 404 without a logo."""
    self._actor(actor)
    logo = self._branding_row()["logo"]
    if logo is None or not self._super_tenant_permissions()["edit_branding"]:
      raise AdministrationDenied(404, "not_found")
    return logo

  # RM-139: the deployment integrations, one optional STA override row per integration (contract
  # `multi-tenant-workspaces.md` §Deployment integrations). A full-portfolio Super-Tenant Admin reads
  # and writes them, as the super-tenant profile; a read never returns a credential value.

  def _integration_override_dto(self, integration_id, row):
    reader = self.integration_config_reader
    if not callable(reader):
      raise TenantStoreError("Integration configuration is unavailable")
    deployment, effective, deployment_configured, configured = reader(integration_id, row)
    dto = super_tenant_integrations.integration_dto(integration_id, row, deployment, effective,
                                                    deployment_configured, configured)
    return {**dto, "version": super_tenant_integrations.row_version(row)}

  @_endpoint
  def list_super_tenant_integrations(self, actor):
    self._actor(actor, creator=True)
    return {"integrations": [
      self._integration_override_dto(integration_id, self.store.get(super_tenant_integrations.KIND, integration_id))
      for integration_id in integration_ids()]}

  @_endpoint
  def put_super_tenant_integration(self, actor, integration_id, changes, expected_version=None):
    """Apply `changes` (see `super_tenant_integrations.apply_changes`) to one override. Absent
    `expected_version` means no row yet; a stale one is 409. Answers the DTO and the names of the
    keys that changed (the plugin audits those, never the values); a row cleared of every override
    is deleted, so the integration falls back to the Deeploy config."""
    account = self._actor(actor, creator=True)
    if not valid_integration_id(integration_id):
      raise AdministrationDenied(404, "not_found")
    if expected_version is not None and not valid_digest(expected_version):
      raise AdministrationDenied(400, "invalid_request")
    kind = super_tenant_integrations.KIND
    row = self.store.get(kind, integration_id)
    if (row is None) != (expected_version is None) or super_tenant_integrations.row_version(row) != expected_version:
      raise AdministrationDenied(409, "conflict")
    try:
      merged, changed = super_tenant_integrations.apply_changes(
        row if row is not None else super_tenant_integrations.empty_override(integration_id), integration_id, changes)
    except super_tenant_integrations.OverrideInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    if changed:
      if super_tenant_integrations.is_empty(merged):
        self.store.delete(kind, integration_id)
        row = None
      else:
        merged = {**merged, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat(),
                  "revision": super_tenant_integrations.new_revision()}
        self.store.put(kind, integration_id, record=merged)
        row = self.store.get(kind, integration_id)
    return {"integration": self._integration_override_dto(integration_id, row), "changed": changed,
            "accountId": account.account_id}

  # RM-109 phase 2: tenant drafts. A full-portfolio Super-Tenant Admin only, as tenant creation; a
  # draft has no tenant, so these are not rows of the tenant policy matrix. Every document read,
  # write and delete is the plugin's, outside this lock: these methods return stored rows and the
  # refs whose files the plugin deletes after the write. Phase 3 sets `activation`; while it is set
  # the draft is locked. No method here reads the document store, and a stored row never changes
  # because a file could not be read (contract §Missing files).

  def _tenant_draft(self, draft_id):
    if not drafts.valid_draft_id(draft_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("tenant_draft", draft_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    return row

  def _unlocked_tenant_draft(self, draft_id):
    row = self._tenant_draft(draft_id)
    if row["activation"] is not None:
      raise AdministrationDenied(409, "draft_locked")
    return row

  @staticmethod
  def _draft_document_kind(value):
    if not isinstance(value, str) or value not in drafts.DOCUMENT_KINDS:
      raise AdministrationDenied(400, "invalid_request")
    return value

  def _write_tenant_draft(self, row, account, previous=None):
    """Write a changed row with its attribution; an unchanged one is not written."""
    if previous is not None and row == previous:
      return previous
    row = {**row, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant_draft", row["draft_id"], record=row)
    return self.store.get("tenant_draft", row["draft_id"])

  def _marker_tenant(self, marker):
    """The receipt the marker names and its tenant row; either may be None."""
    receipt = self._receipt(marker["actor_id"], marker["request_id"])
    tenant = self.store.get("tenant", receipt["tenant_id"]) if receipt is not None else None
    return receipt, tenant

  def _draft_answer(self, row):
    """RM-109 phase 3: while the marker is set, its tenant's state: `none` (no receipt), `pending`
    or `active`. Answer only; never written. A corrupt receipt is a store failure here as on every
    tenant read, so one such receipt fails `list_tenant_drafts` closed (503) on purpose: the list
    never shows a state it could not read."""
    if row["activation"] is None:
      return row
    receipt, tenant = self._marker_tenant(row["activation"])
    state = "none" if receipt is None else "active" if tenant is not None and tenant.get("active") is True else "pending"
    return {**row, "activation": {**row["activation"], "tenant_state": state}}

  @_endpoint
  def create_tenant_draft(self, actor, request_id, display_name, compliance_types):
    account = self._actor(actor, creator=True)
    draft_id = drafts.draft_id_for(_request_id(request_id))
    existing = self.store.get("tenant_draft", draft_id)
    if existing is not None:
      return self._draft_answer(existing)
    try:
      row = drafts.new_draft(draft_id, display_name, compliance_types, account.account_id,
                             datetime.now(timezone.utc).isoformat())
    except drafts.DraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    self.store.put("tenant_draft", draft_id, record=row)
    return self.store.get("tenant_draft", draft_id)

  @_endpoint
  def get_tenant_draft(self, actor, draft_id):
    self._actor(actor, creator=True)
    return self._draft_answer(self._tenant_draft(draft_id))

  @_endpoint
  def list_tenant_drafts(self, actor):
    self._actor(actor, creator=True)
    rows = sorted(self.store.list_tenant_drafts(), key=lambda row: row["draft_id"])
    rows.sort(key=lambda row: row["created_at"], reverse=True)
    return [drafts.draft_list_row(self._draft_answer(row)) for row in rows]

  @_endpoint
  def update_tenant_draft(self, actor, draft_id, changes):
    """Answers the row and the `(slot, ref)` pairs whose files the plugin deletes after this write."""
    account = self._actor(actor, creator=True)
    previous = self._unlocked_tenant_draft(draft_id)
    try:
      row, dropped = drafts.apply_changes(previous, changes)
    except drafts.DraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    # RM-127: the signed contract lists the nodes; the copy is dropped first, in its own update.
    if previous["items"]["contract"]["state"] == "signed" and row["nodes"] != previous["nodes"]:
      raise AdministrationDenied(409, "nodes_locked")
    # RM-382: the basis decides what the draft's documents are, so it is fixed by the first of them.
    if (drafts.authority_basis(row) != drafts.authority_basis(previous)
        and any(item["generated"] or item["document"] for item in previous["items"].values())):
      raise AdministrationDenied(409, "authority_basis_locked")
    contract = previous["items"]["contract"]  # and its dates
    if contract["state"] == "signed" and drafts.term_of(row["items"]["contract"]) != drafts.term_of(contract):
      raise AdministrationDenied(409, "term_locked")
    if contract["state"] == "signed" and any(
        row.get(key) != previous.get(key) for key in ("contract_terms", "testing_authorizer")):
      raise AdministrationDenied(409, "terms_locked")
    row = {**row, "items": {**row["items"], "contract": drafts.keep_printed_term(row["items"]["contract"], contract)}}
    self._check_node_plan(account, previous, row)
    return {"draft": self._write_tenant_draft(row, account, previous), "dropped": dropped}

  @_endpoint
  def authorize_tenant_draft_upload(self, actor, draft_id, document_kind):
    account = self._actor(actor, creator=True)
    row = self._unlocked_tenant_draft(draft_id)
    self._draft_document_kind(document_kind)
    return {"accountId": account.account_id, "draft": row}

  @_endpoint
  def attach_tenant_draft_document(self, actor, draft_id, document_kind, document):
    """Bind an uploaded file (`store_draft_document`) to its slot and sign the item. Answers the row
    and the ref the slot held before, whose file the plugin deletes after this write."""
    account = self._actor(actor, creator=True)
    previous = self._unlocked_tenant_draft(draft_id)
    kind = self._draft_document_kind(document_kind)
    if not valid_doc_ref(document) or document["uploaded_by"] != account.account_id:
      raise AdministrationDenied(400, "contract_invalid" if kind == "contract" else "document_invalid")
    if kind == "contract":
      self._refuse_third_party(previous["nodes"], bool(drafts.authority(previous)))
      self._refuse_other_operators(previous["nodes"], (previous["items"][kind]["generated"] or {}).get("third_parties"))
    row = previous
    replaced = row["items"][kind]["document"]
    row = {**row, "items": {**row["items"], kind: {**row["items"][kind], "state": "signed",
                                                   "document": dict(document)}}}
    return {"draft": self._write_tenant_draft(row, account),
            "replaced": replaced["ref"] if replaced is not None else None}

  @_endpoint
  def tenant_draft_document_ref(self, actor, draft_id, document_kind):
    self._actor(actor, creator=True)
    row = self._tenant_draft(draft_id)
    document = row["items"][self._draft_document_kind(document_kind)]["document"]
    if document is None:
      raise AdministrationDenied(404, "not_found")
    return document

  @_endpoint
  def begin_tenant_draft_delete(self, actor, draft_id):
    """RM-109 phase 4: the delete cascades, so the children and their files are listed too; the
    plugin deletes the children (files, then rows) before the draft's own files and row. RM-112: a
    draft holding a signed document (its agreement pack or a child's engagement pack) is kept; the
    delete drops the node plan with the row."""
    account = self._actor(actor, creator=True)
    row = self._unlocked_tenant_draft(draft_id)
    children = self._engagement_draft_children({"draft_id": draft_id})
    if (any(item["state"] == "signed" for item in row["items"].values())
        or any(child["document"]["state"] == "signed" for child in children)):
      raise AdministrationDenied(409, "draft_has_signed_documents")
    return {"accountId": account.account_id, "documentRefs": drafts.document_refs(row),
            "children": [{"engagement_draft_id": child["engagement_draft_id"],
                          "documentRefs": engagement_drafts.document_refs(child)}
                         for child in children]}

  @_endpoint
  def finish_tenant_draft_delete(self, actor, draft_id, deleted_refs):
    """Delete the record once every file it names is gone and no child is left. A file attached or
    a child created since the plugin started deleting is a conflict; the next attempt removes it too."""
    self._actor(actor, creator=True)
    row = self._unlocked_tenant_draft(draft_id)
    if (not set(drafts.document_refs(row)) <= set(deleted_refs)
        or self._engagement_draft_children({"draft_id": draft_id})):
      raise AdministrationDenied(409, "conflict")
    # RM-125: the draft's assets hold no file; they go with the draft.
    asset_ids = self.store.child_record_ids("tenant_asset", {"draft_id": draft_id})
    for record_ids in asset_ids:
      self.store.delete("tenant_asset", *record_ids)
    self.store.delete("tenant_draft", draft_id)
    return {"draft_id": draft_id, "assets_deleted": len(asset_ids)}

  @_endpoint
  def release_tenant_draft_activation(self, actor, draft_id):
    """Undo a stuck activation, any full-portfolio Super-Tenant Admin. The receipt is the marker's,
    never the caller's. Deletes the inactive tenant row, the domain reservation bound to the receipt
    and the receipt, in that order, and no document file: the files stay the draft's.

    `last_release` is written while the marker is still set, so a retry after a crash part-way
    finds the ids it must answer. A receipt that is gone means one of three things: this release
    already removed it (`last_release` names the marker's request), the tenant was activated and
    deleted (its domain reservation, kept by the delete, is still bound to the marker; the delete
    removed the draft's files, so every item with a document reads `missing`), or the preparation
    stopped between the marker and the receipt (nothing to remove, the files are intact).
    """
    account = self._actor(actor, creator=True)
    draft = self._tenant_draft(draft_id)
    marker = draft["activation"]
    if marker is None:
      if draft["last_release"] is None:
        raise AdministrationDenied(409, "not_activating")
      return {"draft_id": draft_id, "released": draft["last_release"], "cleared": False, "rows_deleted": 0}
    receipt, tenant = self._marker_tenant(marker)
    deleted = 0
    if receipt is not None:
      if tenant is not None and "deleting" in tenant:
        # Being deleted: `delete_tenant` finishes it, and its rows are not this release's.
        raise AdministrationDenied(409, "tenant_deleting")
      if tenant is not None and tenant.get("active") is True:
        raise AdministrationDenied(409, "tenant_active")
      release = {"actor_id": account.account_id, "released_at": datetime.now(timezone.utc).isoformat(),
                 "request_id": marker["request_id"], "tenant_id": receipt["tenant_id"],
                 "initial_admin_id": receipt["initial_admin_id"]}
      draft = {**draft, "last_release": release}
      self.store.put("tenant_draft", draft_id, record=draft)
      # RM-127: the contract nodes an activation stopped part-way assigned go before their tenant.
      for row in self.store.list_node_assignments(receipt["tenant_id"]):
        self.store.delete("tenant_node", receipt["tenant_id"], row["node_address"])
        deleted += 1
      if tenant is not None:
        self.store.delete("tenant", receipt["tenant_id"])
        deleted += 1
      domain = self.store.get("domain", receipt["domain_id"])
      if domain is not None and all(domain.get(key) == value for key, value in self._binding(receipt).items()):
        self.store.delete("domain", receipt["domain_id"])
        deleted += 1
      self.store.delete("receipt", marker["actor_id"], marker["request_id"])
      deleted += 1
    # Otherwise, when `last_release` names the marker's request, a release stopped after its receipt
    # delete and only the marker is left to clear.
    elif (draft["last_release"] or {}).get("request_id") != marker["request_id"]:
      domain = self.store.get("domain", draft["domain_id"]) if draft["domain_id"] else None
      tenant_deleted = domain is not None and (domain.get("actor_id"), domain.get("request_id")) == (
        marker["actor_id"], marker["request_id"])
      items = draft["items"]
      if tenant_deleted:
        # The tenant delete removed the signed files and (RM-110) the generated baseline, the
        # same CIDs the draft names: an item with a file reads `missing`, a block is dropped.
        items = {kind: {**item,
                        "state": "missing" if item["document"] is not None or item["state"] == "generated" else item["state"],
                        "document": None, "generated": None}
                 for kind, item in items.items()}
      draft = {**draft, "items": items, "last_release": {
        "actor_id": account.account_id, "released_at": datetime.now(timezone.utc).isoformat(),
        "request_id": marker["request_id"], "tenant_id": None, "initial_admin_id": None}}
    draft = {**draft, "activation": None}
    self.store.put("tenant_draft", draft_id, record=draft)
    # `cleared`: this call cleared the marker, which every release does exactly once; the plugin
    # audits on it. `rows_deleted` counts this call's deletes only.
    return {"draft_id": draft_id, "released": draft["last_release"], "cleared": True, "rows_deleted": deleted}

  @_endpoint
  def close_tenant_draft(self, actor, draft_id):
    """Delete the draft record once its activation produced an active tenant; the files are the
    tenant's now, so none is deleted. RM-109 phase 4: every child is re-homed to the tenant first,
    so a crash between the two is finished by the next close call."""
    account = self._actor(actor, creator=True)
    draft = self._tenant_draft(draft_id)
    tenant = self._marker_tenant(draft["activation"])[1] if draft["activation"] is not None else None
    if tenant is None or tenant.get("active") is not True:
      raise AdministrationDenied(409, "activation_not_complete")
    for child in self._engagement_draft_children({"draft_id": draft_id}):
      self._write_engagement_draft({**child, "parent": {"tenant_id": tenant["tenant_id"]}}, account)
    # RM-125: the draft's assets become the tenant's the same way.
    for asset in self._tenant_asset_children({"draft_id": draft_id}):
      self._write_tenant_asset({**asset, "parent": {"tenant_id": tenant["tenant_id"]}}, account)
    self.store.delete("tenant_draft", draft_id)
    return {"draft_id": draft_id, "tenant_id": tenant["tenant_id"]}

  # RM-109 phase 4: engagement drafts, the children of a tenant draft (or of an active tenant). The
  # same conventions as the tenant draft: a full-portfolio Super-Tenant Admin only, every document
  # read, write and delete the plugin's, outside this lock, and every write refused `draft_locked`
  # while the parent tenant draft's marker is set. Activation is one locked call with no marker.

  def _engagement_draft(self, engagement_draft_id):
    if not engagement_drafts.valid_engagement_draft_id(engagement_draft_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("engagement_draft", engagement_draft_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    return row

  def _parent_unlocked(self, parent):
    """The parent tenant draft's marker locks every child; a tenant parent has no marker."""
    if "draft_id" in parent:
      tenant_draft = self.store.get("tenant_draft", parent["draft_id"])
      if tenant_draft is not None and tenant_draft["activation"] is not None:
        raise AdministrationDenied(409, "draft_locked")

  @staticmethod
  def _activated(engagement):
    """True for an engagement row an activation wrote: only an activation binds the signed pack (a direct create,
    before RM-361, refused its title), so a direct engagement whose request id is a draft's UUID is never that draft's."""
    return engagement is not None and any(document["kind"] == "agreement"
                                          and document["title"] == engagement_drafts.SIGNED_PACK_TITLE
                                          for document in engagement["documents"])

  def _draft_engagement(self, tenant_id, engagement_draft_id):
    """The engagement this draft's activation wrote under `tenant_id`, or None."""
    existing = self.store.get("engagement", tenant_id, engagement_id_for(engagement_draft_id[4:]))
    return existing if self._activated(existing) else None

  def _unlocked_engagement_draft(self, engagement_draft_id):
    """A draft that may still change. Once its engagement exists the row is the activation's own until the replay
    deletes it: its packs are the live engagement's files, so no edit, upload or delete may touch them."""
    row = self._engagement_draft(engagement_draft_id)
    self._parent_unlocked(row["parent"])
    tenant_id = row["parent"].get("tenant_id")
    if tenant_id is not None and self._draft_engagement(tenant_id, engagement_draft_id) is not None:
      raise AdministrationDenied(409, "draft_locked")
    return row

  def _engagement_draft_parent(self, value, present=True):
    """`{draft_id}` or `{tenant_id}`; with `present`, an existing tenant draft or a live tenant."""
    if drafts.valid_draft_id(value):
      if present and self.store.get("tenant_draft", value) is None:
        raise AdministrationDenied(404, "not_found")
      return {"draft_id": value}
    if engagement_drafts.valid_tenant_id(value):
      if present:
        tenant = self.store.get("tenant", value)
        if tenant is None or tenant.get("active") is not True:
          raise AdministrationDenied(404, "not_found")
      return {"tenant_id": value}
    raise AdministrationDenied(400, "invalid_request")

  def _engagement_draft_children(self, parent):
    return [row for row in self.store.list_engagement_drafts() if row["parent"] == parent]

  def _write_engagement_draft(self, row, account, previous=None):
    """Write a changed row with its attribution; an unchanged one is not written."""
    if previous is not None and row == previous:
      return previous
    row = {**row, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("engagement_draft", row["engagement_draft_id"], record=row)
    return self.store.get("engagement_draft", row["engagement_draft_id"])

  @_endpoint
  def create_engagement_draft(self, actor, parent, request_id, display_name, supersedes=None):
    """RM-248: with `supersedes`, an engagement of the parent tenant nobody replaced yet, the draft is
    its replacement: it starts from the engagement's asset copies and carried documents."""
    account = self._actor(actor, creator=True)
    engagement_draft_id = engagement_drafts.engagement_draft_id_for(_request_id(request_id))
    existing = self.store.get("engagement_draft", engagement_draft_id)
    if existing is not None:
      return existing
    parent = self._engagement_draft_parent(parent)
    self._parent_unlocked(parent)
    try:
      row = engagement_drafts.new_draft(engagement_draft_id, parent, display_name, account.account_id,
                                        datetime.now(timezone.utc).isoformat())
    except engagement_drafts.EngagementDraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    if supersedes not in (None, ""):
      if not valid_engagement_id(supersedes) or "tenant_id" not in parent:
        raise AdministrationDenied(400, "supersedes_invalid")
      row = engagement_drafts.replacing(row, self._replaceable(parent["tenant_id"], supersedes),
        [(entry["document_id"], supporting_documents.doc_ref(entry))
         for entry in self.store.list_supporting_documents(parent["tenant_id"], supersedes) if entry["withdrawn"] is None])
      # The carried references are checked as activation binds them, beside up to two packs.
      refs = engagement_drafts.carried_refs(row)
      if len(refs) + 2 > MAX_ENGAGEMENT_DOCUMENTS:
        raise AdministrationDenied(409, "document_limit", count=len(refs))
      if not all(valid_doc_ref(ref, labels=True) for ref in refs):
        raise AdministrationDenied(400, "document_invalid")
    self.store.put("engagement_draft", engagement_draft_id, record=row)
    return self.store.get("engagement_draft", engagement_draft_id)

  @_endpoint
  def get_engagement_draft(self, actor, engagement_draft_id):
    self._actor(actor, creator=True)
    return self._engagement_out(self._engagement_draft(engagement_draft_id))

  @_endpoint
  def list_engagement_drafts(self, actor, parent):
    """The children of one parent, newest first; a parent that does not exist has none."""
    self._actor(actor, creator=True)
    rows = self._engagement_draft_children(self._engagement_draft_parent(parent, present=False))
    rows.sort(key=lambda row: row["engagement_draft_id"])
    rows.sort(key=lambda row: row["created_at"], reverse=True)
    return [engagement_drafts.draft_list_row(row) for row in rows]

  @_endpoint
  def update_engagement_draft(self, actor, engagement_draft_id, changes):
    """Answers the row and the refs whose files the plugin deletes after this write."""
    account = self._actor(actor, creator=True)
    previous = self._unlocked_engagement_draft(engagement_draft_id)
    # RM-248: carried documents are removed only before the pack is signed (owner ruling).
    if isinstance(changes, dict) and engagement_drafts.CARRIED in changes and previous["document"]["state"] == "signed":
      raise AdministrationDenied(409, "already_signed")
    if isinstance(changes, dict) and "assets" in changes:
      changes = {**changes, "assets": self._draft_assets(changes["assets"], previous["parent"], previous["assets"])}
    try:
      row, dropped = engagement_drafts.apply_changes(previous, changes)
    except engagement_drafts.EngagementDraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    # RM-133: a pick names a contract the parent tenant holds and nobody replaced (`c_1` when the
    # pick is empty); a draft under a tenant draft has one contract and takes none.
    pick = engagement_drafts.contract_pick(row)
    # RM-249: a signed pack names the contract it was signed for (no pick means `c_1`); dropping the pack
    # in the same update frees the pick.
    first = tenant_contracts.FIRST_CONTRACT_ID
    if (pick or first) != (engagement_drafts.contract_pick(previous) or first) and row["document"]["state"] == "signed":
      raise AdministrationDenied(409, "already_signed")
    if isinstance(changes, dict) and engagement_drafts.CONTRACT_PICK in changes:
      if "tenant_id" not in row["parent"]:
        if pick is not None:
          raise AdministrationDenied(400, "contract_unknown")
      else:
        tenant = self.store.get("tenant", row["parent"]["tenant_id"])
        if tenant is None:
          raise AdministrationDenied(404, "not_found")
        if self._pending_pick(row["parent"]["tenant_id"], pick):
          if row.get(engagement_drafts.SUPERSEDES) is None:
            raise AdministrationDenied(409, "contract_not_active")
          # RM-249: a pending pick is an amendment of the contract in force (or that contract itself, its activation unfinished).
          in_force = _contract_in_force(tenant)
          if pick not in (None, in_force):
            amends = self.store.get("tenant_contract_draft", row["parent"]["tenant_id"], pick).get("supersedes")
            if amends != in_force:
              raise AdministrationDenied(400, "contract_unknown") if amends is None else AdministrationDenied(409, "contract_superseded")
        else:
          self._tenant_contract_sha256(tenant, pick)
    return {"draft": self._write_engagement_out(row, account, previous), "dropped": dropped}

  def _pending_pick(self, tenant_id, pick):
    """RM-249: whether `pick` names a contract draft (an amendment not fully activated). No pick
    is the contract in force, which is pending while its draft row is left."""
    if pick is None:
      tenant = self.store.get("tenant", tenant_id)
      pick = None if tenant is None else _contract_in_force(tenant)
    return (pick not in (None, tenant_contracts.FIRST_CONTRACT_ID)
            and self.store.get("tenant_contract_draft", tenant_id, pick) is not None)

  def _draft_named(self, tenant_id, contract_id, signed=False):
    """RM-249: does an engagement draft (with `signed`, one holding its signed pack) pick this contract draft.
    RM-252: with `signed`, one whose generated pack names it counts too, whatever its pick is now."""
    return any(row["parent"].get("tenant_id") == tenant_id
               and (engagement_drafts.contract_pick(row) == contract_id and (not signed or row["document"]["state"] == "signed")
                    or signed and engagement_drafts.pack_contract(row) == contract_id)
               for row in self.store.list_engagement_drafts())

  def _signed_pack_names(self, tenant_id, contract_id):
    """RM-404: does an engagement draft's signed pack name this contract, by its pick or as printed."""
    return any(row["parent"].get("tenant_id") == tenant_id and row["document"]["state"] == "signed"
               and contract_id in (engagement_drafts.contract_pick(row), engagement_drafts.pack_contract(row))
               for row in self.store.list_engagement_drafts())

  @staticmethod
  def _plan(nodes):
    return [{"node_address": entry["node_address"], "mode": entry["mode"]} for entry in nodes]

  def _pack_source(self, row):
    """RM-252: the contract an engagement draft's pack must name and the nodes that contract holds now
    (None when unreadable): the pick (`c_1` for none) in force or, for an amendment, its draft's plan; a
    tenant draft's child names `c_1` and the parent's plan."""
    parent = row["parent"]
    if "draft_id" in parent:
      found = self.store.get("tenant_draft", parent["draft_id"])
      return tenant_contracts.FIRST_CONTRACT_ID, None if found is None else self._plan(found["nodes"])
    pick = engagement_drafts.contract_pick(row) or tenant_contracts.FIRST_CONTRACT_ID
    tenant = self.store.get("tenant", parent["tenant_id"])
    if tenant is None:
      return pick, None
    if self._pending_pick(parent["tenant_id"], pick):
      return pick, self._plan(self.store.get("tenant_contract_draft", parent["tenant_id"], pick)["nodes"])
    if pick == tenant_contracts.FIRST_CONTRACT_ID:
      return pick, self._plan((tenant.get("contract_generated") or {}).get("nodes") or ())
    block = _contract_blocks(tenant).get(pick)
    return pick, None if block is None else self._plan(block["nodes"])

  def _refuse_archived_source(self, row, contract_id):
    """RM-252: a pack is never generated for an archived contract (an explicit pick, or `c_1` by
    default, that is not the contract in force); a tenant draft's child or an amendment draft is not."""
    parent = row["parent"]
    if "tenant_id" not in parent or self._pending_pick(parent["tenant_id"], contract_id):
      return
    tenant = self.store.get("tenant", parent["tenant_id"])
    if tenant is not None and contract_id != _contract_in_force(tenant):
      raise AdministrationDenied(409, "contract_superseded")

  def _engagement_out(self, row):
    """RM-252: a row as answered, with what its source holds now beside it for the stale item."""
    return {**row, **self._source_fields(row)}

  def _source_fields(self, row):
    bound = self._bound_record(row)
    return {engagement_drafts.SOURCE_NODES: self._pack_source(row)[1],
            engagement_drafts.SOURCE_TERMS: None if bound is None else engagement_drafts.contract_values(bound[0]),
            engagement_drafts.SOURCE_AUTHORITY: None if bound is None else bound[1]}

  def _bound_record(self, row):
    """`(contract_terms, authority)` of the record an engagement pack must print now (None when unreadable): a
    tenant draft's or pending amendment's, else its contract's on the tenant. RM-404: the terms; RM-382: the
    `drafts.authority`."""
    parent = row["parent"]
    if "draft_id" in parent:
      found = self.store.get("tenant_draft", parent["draft_id"])
      return None if found is None else (found.get("contract_terms"), drafts.authority(found))
    pick = engagement_drafts.contract_pick(row) or tenant_contracts.FIRST_CONTRACT_ID
    if self._pending_pick(parent["tenant_id"], pick):
      pending = self.store.get("tenant_contract_draft", parent["tenant_id"], pick)
      return pending.get("contract_terms"), drafts.authority(pending)
    else:
      tenant = self.store.get("tenant", parent["tenant_id"])
      if tenant is None:
        return None
      return _contract_printed_terms(tenant, pick), _record_authority(tenant, pick)

  def _bound_contract_values(self, row):
    """RM-404: the reference and date of the bound record; None when unreadable."""
    bound = self._bound_record(row)
    return None if bound is None else engagement_drafts.contract_values(bound[0])

  def _write_engagement_out(self, row, account, previous=None):
    """`_write_engagement_draft` answered as `_engagement_out`, the source read BEFORE the write, so a
    failed read writes nothing (the plugin then discards an uploaded file the row would reference)."""
    source = self._source_fields(row)
    return {**self._write_engagement_draft(row, account, previous), **source}

  def _draft_assets(self, requests, parent, previous):
    """RM-125 phase 2b: an `assets` change as stored entries (an empty list clears them). An asset
    the draft already holds keeps its stored copy and, unless the request names it, its stored
    scope (an explicit "all" resets it); a newly picked one is copied from the parent's registered assets now. A later rename or archive of a held asset
    therefore never reaches the draft (contract: remove and re-pick to take a newer copy)."""
    if requests == []:
      return []
    raw = requests
    try:
      requests = normalize_asset_requests(requests, keep_all=True)
    except EngagementInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    stored = self._engagement_assets(requests, parent, previous)
    # RM-281: a newly picked asset names `credential_attempts`; a held one keeps its stored value.
    self._roe_checked(raw, stored, {entry["asset_id"] for entry in previous})
    return stored

  @_endpoint
  def authorize_engagement_draft_upload(self, actor, engagement_draft_id):
    account = self._actor(actor, creator=True)
    self._unlocked_engagement_draft(engagement_draft_id)
    return {"accountId": account.account_id}

  @_endpoint
  def attach_engagement_draft_document(self, actor, engagement_draft_id, document):
    """Bind an uploaded pack (`store_engagement_pack`) to the slot and sign it. Answers the row and
    the ref the slot held before, whose file the plugin deletes after this write."""
    account = self._actor(actor, creator=True)
    previous = self._unlocked_engagement_draft(engagement_draft_id)
    if not valid_doc_ref(document) or document["uploaded_by"] != account.account_id:
      raise AdministrationDenied(400, "document_invalid")
    slot = previous["document"]
    self._refuse_engagement_operators(previous, self._pack_source(previous)[1] or (),
                                      previous.get(engagement_drafts.PACK_THIRD_PARTIES), gate=False)
    row = {**previous, "document": {**slot, "state": "signed", "document": dict(document)}}
    return {"draft": self._write_engagement_out(row, account),
            "replaced": slot["document"]["ref"] if slot["document"] is not None else None}

  def _refuse_added_upload(self, row):
    """RM-261: documents are added to a draft of an active tenant (the envelope names it) and before the pack is signed."""
    tenant_id = row["parent"].get("tenant_id")
    tenant = None if tenant_id is None else self.store.get("tenant", tenant_id)
    if tenant is None or tenant.get("active") is not True:
      raise AdministrationDenied(409, "parent_not_active")
    if row["document"]["state"] == "signed":
      raise AdministrationDenied(409, "already_signed")

  @_endpoint
  def authorize_engagement_draft_added_upload(self, actor, engagement_draft_id):
    account = self._actor(actor, creator=True)
    row = self._unlocked_engagement_draft(engagement_draft_id)
    self._refuse_added_upload(row)
    return {"accountId": account.account_id, "tenantId": row["parent"]["tenant_id"]}

  @_endpoint
  def attach_engagement_draft_added_document(self, actor, engagement_draft_id, document):
    """RM-261: add an uploaded `store_engagement_document` file to the draft's `carried_documents`, marked
    `added`; no `ed_<n>` until activation binds it. The packs, carried and added documents fit the limit."""
    account = self._actor(actor, creator=True)
    previous = self._unlocked_engagement_draft(engagement_draft_id)
    self._refuse_added_upload(previous)
    held = engagement_drafts.carried(previous)
    if (not valid_doc_ref(document, labels=True) or document["kind"] not in engagement_drafts.ADDED_KINDS
        or document["uploaded_by"] != account.account_id or len(held) + 1 + 2 > MAX_ENGAGEMENT_DOCUMENTS):
      raise AdministrationDenied(400, "document_invalid")
    number = max([int(entry["document_id"][3:]) for entry in engagement_drafts.added_documents(previous)] or [0]) + 1
    entry = {"document_id": "ad_%d" % number, **document, "added": True}
    return {"draft": self._write_engagement_out({**previous, engagement_drafts.CARRIED: [*held, entry]}, account)}

  @_endpoint
  def engagement_draft_document_ref(self, actor, engagement_draft_id):
    self._actor(actor, creator=True)
    document = self._engagement_draft(engagement_draft_id)["document"]["document"]
    if document is None:
      raise AdministrationDenied(404, "not_found")
    return document

  @_endpoint
  def begin_engagement_draft_delete(self, actor, engagement_draft_id):
    """RM-112: a draft whose pack is signed is kept, as a tenant draft holding a signed document."""
    account = self._actor(actor, creator=True)
    row = self._unlocked_engagement_draft(engagement_draft_id)
    if row["document"]["state"] == "signed":
      raise AdministrationDenied(409, "draft_has_signed_documents")
    return {"accountId": account.account_id, "documentRefs": engagement_drafts.document_refs(row)}

  @_endpoint
  def finish_engagement_draft_delete(self, actor, engagement_draft_id, deleted_refs):
    """As `finish_tenant_draft_delete`: the row goes once both its files are gone."""
    self._actor(actor, creator=True)
    row = self._unlocked_engagement_draft(engagement_draft_id)
    if not set(engagement_drafts.document_refs(row)) <= set(deleted_refs):
      raise AdministrationDenied(409, "conflict")
    document_checks.drop_draft_records(self.store, engagement_draft_id)
    self.store.delete("engagement_draft", engagement_draft_id)
    return {"engagement_draft_id": engagement_draft_id}

  # RM-125: tenant assets, registered before an engagement picks them, under a live tenant or a
  # tenant draft. Writes: the Super-Tenant Admin only (`assets:manage` on a tenant; the draft rule,
  # full-portfolio Super-Tenant Admin, on a tenant draft, refused `draft_locked` while its marker is
  # set). Reads: every tenant role on a tenant (`reports:view`), the draft rule on a draft. A write
  # answers `{asset, changed}`: the plugin audits only a write that changed the row.

  def _asset_parent(self, actor, parent, operation, present=True):
    """`(account, parent, can_manage)` for a parent id; `operation` is `assets:manage` or
    `reports:view`. With `present`, a draft parent must exist (and be unlocked for a write)."""
    if drafts.valid_draft_id(parent):
      account = self._actor(actor, creator=True)
      if present:
        if operation == "assets:manage":
          self._unlocked_tenant_draft(parent)
        else:
          self._tenant_draft(parent)
      return account, {"draft_id": parent}, True
    if engagement_drafts.valid_tenant_id(parent):
      tenant, account = self._authorized_tenant(actor, parent, operation)
      return account, {"tenant_id": parent}, self._permission(account, tenant, "assets:manage")
    raise AdministrationDenied(400, "invalid_request")

  @staticmethod
  def _parent_id(parent):
    return parent.get("draft_id") or parent.get("tenant_id")

  def _tenant_asset(self, actor, asset_id, operation):
    """The stored asset and the caller's `(account, can_manage)` on its parent."""
    if not tenant_assets.valid_asset_id(asset_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("tenant_asset", asset_id)
    if row is None:
      raise AdministrationDenied(404, "asset_not_found")
    account, _, manage = self._asset_parent(actor, self._parent_id(row["parent"]), operation)
    return row, account, manage

  def _tenant_asset_children(self, parent):
    return [row for row in self.store.list_tenant_assets() if row["parent"] == parent]

  def _asset_link_sources(self, parent):
    """The engagements and engagement drafts an asset of `parent` can be linked from: a tenant's
    engagements whatever their state, and the engagement drafts under the same parent."""
    engagements = self.store.list_engagements(parent["tenant_id"]) if "tenant_id" in parent else []
    return engagements, self._engagement_draft_children(parent)

  def _asset_dto(self, row, sources=None):
    engagements, children = sources if sources is not None else self._asset_link_sources(row["parent"])
    return tenant_assets.asset_dto(row, tenant_assets.links(row["asset_id"], engagements, children, self.clock()))

  def _asset_linked(self, row):
    """Referenced by any engagement or engagement draft: the target is locked, no delete."""
    engagements, children = self._asset_link_sources(row["parent"])
    return any(tenant_assets.entry_references(source["assets"], row["asset_id"])
               for source in (*engagements, *children))

  def _check_asset_unique(self, row):
    if any(other["asset_id"] != row["asset_id"] and other["target_digest"] == row["target_digest"]
           for other in self._tenant_asset_children(row["parent"])):
      raise AdministrationDenied(409, "asset_duplicate")

  def _write_tenant_asset(self, row, account, previous=None):
    """Write a changed row with its attribution; an unchanged one is not written."""
    if previous is not None and row == previous:
      return previous
    row = {**row, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant_asset", row["asset_id"], record=row)
    return self.store.get("tenant_asset", row["asset_id"])

  @_endpoint
  def create_tenant_asset(self, actor, parent, request_id, display_name, target, notes="", environment=None):
    account, parent, _ = self._asset_parent(actor, parent, "assets:manage")
    asset_id = tenant_assets.asset_id_for(_request_id(request_id))
    existing = self.store.get("tenant_asset", asset_id)
    if existing is not None:
      # A replay answers the stored row; the same id under another parent is not a replay.
      if existing["parent"] != parent:
        raise AdministrationDenied(409, "conflict")
      return {"asset": self._asset_dto(existing), "changed": False}
    try:
      row = tenant_assets.new_asset(asset_id, parent, display_name, target, notes, account.account_id,
                                    datetime.now(timezone.utc).isoformat(), environment)
    except tenant_assets.TenantAssetInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    self._check_asset_unique(row)
    self.store.put("tenant_asset", asset_id, record=row)
    return {"asset": self._asset_dto(self.store.get("tenant_asset", asset_id)), "changed": True}

  @_endpoint
  def update_tenant_asset(self, actor, asset_id, changes):
    """Name and notes always; the target and the environment only while no engagement or engagement
    draft names it (RM-131: the environment may change what the engagement agreed to)."""
    previous, account, _ = self._tenant_asset(actor, asset_id, "assets:manage")
    try:
      row = tenant_assets.apply_changes(previous, changes)
    except tenant_assets.TenantAssetInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    if row["target_digest"] != previous["target_digest"]:
      if self._asset_linked(previous):
        raise AdministrationDenied(409, "asset_linked")
      self._check_asset_unique(row)
    elif row.get("environment") != previous.get("environment") and self._asset_linked(previous):
      raise AdministrationDenied(409, "asset_linked")
    return {"asset": self._asset_dto(self._write_tenant_asset(row, account, previous)), "changed": row != previous}

  @_endpoint
  def archive_tenant_asset(self, actor, asset_id, archived):
    """Archived assets are hidden from the pickers and refused on new entries; reversible."""
    if type(archived) is not bool:
      raise AdministrationDenied(400, "invalid_request")
    previous, account, _ = self._tenant_asset(actor, asset_id, "assets:manage")
    if (previous["archived_at"] is not None) == archived:
      return {"asset": self._asset_dto(previous), "changed": False}
    marker = ({"archived_at": datetime.now(timezone.utc).isoformat(), "archived_by": account.account_id}
              if archived else {"archived_at": None, "archived_by": None})
    return {"asset": self._asset_dto(self._write_tenant_asset({**previous, **marker}, account, previous)),
            "changed": True}

  @_endpoint
  def delete_tenant_asset(self, actor, asset_id):
    row, account, _ = self._tenant_asset(actor, asset_id, "assets:manage")
    if self._asset_linked(row):
      raise AdministrationDenied(409, "asset_linked")
    self.store.delete("tenant_asset", asset_id)
    return {"asset_id": asset_id, "parent": row["parent"], "deleted": True, "deleted_by": account.account_id}

  @_endpoint
  def list_tenant_assets(self, actor, parent, include_archived=False):
    """The parent's assets by name; a tenant draft that does not exist has none."""
    if type(include_archived) is not bool:
      raise AdministrationDenied(400, "invalid_request")
    _, parent, manage = self._asset_parent(actor, parent, "reports:view", present=False)
    rows = [row for row in self._tenant_asset_children(parent)
            if include_archived or row["archived_at"] is None]
    rows.sort(key=lambda row: (row["display_name"].casefold(), row["asset_id"]))
    sources = self._asset_link_sources(parent)
    return {"assets": [self._asset_dto(row, sources) for row in rows], "can_manage": manage}

  @_endpoint
  def get_tenant_asset(self, actor, asset_id):
    row, _, manage = self._tenant_asset(actor, asset_id, "reports:view")
    return {"asset": self._asset_dto(row), "can_manage": manage}

  # RM-110: the generated pack (`store_generated_document`), one operation for both draft kinds. The
  # same split as the uploads: the plugin stores the bytes (with the snapshot, one envelope) outside
  # this lock between `authorize_generated_document` and `attach_generated_document`, and discards
  # the file when the attach is refused. The slot's previous generated file goes after the write.

  def _generated_slot(self, draft_id, engagement_draft_id, document_kind, tenant_id=None, contract_id=None):
    """The unlocked draft a generated pack goes to, its slot and the slot's refusal code: exactly one
    of the three id forms names the draft (a tenant draft, an engagement draft, RM-133 a contract
    draft `(tenant_id, contract_id)`), and `document_kind` must be that slot's. A contract draft's
    slot is the row itself (state, document and generated sit at its top level)."""
    if sum(map(bool, (draft_id, engagement_draft_id, contract_id))) != 1:
      raise AdministrationDenied(400, "invalid_request")
    if draft_id:
      row = self._unlocked_tenant_draft(draft_id)
      if document_kind != "contract":
        raise AdministrationDenied(400, "invalid_request")
      return row, row["items"]["contract"], "contract_invalid"
    if contract_id:
      row = self._open_contract_draft(tenant_id, contract_id)
      if document_kind != "contract":
        raise AdministrationDenied(400, "invalid_request")
      return row, row, "contract_invalid"
    row = self._unlocked_engagement_draft(engagement_draft_id)
    if document_kind != engagement_drafts.DOCUMENT_KIND:
      raise AdministrationDenied(400, "invalid_request")
    return row, row["document"], "document_invalid"

  @_endpoint
  def authorize_generated_document(self, actor, draft_id, engagement_draft_id, document_kind, snapshot, generated_at,
                                   tenant_id=None, contract_id=None):
    """Everything but the bytes is checked before the plugin stores them: role, the draft and its
    lock, the slot, the snapshot and `generated_at` formats, and that the item is not `signed`."""
    account = self._actor(actor, creator=True)
    row, slot, _ = self._generated_slot(draft_id, engagement_draft_id, document_kind, tenant_id, contract_id)
    try:
      drafts.normalize_snapshot(snapshot)
      drafts.normalize_generated_at(generated_at)
    except drafts.DraftInvalid as exc:
      raise AdministrationDenied(400, exc.code) from None
    if slot["state"] == "signed":
      raise AdministrationDenied(409, "already_signed")
    if engagement_draft_id:
      return {"accountId": account.account_id, **self._pack_snapshot(row, snapshot)}
    # RM-127: the contract prints the node plan, so it needs one, and the snapshot must be of it.
    if not row["nodes"]:
      raise AdministrationDenied(409, "draft_incomplete", missing=["field:nodes"])
    nodes = self._snapshot_nodes(snapshot)
    try:
      note = drafts.normalize_note(json.loads(snapshot).get("note")) if contract_id else None
    except drafts.DraftInvalid:
      raise AdministrationDenied(400, "invalid_request") from None
    if nodes != row["nodes"] or (contract_id and note != row.get("note")):
      raise AdministrationDenied(409, "draft_changed")
    # The dates the pack printed; a snapshot without a `term` names none to compare, the draft's dates now stand for them.
    term = json.loads(snapshot).get("term")
    if term is not None and term != {"effectiveFrom": slot["effective_from"], "effectiveUntil": slot["effective_until"]}:
      raise AdministrationDenied(409, "draft_changed")
    authority = drafts.authority(row)
    self._refuse_other_authority(json.loads(snapshot), authority)
    if authority or not contract_id:  # a client's further contracts are amendments
      self._refuse_third_party(nodes, bool(authority))
    self._refuse_undeclared_nodes(nodes)
    third_parties = self._snapshot_third_parties(snapshot)
    self._refuse_other_operators(nodes, third_parties)
    terms = self._snapshot_contract_terms(json.loads(snapshot).get("terms"), row.get("contract_terms"), nodes,
                                          bool(authority))
    return {"accountId": account.account_id, "nodes": nodes, "note": note, "node_ips": self._snapshot_node_ips(snapshot),
            "term": drafts.term_of(slot), "terms": terms, "authority": authority, "third_parties": third_parties}

  @staticmethod
  def _refuse_other_authority(snapshot, authority):
    """RM-382: a pack prints the basis of its record and, for an internal authority, its complete testing
    authorizer; a pack made for the other basis or another person is refused."""
    carried = drafts.snapshot_authority(snapshot)
    if carried.get("authority_basis") == authority.get("authority_basis"):
      missing = drafts.authority_gaps(carried)
      if missing:
        raise AdministrationDenied(409, "draft_incomplete", missing=missing)
    if carried != authority:
      raise AdministrationDenied(409, "draft_changed")

  @staticmethod
  def _snapshot_contract_terms(carried, terms, nodes, internal=False):
    """RM-404: the terms a contract pack printed, refused unless its snapshot's `terms` (`carried`) are complete and
    what the draft holds now. A contract draft without terms takes a snapshot without them."""
    if internal and carried is None:
      carried = {}  # RM-382: no rollout window, so an authority record always prints terms
    missing = [] if carried is None else drafts.blank_terms(carried, nodes)
    if missing:
      raise AdministrationDenied(409, "draft_incomplete", missing=missing)
    printed = drafts.printed_terms(terms, nodes, internal)
    # `True == 1 == 1.0` in Python: a number is compared by type too.
    if carried != drafts.snapshot_terms(printed, internal) or (
        carried is not None and any(type(carried.get(key, 0)) is not int for key in ("paymentDays", "liabilityCapEur"))):
      raise AdministrationDenied(409, "draft_changed")
    return printed

  def _refuse_other_contract_values(self, row, carried):
    """RM-404: an engagement pack prints the reference and date of its bound contract, blank for a contract
    without terms. A snapshot without `terms` names none to compare."""
    if carried is not None and carried != self._bound_contract_values(row):
      raise AdministrationDenied(409, "draft_changed")

  def _pack_snapshot(self, row, snapshot):
    """RM-252: the contract and nodes an engagement pack's snapshot printed, refused (`draft_changed`)
    unless they are what the draft's binding names now."""
    printed = json.loads(snapshot)
    contract_id = printed.get("contractId")
    nodes = self._snapshot_nodes(snapshot)
    source = self._pack_source(row)
    self._refuse_archived_source(row, source[0])
    scope = self._snapshot_scope(row, printed)
    roe = self._snapshot_roe(printed)
    if (contract_id != source[0] or (source[1] is not None and nodes != source[1])
        or scope != engagement_drafts.scope(row) or roe != engagement_drafts.roe(row)):
      raise AdministrationDenied(409, "draft_changed")
    third_parties = self._snapshot_third_parties(snapshot)
    self._refuse_engagement_operators(row, nodes, third_parties)
    terms = printed.get("terms")
    self._refuse_other_contract_values(row, terms)
    bound = self._bound_record(row)
    authority = {} if bound is None else bound[1]
    self._refuse_other_authority(printed, authority)
    return {"contractId": contract_id, "nodes": nodes, "scope": scope, "roe": roe, "terms": terms,
            "authority": authority, "third_parties": third_parties}

  @staticmethod
  def _snapshot_roe(printed):
    """RM-165: the engagement-level RoE keys the pack printed (`exclusions`, `windowTz`, `declaredSourceIps`) in
    the draft's stored form; one that does not normalize answers None, which no draft holds."""
    try:
      keys = {"exclusions": printed.get("exclusions"), "window_tz": printed.get("windowTz"),
              "declared_source_ips": printed.get("declaredSourceIps")}
      normalized = {key: engagement_drafts._ROE_NORMALIZERS[key](value) for key, value in keys.items()}
    except EngagementInvalid:
      return None
    return {key: value for key, value in normalized.items() if value is not None}

  @staticmethod
  def _snapshot_scope(row, printed):
    """RM-277: the scope the pack printed by asset, `{asset_id: [ports, tests]}`, from the snapshot's
    `assets` (`{assetId, authorizedPorts, authorizedTests}`; absent keys read "all"). The list names
    every asset the draft holds; a missing list, one left out, one the draft does not hold, or a malformed
    list answers a scope the draft never has."""
    entries = printed.get("assets")
    if (not isinstance(entries, list)
        or any(not isinstance(entry, dict) or not isinstance(entry.get("assetId"), str) for entry in entries)
        or len({entry["assetId"] for entry in entries}) != len(entries)
        or {entry["assetId"] for entry in entries} != {entry["asset_id"] for entry in row["assets"]}):
      return None
    # RM-281: a printed `allowed` reads as absent; any other value is the third element, as the draft's own.
    printed_scope = {entry["assetId"]: [entry.get("authorizedPorts", "all"), entry.get("authorizedTests", "all"),
                                        *filter(None, [{**({"credential_attempts": entry["credentialAttempts"]}
                                                           if entry.get("credentialAttempts", "allowed") != "allowed" else {}),
                                                        **({"allow_unauthenticated": True}
                                                           if entry.get("allowUnauthenticated") is True else {}),
                                                        **({"conditional": True} if entry.get("conditional") is True else {})}])]
                     for entry in entries}
    return {entry["asset_id"]: printed_scope[entry["asset_id"]] for entry in row["assets"]}

  @staticmethod
  def _snapshot_node_ips(snapshot):
    """RM-343: `{address: ip}` of the snapshot's planned nodes whose printed `ip` is a global address; None
    when no node has one. Already shape-checked by `_snapshot_nodes`."""
    ips = {entry["nodeAddress"]: global_ip(entry.get("ip")) for entry in json.loads(snapshot).get("nodes", [])}
    return {address: ip for address, ip in ips.items() if ip is not None} or None

  @staticmethod
  def _snapshot_nodes(snapshot):
    """RM-127: the snapshot's `nodes` (`[{nodeAddress, mode, ...}]`, the console's names and IPs
    beside them) as the draft stores its plan; an absent list is empty, a malformed one invalid."""
    nodes = json.loads(snapshot).get("nodes", [])
    if (not isinstance(nodes, list)
        or any(not isinstance(entry, dict) or not valid_node_address(entry.get("nodeAddress"))
               or entry.get("mode") not in NODE_ASSIGNMENT_MODES for entry in nodes)):
      raise AdministrationDenied(400, "invalid_request")
    return [{"node_address": entry["nodeAddress"], "mode": entry["mode"]} for entry in nodes]

  @_endpoint
  def attach_generated_document(self, actor, draft_id, engagement_draft_id, document_kind, document, snapshot_sha256,
                                generated_at, nodes=None, tenant_id=None, contract_id=None, note=None,
                                pack_contract=None, pack_scope=None, pack_roe=None, node_ips=None, term=None,
                                terms=None, authority=None, third_parties=None):
    """Write the `generated` block (the stored ref plus the baseline stamps; `uploaded_by` and
    `generated_by` are the generating admin) and set the item `generated`, from `missing`,
    `generated` or `awaiting_signature` (never from `signed`). Answers the row and the ref of the
    generated file the slot held before, whose file the plugin deletes after this write."""
    account = self._actor(actor, creator=True)
    previous, slot, refusal = self._generated_slot(draft_id, engagement_draft_id, document_kind, tenant_id, contract_id)
    if not isinstance(document, dict):
      raise AdministrationDenied(400, refusal)
    generated = {**document, "snapshot_sha256": snapshot_sha256, "generated_at": generated_at,
                 "generated_by": account.account_id}
    # The two contract slots (a tenant draft's, RM-133 a contract draft's) print the node plan.
    with_nodes = not engagement_draft_id
    if with_nodes:
      generated["nodes"] = nodes
      if note is not None:
        generated["note"] = note
      # RM-343: the IPs the pack printed, the baseline activation and launch compare with.
      if node_ips is not None:
        generated["node_ips"] = node_ips
      # As authorized, not the draft's now: a date saved while the file was being stored makes the pack stale.
      generated["term"] = term
      # RM-404: likewise the terms; an engagement pack's are re-checked below instead.
      if terms is not None:
        generated["terms"] = terms
      # RM-382: and the testing authorizer of an internal authority record; a later change makes it stale.
      if authority:
        generated["testing_authorizer"] = authority["testing_authorizer"]
      if third_parties is not None:
        generated["third_parties"] = third_parties
    if (not drafts.valid_generated(generated, with_nodes=with_nodes)
        or generated["uploaded_by"] != account.account_id):
      raise AdministrationDenied(400, refusal)
    if slot["state"] == "signed":
      raise AdministrationDenied(409, "already_signed")
    # RM-127: the plan may have changed since `authorize_generated_document` read the snapshot's.
    if engagement_draft_id:
      source = self._pack_source(previous)
      self._refuse_archived_source(previous, source[0])
      if (pack_contract != source[0] or (source[1] is not None and nodes != source[1])
          or pack_scope != engagement_drafts.scope(previous) or pack_roe != engagement_drafts.roe(previous)):
        raise AdministrationDenied(409, "draft_changed")
      self._refuse_other_contract_values(previous, terms)
      bound = self._bound_record(previous)
      if (authority or {}) != ({} if bound is None else bound[1]):
        raise AdministrationDenied(409, "draft_changed")
    if with_nodes and (nodes != previous["nodes"] or (contract_id and note != previous.get("note"))):
      raise AdministrationDenied(409, "draft_changed")
    if engagement_draft_id:  # RM-407: again, under the lock of this write
      self._refuse_engagement_operators(previous, nodes or [], third_parties)
    else:
      internal = bool(drafts.authority(previous))
      if internal or draft_id:
        self._refuse_third_party(nodes or [], internal)
      self._refuse_undeclared_nodes(nodes or [])
      self._refuse_other_operators(nodes or [], third_parties)
    replaced = slot["generated"]["ref"] if slot["generated"] is not None else None
    if draft_id:
      slot = {**slot, "state": "generated", "generated": generated}
      row = self._write_tenant_draft({**previous, "items": {**previous["items"], "contract": slot}}, account)
    elif contract_id:
      row = self._write_tenant_contract_draft({**previous, "state": "generated", "generated": generated}, account)
    else:
      # RM-252: the pack is stored with the contract and nodes its snapshot printed.
      # RM-404: and the contract values. A snapshot without `terms` printed blanks; that is recorded only while the
      # contract has none, so a console that never sends them does not get a pack that is stale at once.
      values = terms
      if values is None and self._bound_contract_values(previous) == engagement_drafts.BLANK_CONTRACT_VALUES:
        values = dict(engagement_drafts.BLANK_CONTRACT_VALUES)
      row = self._write_engagement_out(
        {**{key: value for key, value in previous.items()
            if key not in (engagement_drafts.PACK_ROE, engagement_drafts.PACK_TERMS, engagement_drafts.PACK_AUTHORITY,
                           engagement_drafts.PACK_THIRD_PARTIES)},
         **({engagement_drafts.PACK_TERMS: values} if values else {}),
         **({engagement_drafts.PACK_AUTHORITY: authority} if authority else {}),
         **({engagement_drafts.PACK_THIRD_PARTIES: third_parties} if third_parties else {}),
         engagement_drafts.PACK_PICK: pack_contract, engagement_drafts.PACK_NODES: nodes,
         engagement_drafts.PACK_SCOPE: pack_scope, **({engagement_drafts.PACK_ROE: pack_roe} if pack_roe else {}),
         "document": {**slot, "state": "generated", "generated": generated}}, account)
    return {"draft": row, "replaced": replaced}

  @staticmethod
  def _generated_ref(generated):
    """The stored ref inside a `generated` block (what `resolve_engagement_pack` answers for it)."""
    return None if generated is None else {key: generated[key] for key in drafts.DOC_REF_KEYS}

  @staticmethod
  def _replacements(rows):
    """RM-248: engagement id -> the row that `supersedes` it. A replacement made before RM-248 wrote only
    that link, never `superseded_by` on the old row."""
    return {row["supersedes"]: row["engagement_id"] for row in rows if row.get("supersedes")}

  def _replaced_row(self, row, tenant, replacements):
    """The engagement read with `supersededBy` from either link, so the console never offers to replace
    an engagement that `_replaceable` refuses."""
    read = self._engagement_row(row, tenant)
    return {**read, "supersededBy": read["supersededBy"] or replacements.get(row["engagement_id"])}

  def _replaceable(self, tenant_id, engagement_id):
    """RM-248: the stored engagement a replacement names. One already replaced is refused, also when
    only the replacement row was written (a crash before the link): any row that `supersedes` it counts."""
    old = self.store.get("engagement", tenant_id, engagement_id)
    if old is None:
      raise AdministrationDenied(400, "supersedes_invalid")
    if old.get("superseded_by") is not None or any(
        row.get("supersedes") == engagement_id for row in self.store.list_engagements(tenant_id)):
      raise AdministrationDenied(409, "engagement_superseded")
    return old

  def _finish_replacement(self, new):
    """RM-248: the steps after the replacement row `new` is written, each skipped once done, so a
    replayed activation finishes what a crash left. The old engagement gets `superseded_by` and,
    with `revoke_superseded`, is revoked "Replaced by <new id>" in the same write (a revoke ends a
    suspend). Answers the old row's read only when this call wrote the revoke (the plugin audits it), so a
    replay never audits it twice; a crash between the write and the audit loses that audit, as for every
    transition (`engagement_stop.py`)."""
    tenant_id, new_id = new["tenant_id"], new["engagement_id"]
    old = self.store.get("engagement", tenant_id, new["supersedes"]) if "supersedes" in new else None
    if old is None or old.get("superseded_by") not in (None, new_id):
      return None
    wanted, reason = new.get("revoke_superseded") is True, "Replaced by " + new_id
    if old.get("superseded_by") == new_id and not (wanted and old["active"]):
      return None
    # Read again just before the write: a revoke that landed meanwhile is kept, never written back active.
    old = self.store.get("engagement", tenant_id, old["engagement_id"])
    revoke = wanted and old["active"]
    record = {**old, "superseded_by": new_id}
    if revoke:
      record = {**{key: value for key, value in record.items() if key not in SUSPEND_STATE_KEYS},
                # the replacement's own time, not this writer's clock: the revoke anchor is a function of the rows
                "active": False, "revoked_by": new["created_by"], "revoked_at": new["created_at"],
                "revoke_reason": reason}
    self.store.put("engagement", tenant_id, old["engagement_id"], record=record)
    if not revoke:
      return None
    # R2a, as `revoke_engagement`: the record put rides beside the read-back.
    return {**self._engagement_row(self.store.get("engagement", tenant_id, old["engagement_id"])), "written": record}

  def _activated_without_draft(self, actor, engagement_draft_id):
    """`(tenant_id, engagement row)` when the draft row is gone and the engagement it made exists (a retry of an
    activation another call finished), for a caller who may read that tenant; else None (the draft decides)."""
    if not engagement_drafts.valid_engagement_draft_id(engagement_draft_id) or self.store.get(
        "engagement_draft", engagement_draft_id) is not None:
      return None
    engagement_id = engagement_id_for(engagement_draft_id[4:])
    for raw in self.store.raw_rows("engagement"):
      if raw.get("engagement_id") == engagement_id and isinstance(raw.get("tenant_id"), str):
        existing = self._draft_engagement(raw["tenant_id"], engagement_draft_id)
        if existing is not None:
          self._authorized_tenant(actor, raw["tenant_id"])
          return raw["tenant_id"], existing
    return None

  @_endpoint
  def activate_engagement_draft(self, actor, engagement_draft_id, documents=None, revoke_superseded=False,
                                keep_draft=False, replay_only=False):
    return self._activate_draft(actor, engagement_draft_id, documents, revoke_superseded, keep_draft=keep_draft,
                                replay_only=replay_only)

  def _activate_draft(self, actor, engagement_draft_id, documents, revoke_superseded, amendment=False, preflight=False,
                      keep_draft=False, replay_only=False):
    """One locked step, no marker. `documents` are the draft's packs (`signed`, `generated`) as
    `resolve_engagement_pack` verified them outside this lock, each bound to this draft and the
    pack slot; this method never reads the document store.

    In the contract's order: the parent must be a tenant (`parent_not_active`); an engagement
    `en_<uuid>` already under it means an earlier call crashed after it wrote the engagement, so the row
    is deleted and the call answers `replayed`, whoever calls; otherwise the refs must still be the
    draft's, the draft complete, then the engagement is created from the draft alone with the signed
    pack as its `agreement` document and the generated pack, when there is one, as a second `other`
    document, and the row deleted (the files are the engagement's).

    RM-248: a draft that `supersedes` an engagement also binds its carried documents, after the
    packs. Crash order: the new row (with `supersedes` and `revoke_superseded`), then the old row
    (`superseded_by`, revoked when asked), then the draft deleted; the replay finishes the steps
    still missing, as the stored `revoke_superseded` says. `revoke_superseded` needs `engagements:revoke`.

    RM-249: a draft picking a contract draft goes live only for its activation (`amendment`);
    `preflight` runs the checks and returns before the write. `keep_draft` leaves the row for a second call to
    delete (the replay), so the caller can write what the engagement owes while a retry still finds the draft.
    `replay_only` answers the replay of an engagement that exists and refuses (`draft_changed`) before any other
    check otherwise: the plugin's retry whose draft files no longer verify.
    """
    account = self._actor(actor, creator=True)
    row = None if preflight or amendment else self._activated_without_draft(actor, engagement_draft_id)
    if isinstance(row, tuple):  # the draft is gone and its engagement exists: an earlier call finished
      tenant_id, existing = row
      return {"engagementId": existing["engagement_id"], "tenantId": tenant_id, "replayed": True,
              "engagementHash": existing["engagement_hash"], "actor": account.account_id, "revoked": None}
    row = self._engagement_draft(engagement_draft_id)
    if "draft_id" in row["parent"]:
      raise AdministrationDenied(409, "parent_not_active")
    tenant_id, request_id = row["parent"]["tenant_id"], engagement_draft_id[4:]
    engagement_id = engagement_id_for(request_id)
    existing = self.store.get("engagement", tenant_id, engagement_id)
    if existing is not None and not self._activated(existing):
      # a direct engagement made with this draft's UUID as its request id: never this draft's, never replaced or replayed
      raise AdministrationDenied(409, "conflict")
    if existing is not None:
      if preflight:
        return None
      revoked = self._finish_replacement(existing)
      if not keep_draft:
        self._close_activated_draft(engagement_draft_id, tenant_id, engagement_id)
      return {"engagementId": engagement_id, "tenantId": tenant_id, "replayed": True,
              "engagementHash": existing["engagement_hash"], "actor": account.account_id, "revoked": revoked}
    if replay_only:
      raise AdministrationDenied(409, "draft_changed")
    supersedes = row.get(engagement_drafts.SUPERSEDES)
    if type(revoke_superseded) is not bool or (revoke_superseded and supersedes is None):
      raise AdministrationDenied(400, "invalid_request")
    if not amendment and self._pending_pick(tenant_id, engagement_drafts.contract_pick(row)):
      raise AdministrationDenied(409, "contract_not_active")
    slot = row["document"]
    stored = {"signed": slot["document"], "generated": self._generated_ref(slot["generated"])}
    resolved = documents if isinstance(documents, dict) else {}
    # RM-261: the files added to the draft, read again by the plugin, are the ones the draft names.
    if ({key: resolved.get(key) for key in stored} != stored
        or (resolved.get("added") or []) != engagement_drafts.added_refs(row)):
      raise AdministrationDenied(409, "draft_changed")
    completeness = engagement_drafts.completeness(self._engagement_out(row))
    if not completeness["complete"]:
      raise AdministrationDenied(409, "draft_incomplete", missing=completeness["missing"],
                                 reasons=completeness["reasons"])
    if not amendment or preflight:  # RM-407: before the first write; an amendment's resume is not re-judged
      self._refuse_engagement_operators(row, self._pack_source(row)[1] or (), row.get(engagement_drafts.PACK_THIRD_PARTIES))
    tenant, account = self._authorized_tenant(actor, tenant_id, "engagements:create")
    if revoke_superseded:
      self._authorized_tenant(actor, tenant_id, "engagements:revoke")
    if supersedes is not None:
      self._replaceable(tenant_id, supersedes)
    # RM-133: the draft's pick, checked again now (the contract may have gone since the pick).
    contract_sha256 = None if preflight else self._tenant_contract_sha256(tenant, engagement_drafts.contract_pick(row))
    generated = slot["generated"]
    packs = [{**stored["signed"], "kind": "agreement", "title": engagement_drafts.SIGNED_PACK_TITLE,
              "comment": "" if generated is None else engagement_drafts.BASELINE_PREFIX + generated["sha256"]}]
    if generated is not None:
      packs.append({**stored["generated"], "kind": "other", "title": engagement_drafts.GENERATED_PACK_TITLE,
                    "comment": engagement_drafts.SNAPSHOT_PREFIX + generated["snapshot_sha256"]})
    # Instead of "uploader equals creator": each pack's uploader holds the platform role now, as the
    # tenant documents (`_first_preparation_documents`).
    for pack in (*packs, *engagement_drafts.added_refs(row)):
      uploader = self.accounts.get_account(pack["uploaded_by"])
      if uploader is None or not uploader.active or not holds_platform_role(uploader):
        raise AdministrationDenied(400, "document_invalid")
    for other in self.store.raw_rows("engagement"):
      bound = other.get("documents") if isinstance(other.get("documents"), list) else []
      if any(isinstance(document, dict) and document.get("ref") == stored["signed"]["ref"] for document in bound):
        raise AdministrationDenied(409, "contract_in_use")
    # RM-261: a carried supporting document whose source row was withdrawn since the draft was made is
    # removed from the draft first.
    for entry in engagement_drafts.carried(row):
      source = entry.get(engagement_drafts.SOURCE)
      held = None if source is None else self.store.get("supporting_document", tenant_id, supersedes, source)
      if source is not None and (held is None or held["withdrawn"] is not None):
        raise AdministrationDenied(409, "carried_withdrawn", document=entry["document_id"])
    # RM-248: the carried documents are the old engagement's files, bound as they were.
    packs += engagement_drafts.carried_refs(row)
    request = self._engagement_request(
      row["display_name"], row["valid_from"], row["valid_until"],
      row["context"], engagement_drafts.asset_requests(row["assets"]), packs, supersedes,
      roe=engagement_drafts.roe(row))
    if supersedes is not None:
      # RM-165: clearing a conditional flag needs a new `agreement` added to the draft; the signed pack is not one.
      try:
        check_conditional_cleared(row["assets"], self.store.get("engagement", tenant_id, supersedes) or {},
                                  engagement_drafts.added_refs(row))
      except EngagementInvalid as exc:
        raise AdministrationDenied(400, exc.code) from None
    if preflight:
      return None
    # The draft's last stored write is the activation time: two backends activating the same draft from replicas
    # that both lack the engagement row stamp the same time, so the row and its anchors agree whoever wins.
    record = self._engagement_record(account, tenant_id, request_id, request, contract_sha256, packs, supersedes,
                                     created_at=row["updated_at"])
    # The draft's own copies (already validated by `completeness`); the library is not read.
    stored = normalize_engagement_assets([with_scope(entry) for entry in row["assets"]])
    self._exclusions_checked(stored, request.get("exclusions"))
    record = self._with_assets(record, stored)
    if supersedes is not None:
      record["revoke_superseded"] = revoke_superseded
    if amendment:  # outside the hash: the amendment's moves are its own rows, never a later replacement's
      record["amendment"] = engagement_drafts.contract_pick(row)
    self.store.put("engagement", tenant_id, engagement_id, record=record)
    revoked = self._finish_replacement(record)
    if not keep_draft:
      self._close_activated_draft(engagement_draft_id, tenant_id, engagement_id)
    return {"engagementId": engagement_id, "tenantId": tenant_id, "replayed": False,
            "engagementHash": record["engagement_hash"], "actor": account.account_id, "revoked": revoked}

  def _close_activated_draft(self, engagement_draft_id, tenant_id, engagement_id):
    """The activated draft's content-check records move to the engagement, then the row goes."""
    try:
      document_checks.move_draft_records(self.store, engagement_draft_id, tenant_id, engagement_id)
    except TenantStoreError as exc:  # advisory records: they never block an activation
      logging.getLogger(__name__).warning("content check records not moved: %s", type(exc).__name__)
    self.store.delete("engagement_draft", engagement_draft_id)

  # RM-111: the document content check. The plugin reads and parses the file outside this lock; these operations
  # name the files an owner holds and write and read the records.

  def _checked_owner(self, tenant_id, owner_id):
    """`(scope tenant, row)` of an engagement draft (scope: its own id) or an engagement."""
    if engagement_drafts.valid_engagement_draft_id(owner_id):
      return owner_id, self._engagement_draft(owner_id)
    row = self.store.get("engagement", tenant_id, self._engagement_id(owner_id))
    if row is None:
      raise AdministrationDenied(404, "not_found")
    return tenant_id, row

  def _checked_file(self, tenant_id, owner_id, sha256):
    if not document_checks.valid_sha256(sha256):
      raise AdministrationDenied(400, "invalid_request")
    scope, row = self._checked_owner(tenant_id, owner_id)
    files = document_checks.owner_files(self.store, scope, owner_id, row)
    if sha256 not in files:
      raise AdministrationDenied(404, "not_found")
    return scope, row, files

  def _check_answer(self, scope, owner_id, sha256, row, files):
    return {"sha256": sha256, "contentCheck": document_checks.document_state(
      self.store, scope, owner_id, sha256, row, files)}

  @_endpoint
  def content_check_targets(self, actor, tenant_id, owner_id):
    """The owner's files and targets, for the check the plugin runs after a write."""
    self._actor(actor, creator=True)
    scope, row = self._checked_owner(tenant_id, owner_id)
    files = document_checks.owner_files(self.store, scope, owner_id, row)
    # `due`: no record yet, or one made for other targets.
    due = [sha for sha, file in files.items()
           if document_checks.needs_check(self.store, scope, owner_id, sha, row, file["kind"],
                                          compare=file["baseline"] is not None)]
    return {"scope": scope, "files": files, "due": due, "targets": document_checks.targets_of(row)}

  @_endpoint
  def authorize_content_check(self, actor, tenant_id, owner_id, sha256):
    self._actor(actor, creator=True)
    scope, row, files = self._checked_file(tenant_id, owner_id, sha256)
    return {"scope": scope, "file": files[sha256], "targets": document_checks.targets_of(row)}

  @_endpoint
  def record_content_check(self, actor, tenant_id, owner_id, sha256, result):
    self._actor(actor, creator=True)
    scope, row, files = self._checked_file(tenant_id, owner_id, sha256)
    document_checks.record_result(self.store, scope, owner_id, sha256, files[sha256]["kind"], result,
                                  files[sha256]["baseline"])
    return self._check_answer(scope, owner_id, sha256, row, files)

  @_endpoint
  def confirm_document_content(self, actor, tenant_id, owner_id, sha256, reason, text_sha256=None):
    """A Super-Tenant Admin records that they read this file: only one with warnings checked for the owner's
    targets, or one that could not be checked. A scan with no text names its checked text version."""
    account = self._actor(actor, creator=True)
    scope, row, files = self._checked_file(tenant_id, owner_id, sha256)
    kind = files[sha256]["kind"]
    state = document_checks.document_state(self.store, scope, owner_id, sha256, row, files)["state"]
    if state != "not_checkable" and (state != "warnings" or document_checks.needs_check(
        self.store, scope, owner_id, sha256, row, kind)):
      raise AdministrationDenied(409, "nothing_to_confirm")
    if text_sha256 is not None or self.store.get(document_checks.CHECK, scope, sha256, kind)["reason"] == "no_text":
      text = None
      if document_checks.valid_sha256(text_sha256) and text_sha256 != sha256 and text_sha256 in files:
        text = self.store.get(document_checks.CHECK, scope, text_sha256, files[text_sha256]["kind"])
      if text is None or text["status"] != "checked":
        raise AdministrationDenied(400, "text_version_invalid")
    try:
      document_checks.record_confirmation(self.store, scope, owner_id, sha256, kind, account.account_id, reason,
                                          text_sha256)
    except (ValueError, TypeError):
      raise AdministrationDenied(400, "invalid_request") from None
    return {**self._check_answer(scope, owner_id, sha256, row, files), "tenantId": row.get("tenant_id"),
            "accountId": account.account_id}

  @_endpoint
  def content_check_states(self, actor, tenant_id, owner_id):
    """`{sha256: state}` of an owner's files. A draft is the Super-Tenant Admin's; an engagement's states are
    read with its reports, the findings only with its documents."""
    if engagement_drafts.valid_engagement_draft_id(owner_id):
      self._actor(actor, creator=True)
      detail = True
    else:
      tenant, account = self._authorized_tenant(actor, tenant_id)
      detail = holds_platform_role(account) or self._permission(account, tenant, "engagements:documents")
    scope, row = self._checked_owner(tenant_id, owner_id)
    files = document_checks.owner_files(self.store, scope, owner_id, row)
    states = {sha: document_checks.document_state(self.store, scope, owner_id, sha, row, files) for sha in files}
    return states if detail else {sha: {"state": value["state"]} for sha, value in states.items()}

  # RM-133 step 2: contract drafts, a tenant's further contracts prepared on the active tenant. A
  # full-portfolio Super-Tenant Admin only, after the tenant check (as `get_tenant_contract`). The
  # same split as the tenant draft: the service authorizes and writes under this lock; every
  # document read, write and delete is the plugin's, outside it. Activation is one locked call.

  def _tenant_contract_draft(self, tenant_id, contract_id):
    if not engagement_drafts.valid_tenant_id(tenant_id) or not tenant_contracts.valid_contract_id(contract_id):
      raise AdministrationDenied(400, "invalid_request")
    row = self.store.get("tenant_contract_draft", tenant_id, contract_id)
    if row is None:
      raise AdministrationDenied(404, "not_found")
    return row

  def _open_contract_draft(self, tenant_id, contract_id):
    """RM-249: a contract draft to write or delete. Once its block is on the tenant row its activation
    is incomplete and the row is the activation's own: only `activate_tenant_contract` and
    `finish_tenant_contract_activation` touch it (`activation_incomplete`)."""
    tenant, row = self.store.get("tenant", tenant_id), self._tenant_contract_draft(tenant_id, contract_id)
    if tenant is not None and contract_id in _contract_blocks(tenant):
      raise AdministrationDenied(409, "activation_incomplete")
    return row

  def _write_tenant_contract_draft(self, row, account, previous=None):
    """Write a changed row with its attribution; an unchanged one is not written."""
    if previous is not None and row == previous:
      return previous
    row = {**row, "updated_by": account.account_id, "updated_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant_contract_draft", row["tenant_id"], row["contract_id"], record=row)
    return self.store.get("tenant_contract_draft", row["tenant_id"], row["contract_id"])

  @_endpoint
  def create_tenant_contract_draft(self, actor, tenant_id, request_id, supersedes=None):
    """Allocate `c_<n>` from the tenant row's counter and write the draft. The counter goes on the
    tenant row first, so a crash between the two writes leaves a gap, never a collision; a number is
    never reused. A create replayed with the same `request_id` answers the existing draft. RM-133
    step 3: the draft is a revision, prefilled from `supersedes`: its nodes, a term proposed from today.
    RM-249: `supersedes` is required and must be the contract in force (`supersedes_required`)."""
    tenant, account = self._platform_tenant(actor, tenant_id)
    if tenant.get("contract") is None:
      raise AdministrationDenied(400, "contract_required")
    request_id = _request_id(request_id)
    existing = next((row for row in self.store.list_tenant_contract_drafts(tenant_id) if row["request_id"] == request_id), None)
    if existing is not None:
      return existing
    blocks = _contract_blocks(tenant)
    if any(row["contract_id"] in blocks for row in self.store.list_tenant_contract_drafts(tenant_id)):
      raise AdministrationDenied(409, "activation_incomplete")  # RM-249: an earlier activation is not finished
    supersedes = None if supersedes in (None, "") else supersedes
    # RM-249: only an amendment adds a contract, and it continues the contract in force.
    if supersedes is None:
      raise AdministrationDenied(400, "supersedes_required")
    if not tenant_contracts.valid_contract_id(supersedes):
      raise AdministrationDenied(400, "contract_unknown")
    exists, _, nodes, _ = self._contract_lineage(tenant, supersedes)
    if not exists:
      raise AdministrationDenied(400, "contract_unknown")
    if supersedes != _contract_in_force(tenant):
      raise AdministrationDenied(409, "contract_superseded")
    number = tenant.get("next_contract_no")
    if type(number) is not int or number < tenant_contracts.FIRST_CONTRACT_NO:
      number = tenant_contracts.FIRST_CONTRACT_NO
    while (tenant_contracts.contract_id_for(number) in blocks
           or self.store.get("tenant_contract_draft", tenant_id, tenant_contracts.contract_id_for(number)) is not None):
      number += 1
    contract_id = tenant_contracts.contract_id_for(number)
    self.store.put("tenant", tenant_id, record={**tenant, "next_contract_no": number + 1})
    now = datetime.now(timezone.utc)
    row = tenant_contracts.new_draft(tenant_id, contract_id, request_id, account.account_id, now.isoformat())
    row = {**row, "supersedes": supersedes, "nodes": nodes, "effective_from": now.date().isoformat()}
    terms = _contract_printed_terms(tenant, supersedes)
    if terms is not None:
      row["contract_terms"] = copy.deepcopy(terms)
    # RM-382: a later record has the tenant's basis and starts from the authorizer of the one it continues.
    row.update(copy.deepcopy(_record_authority(tenant, supersedes)))
    self.store.put("tenant_contract_draft", tenant_id, contract_id, record=row)
    return self.store.get("tenant_contract_draft", tenant_id, contract_id)

  @_endpoint
  def get_tenant_contract_draft(self, actor, tenant_id, contract_id):
    self._platform_tenant(actor, tenant_id)
    return self._tenant_contract_draft(tenant_id, contract_id)

  @_endpoint
  def list_tenant_contract_drafts(self, actor, tenant_id):
    self._platform_tenant(actor, tenant_id)
    rows = sorted(self.store.list_tenant_contract_drafts(tenant_id), key=lambda row: tenant_contracts.contract_no(row["contract_id"]))
    return [tenant_contracts.draft_list_row(row) for row in rows]

  @_endpoint
  def update_tenant_contract_draft(self, actor, tenant_id, contract_id, changes):
    """Answers the row and the refs whose files the plugin deletes after this write."""
    _, account = self._platform_tenant(actor, tenant_id)
    previous = self._open_contract_draft(tenant_id, contract_id)
    try:
      row, dropped = tenant_contracts.apply_changes(previous, changes)
    except (tenant_contracts.TenantContractInvalid, drafts.DraftInvalid) as exc:
      raise AdministrationDenied(400, exc.code) from None
    # RM-127: the signed contract lists the nodes; the copy is dropped first, in its own update.
    if previous["state"] == "signed" and row["nodes"] != previous["nodes"]:
      raise AdministrationDenied(409, "nodes_locked")
    if previous["state"] == "signed" and row.get("note") != previous.get("note"):
      raise AdministrationDenied(409, "note_locked")
    if previous["state"] == "signed" and drafts.term_of(row) != drafts.term_of(previous):
      raise AdministrationDenied(409, "term_locked")
    terms_changed = row.get("contract_terms") != previous.get("contract_terms")
    authorizer_changed = row.get("testing_authorizer") != previous.get("testing_authorizer")
    if previous["state"] == "signed" and (terms_changed or authorizer_changed):
      raise AdministrationDenied(409, "terms_locked")
    row = drafts.keep_printed_term(row, previous)
    if dropped and self._draft_named(tenant_id, contract_id):
      raise AdministrationDenied(409, "contract_draft_in_use")
    # RM-249: a signed copy of an engagement names this contract draft as it is.
    if ((row["nodes"] != previous["nodes"] or row.get("note") != previous.get("note"))
        and self._draft_named(tenant_id, contract_id, signed=True)):
      raise AdministrationDenied(409, "contract_draft_in_use")
    # RM-404: of the terms a signed engagement pack prints only reference and date; an unsigned one goes stale.
    # RM-382: it also prints an authority record's testing authorizer.
    if ((authorizer_changed or engagement_drafts.contract_values(row.get("contract_terms"))
         != engagement_drafts.contract_values(previous.get("contract_terms")))
        and self._signed_pack_names(tenant_id, contract_id)):
      raise AdministrationDenied(409, "contract_draft_in_use")
    for entry in row["nodes"]:
      if entry not in previous["nodes"]:
        self._refuse_own_node(tenant_id, entry)
    self._check_node_plan(account, previous, row)
    return {"draft": self._write_tenant_contract_draft(row, account, previous), "dropped": dropped}

  def _refuse_own_node(self, tenant_id, entry):
    """RM-249: a planned node held in another mode or still draining is refused."""
    own = next((row for row in self.store.list_node_assignments(tenant_id)
                if row["node_address"] == entry["node_address"] and self._assignment_live(tenant_id, row)), None)
    if own is not None and (own.get("draining") or node_assignment_mode(own) != entry["mode"]):
      raise AdministrationDenied(409, "node_draining" if own.get("draining") else "node_mode_change", nodeAddress=entry["node_address"])

  @_endpoint
  def authorize_tenant_contract_upload(self, actor, tenant_id, contract_id):
    _, account = self._platform_tenant(actor, tenant_id)
    self._open_contract_draft(tenant_id, contract_id)
    return {"accountId": account.account_id}

  @_endpoint
  def tenant_contract_refs(self, actor, tenant_id):
    """RM-410. The stored file reference of every contract of the tenant, for the duplicate guards."""
    tenant, _ = self._platform_tenant(actor, tenant_id)
    contract = tenant.get("contract")
    return ([dict(contract)] if _valid_contract(contract) else []) + [
      dict(block["contract"]) for block in _contract_blocks(tenant).values()]

  @_endpoint
  def attach_tenant_contract_document(self, actor, tenant_id, contract_id, document, signed_hashes=None):
    """Bind an uploaded signed copy (`store_tenant_contract_document`) and sign the draft. Answers
    the row and the ref the slot held before, whose file the plugin deletes after this write."""
    tenant, account = self._platform_tenant(actor, tenant_id)
    previous = self._open_contract_draft(tenant_id, contract_id)
    if not valid_doc_ref(document) or document["uploaded_by"] != account.account_id:
      raise AdministrationDenied(400, "contract_invalid")
    # The same bytes as another contract of the tenant would make two contracts share a sha256,
    # which readers resolve by: refused as in use (a fresh upload has a fresh ref, so the ref scan
    # alone would let it through).
    _refuse_same_contract(tenant, document, signed_hashes)
    replaced = previous["document"]
    if replaced is not None and self._draft_named(tenant_id, contract_id):
      raise AdministrationDenied(409, "contract_draft_in_use")
    if drafts.authority(previous):
      self._refuse_third_party(previous["nodes"], True)
    self._refuse_other_operators(previous["nodes"], (previous["generated"] or {}).get("third_parties"))
    row = {**previous, "state": "signed", "document": dict(document)}
    return {"draft": self._write_tenant_contract_draft(row, account),
            "replaced": replaced["ref"] if replaced is not None else None}

  @_endpoint
  def tenant_contract_draft_document_ref(self, actor, tenant_id, contract_id):
    self._platform_tenant(actor, tenant_id)
    document = self._tenant_contract_draft(tenant_id, contract_id)["document"]
    if document is None:
      raise AdministrationDenied(404, "not_found")
    return document

  @_endpoint
  def begin_tenant_contract_draft_delete(self, actor, tenant_id, contract_id):
    """A draft holding a signed copy is kept, as the other drafts; the number is not given back."""
    _, account = self._platform_tenant(actor, tenant_id)
    row = self._open_contract_draft(tenant_id, contract_id)
    if row["state"] == "signed":
      raise AdministrationDenied(409, "draft_has_signed_documents")
    if self._draft_named(tenant_id, contract_id):
      raise AdministrationDenied(409, "contract_draft_in_use")
    return {"accountId": account.account_id,
            "documentRefs": [*tenant_contracts.document_refs(row), *self._supporting_refs(tenant_id, contract_id)]}

  @_endpoint
  def finish_tenant_contract_draft_delete(self, actor, tenant_id, contract_id, deleted_refs):
    """As `finish_engagement_draft_delete`: the row goes once both its files are gone."""
    self._platform_tenant(actor, tenant_id)
    row = self._open_contract_draft(tenant_id, contract_id)
    if not {*tenant_contracts.document_refs(row), *self._supporting_refs(tenant_id, contract_id)} <= set(deleted_refs):
      raise AdministrationDenied(409, "conflict")
    for entry in self.store.list_supporting_documents(tenant_id, contract_id):
      self.store.delete("supporting_document", tenant_id, contract_id, entry["document_id"])
    self.store.delete("tenant_contract_draft", tenant_id, contract_id)
    return {"contract_id": contract_id}

  @_endpoint
  def activate_tenant_contract(self, actor, tenant_id, contract_id, documents=None, copies=None, signed_hashes=None):
    """One further contract's activation (`tenant-contracts.md` 11-11b). `documents` and `copies` (the packs
    of each engagement draft picking this contract) are as the plugin verified them outside this lock.
    Every check runs before the first write; the writes follow in order, each skipped when done:
    (1) tenant row, (2) planned nodes, (3) copies, (4) release. The draft row stays until
    `finish_tenant_contract_activation`; a repeated call while it exists resumes 2-4.
    """
    tenant, account = self._platform_tenant(actor, tenant_id)
    if not tenant_contracts.valid_contract_id(contract_id):
      raise AdministrationDenied(400, "invalid_request")
    blocks = _contract_blocks(tenant)
    if contract_id in blocks:
      if self.store.get("tenant_contract_draft", tenant_id, contract_id) is None:  # the engagement moves, for the anchors
        return {**self._amendment_writes(actor, account, tenant_id, contract_id, {}, write=False), "replayed": True}
      return self._amendment_writes(actor, account, tenant_id, contract_id, copies or {},
                                    write=contract_id == _contract_in_force(tenant))
    row = self._tenant_contract_draft(tenant_id, contract_id)
    stored = {"signed": row["document"], "generated": self._generated_ref(row["generated"])}
    resolved = documents if isinstance(documents, dict) else {}
    if {key: resolved.get(key) for key in stored} != stored:
      raise AdministrationDenied(409, "draft_changed")
    completeness = tenant_contracts.completeness(row)
    if not completeness["complete"]:
      raise AdministrationDenied(409, "draft_incomplete", missing=completeness["missing"])
    for block in (row["document"], row["generated"]):
      uploader = self.accounts.get_account(block["uploaded_by"])
      if uploader is None or not uploader.active or not holds_platform_role(uploader):
        raise AdministrationDenied(400, "contract_invalid")
    self._refuse_documents_in_use({row["document"]["ref"], row["generated"]["ref"]}, exclude=(tenant_id, contract_id))
    _refuse_same_contract(tenant, row["document"], signed_hashes)
    # RM-249: a revision replaces the contract in force; the replaced one is archived, and its
    # engagements take no new pass. A draft with no `supersedes` is not an amendment.
    replaced = {}
    if row["supersedes"] is None:
      raise AdministrationDenied(400, "supersedes_required")
    if row["supersedes"] != _contract_in_force(tenant):
      raise AdministrationDenied(409, "contract_superseded")
    self._preflight_amendment(actor, account, tenant, row, copies or {})
    if row["supersedes"] == tenant_contracts.FIRST_CONTRACT_ID:
      replaced = {"contract_superseded_by": contract_id}
    else:
      blocks = {**blocks, row["supersedes"]: {**blocks[row["supersedes"]], "superseded_by": contract_id}}
    # The draft's last stored write, not this writer's clock, is the anchor's time: the contract's anchors are a
    # function of the rows. The clock of this commit (`committed_at`) decides whether it is anchored.
    block = {**tenant_contracts.block_for(row, row["document"], row["generated"], account.account_id, row["updated_at"]),
             "committed_at": datetime.now(timezone.utc).isoformat()}
    self.store.put("tenant", tenant_id, record={**tenant, **replaced, "contracts": {**blocks, contract_id: block}})
    return self._amendment_writes(actor, account, tenant_id, contract_id, copies or {})

  def _amendment_copies(self, tenant_id, contract_id):
    """RM-249: the replacement drafts that pick this contract draft (no marker). A copy of an engagement no
    longer live needs no move, unless its engagement row exists (a crashed move to finish)."""
    def moves(row):
      old = self.store.get("engagement", tenant_id, row[engagement_drafts.SUPERSEDES])
      return (old is not None and self._engagement_status(old) not in ("revoked", "expired")
              or self._draft_engagement(tenant_id, row["engagement_draft_id"]) is not None)
    return sorted((row for row in self.store.list_engagement_drafts()
                   if row["parent"].get("tenant_id") == tenant_id and engagement_drafts.contract_pick(row) == contract_id
                   and row.get(engagement_drafts.SUPERSEDES) is not None and moves(row)),
                  key=lambda row: row["engagement_draft_id"])

  def _preflight_amendment(self, actor, account, tenant, row, copies):
    """Every check before the first write of an amendment's activation."""
    tenant_id = tenant["tenant_id"]
    if drafts.authority(row):
      self._refuse_third_party(row["nodes"], True)
    self._refuse_undeclared_nodes(row["nodes"])
    self._refuse_other_operators(row["nodes"], row["generated"].get("third_parties"))
    for entry in row["nodes"]:
      self._refuse_own_node(tenant_id, entry)
    self._assign_contract_nodes(account, tenant, row["nodes"], check_only=True)
    self._refuse_node_ip_drift(row["nodes"], row["generated"].get("node_ips") or {})
    for item in self.store.list_node_assignments(tenant_id)[:1]:  # one job read, so the release step cannot fail on it
      self._tenant_node_has_jobs(tenant_id, item["node_address"])
    drafts_ = self._amendment_copies(tenant_id, row["contract_id"])
    to_move = []
    for engagement in sorted(self.store.list_engagements(tenant_id), key=lambda item: item["engagement_id"]):
      found = [draft for draft in drafts_ if draft[engagement_drafts.SUPERSEDES] == engagement["engagement_id"]]
      reason = ("no_copy" if not found else "two_copies" if len(found) > 1 else
                None if (gaps := engagement_drafts.completeness(self._engagement_out(found[0])))["complete"]
                else "copy_stale" if f"item:{engagement_drafts.DOCUMENT_KIND}_stale" in gaps["missing"] else "copy_unsigned")
      if reason is not None and self._engagement_status(engagement) not in ("revoked", "expired"):
        to_move.append({"engagementId": engagement["engagement_id"], "reason": reason})
    if to_move:
      raise AdministrationDenied(409, "engagements_to_move", engagements=to_move)
    for draft in drafts_:
      draft_id = draft["engagement_draft_id"]
      try:
        self._activate_draft(actor, draft_id, copies.get(draft_id), True, amendment=True, preflight=True)
      except AdministrationDenied as exc:
        raise AdministrationDenied(exc.status_code, exc.error, **{**exc.details, "engagementDraftId": draft_id, "reason": exc.error}) from None

  def _amendment_writes(self, actor, account, tenant_id, contract_id, copies, write=True):
    """Steps 2-4, then every move derived from the rows. A contract no longer in force (`write` false)
    writes nothing and answers the engagement moves alone: the finish only deletes its draft row."""
    tenant = self.store.get("tenant", tenant_id)
    block = _contract_blocks(tenant)[contract_id]
    if write:
      self._assign_contract_nodes(account, tenant, block["nodes"])
    put = {}  # RM-335 R2a: the revokes this call wrote, by old engagement id, each with the record it put
    for draft in self._amendment_copies(tenant_id, contract_id) if write else ():
      draft_id = draft["engagement_draft_id"]
      try:
        activated = self._activate_draft(actor, draft_id, copies.get(draft_id), True, amendment=True)
      except AdministrationDenied as exc:
        raise AdministrationDenied(409, "copy_failed", engagementDraftId=draft_id, reason=exc.error) from None
      if activated and activated.get("revoked"):
        put[activated["revoked"]["written"]["engagement_id"]] = activated["revoked"]
    listed = {entry["node_address"] for entry in block["nodes"]}
    for held in sorted(self.store.list_node_assignments(tenant_id), key=lambda item: item["node_address"]):
      if write and held["active"] is True and held["node_address"] not in listed:
        self._release_node(account, tenant_id, held["node_address"], held)
    engagements = []
    for new in sorted(self.store.list_engagements(tenant_id), key=lambda item: item["engagement_id"]):
      old = self.store.get("engagement", tenant_id, new["supersedes"]) if new.get("supersedes") else None
      if new.get("amendment") == contract_id and old is not None:
        revoked = not old["active"] and old.get("revoke_reason") == "Replaced by " + new["engagement_id"]
        engagements.append({"engagementId": new["engagement_id"], "engagementHash": new["engagement_hash"],
                            "revoked": put.get(old["engagement_id"]) or (self._engagement_row(old) if revoked else None)})
    nodes = [{"nodeAddress": held["node_address"], "state": "draining" if held["active"] is True else "released"}
             for held in self.store.list_node_assignments(tenant_id)
             if write and held["node_address"] not in listed and held.get("changed_at", "") >= block["activated_at"]
             and (held["active"] is not True or held.get("draining"))]
    return {"tenantId": tenant_id, "contractId": contract_id, "replayed": False, "actor": account.account_id,
            "moves": {"engagements": engagements, "nodes": nodes}}

  @_endpoint
  def finish_tenant_contract_activation(self, actor, tenant_id, contract_id):
    """RM-249 step 5. The plugin calls it only after the audit of a successful `activate_tenant_contract`
    (a resume), so the moves are audited before the draft row goes. Refused while the block is not on
    the tenant row, or while the contract is in force and a copy has not moved yet."""
    tenant, _ = self._platform_tenant(actor, tenant_id)
    if contract_id not in _contract_blocks(tenant) or (
        contract_id == _contract_in_force(tenant) and self._amendment_copies(tenant_id, contract_id)):
      raise AdministrationDenied(409, "conflict")
    self.store.delete("tenant_contract_draft", tenant_id, contract_id)
    return {"contract_id": contract_id}

  def _assignable_member_roles(self, account, tenant):
    """RM-083. Roles this caller may write in the tenant; tenant_pentester is the platform's to give."""
    if not authorize_tenant_operation(account, "tenant_users:manage", TenantPolicyContext(
        tenant["tenant_id"], tenant["active"], tenant["allow_pentester"])).allowed:
      return []
    if holds_platform_role(account):
      return sorted(_MEMBER_ROLES)
    return sorted(_MEMBER_ROLES - _PLATFORM_RESERVED_MEMBER_ROLES)

  @_endpoint
  def authorize_tenant_account_creation(self, actor, tenant_id, account_id, role):
    """RM-083. Every account is born scoped: approve a new account together with its one membership.

    Nothing is written here; the Navigator creates the account with this membership in the same
    record write, so no unscoped account exists between two steps.
    """
    tenant, caller = self._authorized_tenant(actor, tenant_id, "tenant_users:manage")
    account_id = canonical_account_id(account_id)
    if not account_id or not isinstance(role, str) or role not in _MEMBER_ROLES:
      raise AdministrationDenied(400, "invalid_membership")
    if role not in self._assignable_member_roles(caller, tenant):
      raise AdministrationDenied(403, "pentester_role_reserved")
    if self.accounts.get_account(account_id) is not None:
      raise AdministrationDenied(409, "account_exists")
    return {"accountId": account_id, "tenantId": tenant_id, "role": role}

  @_endpoint
  def authorize_tenant_membership(self, actor, tenant_id, account_id, role, remove=False):
    tenant, caller = self._authorized_tenant(actor, tenant_id, "tenant_users:manage")
    account_id = canonical_account_id(account_id)
    if not account_id or not isinstance(role, str) or role not in _MEMBER_ROLES or type(remove) is not bool:
      raise AdministrationDenied(400, "invalid_membership")
    target = self._initial_admin(account_id)
    platform_admin = holds_platform_role(caller)
    if not platform_admin:
      # RM-083. Below the platform, membership administration is confined to the tenant's own members:
      # attaching an outside account would make it resettable by this tenant's admins (a takeover).
      if not any(m.tenant_id == tenant_id and m.role in _MEMBER_ROLES for m in target.tenant_memberships):
        raise AdministrationDenied(403, "not_a_member")
      # A write replaces every local role the target holds in the tenant, so touching a pentester at
      # all -- granting, removing or overwriting the role -- is the platform's decision.
      if (role in _PLATFORM_RESERVED_MEMBER_ROLES
          or any(m.tenant_id == tenant_id and m.role in _PLATFORM_RESERVED_MEMBER_ROLES
                 for m in target.tenant_memberships)):
        raise AdministrationDenied(403, "pentester_role_reserved")
    removes_admin = (role == "tenant_admin" if remove else role != "tenant_admin")
    if removes_admin and TenantMembership("tenant_admin", tenant_id) in target.tenant_memberships:
      others = self._active_tenant_admins(tenant_id) - {account_id}
      if not others:
        raise AdministrationDenied(409, "last_tenant_admin")
      # RM-082. The root tenant administrator's admin membership is the founder's to give up, or a
      # Super-Tenant Admin's to take; a peer tenant admin removing it is the same takeover the
      # password-reset rule refuses (§Root tenant administrator).
      if (tenant.get("root_admin_id") == account_id and caller.account_id != account_id
          and not platform_admin):
        raise AdministrationDenied(403, "root_tenant_admin")
    # RM-083 (owner, 2026-09-17). The write must leave the account with exactly one scope: a platform
    # account or another tenant's member cannot join this tenant, and a member's last role is not
    # removable (an account never exists with no scope).
    current = tuple(target.tenant_memberships)
    if remove:
      if current == (TenantMembership(role, tenant_id),):
        raise AdministrationDenied(409, "last_membership")
    else:
      kept = tuple(m for m in current if not (m.tenant_id == tenant_id and m.role in _MEMBER_ROLES))
      if not valid_account_scope((m.role, m.tenant_id) for m in kept + (TenantMembership(role, tenant_id),)):
        raise AdministrationDenied(409, "scope_conflict")
    return {"accountId": account_id, "accountGeneration": target.account_generation,
            "tenantId": tenant_id, "role": role, "remove": remove}

  @_endpoint
  def authorize_account_state_change(self, actor, account_id, state, tenant_id=None):
    """RM-084 P7. Approve archiving (deactivating) or restoring an account; nothing is written here.

    The rules are `redmesh-auth.md` §9, checked in its order so the first denial is the one the
    operator sees. The Navigator writes the state with the generation returned here, which is what
    makes the decision and the write one operation: a record that moved meanwhile is refused there.
    """
    caller = self._actor(actor)
    account_id = canonical_account_id(account_id)
    if not account_id or state not in _ACCOUNT_STATES:
      raise AdministrationDenied(400, "invalid_request")
    target = self.accounts.get_account(account_id)
    # Not `_initial_admin`: restoring an account means reading one that is deactivated.
    if target is None or target.state not in _ACCOUNT_STATES:
      raise AdministrationDenied(404, "not_found")
    if not target.account_generation:
      raise AdministrationDenied(409, "account_changed")
    if target.account_id == caller.account_id:
      raise AdministrationDenied(403, "self")
    rows = tuple(target.tenant_memberships)
    if tenant_id is not None and any(m.tenant_id != tenant_id for m in rows):
      # The tenant route names the workspace it acts in; a target outside it is not its business.
      raise AdministrationDenied(404, "not_found")
    deactivating = state == _DEACTIVATED_STATE and target.state == _ACTIVE_STATE

    if holds_platform_role(caller):
      if deactivating and holds_platform_role(target) and not self._other_active_platform_admins(account_id):
        raise AdministrationDenied(409, "last_super_tenant_admin")
      target_tenants = {m.tenant_id for m in rows if m.tenant_id is not None}
      for tenant in target_tenants:
        self._refuse_last_tenant_admin(tenant, account_id, rows, deactivating)
      return {"accountId": account_id, "accountGeneration": target.account_generation, "state": state}

    # A none-scope account is the platform's alone: a tenant admin cannot even see one.
    if not rows:
      raise AdministrationDenied(404, "not_found")
    scope = {m.tenant_id for m in caller.tenant_memberships if m.tenant_id is not None}
    if len(scope) != 1:
      raise AdministrationDenied(404, "not_found")
    tenant_of_caller = next(iter(scope))
    try:
      tenant, _ = self.authorize_tenant_for_account(caller, tenant_of_caller, "tenant_users:manage")
    except AdministrationDenied:
      # §9: a caller who may not manage this tenant's users is told nothing about the account.
      raise AdministrationDenied(404, "not_found")
    if any(m.tenant_id != tenant_of_caller or m.role not in _MEMBER_ROLES for m in rows):
      raise AdministrationDenied(403, "not_a_member")
    if any(m.role in _PLATFORM_RESERVED_MEMBER_ROLES for m in rows):
      raise AdministrationDenied(403, "pentester_role_reserved")
    is_admin = TenantMembership("tenant_admin", tenant_of_caller) in rows
    # RM-082: the founder is not a peer's to archive, and with no recorded founder no tenant admin is.
    if tenant.get("root_admin_id") == account_id or (tenant.get("root_admin_id") is None and is_admin):
      raise AdministrationDenied(403, "root_tenant_admin")
    self._refuse_last_tenant_admin(tenant_of_caller, account_id, rows, deactivating)
    return {"accountId": account_id, "accountGeneration": target.account_generation, "state": state}

  def _other_active_platform_admins(self, account_id):
    return {account.account_id for account in self.accounts.list_accounts()
            if account.state == _ACTIVE_STATE and account.account_id != account_id
            and holds_platform_role(account)}

  def _refuse_last_tenant_admin(self, tenant_id, account_id, rows, deactivating):
    """Owner, 2026-09-20: no caller, the platform included, leaves a tenant with no active admin."""
    if not deactivating or TenantMembership("tenant_admin", tenant_id) not in rows:
      return
    if not self._active_tenant_admins(tenant_id) - {account_id}:
      raise AdministrationDenied(409, "last_tenant_admin")


# RM-120: imported last on purpose. `compliance` pulls in `services/`, whose package init imports
# this module for `AdministrationDenied`; by here that name exists, so the cycle resolves.
from . import compliance, compliance_catalogue  # noqa: E402
from ..services.engagement_ledger import valid_engagement_asset_id  # noqa: E402  (RM-121, same reason)
