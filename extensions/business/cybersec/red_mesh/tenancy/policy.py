"""Pure named-role policy for existing tenants; not an endpoint or storage boundary.

All inputs must be resolved server-side. This module neither authenticates requests nor proves
tenant/asset existence or freshness. Endpoint wiring must resolve those facts and enforce the
returned decision before reads or side effects. Memberships are the only authority: there is no
account role (RM-084 P6 removed the legacy `role` and `app_role`).
"""
from dataclasses import dataclass

from .identity import AccountView, TenantMembership, canonical_account_id


# The accepted named-role matrix only. No wildcard authority or capability exceptions.
_ROLE_OPERATIONS = {
  "super_tenant_admin": frozenset({
    "node_assignments:manage", "node_failure_policy:update",
    "tenants:manage", "tenant_users:manage",
    "attestation_keys:manage", "allow_pentester:update",
    "tasks:launch", "tasks:update", "reports:view", "reports:export", "evidence:read", "audit:view",
    # Owner, 2026-09-30: stopping a job and approving/rejecting its report belong to whoever may
    # launch, under the same Allow Pentester rule (below). Both used to ride on reports:export.
    "tasks:stop", "reports:review",
    # RM-193 (owner, 2026-11-14): finding triage writes are held by exactly the roles that hold
    # reports:review, with the same Allow Pentester binding and no reviewer designation; reads stay reports:view.
    "findings:triage",
    # RM-078. analysis:run is an operator action; allow_pentester binds it below as it binds launch;
    # engagement:delete and jobs:purge are administrative and do not.
    "analysis:run", "engagement:delete", "jobs:purge",
    # RM-084 P3. Uploading a permission-to-test document is a pre-engagement step of launching, so
    # it carries the launch role set and the same Allow Pentester binding analysis:run has.
    "authorization:upload",
    # RM-095 phase 2. Plural, unlike RM-078's engagement:delete (which redacts a job's snapshot).
    # Owner, 2026-09-28: only a Super-Tenant Admin manages engagements and uploads their documents.
    "engagements:create", "engagements:revoke", "engagements:documents",
    # RM-107. Removes a tenant with no members and no jobs (owner, 2026-09-28).
    "tenants:delete",
    # RM-120. Framework maturity self-assessment: governance data, read by the tenant roles that
    # hold reports:view except the pentesters (owner, 2026-10-06), written by the admins.
    "compliance_assessments:view", "compliance_assessments:manage", "compliance_assessments:review",
    # RM-125. Registers, edits, archives and deletes the tenant's assets (owner, 2026-10-09).
    "assets:manage",
    # RM-292 phase 4a (contract wallet-signed-report-approval §14.2): which actions ask for a wallet
    # signature. The Super-Tenant Admin reads and edits a tenant's map and the deployment default.
    "signing_policy:view", "signing_policy:update", "signing_policy_default:manage",
  }),
  "super_pentester": frozenset({
    "allow_pentester:update", "tasks:launch", "tasks:update",
    "reports:view", "reports:export", "evidence:read", "analysis:run", "authorization:upload",
    "tasks:stop", "reports:review", "findings:triage",
    # Reads an engagement's documents (owner Q5); creating, revoking and uploading are STA only.
    "engagements:documents",
  }),
  "tenant_admin": frozenset({
    "node_failure_policy:update", "signing_policy:view",
    "tenant_users:manage", "attestation_keys:manage",
    "reports:view", "reports:export", "audit:view",
    "compliance_assessments:view", "compliance_assessments:manage", "compliance_assessments:review",
    # RM-155 (owner, 2026-11-03): a Tenant Admin may review under the same conditions as the others:
    # the Super-Tenant Admin's designation and the tenant's Allow Pentester switch.
    "reports:review", "findings:triage",
  }),
  "tenant_pentester": frozenset({"tasks:launch", "tasks:update", "reports:view", "reports:export",
                                 "analysis:run", "authorization:upload", "tasks:stop",
                                 "reports:review", "findings:triage"}),
  "tenant_user": frozenset({"reports:view", "compliance_assessments:view"}),
}
_PLATFORM_ROLES = frozenset({"super_tenant_admin", "super_pentester"})
# Operations Allow Pentester binds the way it binds launch: the tenant roles need the switch on, the
# platform roles are exempt. RM-078 analysis and the 2026-09-30 stop/review split (owner).
_LAUNCH_BOUND_OPERATIONS = frozenset({
  "tasks:launch", "tasks:update", "analysis:run", "tasks:stop", "reports:review", "findings:triage"})
# The role vocabularies other modules validate against, derived from the matrix so they cannot drift.
PLATFORM_ROLES = _PLATFORM_ROLES
TENANT_LOCAL_ROLES = frozenset(_ROLE_OPERATIONS) - _PLATFORM_ROLES


@dataclass(frozen=True)
class TenantPolicyContext:
  """An existing tenant's server-resolved policy, not a request DTO or persistence schema."""

  tenant_id: str
  active: bool
  allow_pentester: bool


@dataclass(frozen=True)
class PolicyDecision:
  allowed: bool
  status_code: int
  error: str | None


def _valid_id(value):
  return isinstance(value, str) and bool(value.strip())


def valid_account_scope(memberships):
  """RM-083 (owner, 2026-09-17): an account is platform-scoped or tenant-scoped, never both.

  ``memberships`` is an iterable of ``(role, tenant_id)`` pairs whose rows are already individually
  valid. Valid shapes: no rows; platform rows only, where a Super-Tenant Admin is always full-portfolio
  and a Super-Pentester is either full-portfolio or allowlisted (not both); or tenant-local rows that
  all name one tenant. Any other shape makes the account's authority ambiguous, so callers deny it.
  """
  rows = [(role, tenant_id) for role, tenant_id in memberships]
  if not rows:
    return True
  roles = {role for role, _ in rows}
  if roles <= _PLATFORM_ROLES:
    if any(tenant_id is not None for role, tenant_id in rows if role == "super_tenant_admin"):
      return False
    pentester_scopes = {tenant_id is None for role, tenant_id in rows if role == "super_pentester"}
    return len(pentester_scopes) <= 1
  if roles & _PLATFORM_ROLES:
    return False
  tenants = {tenant_id for _, tenant_id in rows}
  return len(tenants) == 1 and None not in tenants


def _valid_actor(actor):
  if (not isinstance(actor, AccountView) or actor.active is not True
      or not actor.account_id or canonical_account_id(actor.account_id) != actor.account_id):
    return False
  if not isinstance(actor.tenant_memberships, tuple):
    return False
  for membership in actor.tenant_memberships:
    if (not isinstance(membership, TenantMembership) or not isinstance(membership.role, str)
        or membership.role not in _ROLE_OPERATIONS):
      return False
    if membership.tenant_id is None:
      if membership.role not in _PLATFORM_ROLES:
        return False
    elif not _valid_id(membership.tenant_id):
      return False
  return valid_account_scope((m.role, m.tenant_id) for m in actor.tenant_memberships)


def resolve_tenant_roles(actor, tenant_id):
  """Scope precheck only: return roles or denial without asserting tenant existence/permission."""
  if not _valid_actor(actor) or not _valid_id(tenant_id):
    return frozenset(), PolicyDecision(False, 404, "not_found")
  roles = frozenset(m.role for m in actor.tenant_memberships
                    if m.tenant_id == tenant_id or (m.tenant_id is None and m.role in _PLATFORM_ROLES))
  if not roles:
    return roles, PolicyDecision(False, 404, "not_found")
  return roles, None


def resolve_operation_roles(actor, operation, tenant):
  """Role precheck on a real active tenant, not final asset/pentesting authorization."""
  if (not isinstance(tenant, TenantPolicyContext) or tenant.active is not True
      or type(tenant.allow_pentester) is not bool):
    return frozenset(), PolicyDecision(False, 404, "not_found")
  roles, denial = resolve_tenant_roles(actor, tenant.tenant_id)
  if denial is not None:
    return roles, denial
  eligible = frozenset(role for role in roles if isinstance(operation, str)
                       and operation in _ROLE_OPERATIONS[role])
  if not eligible:
    return eligible, PolicyDecision(False, 403, "forbidden")
  return eligible, None


def authorize_tenant_operation(
  actor: AccountView | None,
  operation: str,
  tenant: TenantPolicyContext | None,
  *,
  asset_tenant_ids: tuple[str | None, ...] = (),
  report_reviewer: bool = False,
  compliance_reviewer: bool | None = None,
) -> PolicyDecision:
  """Evaluate supplied facts; use ``decision.allowed``, not the decision object's truthiness.

  For task launch/update, ``asset_tenant_ids`` must contain the owner of every server-resolved
  existing/preset asset. Empty/unknown owners deny; never build this tuple from request claims.
  ``report_reviewer`` is the actor's server-read designation (RM-155): ``reports:review`` also needs
  it, for every role, and fails closed without it.
  No lifecycle, capability-grant or arbitrary object/CID authorization is provided here.
  """
  roles, denial = resolve_operation_roles(actor, operation, tenant)
  if denial is not None:
    return denial
  if operation in ("tasks:launch", "tasks:update"):
    if (not isinstance(asset_tenant_ids, tuple) or not asset_tenant_ids
        or any(not _valid_id(owner) or owner != tenant.tenant_id for owner in asset_tenant_ids)):
      return PolicyDecision(False, 404, "not_found")
  # RM-078 put analysis:run on the launch rule (owner, 2026-09-30, replacing the stricter 2026-09-15
  # reading); stop and review joined it the same day.
  if (operation in _LAUNCH_BOUND_OPERATIONS and not roles & _PLATFORM_ROLES
      and tenant.allow_pentester is not True):
    return PolicyDecision(False, 403, "pentesting_disabled")
  # RM-155: the role and the switch are not enough; the account must also be designated a reviewer.
  if operation == "reports:review" and report_reviewer is not True:
    return PolicyDecision(False, 403, "reviewer_not_designated")
  if operation == "compliance_assessments:review":
    enabled = compliance_reviewer if compliance_reviewer is not None else "super_tenant_admin" in roles
    if enabled is not True:
      return PolicyDecision(False, 403, "reviewer_not_designated")
  # RM-084 P3 binds authorization:upload for every role: the document exists to authorize a pentest,
  # so a tenant with pentesting off has nothing to file one against.
  if operation == "authorization:upload" and tenant.allow_pentester is not True:
    return PolicyDecision(False, 403, "pentesting_disabled")
  return PolicyDecision(True, 200, None)


def authorize_platform_operation(actor: AccountView | None, operation: str) -> PolicyDecision:
  """An operation with no tenant (the deployment's signing-policy default, RM-292 phase 4a): allowed when
  a full-portfolio platform membership holds it. Pure, like `authorize_tenant_operation`."""
  if not _valid_actor(actor):
    return PolicyDecision(False, 404, "not_found")
  if any(m.tenant_id is None and m.role in _PLATFORM_ROLES and operation in _ROLE_OPERATIONS[m.role]
         for m in actor.tenant_memberships):
    return PolicyDecision(True, 200, None)
  return PolicyDecision(False, 403, "forbidden")
