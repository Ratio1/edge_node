"""What an access change is, from the account store (RM-292 phase 4b, contract §14.1 and §14.4).

Pure: no store access, no lock. The Navigator forwards an intent `{operation, target_account_id, role?, state?}`
and its own reading of the account; the edge computes the same fields from its identity view and compares.
Nothing the client asserts is an input to the decision, only to the comparison.
"""
# operation -> durable event (contract §14.1 table). `account_remove` is the only operation whose table row
# says tenant null; a tenant member's removal from the platform console takes the tenant like the other
# state operations (14.1 "Policy scope of a platform-console operation", which the table row predates).
OPERATION_EVENT = {
  "account_create": "account_created", "account_attach": "membership_changed",
  "role_set": "membership_changed", "role_remove": "membership_changed",
  "account_archive": "account_state_changed", "account_restore": "account_state_changed",
  "account_remove": "account_removed",
}
ACCESS_EVENTS = frozenset(OPERATION_EVENT.values())
POLICY_TYPES = ("role_grant", "role_revoke", "membership_grant", "membership_revoke")
ROLE_OPERATIONS = frozenset({"account_create", "account_attach", "role_set", "role_remove"})
STATE_OPERATIONS = frozenset({"account_archive", "account_restore", "account_remove"})
STATE_OF = {"account_archive": "deactivated", "account_restore": "active"}


def compute(account, operation, tenant_id, role):
  """The edge's reading of one access change. `account` is the target's identity view or `None`.

  `before_roles`/`after_roles` are the target's roles in the change's scope: the tenant's rows for a role
  operation, every row of the account for a state operation whatever tenant the entry carries (equal before and
  after for those): the Navigator describes a state change over all rows, and the entry's tenant only says where
  it is listed.
  `entry_tenant_id` is the tenant the entry carries; `signing_tenants` the tenants whose maps decide the mode
  (none: the deployment default); `tenant_ids` is set only for a target in several tenants."""
  from ..services import action_wallet_signature as action  # the services package imports the tenancy one
  rows = tuple(account.tenant_memberships) if account is not None else ()
  state_change = operation in STATE_OPERATIONS
  scope = rows if state_change else tuple(m for m in rows if m.tenant_id == tenant_id)
  before = sorted({m.role for m in scope})
  if operation == "role_remove":
    after = [name for name in before if name != role]
  elif state_change:
    after = before
  else:
    after = [role]
  tenants = sorted({m.tenant_id for m in rows if m.tenant_id is not None})
  if state_change:
    entry_tenant = tenants[0] if len(tenants) == 1 else None
    signing = tenants
  else:
    entry_tenant = tenant_id
    signing = [tenant_id] if tenant_id is not None else []
  return {"before_roles": action.roles_text(before), "after_roles": action.roles_text(after),
          "prior_state_hash": action.prior_state_hash(account), "entry_tenant_id": entry_tenant,
          "signing_tenants": signing, "tenant_ids": tenants if state_change and len(tenants) > 1 else None,
          "policy_type": action.policy_type(operation, before, after)}
