"""RM-125 phase 2b: an engagement or an engagement draft picks a registered tenant asset.

`register_asset` works on the administration service and on the plugin (the plugin unwraps `asset`).
"""
from uuid import uuid4

# RM-281: the kind of each asset `register_asset` made, so `pick` names `credential_attempts` where the kind takes it.
_KINDS = {}


def register_asset(endpoint, actor, parent, target, display_name="Asset", environment="dev"):
  """Register `target` under `parent` (`tenant_id` or `draft_id`) and answer its `asset_id`."""
  result = endpoint.create_tenant_asset(actor, parent, str(uuid4()), display_name, target,
                                        environment=environment)
  assert result.get("success"), result
  data = result["data"]
  asset_id = data.get("asset", data)["asset_id"]
  _KINDS[asset_id] = target["kind"]
  return asset_id


def pick(asset_id, **extra):
  """The public request entry for a registered asset; RM-281: a network or webapp one names `credential_attempts: allowed`
  (a request without it is refused), a model one does not take it."""
  return {"asset_id": asset_id, **({} if _KINDS.get(asset_id) == "model" else {"credential_attempts": "allowed"}), **extra}
