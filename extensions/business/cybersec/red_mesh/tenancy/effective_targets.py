"""Pure checks of executable destinations against the admitted saved target."""
from copy import deepcopy

from .assets import _normalize_url, normalize_target
from .execution import binding_from_record

# RM-165: the job snapshot fields a worker reads its pin, vhosts and CIDR hosts from.
TARGET_SNAPSHOT_FIELDS = ("target_pin_ip", "target_vhosts", "target_hosts")

_UNSET = object()

def resolve_launch_target(context, kind, supplied):
  """Derive the saved destination; a caller may repeat it, never override it."""
  if context is None:
    return supplied
  protected = context.to_dict()["asset_target"]
  if protected["kind"] != kind or kind not in ("network", "webapp"):
    raise ValueError("Execution target mismatch")
  # RM-165: a CIDR asset's job target is the CIDR text.
  expected = protected["url"] if kind == "webapp" else protected.get("address", protected.get("cidr"))
  if supplied not in (None, ""):
    observed = supplied
    if kind == "webapp":
      observed, _ = _normalize_url(supplied)
    if observed != expected:
      raise ValueError("Execution target mismatch")
  return expected


def target_snapshot(target, exclusions=None):
  """RM-165: the `JobConfig` fields a bound target gives: its pin, its vhosts, and for a CIDR the expanded hosts
  minus the engagement exclusions. Empty for every target without the new keys."""
  from .engagements import cidr_expansion
  snapshot = {}
  if "pinIp" in target:
    snapshot["target_pin_ip"] = target["pinIp"]
  if "vhosts" in target:
    snapshot["target_vhosts"] = list(target["vhosts"])
  if "cidr" in target:
    snapshot["target_hosts"] = cidr_expansion(target["cidr"], exclusions)
  return snapshot


# RM-165: the job config field of each engagement RoE fact the workers read.
ENGAGEMENT_SNAPSHOT_FIELDS = (("engagement_exclusions", "exclusions"),
                              ("engagement_declared_source_ips", "declared_source_ips"))


def _validate_target_snapshot(config, protected, engagement):
  """The snapshot cannot widen the bound target: each field equals what the binding gives, absence included.
  With `engagement` (the bound engagement's RoE facts, read from its row) the exclusions and declared source IPs
  must be the engagement's too, and the CIDR is expanded from its exclusions, not the config's."""
  exclusions = config.get("engagement_exclusions")
  if engagement is not None:
    if any(config.get(field) != engagement.get(key) for field, key in ENGAGEMENT_SNAPSHOT_FIELDS):
      raise ValueError("Execution target mismatch")
    exclusions = engagement.get("exclusions")
  expected = target_snapshot(protected, exclusions)
  if any(config.get(field) != expected.get(field) for field in TARGET_SNAPSHOT_FIELDS):
    raise ValueError("Execution target mismatch")


def validate_effective_config(config, *, target=_UNSET, engagement=None):
  """Check final worker inputs, including a separately passed network destination.

  RM-108 phase 5: admission never yields an unbound config, so an absent binding is refused. RM-165: `engagement`,
  when given, holds the bound engagement's `exclusions` and `declared_source_ips` (`_validate_target_snapshot`).
  """
  binding = binding_from_record(config)
  if binding is None:
    raise ValueError("Execution target mismatch")
  kind = binding.to_dict()["asset_target"]["kind"]
  if config.get("scan_type", "network") != ("model_test" if kind == "model" else kind):
    raise ValueError("Execution target mismatch")
  if kind == "network":
    if not config.get("target"):
      raise ValueError("Execution target mismatch")
    resolve_launch_target(binding, kind, config.get("target"))
    if target is not _UNSET and target != config["target"]:
      raise ValueError("Execution target mismatch")
    _validate_target_snapshot(config, binding.to_dict()["asset_target"], engagement)
  elif kind == "webapp":
    if not config.get("target_url"):
      raise ValueError("Execution target mismatch")
    resolve_launch_target(binding, kind, config.get("target_url"))
    _validate_target_snapshot(config, binding.to_dict()["asset_target"], engagement)
  else:
    validate_model_provider(binding, config.get("tested_model"))


def validate_model_provider(context, provider):
  """RM-108 phase 5: admission never yields an unbound context, so an absent one is refused."""
  if context is None:
    raise ValueError("Execution target mismatch")
  from ..model_testing.runner import _chat_completions_url

  if not isinstance(provider, dict):
    raise ValueError("Execution target mismatch")
  protected = context.to_dict()["asset_target"]
  try:
    observed = normalize_target({"kind": "model", "adapter": provider.get("adapter"),
      "endpointUrl": _chat_completions_url(provider.get("base_url")), "model": provider.get("model")})
  except (TypeError, ValueError):
    raise ValueError("Execution target mismatch") from None
  if (observed != protected or observed["model"] != provider.get("model")
      or provider.get("method", "chat") != "chat"):
    raise ValueError("Execution target mismatch")


def resolve_model_launch_provider(context, provider):
  if context is None:
    return provider
  protected = context.to_dict()["asset_target"]
  if protected["kind"] != "model" or (provider is not None and not isinstance(provider, dict)):
    raise ValueError("Execution target mismatch")
  resolved = deepcopy(provider or {})
  for field, value in (("adapter", protected["adapter"]), ("base_url", protected["endpointUrl"]),
                       ("model", protected["model"])):
    if field not in resolved:
      resolved[field] = value
  validate_model_provider(context, resolved)
  return resolved
