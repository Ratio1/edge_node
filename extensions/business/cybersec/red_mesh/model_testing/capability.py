"""Sanitized Model Testing capability status."""

from ..constants import COMMON_PORTS, COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS
from ..services.config import get_attestation_config, get_model_testing_config
from .catalog import sanitized_model_test_catalog
from .evaluators import default_evaluator_id, evaluator_options_for_status


def _disabled_reason(cfg):
  if not cfg["ENABLED"]:
    return "disabled_by_policy"
  return None


def get_capability_status(owner):
  """Return the sanitized RedMesh capability registry."""
  cfg = get_model_testing_config(owner)
  evaluator_options = evaluator_options_for_status(cfg)
  selected_default_evaluator_id = default_evaluator_id(cfg)
  default_option = next(
    (option for option in evaluator_options if option.get("id") == selected_default_evaluator_id),
    None,
  )
  default_label = default_option.get("label") if isinstance(default_option, dict) else None
  attestation = get_attestation_config(owner)
  return {
    # RM-084 P6: tenant execution is no longer a staged rollout that a deployment opts into, so this
    # reports the only state there is. The key stays because the capability payload is a contract.
    "tenant_execution_enabled": True,
    # RM-095 phase 2. A console fails closed (no engagements card or engagement launch) without it.
    # RM-107: schema 2 is engagements v2 (owned assets, document set, allowed run modes). The
    # console reads `enabled` today; a v2 console also requires `schema: 2`.
    "engagements": {"enabled": True, "schema": 2},
    "network_scan": {
      "enabled": True,
      "disabled_reason": None,
      "policy_source": "pentester_config",
      # The comparison tier mirrored to every node when comparison mode is on
      # (`compute_comparison_port_tier`). Published so the launch form can name
      # the bundle and show the effective scope before launch: the client's
      # 1-1024 scan probed 1242 ports with nothing saying why (RM-086 item 2).
      "comparison_ports": sorted(set(COMMON_PORTS)),
    },
    "graybox_scan": {
      "enabled": True,
      "disabled_reason": None,
      "policy_source": "pentester_config",
      "comparison_bundle_feature_ids": list(COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS),
    },
    # RM-210: whether this node can submit a job-start attestation (enabled and a non-blank key), so
    # the launch form can warn before a launch requiring it is refused. Never carries the key itself.
    "blockchain_attestation": {
      "available": bool(attestation["ENABLED"] and attestation["PRIVATE_KEY"].strip()),
    },
    "model_testing": {
      "enabled": bool(cfg["ENABLED"]),
      "disabled_reason": _disabled_reason(cfg),
      "raw_evidence_enabled": bool(cfg["RAW_EVIDENCE_ENABLED"]),
      "raw_evaluator_evidence_enabled": bool(cfg["RAW_EVALUATOR_EVIDENCE_ENABLED"]),
      "raw_evidence_default_retention_days": cfg["RAW_EVIDENCE_DEFAULT_RETENTION_DAYS"],
      "raw_evidence_max_retention_days": cfg["RAW_EVIDENCE_MAX_RETENTION_DAYS"],
      "remote_provider_urls_enabled": bool(cfg["REMOTE_PROVIDER_URLS_ENABLED"]),
      "remote_provider_preflight_enabled": bool(cfg["REMOTE_PROVIDER_PREFLIGHT_ENABLED"]),
      "evaluator_options": evaluator_options,
      "default_evaluator_id": selected_default_evaluator_id,
      "default_evaluator_model_available": bool(evaluator_options),
      "default_evaluator_model_label": default_label,
      "question_sets": sanitized_model_test_catalog(),
      "restricted_raw_permission": "job:view_raw_model_evidence",
      "restricted_raw_purge_permission": "job:purge_raw_model_evidence",
      "policy_source": "pentester_config",
    },
  }
